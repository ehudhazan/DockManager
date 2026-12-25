// File: src/eh.DockManager.Server/Stacks/AppTemplateCatalog.cs
using System.Security.Cryptography;
using System.Text.Json;
using eh.DockManager.Server.Data;

namespace eh.DockManager.Server.Stacks;

public sealed record AppTemplateVariable(
    string Key,
    string Label,
    string DefaultValue,
    bool IsSecret = false,
    string? Hint = null);

public sealed record AppTemplateItem(
    string Id,
    string Name,
    string Category,
    string Description,
    string DefaultStackName,
    List<AppTemplateVariable> Variables,
    string ComposeTemplate);

public sealed class AppTemplatesConfig
{
    public bool Enabled { get; set; } = true;
    public string? CustomCatalogUrl { get; set; }
}

/// <summary>
/// Built-in curated homelab &amp; infrastructure Compose templates with optional custom JSON catalog URL.
/// Always loads into the Stacks YAML editor for review before deploy.
/// </summary>
public static class AppTemplateCatalog
{
    public const string ConfigKey = "stacks.templates.config";

    public static readonly IReadOnlyList<AppTemplateItem> BuiltIn =
    [
        new(
            "uptime-kuma",
            "Uptime Kuma",
            "Monitoring",
            "Self-hosted status page and uptime monitoring dashboard.",
            "uptime-kuma",
            [new("PORT", "Host port", "3001"), new("SUBDOMAIN", "Portal route slug", "uptime")],
            """
            services:
              uptime-kuma:
                image: louislam/uptime-kuma:1
                restart: unless-stopped
                ports:
                  - "${PORT}:3001"
                volumes:
                  - uptime-kuma-data:/app/data
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "Uptime Kuma"
                  eh.portal.subdomain: "${SUBDOMAIN}"
                  eh.portal.category: "Monitoring"
                  eh.portal.port: "3001"
            volumes:
              uptime-kuma-data:
            """),
        new(
            "vaultwarden",
            "Vaultwarden",
            "Security",
            "Lightweight Bitwarden-compatible password manager server.",
            "vaultwarden",
            [new("PORT", "Host port", "8222"), new("SUBDOMAIN", "Portal route slug", "passwords"), new("ADMIN_TOKEN", "Admin token", "", true, "Auto-generated if left blank")],
            """
            services:
              vaultwarden:
                image: vaultwarden/server:latest
                restart: unless-stopped
                ports:
                  - "${PORT}:80"
                environment:
                  SIGNUPS_ALLOWED: "false"
                  ADMIN_TOKEN: "${ADMIN_TOKEN}"
                volumes:
                  - vw-data:/data
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "Vaultwarden"
                  eh.portal.subdomain: "${SUBDOMAIN}"
                  eh.portal.category: "Security"
                  eh.portal.port: "80"
            volumes:
              vw-data:
            """),
        new(
            "jellyfin",
            "Jellyfin Media Server",
            "Media",
            "Open-source media streaming server for movies, TV, and music.",
            "jellyfin",
            [new("PORT", "Host port", "8096"), new("MEDIA_DIR", "Host media directory", "/srv/media"), new("SUBDOMAIN", "Portal route slug", "jellyfin")],
            """
            services:
              jellyfin:
                image: jellyfin/jellyfin:latest
                restart: unless-stopped
                ports:
                  - "${PORT}:8096"
                volumes:
                  - jellyfin-config:/config
                  - jellyfin-cache:/cache
                  - "${MEDIA_DIR}:/media:ro"
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "Jellyfin"
                  eh.portal.subdomain: "${SUBDOMAIN}"
                  eh.portal.category: "Media"
                  eh.portal.port: "8096"
            volumes:
              jellyfin-config:
              jellyfin-cache:
            """),
        new(
            "grafana-prometheus",
            "Grafana + Prometheus",
            "Observability",
            "Metrics collection with Prometheus and dashboards in Grafana.",
            "observability",
            [new("GRAFANA_PORT", "Grafana port", "3000"), new("PROM_PORT", "Prometheus port", "9090"), new("ADMIN_PASS", "Grafana admin password", "", true, "Auto-generated if left blank")],
            """
            services:
              prometheus:
                image: prom/prometheus:latest
                restart: unless-stopped
                ports:
                  - "${PROM_PORT}:9090"
                volumes:
                  - prom-data:/prometheus
              grafana:
                image: grafana/grafana-oss:latest
                restart: unless-stopped
                ports:
                  - "${GRAFANA_PORT}:3000"
                environment:
                  GF_SECURITY_ADMIN_PASSWORD: "${ADMIN_PASS}"
                volumes:
                  - grafana-data:/var/lib/grafana
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "Grafana"
                  eh.portal.subdomain: "grafana"
                  eh.portal.category: "Observability"
                  eh.portal.port: "3000"
            volumes:
              prom-data:
              grafana-data:
            """),
        new(
            "postgres-redis",
            "PostgreSQL 17 + Redis",
            "Databases",
            "Production-ready PostgreSQL database paired with Redis cache.",
            "data-tier",
            [new("PG_PORT", "PostgreSQL port", "5432"), new("PG_DB", "Database name", "appdb"), new("PG_USER", "Database user", "app"), new("PG_PASS", "Database password", "", true, "Auto-generated if left blank")],
            """
            services:
              postgres:
                image: postgres:17-alpine
                restart: unless-stopped
                ports:
                  - "${PG_PORT}:5432"
                environment:
                  POSTGRES_DB: "${PG_DB}"
                  POSTGRES_USER: "${PG_USER}"
                  POSTGRES_PASSWORD: "${PG_PASS}"
                volumes:
                  - pg-data:/var/lib/postgresql/data
              redis:
                image: redis:7-alpine
                restart: unless-stopped
                command: ["redis-server", "--appendonly", "yes"]
                volumes:
                  - redis-data:/data
            volumes:
              pg-data:
              redis-data:
            """),
        new(
            "whoami",
            "Traefik Whoami (Test App)",
            "Utilities",
            "Tiny HTTP echo service for testing reverse proxy routes and headers.",
            "whoami",
            [new("PORT", "Host port", "8088"), new("SUBDOMAIN", "Portal route slug", "whoami")],
            """
            services:
              whoami:
                image: traefik/whoami:latest
                restart: unless-stopped
                ports:
                  - "${PORT}:80"
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "Whoami"
                  eh.portal.subdomain: "${SUBDOMAIN}"
                  eh.portal.category: "Utilities"
                  eh.portal.port: "80"
            """)
    ];

    public static async Task<List<AppTemplateItem>> ListAllAsync(SqliteWalStore store, IHttpClientFactory http, CancellationToken ct)
    {
        var cfg = await store.GetConfigObjectAsync(ConfigKey, new AppTemplatesConfig(), ct).ConfigureAwait(false);
        var list = new List<AppTemplateItem>(BuiltIn);
        if (!string.IsNullOrWhiteSpace(cfg.CustomCatalogUrl)
            && Uri.TryCreate(cfg.CustomCatalogUrl.Trim(), UriKind.Absolute, out var uri)
            && (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp)
            && !uri.Host.Equals("169.254.169.254", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                var client = http.CreateClient("gitops");
                using var resp = await client.GetAsync(uri, ct).ConfigureAwait(false);
                if (resp.IsSuccessStatusCode)
                {
                    var json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                    var custom = JsonSerializer.Deserialize<List<AppTemplateItem>>(json, new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
                    if (custom is not null) list.AddRange(custom);
                }
            }
            catch { /* keep built-in catalog resilient if custom URL is offline */ }
        }
        return list;
    }

    public static string Render(AppTemplateItem template, Dictionary<string, string>? values)
    {
        var yaml = template.ComposeTemplate;
        foreach (var v in template.Variables)
        {
            var val = values is not null && values.TryGetValue(v.Key, out var provided) && !string.IsNullOrWhiteSpace(provided)
                ? provided.Trim()
                : (!string.IsNullOrWhiteSpace(v.DefaultValue) ? v.DefaultValue : (v.IsSecret ? GenerateRandomSecret() : ""));
            yaml = yaml.Replace("${" + v.Key + "}", val, StringComparison.Ordinal);
        }
        return yaml;
    }

    private static string GenerateRandomSecret()
        => Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
}
