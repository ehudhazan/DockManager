// File: src/eh.DockManager.Server/Program.cs
using System.IO.Compression;
using System.Net;
using System.Net.Security;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Threading.RateLimiting;
using System.Web;
using eh.DockManager.Server.Ai;
using eh.DockManager.Server.Data;
using eh.DockManager.Server.Docker;
using eh.DockManager.Server.Kubernetes;
using eh.DockManager.Server.McpAndWebhooks;
using eh.DockManager.Server.Models;
using eh.DockManager.Server.Portal;
using eh.DockManager.Server.Security;
using eh.DockManager.Server.Stacks;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.ResponseCompression;
using Yarp.ReverseProxy.Transforms;
using Microsoft.Extensions.Logging;
using Yarp.ReverseProxy;
using Yarp.ReverseProxy.Configuration;

// ──────────────────────────────────────────────────────────────────────────────
// Container health probe: the distroless image has no shell, so the binary probes itself.
// ──────────────────────────────────────────────────────────────────────────────
if (args.Contains("--health-probe"))
{
    var probePort = int.TryParse(Environment.GetEnvironmentVariable("EHDM_PORTAL_PORT"), out var pp0) ? pp0 : 443;
    using var probeHandler = new HttpClientHandler
    {
        ServerCertificateCustomValidationCallback = (_, _, _, _) => true
    };
    using var probeClient = new HttpClient(probeHandler) { Timeout = TimeSpan.FromSeconds(4) };
    try
    {
        using var response = await probeClient.GetAsync($"https://127.0.0.1:{probePort}/api/system/health");
        Environment.ExitCode = response.IsSuccessStatusCode ? 0 : 1;
    }
    catch
    {
        Environment.ExitCode = 1;
    }
    return;
}

// ──────────────────────────────────────────────────────────────────────────────
// Agent mode: a tiny mTLS reverse proxy in front of the local Docker socket.
// ──────────────────────────────────────────────────────────────────────────────
if (args.Contains("--agent"))
{
    await EhAgent.RunAsync(args);
    return;
}

if (args.Contains("--self-update"))
{
    await EhSelfUpdater.RunAsync();
    return;
}

if (args.Length > 0 && args[0] == "--host-stat")
{
    Console.WriteLine(LinuxProcHostSource.ProbeHostMountsJson(args.Skip(1).ToArray()));
    return;
}

if (args.Length > 0 && args[0] == "--vault-exec")
{
    Environment.ExitCode = VaultExecBridge.Run(args.Skip(1).ToArray());
    return;
}

Directory.CreateDirectory(EhConstants.DataDir);
Directory.CreateDirectory(EhConstants.StacksDir);
Directory.CreateDirectory(EhConstants.CertsDir);
Directory.CreateDirectory(EhConstants.KeysDir);

// Eagerly construct the security/state primitives that Kestrel and startup logic need.
var bootstrapLoggerFactory = LoggerFactory.Create(b =>
    b.AddSimpleConsole(o => o.SingleLine = true).SetMinimumLevel(LogLevel.Information));
var vault = new CryptoVault(EhConstants.MasterKeyPath);
var certificateManager = new CertificateManager(bootstrapLoggerFactory.CreateLogger<CertificateManager>(), vault: vault);
var store = new SqliteWalStore(EhConstants.DbPath);
await store.InitializeAsync();
// Prune expired audit entries once on boot using the configured retention window (default 90 days).
{
    var retRaw = await store.GetConfigAsync("audit.retentionDays");
    var retDays = int.TryParse(retRaw, out var parsedRet) ? Math.Clamp(parsedRet, 7, 3650) : 90;
    var cutoff = DateTimeOffset.UtcNow.AddDays(-retDays);
    await store.PruneOldAuditLogsAsync(cutoff);
    await store.PruneOldAiUsageAsync(cutoff);
}

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddSingleton(vault);
builder.Services.AddSingleton(certificateManager);
builder.Services.AddSingleton(store);

// Persist DataProtection keys encrypted under /data/keys so cookie sessions survive restarts on a read-only rootfs.
builder.Services.AddDataProtection()
    .SetApplicationName("eh.DockManager");
builder.Services.Configure<KeyManagementOptions>(o =>
    o.XmlRepository = new VaultXmlRepository(EhConstants.KeysDir, vault));

// Per-IP rate limiting on authentication and MCP endpoints to deter online brute force.
builder.Services.AddRateLimiter(o =>
{
    o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    o.OnRejected = async (ctx, ct) =>
    {
        ctx.HttpContext.Response.ContentType = "application/json";
        await ctx.HttpContext.Response.WriteAsync("{\"error\":\"Too many requests. Try again shortly.\"}", ct);
    };
    o.AddPolicy("auth", httpCtx => RateLimitPartition.GetFixedWindowLimiter(
        httpCtx.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = 20,
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0
        }));
    o.AddPolicy("mcp", httpCtx => RateLimitPartition.GetFixedWindowLimiter(
        httpCtx.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = 120,
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0
        }));
    o.AddPolicy("ai", httpCtx => RateLimitPartition.GetFixedWindowLimiter(
        httpCtx.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = 30,
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0
        }));
});

builder.Services.AddHttpClient();
builder.Services.AddHttpClient("import")
    .ConfigureHttpClient(c => c.Timeout = TimeSpan.FromSeconds(15))
    .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler { AllowAutoRedirect = false });
builder.Services.AddHttpClient("saml").ConfigureHttpClient(c => c.Timeout = TimeSpan.FromSeconds(20));
builder.Services.AddHttpClient("osv");
builder.Services.AddHttpClient("webhook").ConfigureHttpClient(c => c.Timeout = TimeSpan.FromSeconds(15));
builder.Services.AddHttpClient("llm").ConfigureHttpClient(c => c.Timeout = TimeSpan.FromSeconds(90));
// ACME needs long-poll style requests while the CA validates an http-01 challenge.
builder.Services.AddHttpClient("acme").ConfigureHttpClient(c => c.Timeout = TimeSpan.FromSeconds(30));

builder.Services.ConfigureHttpJsonOptions(o =>
{
    o.SerializerOptions.Converters.Add(new JsonStringEnumConverter());
    o.SerializerOptions.DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull;
});

// ── Core services ────────────────────────────────────────────────────────────
builder.Services.AddSingleton<DockerClientFactory>();
builder.Services.AddSingleton<HttpTerminalSessionManager>();
builder.Services.AddSingleton<DockerCveScanner>();
builder.Services.AddSingleton<ComposeParser>();
builder.Services.AddSingleton<ComposeSchemaValidator>();
builder.Services.AddSingleton<VaultCryptoService>();
builder.Services.AddSingleton<VaultTmpfsMaterializer>();
builder.Services.AddSingleton<VaultService>();
builder.Services.AddSingleton<VaultBackupService>();
builder.Services.AddSingleton<ComposeStackService>();
builder.Services.AddSingleton<StackSecretAnalyzer>();
builder.Services.AddSingleton<StackSecretMigrator>();
builder.Services.AddSingleton<KubeClusterService>();
builder.Services.AddSingleton<AuthService>();
builder.Services.AddSingleton<SessionService>();
builder.Services.AddSingleton<RbacService>();
builder.Services.AddSingleton<ExternalIdentityService>();
builder.Services.AddSingleton<PasskeyService>();
builder.Services.AddSingleton<SamlAssertionReplayProtector>();
builder.Services.AddSingleton<SamlSpService>();
builder.Services.AddSingleton<SamlIdpService>();
builder.Services.AddSingleton<McpApiKeyService>();
builder.Services.AddSingleton<McpServer>();
builder.Services.AddSingleton<WebhookNotifier>();
builder.Services.AddSingleton<IEventNotifier>(sp => sp.GetRequiredService<WebhookNotifier>());
builder.Services.AddSingleton<DynamicProxyConfigProvider>();
builder.Services.AddSingleton<PortalProxyConfigurator>();
builder.Services.AddSingleton<PortalProxyLogService>();
builder.Services.AddSingleton<PortalAppIconService>();
builder.Services.AddSingleton<PortalCandidateService>();
builder.Services.AddSingleton<WakeOnLanService>();
// Registered as the concrete singleton *and* as the hosted service, so both the background
// worker and direct callers (portal refresh, MCP) share the same reconciler instance.
builder.Services.AddSingleton<PortalDiscoveryService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<PortalDiscoveryService>());
builder.Services.AddHostedService<StackAutoUpdateWorker>();
builder.Services.AddHostedService<StackRebootStartWorker>();
builder.Services.AddHostedService<VaultLifecycleWorker>();
builder.Services.AddHostedService<VaultCertRenewalWorker>();
builder.Services.AddSingleton<SelfUpdateService>();
builder.Services.AddHostedService<SelfUpdateWorker>();
builder.Services.AddSingleton<AcmeChallengeStore>();
builder.Services.AddSingleton<AcmeClient>();
builder.Services.AddHostedService<AcmeRenewalWorker>();
builder.Services.AddHttpClient("s3", c => c.Timeout = TimeSpan.FromMinutes(5));
builder.Services.AddHttpClient("gitops", c => c.Timeout = TimeSpan.FromSeconds(30));
builder.Services.AddHttpClient("uptime-probe", c => c.Timeout = TimeSpan.FromSeconds(30))
    .ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler
    {
        ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator,
        AllowAutoRedirect = false
    });
builder.Services.AddSingleton<ScheduledBackupService>();
builder.Services.AddHostedService<ScheduledBackupWorker>();
builder.Services.AddSingleton<PortalUptimeMonitor>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<PortalUptimeMonitor>());
builder.Services.AddSingleton<StackGitOpsService>();
builder.Services.AddHostedService<StackGitOpsWorker>();
builder.Services.AddSingleton<ScheduledCveScanService>();
builder.Services.AddHostedService<ScheduledCveScanWorker>();
builder.Services.AddSingleton<NetworkMetricsTracker>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<NetworkMetricsTracker>());
builder.Services.AddSingleton<HostMetricsCollector>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<HostMetricsCollector>());
builder.Services.AddSingleton<RecommendationsEngine>();
builder.Services.AddSingleton<LlmAssistantService>();
builder.Services.AddSingleton<EventRingBuffer>();

// ── Response compression (Zstd > Brotli > Gzip) ──────────────────────────────
builder.Services.AddResponseCompression(o =>
{
    o.EnableForHttps = true;
    o.Providers.Add<ZstandardCompressionProvider>();
    o.Providers.Add<BrotliCompressionProvider>();
    o.Providers.Add<GzipCompressionProvider>();
    o.MimeTypes = ResponseCompressionDefaults.MimeTypes.Concat(new[]
    {
        "application/json", "application/problem+json", "image/svg+xml"
    });
});
builder.Services.Configure<BrotliCompressionProviderOptions>(o => o.Level = System.IO.Compression.CompressionLevel.Fastest);

builder.Services.AddHsts(o =>
{
    o.MaxAge = TimeSpan.FromDays(365);
    o.IncludeSubDomains = true;
    o.Preload = false;
});

// ── YARP reverse proxy backed by our dynamic provider ────────────────────────
builder.Services.AddReverseProxy()
    .AddTransforms(transformCtx =>
    {
        if (transformCtx.Route.RouteId.StartsWith("portal-path-", StringComparison.OrdinalIgnoreCase)
            && transformCtx.Route.Metadata is not null
            && transformCtx.Route.Metadata.TryGetValue("portal.subdomain", out var sub)
            && !string.IsNullOrWhiteSpace(sub))
        {
            var prefix = "/" + sub.Trim('/');
            transformCtx.AddResponseTransform(rc =>
            {
                if (rc.ProxyResponse is not null && rc.HttpContext.Response.Headers.TryGetValue("Location", out var locVals))
                {
                    var loc = locVals.ToString();
                    if (!string.IsNullOrEmpty(loc))
                    {
                        if (loc.StartsWith('/') && !loc.StartsWith("//")
                            && !loc.StartsWith(prefix + "/", StringComparison.OrdinalIgnoreCase)
                            && !string.Equals(loc, prefix, StringComparison.OrdinalIgnoreCase))
                        {
                            rc.HttpContext.Response.Headers["Location"] = prefix + loc;
                        }
                        else if (Uri.TryCreate(loc, UriKind.Absolute, out var locUri))
                        {
                            var reqHost = rc.HttpContext.Request.Host.Host;
                            if (string.Equals(locUri.Host, reqHost, StringComparison.OrdinalIgnoreCase)
                                && !locUri.AbsolutePath.StartsWith(prefix + "/", StringComparison.OrdinalIgnoreCase)
                                && !string.Equals(locUri.AbsolutePath, prefix, StringComparison.OrdinalIgnoreCase))
                            {
                                var uriBuilder = new UriBuilder(locUri) { Path = prefix + locUri.AbsolutePath };
                                rc.HttpContext.Response.Headers["Location"] = uriBuilder.Uri.ToString();
                            }
                        }
                    }
                }
                return ValueTask.CompletedTask;
            });
        }
    });
builder.Services.AddSingleton<IProxyConfigProvider>(sp => sp.GetRequiredService<DynamicProxyConfigProvider>());

// ── Authentication & authorization ───────────────────────────────────────────
var googleConfig = await store.GetConfigObjectAsync("oidc.google", new OidcProviderConfig { Provider = "google" });
var microsoftConfig = await store.GetConfigObjectAsync("oidc.microsoft", new OidcProviderConfig { Provider = "microsoft" });

var authBuilder = builder.Services.AddAuthentication(o =>
{
    o.DefaultScheme = "eh.cookie";
    o.DefaultChallengeScheme = "eh.cookie";
});
authBuilder.AddCookie("eh.cookie", o =>
{
    o.Cookie.Name = EhConstants.AdminSessionCookie;
    o.Cookie.HttpOnly = true;
    o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    o.Cookie.SameSite = SameSiteMode.Lax;
    o.SlidingExpiration = true;
    o.ExpireTimeSpan = TimeSpan.FromHours(12);
    o.Events.OnRedirectToLogin = ctx =>
    {
        if (ctx.Request.Path.StartsWithSegments("/api"))
        {
            ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
            return Task.CompletedTask;
        }
        ctx.Response.Redirect(ctx.RedirectUri);
        return Task.CompletedTask;
    };
    o.Events.OnRedirectToAccessDenied = ctx =>
    {
        ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
        return Task.CompletedTask;
    };
    o.Events.OnValidatePrincipal = async ctx =>
    {
        var sid = ctx.Principal?.FindFirst(EhClaims.SessionId)?.Value;
        var uidRaw = ctx.Principal?.FindFirst(EhClaims.UserId)?.Value;
        if (!string.IsNullOrWhiteSpace(sid) && long.TryParse(uidRaw, out var uid))
        {
            var sessionSvc = ctx.HttpContext.RequestServices.GetRequiredService<SessionService>();
            var valid = await sessionSvc.ValidateSessionAsync(sid, uid, ctx.HttpContext.RequestAborted);
            if (!valid)
            {
                ctx.RejectPrincipal();
                await ctx.HttpContext.SignOutAsync("eh.cookie");
            }
        }
    };
});

void AddOidcProvider(OidcProviderConfig config, string scheme, string authority, string[] scopes)
{
    if (!config.Enabled || string.IsNullOrWhiteSpace(config.ClientId)) return;
    var resolvedAuthority = !string.IsNullOrWhiteSpace(config.Authority)
        ? config.Authority
        : (scheme == "microsoft" && !string.IsNullOrWhiteSpace(config.TenantId)
            ? $"https://login.microsoftonline.com/{config.TenantId.Trim()}/v2.0"
            : authority);
    authBuilder.AddOpenIdConnect(scheme, config.DisplayName ?? scheme, o =>
    {
        o.Authority = resolvedAuthority;
        o.ClientId = config.ClientId;
        o.ClientSecret = vault.UnprotectSecret(config.ClientSecret, tryLegacyCiphertext: true);
        o.ResponseType = "code";
        o.UsePkce = true;
        o.SaveTokens = false;
        o.GetClaimsFromUserInfoEndpoint = true;
        o.CallbackPath = "/signin-" + scheme;
        o.Scope.Clear();
        foreach (var scope in scopes) o.Scope.Add(scope);
        o.Events = new OpenIdConnectEvents
        {
            OnTokenValidated = async ctx =>
            {
                var principal = ctx.Principal;
                var email = principal?.FindFirst(ClaimTypes.Email)?.Value
                            ?? principal?.FindFirst("email")?.Value;
                var displayName = principal?.FindFirst("name")?.Value;
                var emailVerifiedClaim = principal?.FindFirst("email_verified")?.Value;
                var emailVerified = string.Equals(emailVerifiedClaim, "true", StringComparison.OrdinalIgnoreCase);
                if (string.IsNullOrWhiteSpace(email))
                {
                    ctx.Fail("Identity provider did not return a verified email claim.");
                    return;
                }

                var external = ctx.HttpContext.RequestServices.GetRequiredService<ExternalIdentityService>();
                var authSvc = ctx.HttpContext.RequestServices.GetRequiredService<AuthService>();
                var notifier = ctx.HttpContext.RequestServices.GetRequiredService<IEventNotifier>();
                var provider = scheme == "google" ? IdentityProvider.Google : IdentityProvider.Microsoft;
                User user;
                bool isNew;
                try
                {
                    (user, isNew) = await external.ResolveAsync(provider, email, displayName,
                        emailVerified: emailVerified, ct: ctx.HttpContext.RequestAborted);
                }
                catch (InvalidOperationException ex)
                {
                    ctx.Fail(ex.Message);
                    return;
                }
                if (isNew)
                {
                    await notifier.NotifyAsync("user.pending", "New user awaiting approval",
                        $"{email} signed in via {scheme} and requires approval.",
                        new { email, provider = scheme }, ctx.HttpContext.RequestAborted);
                }

                if (user.Role == UserRole.Pending || !user.Approved || user.Disabled)
                {
                    ctx.Fail("Your account is pending administrator approval.");
                    return;
                }

                // Replace the external ClaimsPrincipal with DockManager's authoritative local claims
                // so upstream provider role claims can never escalate privileges.
                var sessSvc = ctx.HttpContext.RequestServices.GetRequiredService<SessionService>();
                var sid = await sessSvc.CreateSessionAsync(user,
                    ctx.HttpContext.Connection.RemoteIpAddress?.ToString(),
                    ctx.HttpContext.Request.Headers.UserAgent.FirstOrDefault(),
                    scheme, ctx.HttpContext.RequestAborted);
                ctx.Principal = authSvc.BuildPrincipal(user, scheme, sid);
            }
        };
    });
}

AddOidcProvider(googleConfig, "google", "https://accounts.google.com",
    new[] { "openid", "profile", "email" });
AddOidcProvider(microsoftConfig, "microsoft", "https://login.microsoftonline.com/common/v2.0",
    new[] { "openid", "profile", "email" });

builder.Services.AddAuthorization(o =>
{
    o.AddPolicy("eh-authenticated", p => p.RequireAuthenticatedUser());
    o.AddPolicy("eh-admin", p => p.RequireRole(nameof(UserRole.Admin)));
});

// ── Kestrel: HTTP redirect, portal/proxy port, and admin/mTLS port ──────────
var httpPort = int.TryParse(Environment.GetEnvironmentVariable("EHDM_HTTP_PORT"), out var hp) ? hp : 80;
var portalPort = int.TryParse(Environment.GetEnvironmentVariable("EHDM_PORTAL_PORT"), out var pp) ? pp : 443;
var adminPort = int.TryParse(Environment.GetEnvironmentVariable("EHDM_ADMIN_PORT"), out var ap) ? ap : 8443;
var vaultPort = int.TryParse(Environment.GetEnvironmentVariable("EHDM_VAULT_PORT"), out var vp) ? vp : 8444;
builder.Services.AddHttpsRedirection(o => o.HttpsPort = portalPort);

builder.WebHost.ConfigureKestrel(kestrel =>
{
    kestrel.AddServerHeader = false;
    kestrel.Limits.MaxRequestBodySize = 10L * 1024 * 1024;
    kestrel.ConfigureHttpsDefaults(https =>
    {
        https.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
        https.ServerCertificateSelector = (_, hostName) =>
            string.Equals(hostName, "vault.ehdm.internal", StringComparison.OrdinalIgnoreCase)
                ? certificateManager.VaultServerCertificate
                : certificateManager.ServerCertificate;
    });

    kestrel.ListenAnyIP(httpPort);
    kestrel.ListenAnyIP(portalPort, lo =>
    {
        lo.Protocols = Microsoft.AspNetCore.Server.Kestrel.Core.HttpProtocols.Http1AndHttp2AndHttp3;
        lo.UseHttps();
    });
    kestrel.ListenAnyIP(adminPort, lo =>
    {
        lo.Protocols = Microsoft.AspNetCore.Server.Kestrel.Core.HttpProtocols.Http1AndHttp2AndHttp3;
        lo.UseHttps();
    });
    if (vaultPort > 0 && vaultPort != adminPort && vaultPort != portalPort && vaultPort != httpPort)
    {
        kestrel.ListenAnyIP(vaultPort, lo =>
        {
            lo.Protocols = Microsoft.AspNetCore.Server.Kestrel.Core.HttpProtocols.Http1AndHttp2;
            lo.UseHttps(https =>
            {
                https.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
                https.ServerCertificateSelector = (_, _) => certificateManager.VaultServerCertificate;
                https.ClientCertificateMode = Microsoft.AspNetCore.Server.Kestrel.Https.ClientCertificateMode.AllowCertificate;
                https.ClientCertificateValidation = (cert, _, _) =>
                    certificateManager.ValidateClientCertificate(cert);
            });
        });
    }
});

var app = builder.Build();
var services = app.Services;

// ── Startup initialisation ───────────────────────────────────────────────────
var startupLog = services.GetRequiredService<ILoggerFactory>().CreateLogger("Startup");
var authService = services.GetRequiredService<AuthService>();
var sessionService = services.GetRequiredService<SessionService>();
var rbacService = services.GetRequiredService<RbacService>();
var samlSp = services.GetRequiredService<SamlSpService>();
var samlIdp = services.GetRequiredService<SamlIdpService>();
var portalConfigurator = services.GetRequiredService<PortalProxyConfigurator>();
var vaultService = services.GetRequiredService<VaultService>();
var vaultBackupService = services.GetRequiredService<VaultBackupService>();
var vaultCrypto = services.GetRequiredService<VaultCryptoService>();
var stackAnalyzer = services.GetRequiredService<StackSecretAnalyzer>();
var stackMigrator = services.GetRequiredService<StackSecretMigrator>();

await vaultService.InitializeAsync();
await EnsureLocalDockerHostAsync();
await vaultService.DiscoverHostMountMappingsAsync();
await samlSp.ReloadAsync();
await samlIdp.ReloadAsync();

// Empty-string values are treated as unset: the compose file always exports
// EHDM_ADMIN_PASSWORD (empty by default), so a plain ?? fallback would bootstrap
// the admin with an empty password.
var adminUser = Environment.GetEnvironmentVariable("EHDM_ADMIN_USER") is { Length: > 0 } u ? u : "admin";
var adminPassword = Environment.GetEnvironmentVariable("EHDM_ADMIN_PASSWORD") is { Length: > 0 } p
    ? p
    : Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(12));
if (await authService.EnsureBootstrapAdminAsync(adminUser, adminPassword) is not null)
    startupLog.LogWarning("Initial admin credentials -> user: {User} password: {Password}", adminUser, adminPassword);

await portalConfigurator.RebuildAsync();

// Keep the TLS certificate aligned with the persisted portal domain so a domain saved in the UI
// (or a changed EHDM_PORTAL_DOMAIN) is covered on the next start without a manual regeneration.
certificateManager.SetPortalDomain(portalConfigurator.PortalDomain);
{
    var certInfo = certificateManager.GetServerCertificateInfo();
    var portalDomain = portalConfigurator.PortalDomain;
    var covered = certInfo.DnsNames.Any(n => string.Equals(n, portalDomain, StringComparison.OrdinalIgnoreCase))
        || certInfo.DnsNames.Any(n =>
            n.StartsWith("*.", StringComparison.Ordinal) &&
            portalDomain.EndsWith(n[1..], StringComparison.OrdinalIgnoreCase));
    // When an ACME certificate is active it is authoritative: the renewal worker owns its
    // lifecycle, so do not overwrite it with an internally signed leaf for the portal domain.
    if (!certificateManager.IsAcmeActive && !covered)
    {
        var lanIp = await store.GetConfigAsync("portal.lanIp");
        var ips = new List<string> { "127.0.0.1", "::1" };
        if (!string.IsNullOrWhiteSpace(lanIp)) ips.Add(lanIp);
        certificateManager.RegenerateServerCertificate(PortalHostHelper.DefaultDnsSans(portalDomain), ips);
        startupLog.LogInformation("Server certificate re-issued for portal domain {Domain}.", portalDomain);
    }
}

// ── Pipeline ─────────────────────────────────────────────────────────────────
app.Use(async (ctx, next) =>
{
    var reqHost = ctx.Request.Host.Host;
    var isProxiedSubdomain = PortalHostHelper.TryExtractSubdomain(reqHost, portalConfigurator.PortalDomain, out _)
        || !PortalHostHelper.IsDockManagerOwnPath(ctx.Request.Path.Value);
    ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
    ctx.Response.Headers["Referrer-Policy"] = "no-referrer";
    // Private control plane: keep it out of search indexes even if robots.txt is ignored.
    ctx.Response.Headers["X-Robots-Tag"] = "noindex, nofollow";
    if (!isProxiedSubdomain)
    {
        ctx.Response.Headers["X-Frame-Options"] = "DENY";
        ctx.Response.Headers["Content-Security-Policy"] =
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
            "img-src 'self' data: https:; connect-src 'self' wss: ws:; font-src 'self' data:; " +
            "object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self' https:";
    }
    if (ctx.Request.Path.StartsWithSegments("/api")) ctx.Response.Headers.CacheControl = "no-store";
    await next();
});

app.UseHsts();

// ACME http-01 challenge responder. It runs before the HTTPS redirect because the certificate
// authority must fetch the token over plain http://<domain>/.well-known/acme-challenge/<token>.
app.Use(async (ctx, next) =>
{
    if (!ctx.Request.Path.StartsWithSegments("/.well-known/acme-challenge"))
    {
        await next();
        return;
    }
    var token = ctx.Request.Path.Value?.Split('/', StringSplitOptions.RemoveEmptyEntries).LastOrDefault() ?? string.Empty;
    var challenges = ctx.RequestServices.GetRequiredService<AcmeChallengeStore>();
    if (token.Length > 0 && challenges.TryGet(token, out var keyAuthorization))
    {
        ctx.Response.ContentType = "text/plain";
        await ctx.Response.WriteAsync(keyAuthorization);
        return;
    }
    ctx.Response.StatusCode = StatusCodes.Status404NotFound;
});

app.UseHttpsRedirection();

// BREACH mitigation: never compress credential-bearing auth or secret vault traffic.
app.Use(async (ctx, next) =>
{
    if (ctx.Request.Path.StartsWithSegments("/api/auth")
        || ctx.Request.Path.StartsWithSegments("/api/vault")
        || ctx.Request.Path.StartsWithSegments("/v1/secret"))
        ctx.Request.Headers.Remove("Accept-Encoding");
    await next();
});
app.UseResponseCompression();

app.UseWebSockets(new WebSocketOptions { KeepAliveInterval = TimeSpan.FromSeconds(30) });

app.UseMiddleware<PrecompressedStaticMiddleware>();

app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();

// Same-origin CSRF & Cross-Site WebSocket Hijacking (CSWSH) protection:
// Proxied apps run on subdomains (*.<portalDomain>) which browsers treat as same-site for
// SameSite=Lax cookies, so we enforce exact Origin and Sec-Fetch-Site=same-origin checks on
// WebSocket upgrades and state-changing API calls.
app.Use(async (ctx, next) =>
{
    var path = ctx.Request.Path;
    var isWs = path.StartsWithSegments("/ws");
    var isStateChangeApi = path.StartsWithSegments("/api")
        && (HttpMethods.IsPost(ctx.Request.Method) || HttpMethods.IsPut(ctx.Request.Method)
            || HttpMethods.IsDelete(ctx.Request.Method) || HttpMethods.IsPatch(ctx.Request.Method))
        && !path.StartsWithSegments("/api/auth/saml2/acs")
        && !path.StartsWithSegments("/api/saml/idp/sso")
        && !path.StartsWithSegments("/api/vault/v1")
        && !path.StartsWithSegments("/v1/secret");

    if (isWs || isStateChangeApi)
    {
        var expectedOrigin = $"{ctx.Request.Scheme}://{ctx.Request.Host}";
        var secFetchSite = ctx.Request.Headers["Sec-Fetch-Site"].FirstOrDefault();
        if (!string.IsNullOrEmpty(secFetchSite)
            && !secFetchSite.Equals("same-origin", StringComparison.OrdinalIgnoreCase)
            && !secFetchSite.Equals("none", StringComparison.OrdinalIgnoreCase))
        {
            ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
            await ctx.Response.WriteAsJsonAsync(new { error = "Cross-origin or subdomain request blocked." });
            return;
        }

        var origin = ctx.Request.Headers.Origin.FirstOrDefault();
        if (isWs)
        {
            if (string.IsNullOrEmpty(origin)
                || !string.Equals(origin, expectedOrigin, StringComparison.OrdinalIgnoreCase))
            {
                ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
                return;
            }
        }
        else if (!string.IsNullOrEmpty(origin))
        {
            if (!string.Equals(origin, expectedOrigin, StringComparison.OrdinalIgnoreCase))
            {
                ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
                await ctx.Response.WriteAsJsonAsync(new { error = "Cross-origin request blocked." });
                return;
            }
        }
        else if (ctx.Request.Headers.Referer.FirstOrDefault() is { Length: > 0 } referer
                 && Uri.TryCreate(referer, UriKind.Absolute, out var refUri))
        {
            var refOrigin = $"{refUri.Scheme}://{refUri.Authority}";
            if (!string.Equals(refOrigin, expectedOrigin, StringComparison.OrdinalIgnoreCase))
            {
                ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
                await ctx.Response.WriteAsJsonAsync(new { error = "Cross-origin referer blocked." });
                return;
            }
        }
    }

    await next();
});

// Universal server-side audit safety net: every state-changing /api/* call is guaranteed an audit entry,
// even when a route doesn't emit a domain-specific record of its own.
app.Use(async (ctx, next) =>
{
    var path = ctx.Request.Path;
    var method = ctx.Request.Method;
    var track = path.StartsWithSegments("/api")
        && (HttpMethods.IsPost(method) || HttpMethods.IsPut(method) || HttpMethods.IsDelete(method) || HttpMethods.IsPatch(method))
        && !path.StartsWithSegments("/api/stacks/validate")
        && !path.StartsWithSegments("/api/stacks/convert")
        && !path.StartsWithSegments("/api/auth/passkey/register/begin")
        && !path.StartsWithSegments("/api/auth/passkey/login/begin")
        && !(path.StartsWithSegments("/api/terminal") && path.Value?.EndsWith("/input", StringComparison.OrdinalIgnoreCase) == true)
        && !string.Equals(path.Value, "/api/ai/chat", StringComparison.OrdinalIgnoreCase)
        && !path.StartsWithSegments("/api/vault/v1");
    if (!track)
    {
        await next();
        return;
    }

    var flag = AuditContext.BeginRequest();
    var sw = System.Diagnostics.Stopwatch.StartNew();
    try
    {
        await next();
        sw.Stop();
        if (!flag[0])
        {
            var (action, target) = AuditLogEnricher.DeriveFromHttpRequest(method, path.Value ?? "/api");
            var actorName = ctx.User.FindFirst(EhClaims.Username)?.Value;
            var ok = ctx.Response.StatusCode < 400;
            // Skip logging expected 403 step-up challenges as failures if user merely cancelled prompt,
            // or record status clearly so all denied/failed attempts are auditable.
            await store.AddAuditAsync(new AuditLog
            {
                Actor = ActorKind.WebUi,
                ActorDetail = actorName,
                Action = action,
                Target = target,
                Detail = $"{method} {path.Value} -> HTTP {ctx.Response.StatusCode} ({sw.ElapsedMilliseconds}ms)",
                Success = ok,
                Timestamp = DateTimeOffset.UtcNow
            }, CancellationToken.None);
        }
    }
    catch (Exception ex)
    {
        sw.Stop();
        if (!flag[0])
        {
            var (action, target) = AuditLogEnricher.DeriveFromHttpRequest(method, path.Value ?? "/api");
            await store.AddAuditAsync(new AuditLog
            {
                Actor = ActorKind.WebUi,
                ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
                Action = action,
                Target = target,
                Detail = $"{method} {path.Value} failed after {sw.ElapsedMilliseconds}ms: {ex.Message}",
                Success = false,
                Timestamp = DateTimeOffset.UtcNow
            }, CancellationToken.None);
        }
        throw;
    }
    finally
    {
        AuditContext.Clear();
    }
});

// Runs after authentication & authorization so unauthenticated visitors cannot wake protected apps.
app.UseMiddleware<ServerlessWakeMiddleware>();

// ──────────────────────────────────────────────────────────────────────────────
// Handlers
// ──────────────────────────────────────────────────────────────────────────────
var compose = services.GetRequiredService<ComposeStackService>();
var composeParser = services.GetRequiredService<ComposeParser>();
var dockerFactory = services.GetRequiredService<DockerClientFactory>();
var terminalSessions = services.GetRequiredService<HttpTerminalSessionManager>();
var cveScanner = services.GetRequiredService<DockerCveScanner>();
var kube = services.GetRequiredService<KubeClusterService>();
var passkeys = services.GetRequiredService<PasskeyService>();
var acme = services.GetRequiredService<AcmeClient>();
var mcpServer = services.GetRequiredService<McpServer>();
var mcpKeys = services.GetRequiredService<McpApiKeyService>();
var notifier = services.GetRequiredService<WebhookNotifier>();
var wol = services.GetRequiredService<WakeOnLanService>();
var networkTracker = services.GetRequiredService<NetworkMetricsTracker>();
var recommendations = services.GetRequiredService<RecommendationsEngine>();
var llmAssistant = services.GetRequiredService<LlmAssistantService>();
var exporter = new ContainerToComposeExporter();
var bootId = Guid.NewGuid().ToString("n")[..12];
var appVersion = ComputeAppVersion(app.Environment.WebRootPath ?? Path.Combine(app.Environment.ContentRootPath, "wwwroot"));
// Date-based, build-stamped version (yyyy.M.d.buildNumber) exposed to the UI; `appVersion` above
// remains the asset-freshness token the client watches for a redeploy.
var buildVersion = BuildVersion();

async Task<DockerSocketClient> ClientForAsync(HttpContext ctx, CancellationToken ct)
{
    var hostId = ctx.Request.Query["hostId"].FirstOrDefault();
    if (long.TryParse(hostId, out var id)) return await dockerFactory.GetAsync(id, ct);
    return await dockerFactory.GetDefaultAsync(ct);
}

// The network tracker keys its history by full container id, so a container name (or short id)
// is resolved through Docker inspect before reading the timeline. Falls back to the input when
// the container cannot be inspected (stopped/removed), so the caller still gets a valid response.
async Task<string> ResolveContainerKeyAsync(DockerSocketClient client, string idOrName, CancellationToken ct)
{
    try
    {
        using var doc = await client.InspectContainerAsync(idOrName, ct);
        if (doc.RootElement.ValueKind == JsonValueKind.Object
            && doc.RootElement.TryGetProperty("Id", out var idProp)
            && idProp.GetString() is { Length: > 0 } resolved)
            return resolved;
    }
    catch { /* unresolvable identifier: fall back to the raw value */ }
    return idOrName;
}

static string ShortDockerHex(string? id)
{
    if (string.IsNullOrWhiteSpace(id)) return string.Empty;
    var s = id.Trim();
    if (s.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase)) s = s["sha256:".Length..];
    return s.Length <= 12 ? s : s[..12];
}

async Task<(string Label, string ShortId)> ResolveImageAuditLabelAsync(DockerSocketClient client, string idOrRef, CancellationToken ct)
{
    var shortId = AuditLogEnricher.LooksLikeRawId(idOrRef) ? ShortDockerHex(idOrRef) : idOrRef;
    try
    {
        using var doc = await client.InspectImageAsync(idOrRef, ct);
        if (doc.RootElement.ValueKind == JsonValueKind.Object)
        {
            if (doc.RootElement.TryGetProperty("Id", out var idEl) && idEl.GetString() is { Length: > 0 } fullId)
                shortId = ShortDockerHex(fullId);
            if (doc.RootElement.TryGetProperty("RepoTags", out var tags) && tags.ValueKind == JsonValueKind.Array)
            {
                var valid = tags.EnumerateArray()
                    .Select(x => x.GetString())
                    .FirstOrDefault(t => !string.IsNullOrWhiteSpace(t) && t != "<none>:<none>");
                if (!string.IsNullOrWhiteSpace(valid)) return (valid!, shortId);
            }
            if (doc.RootElement.TryGetProperty("RepoDigests", out var digests) && digests.ValueKind == JsonValueKind.Array)
            {
                var dig = digests.EnumerateArray().Select(x => x.GetString()).FirstOrDefault(x => !string.IsNullOrWhiteSpace(x));
                if (!string.IsNullOrWhiteSpace(dig))
                {
                    var repo = dig!.Split('@')[0];
                    if (!string.IsNullOrWhiteSpace(repo)) return ($"{repo}@{shortId}", shortId);
                }
            }
            if (doc.RootElement.TryGetProperty("Config", out var cfg) && cfg.ValueKind == JsonValueKind.Object
                && cfg.TryGetProperty("Labels", out var labels) && labels.ValueKind == JsonValueKind.Object
                && labels.TryGetProperty("org.opencontainers.image.title", out var titleEl)
                && titleEl.GetString() is { Length: > 0 } title)
            {
                return ($"{title} ({shortId})", shortId);
            }
        }
    }
    catch { }
    return (AuditLogEnricher.LooksLikeRawId(idOrRef) ? $"image {shortId}" : idOrRef, shortId);
}

async Task<(string Name, string ShortId)> ResolveContainerAuditLabelAsync(DockerSocketClient client, string idOrName, CancellationToken ct)
{
    var shortId = ShortDockerHex(idOrName);
    try
    {
        using var doc = await client.InspectContainerAsync(idOrName, ct);
        if (doc.RootElement.ValueKind == JsonValueKind.Object)
        {
            if (doc.RootElement.TryGetProperty("Id", out var idEl) && idEl.GetString() is { Length: > 0 } fullId)
                shortId = ShortDockerHex(fullId);
            if (doc.RootElement.TryGetProperty("Name", out var nEl) && nEl.GetString() is { Length: > 0 } rawName)
                return (rawName.TrimStart('/'), shortId);
        }
    }
    catch { }
    return (AuditLogEnricher.LooksLikeRawId(idOrName) ? $"container {shortId}" : idOrName, shortId);
}

async Task<(string Name, string ShortId)> ResolveNetworkAuditLabelAsync(DockerSocketClient client, string idOrName, CancellationToken ct)
{
    var shortId = ShortDockerHex(idOrName);
    try
    {
        using var doc = await client.InspectNetworkAsync(idOrName, ct);
        if (doc.RootElement.ValueKind == JsonValueKind.Object)
        {
            if (doc.RootElement.TryGetProperty("Id", out var idEl) && idEl.GetString() is { Length: > 0 } fullId)
                shortId = ShortDockerHex(fullId);
            if (doc.RootElement.TryGetProperty("Name", out var nEl) && nEl.GetString() is { Length: > 0 } rawName)
                return (rawName, shortId);
        }
    }
    catch { }
    return (AuditLogEnricher.LooksLikeRawId(idOrName) ? $"network {shortId}" : idOrName, shortId);
}

async Task<Dictionary<string, string>?> BuildAuditNameLookupAsync(IEnumerable<string?> targets, CancellationToken ct)
{
    if (!targets.Any(AuditLogEnricher.LooksLikeRawId)) return null;
    var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

    static void Register(Dictionary<string, string> d, string? rawId, string? label)
    {
        if (string.IsNullOrWhiteSpace(rawId) || string.IsNullOrWhiteSpace(label)) return;
        var clean = rawId.Trim();
        var hex = clean.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase) ? clean["sha256:".Length..] : clean;
        d.TryAdd(clean, label);
        d.TryAdd(hex, label);
        if (hex.Length >= 12) d.TryAdd(hex[..12], label);
    }

    try
    {
        var upd = await store.QueryUpdateHistoryAsync(limit: 200, ct: ct);
        foreach (var u in upd)
        {
            Register(map, u.PreviousImageId, u.PreviousImageRef);
            Register(map, u.NewImageId, u.NewImageRef);
        }
    }
    catch { }

    try
    {
        var client = await dockerFactory.GetDefaultAsync(ct);
        using var imgs = await client.ListImagesAsync(ct);
        if (imgs.RootElement.ValueKind == JsonValueKind.Array)
        {
            foreach (var img in imgs.RootElement.EnumerateArray())
            {
                var id = img.TryGetProperty("Id", out var idP) ? idP.GetString() : null;
                string? label = null;
                if (img.TryGetProperty("RepoTags", out var rt) && rt.ValueKind == JsonValueKind.Array)
                    label = rt.EnumerateArray().Select(x => x.GetString()).FirstOrDefault(x => !string.IsNullOrWhiteSpace(x) && x != "<none>:<none>");
                if (string.IsNullOrWhiteSpace(label) && img.TryGetProperty("RepoDigests", out var rd) && rd.ValueKind == JsonValueKind.Array)
                {
                    var dig = rd.EnumerateArray().Select(x => x.GetString()).FirstOrDefault(x => !string.IsNullOrWhiteSpace(x));
                    if (!string.IsNullOrWhiteSpace(dig)) label = dig!.Split('@')[0];
                }
                Register(map, id, label);
            }
        }
        using var conts = await client.ListContainersAsync(true, ct);
        if (conts.RootElement.ValueKind == JsonValueKind.Array)
        {
            foreach (var c in conts.RootElement.EnumerateArray())
            {
                var cid = c.TryGetProperty("Id", out var idP) ? idP.GetString() : null;
                var cname = c.TryGetProperty("Names", out var np) && np.ValueKind == JsonValueKind.Array && np.GetArrayLength() > 0
                    ? np[0].GetString()?.TrimStart('/')
                    : null;
                Register(map, cid, cname);
            }
        }
        using var nets = await client.ListNetworksAsync(ct);
        if (nets.RootElement.ValueKind == JsonValueKind.Array)
        {
            foreach (var n in nets.RootElement.EnumerateArray())
            {
                var nid = n.TryGetProperty("Id", out var idP) ? idP.GetString() : null;
                var nname = n.TryGetProperty("Name", out var np) ? np.GetString() : null;
                Register(map, nid, nname);
            }
        }
    }
    catch { }

    return map.Count > 0 ? map : null;
}

long? CurrentUserId(HttpContext ctx) =>
    long.TryParse(ctx.User.FindFirst(EhClaims.UserId)?.Value, out var id) ? id : null;

async Task<IResult?> RequireStepUpResultAsync(HttpContext ctx, string actionLabel, CancellationToken ct)
{
    var userId = CurrentUserId(ctx);
    if (userId is null) return Results.Unauthorized();
    var code = ctx.Request.Headers["X-EHDM-Totp"].FirstOrDefault();
    var (outcome, verifiedNow) = await authService.RequireStepUpAsync(userId.Value, code, ct);
    if (outcome == AuthService.StepUpOutcome.Allowed)
    {
        if (verifiedNow)
        {
            await store.AddAuditAsync(new AuditLog
            {
                Actor = ActorKind.WebUi,
                ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
                Action = "auth.totp.step_up",
                Target = actionLabel,
                Timestamp = DateTimeOffset.UtcNow
            }, ct);
        }
        return null;
    }
    var message = outcome == AuthService.StepUpOutcome.InvalidCode
        ? "Invalid 6-digit TOTP code. Please try again."
        : $"Enter your 6-digit TOTP code to confirm: {actionLabel}.";
    return Results.Json(new { error = message, requiresStepUp = true, action = actionLabel },
        statusCode: StatusCodes.Status403Forbidden);
}

// ── Auth: local, TOTP, session ───────────────────────────────────────────────
var auth = app.MapGroup("/api/auth");

auth.MapGet("/me", async (HttpContext ctx) =>
{
    if (ctx.User.Identity?.IsAuthenticated != true) return Results.Json(new { authenticated = false });
    var userId = CurrentUserId(ctx);
    var user = userId is not null ? await store.GetUserByIdAsync(userId.Value, ctx.RequestAborted) : null;
    var rbac = user is not null ? await rbacService.ResolveEffectiveAsync(user, ctx.RequestAborted) : null;
    var vaultCaps = user is not null
        ? await rbacService.ResolveVaultCapabilitiesAsync(ctx.User, ctx.RequestAborted)
        : (false, false, false, false, false, false);
    return Results.Json(new
    {
        authenticated = true,
        id = userId,
        username = ctx.User.FindFirst(EhClaims.Username)?.Value,
        email = ctx.User.FindFirst(EhClaims.Email)?.Value,
        role = ctx.User.FindFirst(EhClaims.Role)?.Value,
        provider = ctx.User.FindFirst(EhClaims.Provider)?.Value,
        amr = ctx.User.FindFirst(EhClaims.Amr)?.Value,
        sessionId = ctx.User.FindFirst(EhClaims.SessionId)?.Value,
        customRole = rbac?.CustomRoleName,
        teams = rbac?.TeamNames ?? new List<string>(),
        effectiveScopes = rbac?.ScopeString ?? "",
        canAccessVault = vaultCaps.Item1 || vaultCaps.Item2 || vaultCaps.Item4 || vaultCaps.Item3 || vaultCaps.Item5 || vaultCaps.Item6,
        canReadVault = vaultCaps.Item2,
        canRevealVault = vaultCaps.Item3,
        canEditVault = vaultCaps.Item4,
        canDeleteVault = vaultCaps.Item5,
        canBackupVault = vaultCaps.Item6,
        totpEnabled = user?.TotpEnabled ?? false,
        stepUpExpiresAt = userId is not null ? authService.GetStepUpExpiry(userId.Value) : null
    });
});

auth.MapPost("/login", async (HttpContext ctx) =>
{
    var req = await ctx.Request.ReadFromJsonAsync<LoginRequest>(cancellationToken: ctx.RequestAborted);
    if (req is null || string.IsNullOrWhiteSpace(req.Username) || string.IsNullOrWhiteSpace(req.Password))
        return Results.BadRequest(new { error = "Username and password are required." });

    var (outcome, user) = await authService.PasswordLoginAsync(req.Username, req.Password, req.TotpCode,
        ctx.RequestAborted);
    switch (outcome)
    {
        case AuthService.LoginOutcome.RequiresTotp:
            return Results.Json(new { requiresTotp = true }, statusCode: StatusCodes.Status401Unauthorized);
        case AuthService.LoginOutcome.Pending:
            return Results.Json(new { error = "Account pending approval." }, statusCode: StatusCodes.Status403Forbidden);
        case AuthService.LoginOutcome.Disabled:
            return Results.Json(new { error = "Account disabled." }, statusCode: StatusCodes.Status403Forbidden);
        case AuthService.LoginOutcome.InvalidCredentials:
            return Results.Json(new { error = "Invalid credentials." }, statusCode: StatusCodes.Status401Unauthorized);
    }

    var sid = await sessionService.CreateSessionAsync(user!,
        ctx.Connection.RemoteIpAddress?.ToString(),
        ctx.Request.Headers.UserAgent.FirstOrDefault(),
        "pwd", ctx.RequestAborted);
    var principal = authService.BuildPrincipal(user!, "pwd", sid);
    await ctx.SignInAsync("eh.cookie", principal, new AuthenticationProperties { IsPersistent = true });
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = user!.Username, Action = "auth.login",
        Target = user.Username, Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    return Results.Json(new { authenticated = true, role = user.Role.ToString() });
}).RequireRateLimiting("auth");

auth.MapPost("/logout", async (HttpContext ctx) =>
{
    var username = ctx.User.FindFirst(EhClaims.Username)?.Value;
    if (CurrentUserId(ctx) is { } uid) authService.ClearStepUp(uid);
    var sid = ctx.User.FindFirst(EhClaims.SessionId)?.Value;
    if (!string.IsNullOrWhiteSpace(sid))
        await sessionService.RevokeSessionAsync(sid, ctx.RequestAborted);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = username,
        Action = "auth.logout",
        Target = sid?[..Math.Min(12, sid.Length)],
        Detail = "Signed out and revoked current browser session",
        Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    await ctx.SignOutAsync("eh.cookie");
    return Results.Ok(new { ok = true });
}).RequireAuthorization("eh-authenticated");

auth.MapGet("/sessions", async (HttpContext ctx) =>
{
    var uid = CurrentUserId(ctx);
    if (uid is null) return Results.Unauthorized();
    var currentSid = ctx.User.FindFirst(EhClaims.SessionId)?.Value;
    var list = await store.GetUserSessionsAsync(uid.Value, includeRevoked: false, ctx.RequestAborted);
    return Results.Json(list.Select(s => new
    {
        s.SessionId, s.Username, s.IpAddress, s.UserAgent, s.AuthMethod,
        s.CreatedAt, s.LastSeenAt, s.ExpiresAt,
        current = string.Equals(s.SessionId, currentSid, StringComparison.OrdinalIgnoreCase)
    }));
}).RequireAuthorization("eh-authenticated");

auth.MapDelete("/sessions/{sid}", async (string sid, HttpContext ctx) =>
{
    var uid = CurrentUserId(ctx);
    if (uid is null) return Results.Unauthorized();
    var session = await store.GetUserSessionAsync(sid, ctx.RequestAborted);
    if (session is null || session.UserId != uid.Value) return Results.NotFound();
    var ok = await sessionService.RevokeSessionAsync(sid, ctx.RequestAborted);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "session.revoke", Target = sid[..Math.Min(12, sid.Length)], Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    return Results.Json(new { revoked = ok });
}).RequireAuthorization("eh-authenticated");

auth.MapPost("/password", async (HttpContext ctx) =>
{
    var userId = CurrentUserId(ctx);
    if (userId is null) return Results.Unauthorized();
    var req = await ctx.Request.ReadFromJsonAsync<ChangePasswordRequest>(cancellationToken: ctx.RequestAborted);
    if (req is null || string.IsNullOrWhiteSpace(req.CurrentPassword) || string.IsNullOrWhiteSpace(req.NewPassword))
        return Results.BadRequest(new { error = "Current password and new password are required." });
    if (req.NewPassword.Length < 8)
        return Results.BadRequest(new { error = "New password must be at least 8 characters." });
    var user = await store.GetUserByIdAsync(userId.Value, ctx.RequestAborted);
    if (user is null) return Results.NotFound();
    if (!PasswordHasher.Verify(req.CurrentPassword, user.PasswordHash, user.PasswordSalt))
        return Results.Json(new { error = "Current password is incorrect." }, statusCode: StatusCodes.Status401Unauthorized);
    if (user.TotpEnabled && !authService.ValidateTotpWithReplayGuard(user.Id, user.TotpSecret, req.TotpCode))
        return Results.BadRequest(new { error = "Enter your current 6-digit TOTP code to change your password." });
    var (hash, salt) = PasswordHasher.Hash(req.NewPassword);
    user.PasswordHash = hash;
    user.PasswordSalt = salt;
    await store.UpsertUserAsync(user, ctx.RequestAborted);
    var currentSid = ctx.User.FindFirst(EhClaims.SessionId)?.Value;
    await sessionService.RevokeAllUserSessionsAsync(user.Id, exceptSessionId: currentSid, ctx.RequestAborted);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = user.Username, Action = "auth.password.change",
        Target = user.Username, Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    return Results.Ok(new { updated = true });
}).RequireAuthorization("eh-authenticated").RequireRateLimiting("auth");

auth.MapPost("/totp/setup", async (HttpContext ctx) =>
{
    var userId = CurrentUserId(ctx);
    if (userId is null) return Results.Unauthorized();
    var user = await store.GetUserByIdAsync(userId.Value, ctx.RequestAborted);
    if (user is null) return Results.NotFound();
    // Stage the pending secret in memory so starting setup never disables an active 2FA secret.
    var secret = TotpService.GenerateSecret();
    authService.StageTotpSetup(user.Id, secret);
    var uri = TotpService.BuildOtpAuthUri("eh.DockManager", user.Username, secret);
    return Results.Json(new { secret, otpauthUri = uri, qrSvg = TotpService.BuildQrSvg(uri) });
}).RequireAuthorization("eh-authenticated").RequireRateLimiting("auth");

auth.MapPost("/totp/enable", async (HttpContext ctx) =>
{
    var userId = CurrentUserId(ctx);
    if (userId is null) return Results.Unauthorized();
    var req = await ctx.Request.ReadFromJsonAsync<TotpRequest>(cancellationToken: ctx.RequestAborted);
    var user = await store.GetUserByIdAsync(userId.Value, ctx.RequestAborted);
    if (user is null) return Results.NotFound();
    var staged = authService.GetStagedTotpSecret(user.Id);
    if (staged is null) return Results.BadRequest(new { error = "Run setup first (or setup expired)." });
    if (req is null || !authService.ValidateTotpWithReplayGuard(user.Id, staged, req.Code))
        return Results.BadRequest(new { error = "Invalid code." });
    user.TotpSecret = vault.ProtectSecret(staged);
    user.TotpEnabled = true;
    await store.UpsertUserAsync(user, ctx.RequestAborted);
    authService.ClearStagedTotp(user.Id);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = user.Username, Action = "auth.totp.enable",
        Target = user.Username, Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    return Results.Ok(new { enabled = true });
}).RequireAuthorization("eh-authenticated").RequireRateLimiting("auth");

auth.MapPost("/totp/disable", async (HttpContext ctx) =>
{
    var userId = CurrentUserId(ctx);
    if (userId is null) return Results.Unauthorized();
    var user = await store.GetUserByIdAsync(userId.Value, ctx.RequestAborted);
    if (user is null) return Results.NotFound();
    if (user.TotpEnabled)
    {
        TotpDisableRequest? req = null;
        try { req = await ctx.Request.ReadFromJsonAsync<TotpDisableRequest>(cancellationToken: ctx.RequestAborted); }
        catch { /* body missing */ }
        if (string.IsNullOrWhiteSpace(req?.Code)
            || !authService.ValidateTotpWithReplayGuard(user.Id, user.TotpSecret, req.Code))
        {
            return Results.BadRequest(new { error = "Enter your current 6-digit TOTP code to disable two-factor authentication." });
        }
    }
    user.TotpEnabled = false;
    user.TotpSecret = null;
    authService.ClearStagedTotp(user.Id);
    authService.ClearStepUp(user.Id);
    await store.UpsertUserAsync(user, ctx.RequestAborted);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = user.Username, Action = "auth.totp.disable",
        Target = user.Username, Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    return Results.Ok(new { enabled = false });
}).RequireAuthorization("eh-authenticated").RequireRateLimiting("auth");

auth.MapPost("/totp/step-up", async (HttpContext ctx) =>
{
    var userId = CurrentUserId(ctx);
    if (userId is null) return Results.Unauthorized();
    var req = await ctx.Request.ReadFromJsonAsync<TotpRequest>(cancellationToken: ctx.RequestAborted);
    var (outcome, expiresAt) = await authService.VerifyStepUpAsync(userId.Value, req?.Code, ctx.RequestAborted);
    if (outcome != AuthService.StepUpOutcome.Allowed)
    {
        var msg = outcome == AuthService.StepUpOutcome.Required
            ? "Enter your 6-digit TOTP code."
            : "Invalid 6-digit TOTP code.";
        return Results.Json(new { error = msg, requiresStepUp = true }, statusCode: StatusCodes.Status403Forbidden);
    }
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "auth.totp.step_up", Target = "session", Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    return Results.Ok(new { verified = true, expiresAt });
}).RequireAuthorization("eh-authenticated").RequireRateLimiting("auth");

// ── Auth: passkeys ───────────────────────────────────────────────────────────
auth.MapGet("/passkey/list", async (HttpContext ctx) =>
{
    var userId = CurrentUserId(ctx);
    if (userId is null) return Results.Unauthorized();
    var list = await store.GetPasskeysAsync(userId.Value, ctx.RequestAborted);
    return Results.Json(list.Select(p => new { p.Id, p.Name, p.CreatedAt, p.LastUsedAt, p.BackupEligible }));
}).RequireAuthorization("eh-authenticated");

auth.MapPost("/passkey/register/begin", async (HttpContext ctx) =>
{
    var userId = CurrentUserId(ctx);
    if (userId is null) return Results.Unauthorized();
    var user = await store.GetUserByIdAsync(userId.Value, ctx.RequestAborted);
    if (user is null) return Results.NotFound();
    var (flowId, optionsJson) = passkeys.BeginRegistration(user);
    return Results.Json(new { flowId, options = JsonNode.Parse(optionsJson) });
}).RequireAuthorization("eh-authenticated");

auth.MapPost("/passkey/register/complete", async (HttpContext ctx) =>
{
    var userId = CurrentUserId(ctx);
    if (userId is null) return Results.Unauthorized();
    var body = await ctx.Request.ReadFromJsonAsync<PasskeyCompleteRequest>(cancellationToken: ctx.RequestAborted);
    if (body is null) return Results.BadRequest();
    try
    {
        var passkey = await passkeys.CompleteRegistrationAsync(body.FlowId, body.Credential,
            body.Name ?? "Passkey", userId.Value, ctx.RequestAborted);
        await store.AddAuditAsync(new AuditLog
        {
            Actor = ActorKind.WebUi,
            ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
            Action = "auth.passkey.register",
            Target = passkey.Name,
            Detail = $"passkey #{passkey.Id}",
            Timestamp = DateTimeOffset.UtcNow
        }, ctx.RequestAborted);
        return Results.Json(new { ok = true, passkey.Id, passkey.Name });
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
}).RequireAuthorization("eh-authenticated");

auth.MapPost("/passkey/login/begin", async (HttpContext ctx) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<PasskeyLoginBeginRequest>(cancellationToken: ctx.RequestAborted);
    User? user = null;
    if (!string.IsNullOrWhiteSpace(body?.Username))
        user = await store.GetUserByUsernameAsync(body.Username, ctx.RequestAborted);
    var (flowId, optionsJson) = passkeys.BeginLogin(user);
    return Results.Json(new { flowId, options = JsonNode.Parse(optionsJson) });
}).RequireRateLimiting("auth");

auth.MapPost("/passkey/login/complete", async (HttpContext ctx) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<PasskeyCompleteRequest>(cancellationToken: ctx.RequestAborted);
    if (body is null) return Results.BadRequest();
    try
    {
        var (user, _) = await passkeys.CompleteLoginAsync(body.FlowId, body.Credential, ctx.RequestAborted);
        if (!user.Approved || user.Role == UserRole.Pending || user.Disabled)
            return Results.Json(new { error = "Account pending approval." }, statusCode: StatusCodes.Status403Forbidden);
        user.LastLoginAt = DateTimeOffset.UtcNow;
        await store.UpsertUserAsync(user, ctx.RequestAborted);
        var sid = await sessionService.CreateSessionAsync(user,
            ctx.Connection.RemoteIpAddress?.ToString(),
            ctx.Request.Headers.UserAgent.FirstOrDefault(),
            "passkey", ctx.RequestAborted);
        await ctx.SignInAsync("eh.cookie", authService.BuildPrincipal(user, "passkey", sid),
            new AuthenticationProperties { IsPersistent = true });
        await store.AddAuditAsync(new AuditLog
        {
            Actor = ActorKind.WebUi,
            ActorDetail = user.Username,
            Action = "auth.passkey.login",
            Target = user.Username,
            Detail = $"Passkey login from {ctx.Connection.RemoteIpAddress}",
            Timestamp = DateTimeOffset.UtcNow
        }, ctx.RequestAborted);
        return Results.Json(new { authenticated = true, role = user.Role.ToString() });
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
}).RequireRateLimiting("auth");

auth.MapDelete("/passkey/{id:long}", async (HttpContext ctx, long id) =>
{
    var userId = CurrentUserId(ctx);
    if (userId is null) return Results.Unauthorized();
    var list = await store.GetPasskeysAsync(userId.Value, ctx.RequestAborted);
    if (list.All(p => p.Id != id)) return Results.NotFound();
    if (await RequireStepUpResultAsync(ctx, $"delete passkey #{id}", ctx.RequestAborted) is { } stepUp) return stepUp;
    await store.DeletePasskeyAsync(id, ctx.RequestAborted);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "auth.passkey.delete",
        Target = $"passkey #{id}",
        Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    return Results.Ok(new { ok = true });
}).RequireAuthorization("eh-authenticated");

// ── Auth: OIDC challenge ─────────────────────────────────────────────────────
auth.MapGet("/oidc/providers", async (CancellationToken ct) =>
    Results.Json(new
    {
        google = (await store.GetConfigObjectAsync("oidc.google", new OidcProviderConfig(), ct)).Enabled,
        microsoft = (await store.GetConfigObjectAsync("oidc.microsoft", new OidcProviderConfig(), ct)).Enabled
    }));

auth.MapGet("/oidc/{provider}/challenge", (HttpContext ctx, string provider) =>
    Results.Challenge(new AuthenticationProperties { RedirectUri = "/" }, new[] { provider }));

// ── Auth: SAML 2.0 SP ────────────────────────────────────────────────────────
auth.MapGet("/saml2/metadata", () =>
{
    if (!samlSp.IsEnabled) return Results.NotFound(new { error = "SAML SP is not enabled." });
    return Results.Content(samlSp.BuildMetadataXml(), "application/samlmetadata+xml");
}).AllowAnonymous();

var samlReqProtector = services.GetRequiredService<IDataProtectionProvider>().CreateProtector("eh.saml.req");

auth.MapGet("/saml2/login", (HttpContext ctx) =>
{
    if (!samlSp.IsEnabled) return Results.NotFound(new { error = "SAML SP is not enabled." });
    var rawReturnUrl = ctx.Request.Query["returnUrl"].FirstOrDefault() ?? "/";
    var returnUrl = rawReturnUrl.StartsWith('/') && !rawReturnUrl.StartsWith("//") ? rawReturnUrl : "/";
    // Derive ACS URL from the configured portal domain (never trust arbitrary Host headers).
    var authority = portalPort == 443 ? portalConfigurator.PortalDomain : $"{portalConfigurator.PortalDomain}:{portalPort}";
    var acsUrl = $"https://{authority}/api/auth/saml2/acs";
    var (url, requestId) = samlSp.BuildLoginRedirect(returnUrl, acsUrl);
    var protectedState = samlReqProtector.Protect(requestId);
    ctx.Response.Cookies.Append(EhConstants.SamlReplayCacheKey, protectedState, new CookieOptions
    {
        HttpOnly = true, Secure = true, SameSite = SameSiteMode.None, Path = "/", MaxAge = TimeSpan.FromMinutes(10)
    });
    return Results.Redirect(url);
}).AllowAnonymous();

auth.MapPost("/saml2/acs", async (HttpContext ctx) =>
{
    try
    {
        if (!ctx.Request.Cookies.TryGetValue(EhConstants.SamlReplayCacheKey, out var protectedState)
            || string.IsNullOrWhiteSpace(protectedState))
        {
            return Results.BadRequest(new { error = "Missing SAML login state cookie." });
        }
        ctx.Response.Cookies.Delete(EhConstants.SamlReplayCacheKey, new CookieOptions
        {
            HttpOnly = true, Secure = true, SameSite = SameSiteMode.None, Path = "/"
        });

        string expectedRequestId;
        try { expectedRequestId = samlReqProtector.Unprotect(protectedState); }
        catch { return Results.BadRequest(new { error = "Invalid or tampered SAML login state cookie." }); }

        var form = await ctx.Request.ReadFormAsync(ctx.RequestAborted);
        var query = System.Web.HttpUtility.ParseQueryString(string.Empty);
        var result = samlSp.HandleAcs(true, query, form.AsNameValueCollection(), ctx.Request.QueryString.Value ?? "",
            expectedRequestId);
        var email = result.NameId
                    ?? result.Identity.Get(ClaimTypes.Email)
                    ?? result.Identity.Get(ClaimTypes.Name);
        if (string.IsNullOrWhiteSpace(email))
            return Results.BadRequest(new { error = "SAML assertion did not contain an email/name identifier." });

        var external = services.GetRequiredService<ExternalIdentityService>();
        var (user, isNew) = await external.ResolveAsync(IdentityProvider.Saml, email,
            result.Identity.Get(ClaimTypes.Name), result.NameId, emailVerified: true, ct: ctx.RequestAborted);
        if (isNew)
            await notifier.NotifyAsync("user.pending", "New SAML user awaiting approval",
                $"{email} authenticated via SAML and requires approval.", new { email }, ctx.RequestAborted);
        if (user.Role == UserRole.Pending || !user.Approved || user.Disabled)
            return Results.Content("<h1>Account pending approval</h1>", "text/html");

        user.LastLoginAt = DateTimeOffset.UtcNow;
        await store.UpsertUserAsync(user, ctx.RequestAborted);
        var sid = await sessionService.CreateSessionAsync(user,
            ctx.Connection.RemoteIpAddress?.ToString(),
            ctx.Request.Headers.UserAgent.FirstOrDefault(),
            "saml", ctx.RequestAborted);
        await ctx.SignInAsync("eh.cookie", authService.BuildPrincipal(user, "saml", sid),
            new AuthenticationProperties { IsPersistent = true });
        return Results.Redirect("/");
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
}).AllowAnonymous();

// ── Auth providers configuration ─────────────────────────────────────────────
var security = app.MapGroup("/api/security").RequireAuthorization("eh-admin");

security.MapGet("/oidc/{provider}", async (string provider, CancellationToken ct) =>
{
    var cfg = await store.GetConfigObjectAsync("oidc." + provider, new OidcProviderConfig { Provider = provider }, ct);
    return Results.Json(new
    {
        cfg.Provider, cfg.Enabled, cfg.ClientId, cfg.Authority, cfg.TenantId, cfg.DisplayName,
        hasSecret = !string.IsNullOrEmpty(cfg.ClientSecret)
    });
});

security.MapPut("/oidc/{provider}", async (string provider, HttpContext ctx) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<OidcProviderUpdateRequest>(cancellationToken: ctx.RequestAborted);
    if (body is null) return Results.BadRequest();
    var existing = await store.GetConfigObjectAsync("oidc." + provider, new OidcProviderConfig { Provider = provider }, ctx.RequestAborted);
    var cfg = new OidcProviderConfig
    {
        Provider = provider,
        Enabled = body.Enabled,
        ClientId = body.ClientId ?? string.Empty,
        Authority = body.Authority,
        TenantId = body.TenantId,
        DisplayName = body.DisplayName,
        ClientSecret = string.IsNullOrEmpty(body.ClientSecret)
            ? existing.ClientSecret
            : vault.ProtectSecret(body.ClientSecret)
    };
    await store.SetConfigObjectAsync("oidc." + provider, cfg, ctx.RequestAborted);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "security.oidc.save",
        Target = provider,
        Detail = $"enabled={cfg.Enabled}",
        Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    return Results.Ok(new { saved = true, restartRequired = true });
});

security.MapPost("/oidc/{provider}/test", async (string provider, HttpContext ctx, CancellationToken ct) =>
{
    var cfg = await store.GetConfigObjectAsync("oidc." + provider, new OidcProviderConfig { Provider = provider }, ct);
    var authority = !string.IsNullOrWhiteSpace(cfg.Authority)
        ? cfg.Authority.TrimEnd('/')
        : provider.ToLowerInvariant() switch
        {
            "google" => "https://accounts.google.com",
            "microsoft" => $"https://login.microsoftonline.com/{(string.IsNullOrWhiteSpace(cfg.TenantId) ? "common" : cfg.TenantId.Trim())}/v2.0",
            _ => ""
        };
    if (string.IsNullOrWhiteSpace(authority))
        return Results.BadRequest(new { error = "Authority URL or provider is not configured." });
    var discoveryUrl = authority + "/.well-known/openid-configuration";
    var (allowed, urlErr) = await UrlSecurity.ValidateOutboundUrlAsync(discoveryUrl, allowPrivateNetworks: false, ct);
    if (!allowed) return Results.BadRequest(new { error = urlErr ?? "Invalid OIDC discovery URL." });
    try
    {
        var http = services.GetRequiredService<IHttpClientFactory>().CreateClient("import");
        using var resp = await http.GetAsync(discoveryUrl, ct);
        return Results.Json(new { ok = resp.IsSuccessStatusCode, statusCode = (int)resp.StatusCode, url = discoveryUrl });
    }
    catch (Exception ex)
    {
        return Results.Json(new { ok = false, statusCode = 0, url = discoveryUrl, error = ex.Message });
    }
});

security.MapGet("/saml/sp", async (CancellationToken ct) =>
{
    var cfg = await store.GetConfigObjectAsync("saml.sp", new SamlSpConfig(), ct);
    return Results.Json(new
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
    });
});

security.MapPut("/saml/sp", async (HttpContext ctx) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<SamlSpConfig>(cancellationToken: ctx.RequestAborted);
    if (body is null) return Results.BadRequest();
    var existing = await store.GetConfigObjectAsync("saml.sp", new SamlSpConfig(), ctx.RequestAborted);
    body.SpSigningCertPfxBase64 = string.IsNullOrEmpty(body.SpSigningCertPfxBase64)
        ? existing.SpSigningCertPfxBase64
        : vault.ProtectSecret(body.SpSigningCertPfxBase64);
    body.SpSigningCertPassword = string.IsNullOrEmpty(body.SpSigningCertPassword)
        ? existing.SpSigningCertPassword
        : vault.ProtectSecret(body.SpSigningCertPassword);
    await store.SetConfigObjectAsync("saml.sp", body, ctx.RequestAborted);
    await samlSp.ReloadAsync(ctx.RequestAborted);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "security.saml.sp.save",
        Target = body.EntityId,
        Detail = $"enabled={body.Enabled}",
        Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    return Results.Ok(new { saved = true });
});

security.MapPost("/saml/sp/test", async (CancellationToken ct) =>
{
    var cfg = await store.GetConfigObjectAsync("saml.sp", new SamlSpConfig(), ct);
    if (string.IsNullOrWhiteSpace(cfg.IdpMetadataUrl))
        return Results.BadRequest(new { error = "IdP metadata URL is not configured." });
    var (allowed, urlErr) = await UrlSecurity.ValidateOutboundUrlAsync(cfg.IdpMetadataUrl, allowPrivateNetworks: false, ct);
    if (!allowed) return Results.BadRequest(new { error = urlErr ?? "Invalid IdP metadata URL." });
    try
    {
        var http = services.GetRequiredService<IHttpClientFactory>().CreateClient("saml");
        using var resp = await http.GetAsync(cfg.IdpMetadataUrl, ct);
        return Results.Json(new { ok = resp.IsSuccessStatusCode, statusCode = (int)resp.StatusCode, url = cfg.IdpMetadataUrl });
    }
    catch (Exception ex)
    {
        return Results.Json(new { ok = false, statusCode = 0, url = cfg.IdpMetadataUrl, error = ex.Message });
    }
});

security.MapGet("/saml/idp", async (CancellationToken ct) =>
    Results.Json(await store.GetConfigObjectAsync("saml.idp", new SamlIdpConfig(), ct)));

security.MapPut("/saml/idp", async (HttpContext ctx) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<SamlIdpConfig>(cancellationToken: ctx.RequestAborted);
    if (body is null) return Results.BadRequest();
    foreach (var sp in body.AllowedSps ?? new List<SamlAllowedSp>())
    {
        if (string.IsNullOrWhiteSpace(sp.EntityId) || !UrlSecurity.IsSafeHttpUrl(sp.AcsUrl, requireHttps: true))
            return Results.BadRequest(new { error = "Every allowed SAML SP must have an EntityId and an https:// AcsUrl." });
    }
    await store.SetConfigObjectAsync("saml.idp", body, ctx.RequestAborted);
    await samlIdp.ReloadAsync(ctx.RequestAborted);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "security.saml.idp.save",
        Target = "saml-idp",
        Detail = $"enabled={body.Enabled}, sps={body.AllowedSps?.Count ?? 0}",
        Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    return Results.Ok(new { saved = true });
});

// ── SAML IdP endpoints ───────────────────────────────────────────────────────
app.MapGet("/api/saml/idp/metadata", () => Results.Content(samlIdp.GetMetadataXml(), "application/samlmetadata+xml"))
    .AllowAnonymous();

app.MapMethods("/api/saml/idp/sso", new[] { "GET", "POST" }, async (HttpContext ctx) =>
{
    if (!samlIdp.Config.Enabled) return Results.NotFound(new { error = "SAML IdP is not enabled." });
    var user = ctx.User;
    if (user.Identity?.IsAuthenticated != true)
        return Results.Redirect("/#portal");

    string? acs = null;
    string? issuer = null;
    string? requestId = null;
    string? samlReq = ctx.Request.Query["SAMLRequest"].FirstOrDefault();
    var isPost = HttpMethods.IsPost(ctx.Request.Method);
    if (isPost && ctx.Request.HasFormContentType)
    {
        var form = await ctx.Request.ReadFormAsync(ctx.RequestAborted);
        samlReq ??= form["SAMLRequest"].FirstOrDefault();
        acs = form["acs"].FirstOrDefault();
    }
    else
    {
        acs = ctx.Request.Query["acs"].FirstOrDefault();
    }

    if (!string.IsNullOrWhiteSpace(samlReq))
    {
        try
        {
            (requestId, issuer, var reqAcs) = SamlIdpService.ParseAuthnRequest(samlReq, isPost);
            if (!string.IsNullOrWhiteSpace(reqAcs)) acs = reqAcs;
        }
        catch (Exception ex)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }

    // Only issue signed assertions to explicitly registered HTTPS Service Providers.
    var allowedSp = samlIdp.ValidateSpTarget(acs, issuer);
    if (allowedSp is null)
        return Results.BadRequest(new { error = "ACS URL is not registered in SAML IdP AllowedSps." });

    var email = user.FindFirst(EhClaims.Email)?.Value ?? user.FindFirst(EhClaims.Username)?.Value ?? "user";
    var attributes = new Dictionary<string, string>
    {
        ["email"] = email,
        ["name"] = user.FindFirst(ClaimTypes.Name)?.Value ?? email,
        ["role"] = user.FindFirst(EhClaims.Role)?.Value ?? "Viewer"
    };
    var responseXml = samlIdp.BuildSignedResponse(allowedSp.AcsUrl, allowedSp.EntityId, requestId, email, attributes);
    var nonce = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16));
    ctx.Response.Headers["Content-Security-Policy"] =
        $"default-src 'none'; script-src 'nonce-{nonce}'; form-action {allowedSp.AcsUrl}; frame-ancestors 'none'";
    var html = "<!doctype html><html><body>" +
               $"<form method=\"post\" action=\"{WebUtility.HtmlEncode(allowedSp.AcsUrl)}\">" +
               $"<input type=\"hidden\" name=\"SAMLResponse\" value=\"{WebUtility.HtmlEncode(responseXml)}\"/>" +
               "</form>" +
               $"<script nonce=\"{nonce}\">document.forms[0].submit();</script>" +
               "</body></html>";
    return Results.Content(html, "text/html");
}).AllowAnonymous();

// ── Users & Enterprise RBAC ──────────────────────────────────────────────────
var users = app.MapGroup("/api/users").RequireAuthorization("eh-admin");
users.MapGet("/", async (CancellationToken ct) =>
{
    var list = await store.GetUsersAsync(ct);
    var outList = new List<object>(list.Count);
    foreach (var u in list)
    {
        var teamIds = await store.GetUserTeamIdsAsync(u.Id, ct);
        var pks = await store.GetPasskeysAsync(u.Id, ct);
        outList.Add(new
        {
            u.Id, u.Username, u.Email, Role = u.Role.ToString(), Provider = u.Provider.ToString(),
            u.Approved, u.Disabled, u.CustomRoleId, teamIds, u.TotpEnabled, u.CreatedAt, u.LastLoginAt, passkeys = pks.Count
        });
    }
    return Results.Json(outList);
});
users.MapGet("/pending", async (CancellationToken ct) =>
    Results.Json((await store.GetUsersAsync(ct))
        .Where(u => u.Role == UserRole.Pending || !u.Approved)
        .Select(u => new { u.Id, u.Username, u.Email, Provider = u.Provider.ToString(), u.CreatedAt })));
users.MapPost("/{id:long}/approve", async (long id, HttpContext ctx) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<ApproveRequest>(cancellationToken: ctx.RequestAborted);
    var role = body?.Role ?? nameof(UserRole.Viewer);
    if (!Enum.TryParse<UserRole>(role, true, out var parsed)) parsed = UserRole.Viewer;
    var ok = await authService.ApproveUserAsync(id, parsed, ctx.RequestAborted);
    return ok ? Results.Ok(new { approved = true, role = parsed.ToString() }) : Results.NotFound();
});
users.MapDelete("/{id:long}", async (long id, HttpContext ctx) =>
{
    if (CurrentUserId(ctx) == id) return Results.BadRequest(new { error = "You cannot delete yourself." });
    if (await RequireStepUpResultAsync(ctx, $"delete user #{id}", ctx.RequestAborted) is { } stepUp) return stepUp;
    var victim = await store.GetUserByIdAsync(id, ctx.RequestAborted);
    await sessionService.RevokeAllUserSessionsAsync(id, ct: ctx.RequestAborted);
    await store.DeleteUserAsync(id, ctx.RequestAborted);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "user.delete",
        Target = victim?.Username ?? $"user #{id}",
        Detail = $"Deleted account #{id} and revoked all sessions",
        Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    return Results.Ok(new { deleted = true });
});
users.MapPut("/{id:long}", async (long id, HttpContext ctx) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<UpdateUserRequest>(cancellationToken: ctx.RequestAborted);
    var user = await store.GetUserByIdAsync(id, ctx.RequestAborted);
    if (user is null) return Results.NotFound();
    if (!string.IsNullOrWhiteSpace(body?.Role))
    {
        if (!Enum.TryParse<UserRole>(body!.Role, true, out var role))
            return Results.BadRequest(new { error = "Invalid role." });
        if (CurrentUserId(ctx) == id && role != UserRole.Admin)
            return Results.BadRequest(new { error = "You cannot remove your own admin role." });
        user.Role = role;
        if (role != UserRole.Pending) user.Approved = true;
    }
    if (body?.Disabled is bool disabled)
    {
        if (CurrentUserId(ctx) == id && disabled)
            return Results.BadRequest(new { error = "You cannot disable your own account." });
        user.Disabled = disabled;
        if (disabled)
            await sessionService.RevokeAllUserSessionsAsync(id, ct: ctx.RequestAborted);
    }
    if (body?.ClearCustomRole == true)
        user.CustomRoleId = null;
    else if (body?.CustomRoleId is long crId)
        user.CustomRoleId = crId > 0 ? crId : null;
    await store.UpsertUserAsync(user, ctx.RequestAborted);
    if (body?.TeamIds is not null)
        await store.SetUserTeamsAsync(user.Id, body.TeamIds, ctx.RequestAborted);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "user.update", Target = user.Username,
        Detail = $"role={user.Role}, disabled={user.Disabled}, customRoleId={user.CustomRoleId}", Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    return Results.Ok(new { updated = true, role = user.Role.ToString(), disabled = user.Disabled, customRoleId = user.CustomRoleId });
});
users.MapGet("/{id:long}/sessions", async (long id, CancellationToken ct) =>
    Results.Json(await store.GetUserSessionsAsync(id, includeRevoked: false, ct)));
users.MapDelete("/{id:long}/sessions", async (long id, HttpContext ctx) =>
{
    if (await RequireStepUpResultAsync(ctx, $"revoke all sessions for user #{id}", ctx.RequestAborted) is { } stepUp) return stepUp;
    var count = await sessionService.RevokeAllUserSessionsAsync(id, ct: ctx.RequestAborted);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "session.revoke_all", Target = $"user:{id}", Detail = $"revoked={count}", Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    await notifier.NotifyAsync("session.revoke", $"Sessions revoked for user #{id}", $"Revoked {count} active session(s).", new { userId = id, count }, ctx.RequestAborted);
    return Results.Json(new { revoked = count });
});
users.MapDelete("/{id:long}/sessions/{sid}", async (long id, string sid, HttpContext ctx) =>
{
    var session = await store.GetUserSessionAsync(sid, ctx.RequestAborted);
    if (session is null || session.UserId != id) return Results.NotFound();
    var ok = await sessionService.RevokeSessionAsync(sid, ctx.RequestAborted);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "session.revoke", Target = $"{session.Username}:{sid[..Math.Min(12, sid.Length)]}", Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    return Results.Json(new { revoked = ok });
});
users.MapPost("/", async (HttpContext ctx) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<CreateUserRequest>(cancellationToken: ctx.RequestAborted);
    if (string.IsNullOrWhiteSpace(body?.Username) || string.IsNullOrWhiteSpace(body.Password))
        return Results.BadRequest(new { error = "Username and password are required." });
    if (body.Password.Length < 8)
        return Results.BadRequest(new { error = "Password must be at least 8 characters." });
    var username = body.Username.Trim();
    if (await store.GetUserByUsernameAsync(username, ctx.RequestAborted) is not null)
        return Results.Conflict(new { error = "A user with that name already exists." });
    if (!Enum.TryParse<UserRole>(body.Role ?? nameof(UserRole.Viewer), true, out var role)) role = UserRole.Viewer;
    var (hash, salt) = PasswordHasher.Hash(body.Password);
    var user = new User
    {
        Username = username,
        Email = body.Email?.Trim() ?? string.Empty,
        Role = role,
        Provider = IdentityProvider.Local,
        PasswordHash = hash,
        PasswordSalt = salt,
        Approved = true,
        Disabled = false,
        CustomRoleId = body.CustomRoleId is > 0 ? body.CustomRoleId : null
    };
    await store.UpsertUserAsync(user, ctx.RequestAborted);
    if (body.TeamIds is { Count: > 0 })
        await store.SetUserTeamsAsync(user.Id, body.TeamIds, ctx.RequestAborted);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "user.create", Target = user.Username, Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    return Results.Json(new { user.Id, user.Username, role = user.Role.ToString() });
});

var rbac = app.MapGroup("/api/rbac").RequireAuthorization("eh-admin");
rbac.MapGet("/roles", async (CancellationToken ct) =>
    Results.Json(await store.GetCustomRolesAsync(ct)));
rbac.MapPost("/roles", async (HttpContext ctx) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<CustomRoleRequest>(cancellationToken: ctx.RequestAborted);
    if (string.IsNullOrWhiteSpace(body?.Name)) return Results.BadRequest(new { error = "Role name is required." });
    var role = new CustomRole
    {
        Name = body.Name.Trim(),
        Description = body.Description?.Trim() ?? "",
        Scopes = body.Scopes?.Trim() ?? "*:read",
        IsBuiltIn = false
    };
    await store.UpsertCustomRoleAsync(role, ctx.RequestAborted);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "rbac.role.create", Target = role.Name, Detail = role.Scopes, Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    await notifier.NotifyAsync("rbac.change", $"RBAC role created: {role.Name}", role.Scopes, role, ctx.RequestAborted);
    return Results.Json(role);
});
rbac.MapPut("/roles/{id:long}", async (long id, HttpContext ctx) =>
{
    var existing = await store.GetCustomRoleByIdAsync(id, ctx.RequestAborted);
    if (existing is null) return Results.NotFound();
    var body = await ctx.Request.ReadFromJsonAsync<CustomRoleRequest>(cancellationToken: ctx.RequestAborted);
    if (body is null) return Results.BadRequest();
    if (!existing.IsBuiltIn && !string.IsNullOrWhiteSpace(body.Name)) existing.Name = body.Name.Trim();
    if (body.Description is not null) existing.Description = body.Description.Trim();
    if (body.Scopes is not null) existing.Scopes = body.Scopes.Trim();
    await store.UpsertCustomRoleAsync(existing, ctx.RequestAborted);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "rbac.role.update", Target = existing.Name, Detail = existing.Scopes, Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    await notifier.NotifyAsync("rbac.change", $"RBAC role updated: {existing.Name}", existing.Scopes, existing, ctx.RequestAborted);
    return Results.Json(existing);
});
rbac.MapDelete("/roles/{id:long}", async (long id, HttpContext ctx) =>
{
    var existing = await store.GetCustomRoleByIdAsync(id, ctx.RequestAborted);
    if (existing is null) return Results.NotFound();
    if (existing.IsBuiltIn) return Results.BadRequest(new { error = "Built-in roles cannot be deleted." });
    if (await RequireStepUpResultAsync(ctx, $"delete RBAC role '{existing.Name}'", ctx.RequestAborted) is { } stepUp) return stepUp;
    await store.DeleteCustomRoleAsync(id, ctx.RequestAborted);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "rbac.role.delete", Target = existing.Name, Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    return Results.Ok(new { deleted = true });
});
rbac.MapGet("/teams", async (CancellationToken ct) =>
{
    var teams = await store.GetTeamsAsync(ct);
    var res = new List<object>(teams.Count);
    foreach (var t in teams)
        res.Add(new { t.Id, t.Name, t.Description, t.RoleId, t.Scopes, t.ExternalGroup, t.CreatedAt, memberIds = await store.GetTeamMemberIdsAsync(t.Id, ct) });
    return Results.Json(res);
});
rbac.MapPost("/teams", async (HttpContext ctx) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<TeamRequest>(cancellationToken: ctx.RequestAborted);
    if (string.IsNullOrWhiteSpace(body?.Name)) return Results.BadRequest(new { error = "Team name is required." });
    var team = new Team
    {
        Name = body.Name.Trim(),
        Description = body.Description?.Trim() ?? "",
        RoleId = body.RoleId is > 0 ? body.RoleId : null,
        Scopes = body.Scopes?.Trim() ?? "",
        ExternalGroup = string.IsNullOrWhiteSpace(body.ExternalGroup) ? null : body.ExternalGroup.Trim()
    };
    await store.UpsertTeamAsync(team, ctx.RequestAborted);
    if (body.MemberIds is not null)
        await store.SetTeamMembersAsync(team.Id, body.MemberIds, ctx.RequestAborted);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "rbac.team.create", Target = team.Name, Detail = team.Scopes, Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    return Results.Json(new { team.Id, team.Name, team.Description, team.RoleId, team.Scopes, team.ExternalGroup, team.CreatedAt, memberIds = body.MemberIds ?? new List<long>() });
});
rbac.MapPut("/teams/{id:long}", async (long id, HttpContext ctx) =>
{
    var existing = await store.GetTeamByIdAsync(id, ctx.RequestAborted);
    if (existing is null) return Results.NotFound();
    var body = await ctx.Request.ReadFromJsonAsync<TeamRequest>(cancellationToken: ctx.RequestAborted);
    if (body is null) return Results.BadRequest();
    if (!string.IsNullOrWhiteSpace(body.Name)) existing.Name = body.Name.Trim();
    if (body.Description is not null) existing.Description = body.Description.Trim();
    existing.RoleId = body.RoleId is > 0 ? body.RoleId : null;
    if (body.Scopes is not null) existing.Scopes = body.Scopes.Trim();
    existing.ExternalGroup = string.IsNullOrWhiteSpace(body.ExternalGroup) ? null : body.ExternalGroup.Trim();
    await store.UpsertTeamAsync(existing, ctx.RequestAborted);
    if (body.MemberIds is not null)
        await store.SetTeamMembersAsync(existing.Id, body.MemberIds, ctx.RequestAborted);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "rbac.team.update", Target = existing.Name, Detail = existing.Scopes, Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    return Results.Json(new { existing.Id, existing.Name, existing.Description, existing.RoleId, existing.Scopes, existing.ExternalGroup, existing.CreatedAt, memberIds = await store.GetTeamMemberIdsAsync(existing.Id, ctx.RequestAborted) });
});
rbac.MapDelete("/teams/{id:long}", async (long id, HttpContext ctx) =>
{
    var existing = await store.GetTeamByIdAsync(id, ctx.RequestAborted);
    if (existing is null) return Results.NotFound();
    if (await RequireStepUpResultAsync(ctx, $"delete team '{existing.Name}'", ctx.RequestAborted) is { } stepUp) return stepUp;
    await store.DeleteTeamAsync(id, ctx.RequestAborted);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "rbac.team.delete", Target = existing.Name, Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    return Results.Ok(new { deleted = true });
});

// ── MCP API keys ─────────────────────────────────────────────────────────────
var mcpKeysGroup = app.MapGroup("/api/mcp/keys").RequireAuthorization("eh-admin");
mcpKeysGroup.MapGet("/", async (CancellationToken ct) =>
    Results.Json((await store.GetMcpApiKeysAsync(ct)).Select(k => new
    {
        k.Id, k.Name, k.Prefix, k.Scopes, k.Enabled, k.CreatedAt, k.LastUsedAt
    })));
string? ActorOf(HttpContext ctx) => ctx.User.FindFirst(EhClaims.Username)?.Value;

mcpKeysGroup.MapPost("/", async (HttpContext ctx) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<CreateKeyRequest>(cancellationToken: ctx.RequestAborted);
    if (string.IsNullOrWhiteSpace(body?.Name)) return Results.BadRequest(new { error = "Name required." });
    var (key, plaintext) = await mcpKeys.CreateAsync(body.Name, body.Scopes ?? "read,write", ctx.RequestAborted);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = ActorOf(ctx), Action = "mcp.key.create",
        Target = key.Name, Detail = key.Scopes, Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    return Results.Json(new { key.Id, key.Name, key.Prefix, key.Scopes, token = plaintext });
});
// Update a key's name, scopes and/or enabled flag without revealing the secret.
mcpKeysGroup.MapPut("/{id:long}", async (long id, HttpContext ctx) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<UpdateMcpKeyRequest>(cancellationToken: ctx.RequestAborted);
    if (body is null) return Results.BadRequest();
    var key = await store.GetMcpApiKeyByIdAsync(id, ctx.RequestAborted);
    if (key is null) return Results.NotFound();
    if (!string.IsNullOrWhiteSpace(body.Name)) key.Name = body.Name.Trim();
    if (body.Enabled is not null) key.Enabled = body.Enabled.Value;
    if (!string.IsNullOrWhiteSpace(body.Scopes)) key.Scopes = body.Scopes.Trim();
    await store.UpsertMcpApiKeyAsync(key, ctx.RequestAborted);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = ActorOf(ctx), Action = "mcp.key.update",
        Target = key.Name, Detail = key.Enabled ? key.Scopes : "disabled", Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    return Results.Json(new { updated = true, key.Id, key.Name, key.Scopes, key.Enabled });
});
// Rotate the secret: the new token is returned once and the old one stops working immediately.
mcpKeysGroup.MapPost("/{id:long}/rotate", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    if (await RequireStepUpResultAsync(ctx, $"rotate MCP API key #{id}", ct) is { } stepUp) return stepUp;
    var rotated = await mcpKeys.RotateAsync(id, ct);
    if (rotated is null) return Results.NotFound();
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = ActorOf(ctx), Action = "mcp.key.rotate",
        Target = rotated.Value.Key.Name, Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Json(new { id = rotated.Value.Key.Id, name = rotated.Value.Key.Name, token = rotated.Value.Plaintext });
});
mcpKeysGroup.MapDelete("/{id:long}", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    if (await RequireStepUpResultAsync(ctx, $"revoke MCP API key #{id}", ct) is { } stepUp) return stepUp;
    var key = await store.GetMcpApiKeyByIdAsync(id, ct);
    await store.DeleteMcpApiKeyAsync(id, ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = ActorOf(ctx), Action = "mcp.key.revoke",
        Target = key?.Name ?? id.ToString(), Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Ok(new { deleted = true });
});

// ── System ───────────────────────────────────────────────────────────────────
var system = app.MapGroup("/api/system");
system.MapGet("/health", () => Results.Json(new
{
    status = "ok",
    time = DateTimeOffset.UtcNow,
    version = buildVersion,
    appVersion,
    bootId
})).AllowAnonymous();

system.MapGet("/info", async (HttpContext ctx, CancellationToken ct) =>
{
    var hosts = await store.GetDockerHostsAsync(ct);
    var clusters = await store.GetKubeClustersAsync(ct);
    return Results.Json(new
    {
        version = buildVersion,
        appVersion,
        bootId,
        portalDomain = portalConfigurator.PortalDomain,
        dataDirectory = EhConstants.DataDir,
        uptimeSeconds = Environment.TickCount64 / 1000,
        routes = services.GetRequiredService<DynamicProxyConfigProvider>().RouteCount,
        dockerHosts = hosts.Count,
        kubeClusters = clusters.Count,
        samlSpEnabled = samlSp.IsEnabled,
        samlIdpEnabled = samlIdp.Config.Enabled,
        authentication = ctx.User.Identity?.IsAuthenticated == true
    });
}).RequireAuthorization("eh-authenticated");

system.MapGet("/audit", async (HttpContext ctx, CancellationToken ct) =>
{
    var limit = int.TryParse(ctx.Request.Query["limit"], out var l) ? Math.Clamp(l, 1, 1000) : 200;
    var offset = int.TryParse(ctx.Request.Query["offset"], out var off) ? Math.Max(0, off) : 0;
    var actor = ctx.Request.Query["actor"].FirstOrDefault();
    var action = ctx.Request.Query["action"].FirstOrDefault();
    var category = ctx.Request.Query["category"].FirstOrDefault();
    var target = ctx.Request.Query["target"].FirstOrDefault();
    var filter = ctx.Request.Query["filter"].FirstOrDefault();
    var format = (ctx.Request.Query["format"].FirstOrDefault() ?? "json").Trim().ToLowerInvariant();
    var envelope = ctx.Request.Query["envelope"].FirstOrDefault() is "1" or "true";
    bool? success = bool.TryParse(ctx.Request.Query["success"].FirstOrDefault(), out var sb) ? sb : null;
    DateTimeOffset? fromDto = DateTimeOffset.TryParse(ctx.Request.Query["from"].FirstOrDefault(), out var f) ? f : null;
    DateTimeOffset? toDto = DateTimeOffset.TryParse(ctx.Request.Query["to"].FirstOrDefault(), out var t) ? t : null;
    var actionPrefixes = AuditLogEnricher.ActionPrefixesForCategory(category);

    var (rawItems, total) = await store.QueryAuditLogsAsync(
        limit, offset, actor, action, fromDto, toDto, filter, ct, target, success, actionPrefixes);
    var nameLookup = await BuildAuditNameLookupAsync(rawItems.Select(r => r.Target), ct);
    var enriched = rawItems.Select(a => AuditLogEnricher.Enrich(a, nameLookup)).ToList();

    if (format == "csv")
    {
        static string CsvEsc(string? s) => "\"" + (s ?? "").Replace("\"", "\"\"") + "\"";
        var sbCsv = new StringBuilder("id,timestamp,category,severity,actor,actorDetail,action,title,target,success,explanation,detail\n");
        foreach (var e in enriched)
            sbCsv.AppendLine($"{e.Id},{CsvEsc(e.Timestamp.ToString("O"))},{CsvEsc(e.Category)},{e.Severity},{e.Actor},{CsvEsc(e.ActorDetail)},{CsvEsc(e.Action)},{CsvEsc(e.Title)},{CsvEsc(e.Target)},{(e.Success ? "true" : "false")},{CsvEsc(e.Explanation)},{CsvEsc(e.Detail)}");
        return Results.File(Encoding.UTF8.GetBytes(sbCsv.ToString()), "text/csv", "dockmanager-audit.csv");
    }
    if (format == "jsonl")
    {
        var sbJsonl = new StringBuilder();
        foreach (var e in enriched)
            sbJsonl.AppendLine(JsonSerializer.Serialize(e));
        return Results.File(Encoding.UTF8.GetBytes(sbJsonl.ToString()), "application/x-ndjson", "dockmanager-audit.jsonl");
    }
    if (envelope)
    {
        var (byActor, failures, allTotal) = await store.GetAuditFacetsAsync(ct);
        return Results.Json(new
        {
            total,
            offset,
            limit,
            items = enriched,
            facets = new { total = allTotal, failures, byActor },
            categories = AuditLogEnricher.Categories
        });
    }
    return Results.Json(enriched);
}).RequireAuthorization("eh-admin");

system.MapGet("/recommendations", async (HttpContext ctx, CancellationToken ct) =>
{
    var view = ctx.Request.Query["view"].FirstOrDefault();
    long? hostId = long.TryParse(ctx.Request.Query["hostId"].FirstOrDefault(), out var h) ? h : null;
    var target = ctx.Request.Query["target"].FirstOrDefault();
    return Results.Json(await recommendations.GetRecommendationsAsync(view, hostId, target, ct));
}).RequireAuthorization("eh-admin");

system.MapGet("/alerts", async (PortalUptimeMonitor uptimeMonitor, ScheduledBackupService backupSvc, ScheduledCveScanService cveSvc, SelfUpdateService selfUpdateSvc, HostMetricsCollector hostCollector, CancellationToken ct) =>
{
    var alerts = new List<object>();

    var pendingUsers = (await store.GetUsersAsync(ct)).Count(u => u.Role == UserRole.Pending);
    if (pendingUsers > 0)
    {
        alerts.Add(new
        {
            id = "pending-users",
            severity = "info",
            title = $"{pendingUsers} pending user{(pendingUsers == 1 ? "" : "s")} awaiting approval",
            detail = "Review and approve or remove newly registered SSO accounts.",
            view = "access",
            tab = "users"
        });
    }

    var certInfo = certificateManager.GetServerCertificateInfo();
    var daysLeft = (certInfo.NotAfter - DateTimeOffset.UtcNow).TotalDays;
    var certExpiringSoon = daysLeft < 14;
    if (certExpiringSoon)
    {
        alerts.Add(new
        {
            id = "cert-expiring",
            severity = daysLeft < 3 ? "bad" : "warn",
            title = $"TLS certificate expires in {Math.Max(0, (int)Math.Floor(daysLeft))} days",
            detail = $"Subject: {certInfo.Subject}",
            view = "settings",
            aiPrompt = "Our TLS certificate is expiring soon. Check ACME / certificate settings and advise."
        });
    }

    var allStacks = await store.GetStacksAsync(ct);
    var totalStacks = allStacks.Count;
    var degradedStacks = 0;
    foreach (var st in allStacks)
    {
        if (st.State == StackState.Degraded || !string.IsNullOrWhiteSpace(st.LastError))
        {
            degradedStacks++;
            alerts.Add(new
            {
                id = $"stack-{st.Name}",
                severity = "bad",
                title = $"Stack '{st.Name}' needs attention",
                detail = st.LastError ?? $"State is {st.State}",
                view = "stacks",
                stack = st.Name,
                aiPrompt = $"Stack '{st.Name}' has state {st.State} and error: {st.LastError ?? "none"}. Inspect its containers and logs to diagnose."
            });
        }
    }

    var downApps = 0;
    foreach (var up in uptimeMonitor.GetSummaries().Where(s => !s.Up))
    {
        downApps++;
        alerts.Add(new
        {
            id = $"uptime-{up.Subdomain}",
            severity = "bad",
            title = $"Portal app '{up.Subdomain}' is down",
            detail = $"Last probe HTTP {up.LastStatusCode ?? 0} ({up.LastLatencyMs ?? 0}ms) · {up.UptimePercent}% uptime",
            view = "portal",
            aiPrompt = $"Portal app '{up.Subdomain}' is failing synthetic uptime checks (HTTP {up.LastStatusCode ?? 0}). Diagnose why."
        });
    }

    var bkCfg = await backupSvc.GetConfigAsync(ct);
    if (bkCfg.Enabled && bkCfg.LastStatus == "failed")
    {
        alerts.Add(new
        {
            id = "backup-failed",
            severity = "warn",
            title = "Last scheduled backup failed",
            detail = bkCfg.LastError ?? "Check backup settings and S3 credentials.",
            view = "settings",
            tab = "backup"
        });
    }

    var cveCfg = await cveSvc.GetConfigAsync(ct);
    if (cveCfg.Enabled && cveCfg.LastCriticalOrHighCount > 0)
    {
        alerts.Add(new
        {
            id = "cve-high",
            severity = "warn",
            title = $"{cveCfg.LastCriticalOrHighCount} High/Critical CVEs detected",
            detail = $"Across {cveCfg.LastContainersScanned} scanned containers ({cveCfg.LastTotalVulnerabilities} total).",
            view = "settings",
            tab = "system"
        });
    }

    var suCfg = await selfUpdateSvc.GetConfigAsync(ct);
    var allHosts = await store.GetDockerHostsAsync(ct);
    var totalHosts = allHosts.Count(h => h.Enabled);
    var errorHosts = allHosts.Count(h => h.Enabled && !string.IsNullOrWhiteSpace(h.LastError));
    var portalApps = (await store.GetPortalAppsAsync(ct)).Count(a => !a.Hidden);
    var runningContainers = networkTracker.GetTrackedContainerCount();

    var localHostId = await hostCollector.ResolveTargetHostIdAsync(null, ct);
    var latestHostSample = hostCollector.GetLatest(localHostId);
    double? hostCpuPercent = latestHostSample?.Cpu is not null ? Math.Round(latestHostSample.Cpu.Total, 1) : null;
    double? hostMemPercent = latestHostSample?.Mem is not null ? Math.Round(latestHostSample.Mem.UsedPercent, 1) : null;
    var hostHighLoad = (hostCpuPercent ?? 0) >= 85 || (hostMemPercent ?? 0) >= 85;

    var status = new
    {
        vaultSealed = vaultService.IsSealed,
        updateAvailable = suCfg.UpdateAvailable,
        totalStacks,
        degradedStacks,
        portalApps,
        downApps,
        pendingUsers,
        certExpiringSoon,
        totalHosts,
        errorHosts,
        runningContainers,
        hostCpuPercent,
        hostMemPercent,
        hostHighLoad
    };

    return Results.Json(new { alerts, status });
}).RequireAuthorization("eh-admin");

// Aggregate dashboard: overall totals for the selected host, a per-container table, and one
// panel per configured host. Results are cached briefly so a poll or a second viewer does not
// multiply the Docker stats fan-out.
system.MapGet("/dashboard", async (HttpContext ctx, CancellationToken ct) =>
{
    long? hostId = long.TryParse(ctx.Request.Query["hostId"].FirstOrDefault(), out var parsed) ? parsed : null;
    var fresh = ctx.Request.Query["fresh"].FirstOrDefault() is "1" or "true";
    var json = await DashboardAggregator.BuildAsync(dockerFactory, store, networkTracker, hostId, fresh, ct);
    return Results.Content(json, "application/json");
}).RequireAuthorization("eh-admin");

// Host network detail: 1h/24h traffic, packet drops/errors, TCP connection resets, interfaces and
// the sampled timeline. Served from the in-memory ring buffer the background tracker fills.
system.MapGet("/network", (HttpContext ctx) =>
{
    long? hostId = long.TryParse(ctx.Request.Query["hostId"].FirstOrDefault(), out var parsed) ? parsed : null;
    return Results.Json(networkTracker.GetHostNetworkSummary(hostId));
}).RequireAuthorization("eh-admin");

system.MapPost("/ssl/regenerate", async (HttpContext ctx) =>
{
    if (await RequireStepUpResultAsync(ctx, "regenerate TLS certificate", ctx.RequestAborted) is { } stepUp) return stepUp;
    var body = await ctx.Request.ReadFromJsonAsync<RegenerateCertRequest>(cancellationToken: ctx.RequestAborted)
               ?? new RegenerateCertRequest();
    var cert = certificateManager.RegenerateServerCertificate(body.DnsNames, body.IpAddresses);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "ssl.regenerate", Detail = cert.Subject, Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    return Results.Json(new { ok = true, subject = cert.Subject, thumbprint = cert.Thumbprint, expires = cert.NotAfter });
}).RequireAuthorization("eh-admin");

system.MapGet("/ssl/download", () =>
{
    var rawDomain = (portalConfigurator.PortalDomain ?? string.Empty).Trim().ToLowerInvariant();
    var safeDomain = new string(rawDomain.Select(c => char.IsLetterOrDigit(c) || c is '.' or '-' ? c : '-').ToArray()).Trim('.', '-');
    if (string.IsNullOrEmpty(safeDomain)) safeDomain = "dock.lan";
    return Results.File(Encoding.UTF8.GetBytes(certificateManager.CaCertificatePem), "application/x-pem-file", $"{safeDomain}-ca.crt");
}).RequireAuthorization("eh-admin");

// ── System settings (server identity, portal domain, certificate) ─────────────
system.MapGet("/settings", async (CancellationToken ct) =>
{
    var lanIp = await store.GetConfigAsync("portal.lanIp", ct);
    var persistedDomain = await store.GetConfigAsync("portal.domain", ct);
    var retentionRaw = await store.GetConfigAsync("audit.retentionDays", ct);
    var auditRetentionDays = int.TryParse(retentionRaw, out var rDays) ? Math.Clamp(rDays, 7, 3650) : 90;
    var defaultTheme = (await store.GetConfigAsync("ui.defaultTheme", ct))?.Trim().ToLowerInvariant() switch
    {
        "light" => "light",
        "system" => "system",
        _ => "dark"
    };
    var defaultDensity = (await store.GetConfigAsync("ui.defaultDensity", ct))?.Trim().ToLowerInvariant() == "comfortable"
        ? "comfortable"
        : "compact";
    var envDomain = Environment.GetEnvironmentVariable("EHDM_PORTAL_DOMAIN");
    var source = !string.IsNullOrWhiteSpace(persistedDomain)
        ? "database"
        : !string.IsNullOrWhiteSpace(envDomain) ? "EHDM_PORTAL_DOMAIN" : "default";
    var cert = certificateManager.GetServerCertificateInfo();
    return Results.Json(new
    {
        portalDomain = portalConfigurator.PortalDomain,
        portalDomainSource = source,
        portalDomainFromEnv = envDomain ?? string.Empty,
        lanIp = string.IsNullOrWhiteSpace(lanIp)
            ? Environment.GetEnvironmentVariable("EHDM_LAN_IP") ?? string.Empty
            : lanIp,
        auditRetentionDays,
        defaultTheme,
        defaultDensity,
        dataDirectory = EhConstants.DataDir,
        version = buildVersion,
        certificate = new { cert.Subject, cert.Thumbprint, cert.NotAfter, cert.DnsNames, cert.IpAddresses }
    });
}).RequireAuthorization("eh-admin");

system.MapPut("/settings", async (HttpContext ctx) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<SystemSettingsRequest>(cancellationToken: ctx.RequestAborted)
               ?? new SystemSettingsRequest(null, null, false);
    var domain = body.PortalDomain?.Trim().Trim('.').ToLowerInvariant();
    if (!string.IsNullOrWhiteSpace(domain))
    {
        if (!System.Text.RegularExpressions.Regex.IsMatch(domain,
                "^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$"))
            return Results.BadRequest(new { error = "Enter a valid DNS name such as dock.lan or home.example.com." });
        await portalConfigurator.SetPortalDomainAsync(domain, ctx.RequestAborted);
        certificateManager.SetPortalDomain(domain);
    }

    var lanIp = body.LanIp?.Trim();
    if (!string.IsNullOrWhiteSpace(lanIp)) await store.SetConfigAsync("portal.lanIp", lanIp, ctx.RequestAborted);

    if (body.AuditRetentionDays is int retDays)
    {
        var clampedDays = Math.Clamp(retDays, 7, 3650);
        await store.SetConfigAsync("audit.retentionDays", clampedDays.ToString(), ctx.RequestAborted);
        var cutoff = DateTimeOffset.UtcNow.AddDays(-clampedDays);
        await store.PruneOldAuditLogsAsync(cutoff, ctx.RequestAborted);
        await store.PruneOldAiUsageAsync(cutoff, ctx.RequestAborted);
    }

    if (!string.IsNullOrWhiteSpace(body.DefaultTheme))
    {
        var themeNorm = body.DefaultTheme.Trim().ToLowerInvariant();
        if (themeNorm is "dark" or "light" or "system")
            await store.SetConfigAsync("ui.defaultTheme", themeNorm, ctx.RequestAborted);
    }

    if (!string.IsNullOrWhiteSpace(body.DefaultDensity))
    {
        var densityNorm = body.DefaultDensity.Trim().ToLowerInvariant();
        if (densityNorm is "compact" or "comfortable")
            await store.SetConfigAsync("ui.defaultDensity", densityNorm, ctx.RequestAborted);
    }

    if (body.RegenerateCertificate && !string.IsNullOrWhiteSpace(domain))
    {
        var dns = PortalHostHelper.DefaultDnsSans(domain);
        var ips = new List<string> { "127.0.0.1", "::1" };
        if (!string.IsNullOrWhiteSpace(lanIp)) ips.Add(lanIp);
        certificateManager.RegenerateServerCertificate(dns, ips);
    }

    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "settings.update", Target = portalConfigurator.PortalDomain,
        Detail = body.RegenerateCertificate ? "domain+certificate" : "settings",
        Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);

    var cert = certificateManager.GetServerCertificateInfo();
    var retentionVal = int.TryParse(await store.GetConfigAsync("audit.retentionDays", ctx.RequestAborted), out var rVal)
        ? Math.Clamp(rVal, 7, 3650) : 90;
    var resolvedTheme = (await store.GetConfigAsync("ui.defaultTheme", ctx.RequestAborted))?.Trim().ToLowerInvariant() switch
    {
        "light" => "light",
        "system" => "system",
        _ => "dark"
    };
    var resolvedDensity = (await store.GetConfigAsync("ui.defaultDensity", ctx.RequestAborted))?.Trim().ToLowerInvariant() == "comfortable"
        ? "comfortable"
        : "compact";
    return Results.Json(new
    {
        ok = true,
        portalDomain = portalConfigurator.PortalDomain,
        auditRetentionDays = retentionVal,
        defaultTheme = resolvedTheme,
        defaultDensity = resolvedDensity,
        certificate = new { cert.Subject, cert.Thumbprint, cert.NotAfter, cert.DnsNames, cert.IpAddresses }
    });
}).RequireAuthorization("eh-admin");

// ── Let's Encrypt (ACME v2, http-01) ─────────────────────────────────────────
system.MapGet("/acme", async (CancellationToken ct) =>
{
    var config = await store.GetConfigObjectAsync("acme", new AcmeConfig(), ct);
    var cert = certificateManager.GetServerCertificateInfo();
    return Results.Json(new
    {
        config,
        directory = AcmeClient.DirectoryFor(config),
        active = certificateManager.IsAcmeActive,
        certificate = new { cert.Subject, cert.NotAfter, cert.DnsNames, cert.IpAddresses }
    });
}).RequireAuthorization("eh-admin");

system.MapPut("/acme", async (HttpContext ctx) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<AcmeConfig>(cancellationToken: ctx.RequestAborted);
    if (body is null) return Results.BadRequest();
    var existing = await store.GetConfigObjectAsync("acme", new AcmeConfig(), ctx.RequestAborted);
    body.ChallengeType = string.Equals(body.ChallengeType, "dns-01", StringComparison.OrdinalIgnoreCase) ? "dns-01" : "http-01";
    body.DnsPropagationSeconds = Math.Clamp(body.DnsPropagationSeconds <= 0 ? 30 : body.DnsPropagationSeconds, 5, 300);
    body.DnsApiKeyEncrypted = !string.IsNullOrWhiteSpace(body.DnsApiKey)
        ? vault.ProtectSecret(body.DnsApiKey.Trim())
        : existing.DnsApiKeyEncrypted;
    body.DnsApiSecretEncrypted = !string.IsNullOrWhiteSpace(body.DnsApiSecret)
        ? vault.ProtectSecret(body.DnsApiSecret.Trim())
        : existing.DnsApiSecretEncrypted;
    body.DnsApiKey = null;
    body.DnsApiSecret = null;
    body.LastError = existing.LastError;
    body.LastIssuedAt = existing.LastIssuedAt;
    await store.SetConfigObjectAsync("acme", body, ctx.RequestAborted);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "acme.config",
        Target = body.Domain,
        Detail = $"enabled={body.Enabled}, challenge={body.ChallengeType}, provider={body.DnsProvider}, staging={body.UseStaging}",
        Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    return Results.Json(new { saved = true, directory = AcmeClient.DirectoryFor(body) });
}).RequireAuthorization("eh-admin");

system.MapPost("/acme/issue", async (HttpContext ctx, CancellationToken ct) =>
{
    var config = await store.GetConfigObjectAsync("acme", new AcmeConfig(), ct);
    var domains = (config.Domain ?? string.Empty)
        .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    if (domains.Length == 0) return Results.BadRequest(new { error = "Set the domain to certify first." });

    var result = await acme.IssueAsync(config, domains,
        Path.Combine(EhConstants.CertsDir, "acme-account.pem"), ct);
    config.LastError = result.Success ? null : result.Error;
    if (result.Success) config.LastIssuedAt = DateTimeOffset.UtcNow;
    await store.SetConfigObjectAsync("acme", config, ct);

    if (result.Success && result.Certificate is not null)
        certificateManager.InstallExternalServerCertificate(result.Certificate, result.Domains, result.ChainPem);

    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "acme.issue", Target = config.Domain,
        Detail = result.Success ? "issued" : result.Error,
        Success = result.Success, Timestamp = DateTimeOffset.UtcNow
    }, ct);

    return Results.Json(new { ok = result.Success, domains = result.Domains, notAfter = result.NotAfter, error = result.Error });
}).RequireAuthorization("eh-admin");

system.MapGet("/self-update", async (SelfUpdateService su, CancellationToken ct) =>
    Results.Json(await su.GetStatusAsync(BuildVersion(), ct)))
    .RequireAuthorization("eh-admin");

system.MapPut("/self-update", async (HttpContext ctx, SelfUpdateService su, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<SelfUpdateRequest>(cancellationToken: ct);
    if (body is null) return Results.BadRequest();
    var cfg = await su.GetConfigAsync(ct);
    cfg.Enabled = body.Enabled;
    cfg.IntervalMinutes = Math.Max(1, body.IntervalMinutes);
    cfg.DailyTime = string.IsNullOrWhiteSpace(body.DailyTime) ? "04:00" : body.DailyTime.Trim();
    cfg.Schedule = body.IntervalMinutes == 10080
        ? (body.Schedule is { Count: > 0 }
            ? body.Schedule
            : new List<WeeklyScheduleSlot> { new() { Day = (int)DayOfWeek.Friday, Time = "04:00" } })
        : body.Schedule;
    cfg.PruneOldImages = body.PruneOldImages;
    if (body.KeepRollbackImages is int keepRb) cfg.KeepRollbackImages = Math.Clamp(keepRb, 0, 10);
    if (cfg.Enabled && cfg.ScheduleBaselineAt is null && (cfg.IntervalMinutes == 1440 || cfg.IntervalMinutes == 10080))
        cfg.ScheduleBaselineAt = DateTimeOffset.UtcNow;
    await su.SaveConfigAsync(cfg, ct);

    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "system.self_update.config", Target = "eh-dockmanager",
        Detail = cfg.Enabled ? $"enabled ({cfg.IntervalMinutes}m, keep={cfg.KeepRollbackImages})" : "disabled",
        Timestamp = DateTimeOffset.UtcNow
    }, ct);

    return Results.Json(await su.GetStatusAsync(BuildVersion(), ct));
}).RequireAuthorization("eh-admin");

system.MapPost("/self-update/check", async (HttpContext ctx, SelfUpdateService su, CancellationToken ct) =>
    Results.Json(await su.CheckAsync(BuildVersion(), ct, ActorKind.WebUi, ctx.User.FindFirst(EhClaims.Username)?.Value)))
    .RequireAuthorization("eh-admin");

system.MapPost("/self-update/apply", async (HttpContext ctx, SelfUpdateService su, CancellationToken ct) =>
{
    if (await RequireStepUpResultAsync(ctx, "self-update DockManager", ct) is { } stepUp) return stepUp;
    var res = await su.ApplyUpdateAsync(BuildVersion(), ActorKind.WebUi,
        ctx.User.FindFirst(EhClaims.Username)?.Value, ct);
    if (res.Started)
        await notifier.NotifyAsync("system.self_update", "DockManager self-update started", res.Message, res, ct);
    return res.Started
        ? Results.Json(res, statusCode: StatusCodes.Status202Accepted)
        : Results.BadRequest(new { error = res.Message });
}).RequireAuthorization("eh-admin");

system.MapGet("/self-update/history", async (HttpContext ctx, SelfUpdateService su, CancellationToken ct) =>
{
    var limit = int.TryParse(ctx.Request.Query["limit"], out var l) ? Math.Clamp(l, 1, 200) : 50;
    var history = await store.QueryUpdateHistoryAsync("self", null, null, limit, ct);
    var rollbackImages = await su.GetRollbackImagesAsync(ct);
    return Results.Json(new { history, rollbackImages });
}).RequireAuthorization("eh-admin");

system.MapPost("/self-update/rollback", async (HttpContext ctx, SelfUpdateService su, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<SelfRollbackRequest>(cancellationToken: ct);
    if (body is null || string.IsNullOrWhiteSpace(body.ImageId))
        return Results.BadRequest(new { error = "imageId is required." });
    if (await RequireStepUpResultAsync(ctx, $"roll back DockManager to '{body.ImageId}'", ct) is { } stepUp) return stepUp;
    var res = await su.RollbackAsync(body.ImageId, BuildVersion(), ActorKind.WebUi,
        ctx.User.FindFirst(EhClaims.Username)?.Value, ct);
    return res.Started
        ? Results.Json(res, statusCode: StatusCodes.Status202Accepted)
        : Results.BadRequest(new { error = res.Message });
}).RequireAuthorization("eh-admin");

var changelogLock = new SemaphoreSlim(1, 1);
object? cachedChangelog = null;
DateTimeOffset cachedChangelogAt = DateTimeOffset.MinValue;
var changelogCacheTtl = TimeSpan.FromMinutes(5);

system.MapGet("/changelog", async (HttpContext ctx, IHttpClientFactory httpFactory, CancellationToken ct) =>
{
    var forceRefresh = string.Equals(ctx.Request.Query["refresh"].FirstOrDefault(), "true", StringComparison.OrdinalIgnoreCase);
    if (!forceRefresh && cachedChangelog is not null && DateTimeOffset.UtcNow - cachedChangelogAt < changelogCacheTtl)
        return Results.Json(cachedChangelog);

    await changelogLock.WaitAsync(ct);
    try
    {
        if (!forceRefresh && cachedChangelog is not null && DateTimeOffset.UtcNow - cachedChangelogAt < changelogCacheTtl)
            return Results.Json(cachedChangelog);

        var repo = (Environment.GetEnvironmentVariable("EHDM_GITHUB_REPO") ?? "ehudhazan/DockManager").Trim().Trim('/');
        if (!repo.Contains('/')) repo = "ehudhazan/DockManager";
        var token = Environment.GetEnvironmentVariable("EHDM_GITHUB_TOKEN");
        var version = BuildVersion();

        using var http = httpFactory.CreateClient();
        http.Timeout = TimeSpan.FromSeconds(10);
        http.DefaultRequestHeaders.UserAgent.ParseAdd($"eh.DockManager/{version}");
        http.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");
        if (!string.IsNullOrWhiteSpace(token))
            http.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token.Trim());

        var releasesList = new List<object>();
        var commitsList = new List<object>();
        string? fetchError = null;

        async Task<(bool Ok, string? Body, string? Err)> FetchJsonAsync(string url)
        {
            try
            {
                using var resp = await http.GetAsync(url, ct);
                var bodyText = await resp.Content.ReadAsStringAsync(ct);
                if (!resp.IsSuccessStatusCode)
                    return (false, null, $"GitHub API returned {(int)resp.StatusCode} {resp.ReasonPhrase}");
                return (true, bodyText, null);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                return (false, null, ex.Message);
            }
        }

        var relTask = FetchJsonAsync($"https://api.github.com/repos/{repo}/releases?per_page=20");
        var comTask = FetchJsonAsync($"https://api.github.com/repos/{repo}/commits?per_page=40");
        await Task.WhenAll(relTask, comTask);

        var (relOk, relJson, relErr) = await relTask;
        var (comOk, comJson, comErr) = await comTask;

        if (relOk && !string.IsNullOrWhiteSpace(relJson))
        {
            using var doc = System.Text.Json.JsonDocument.Parse(relJson);
            if (doc.RootElement.ValueKind == System.Text.Json.JsonValueKind.Array)
            {
                foreach (var el in doc.RootElement.EnumerateArray())
                {
                    var isDraft = el.TryGetProperty("draft", out var d) && d.ValueKind == System.Text.Json.JsonValueKind.True;
                    if (isDraft) continue;
                    releasesList.Add(new
                    {
                        id = el.TryGetProperty("id", out var idEl) && idEl.TryGetInt64(out var idVal) ? idVal : 0L,
                        tag = el.TryGetProperty("tag_name", out var t) ? t.GetString() ?? "" : "",
                        name = el.TryGetProperty("name", out var n) ? (n.GetString() ?? "") : "",
                        body = el.TryGetProperty("body", out var b) ? (b.GetString() ?? "") : "",
                        url = el.TryGetProperty("html_url", out var u) ? (u.GetString() ?? "") : "",
                        publishedAt = el.TryGetProperty("published_at", out var p) ? p.GetString() : null,
                        prerelease = el.TryGetProperty("prerelease", out var pr) && pr.ValueKind == System.Text.Json.JsonValueKind.True
                    });
                }
            }
        }

        if (comOk && !string.IsNullOrWhiteSpace(comJson))
        {
            using var doc = System.Text.Json.JsonDocument.Parse(comJson);
            if (doc.RootElement.ValueKind == System.Text.Json.JsonValueKind.Array)
            {
                foreach (var el in doc.RootElement.EnumerateArray())
                {
                    var sha = el.TryGetProperty("sha", out var s) ? (s.GetString() ?? "") : "";
                    var htmlUrl = el.TryGetProperty("html_url", out var u) ? (u.GetString() ?? "") : "";
                    var msg = "";
                    var authorName = "";
                    string? date = null;
                    if (el.TryGetProperty("commit", out var c) && c.ValueKind == System.Text.Json.JsonValueKind.Object)
                    {
                        msg = c.TryGetProperty("message", out var m) ? (m.GetString() ?? "") : "";
                        if (c.TryGetProperty("author", out var a) && a.ValueKind == System.Text.Json.JsonValueKind.Object)
                        {
                            authorName = a.TryGetProperty("name", out var an) ? (an.GetString() ?? "") : "";
                            date = a.TryGetProperty("date", out var ad) ? ad.GetString() : null;
                        }
                    }
                    var authorLogin = "";
                    if (el.TryGetProperty("author", out var ghA) && ghA.ValueKind == System.Text.Json.JsonValueKind.Object)
                        authorLogin = ghA.TryGetProperty("login", out var lg) ? (lg.GetString() ?? "") : "";

                    var lines = msg.Replace("\r\n", "\n").Split('\n');
                    var title = lines.Length > 0 ? lines[0].Trim() : "";
                    var body = lines.Length > 1 ? string.Join("\n", lines.Skip(1)).Trim() : "";

                    commitsList.Add(new
                    {
                        sha,
                        shortSha = sha.Length > 7 ? sha[..7] : sha,
                        title,
                        body,
                        author = string.IsNullOrWhiteSpace(authorName) ? authorLogin : authorName,
                        authorLogin,
                        date,
                        url = htmlUrl
                    });
                }
            }
        }

        if (!comOk && !relOk)
        {
            fetchError = comErr ?? relErr ?? "Failed to reach GitHub API.";
            if (cachedChangelog is not null)
                return Results.Json(cachedChangelog);
        }

        var payload = new
        {
            repo,
            repoUrl = $"https://github.com/{repo}",
            currentVersion = version,
            fetchedAt = DateTimeOffset.UtcNow,
            error = fetchError,
            releases = releasesList,
            commits = commitsList
        };

        if (comOk || relOk)
        {
            cachedChangelog = payload;
            cachedChangelogAt = DateTimeOffset.UtcNow;
        }
        return Results.Json(payload);
    }
    finally
    {
        changelogLock.Release();
    }
}).RequireAuthorization();

var updatesGroup = app.MapGroup("/api/updates").RequireAuthorization("eh-admin");
updatesGroup.MapGet("/history", async (HttpContext ctx, CancellationToken ct) =>
{
    var targetKind = ctx.Request.Query["targetKind"].FirstOrDefault();
    var targetName = ctx.Request.Query["targetName"].FirstOrDefault();
    var eventKind = ctx.Request.Query["eventKind"].FirstOrDefault();
    var filter = ctx.Request.Query["filter"].FirstOrDefault();
    var fromRaw = ctx.Request.Query["from"].FirstOrDefault();
    DateTimeOffset? fromUtc = DateTimeOffset.TryParse(
        fromRaw,
        System.Globalization.CultureInfo.InvariantCulture,
        System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal,
        out var parsedFrom)
        ? parsedFrom
        : null;
    var limit = int.TryParse(ctx.Request.Query["limit"], out var l) ? Math.Clamp(l, 1, 500) : 150;
    return Results.Json(await store.QueryUpdateHistoryAsync(targetKind, targetName, eventKind, limit, ct, filter, fromUtc));
});

// ── Contextual AI / LLM Connections & Assistant ──────────────────────────────
var aiGroup = app.MapGroup("/api/ai");
aiGroup.MapGet("/providers", async (HttpContext ctx, CancellationToken ct) =>
{
    var isAdmin = ctx.User.IsInRole(nameof(UserRole.Admin));
    var list = await store.GetLlmProvidersAsync(ct);
    if (!isAdmin)
    {
        return Results.Json(list.Where(p => p.Enabled).Select(p => new
        {
            p.Id, p.Name, Kind = p.Kind.ToString(), p.Model, p.IsDefault, p.Enabled, p.AllowToolExecution
        }));
    }
    return Results.Json(list.Select(p => new
    {
        p.Id, p.Name, Kind = p.Kind.ToString(), p.BaseUrl, p.Model, p.Region, p.AccessKeyId,
        hasApiKey = !string.IsNullOrEmpty(p.EncryptedApiKey),
        hasSecretKey = !string.IsNullOrEmpty(p.EncryptedSecretKey),
        hasSessionToken = !string.IsNullOrEmpty(p.EncryptedSessionToken),
        p.IsDefault, p.Enabled, p.AllowToolExecution, p.McpScopeCap, p.MaxToolSteps,
        p.CreatedAt, p.UpdatedAt
    }));
}).RequireAuthorization("eh-authenticated");

aiGroup.MapPost("/providers", async (HttpContext ctx, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<LlmProviderUpsertRequest>(cancellationToken: ct);
    if (body is null || string.IsNullOrWhiteSpace(body.Name) || string.IsNullOrWhiteSpace(body.Model))
        return Results.BadRequest(new { error = "Name and model are required." });
    if (!Enum.TryParse<LlmProviderKind>(body.Kind ?? "OpenAI", true, out var kind))
        return Results.BadRequest(new { error = "Invalid provider kind." });
    if (!string.IsNullOrWhiteSpace(body.BaseUrl))
    {
        var (okUrl, urlErr) = await LlmAssistantService.ValidateProviderUrlAsync(body.BaseUrl, ct);
        if (!okUrl) return Results.BadRequest(new { error = urlErr ?? "Blocked Base URL." });
    }

    var existing = body.Id is > 0 ? await store.GetLlmProviderByIdAsync(body.Id.Value, ct) : null;
    var cfg = existing ?? new LlmProviderConfig();
    cfg.Name = body.Name.Trim();
    cfg.Kind = kind;
    cfg.BaseUrl = string.IsNullOrWhiteSpace(body.BaseUrl) ? null : body.BaseUrl.Trim();
    cfg.Model = body.Model.Trim();
    cfg.Region = string.IsNullOrWhiteSpace(body.Region) ? null : body.Region.Trim();
    cfg.AccessKeyId = string.IsNullOrWhiteSpace(body.AccessKeyId) ? null : body.AccessKeyId.Trim();
    if (!string.IsNullOrWhiteSpace(body.ApiKey))
        cfg.EncryptedApiKey = vault.ProtectSecret(body.ApiKey.Trim());
    if (!string.IsNullOrWhiteSpace(body.SecretKey))
        cfg.EncryptedSecretKey = vault.ProtectSecret(body.SecretKey.Trim());
    if (!string.IsNullOrWhiteSpace(body.SessionToken))
        cfg.EncryptedSessionToken = vault.ProtectSecret(body.SessionToken.Trim());
    cfg.IsDefault = body.IsDefault;
    cfg.Enabled = body.Enabled;
    cfg.AllowToolExecution = body.AllowToolExecution;
    cfg.McpScopeCap = string.IsNullOrWhiteSpace(body.McpScopeCap) ? "*:read" : body.McpScopeCap.Trim();
    cfg.MaxToolSteps = Math.Clamp(body.MaxToolSteps ?? 5, 1, 10);

    await store.UpsertLlmProviderAsync(cfg, ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "ai.provider.save", Target = cfg.Name, Detail = $"{cfg.Kind}:{cfg.Model}", Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Json(new
    {
        cfg.Id, cfg.Name, Kind = cfg.Kind.ToString(), cfg.BaseUrl, cfg.Model, cfg.Region, cfg.AccessKeyId,
        hasApiKey = !string.IsNullOrEmpty(cfg.EncryptedApiKey),
        hasSecretKey = !string.IsNullOrEmpty(cfg.EncryptedSecretKey),
        hasSessionToken = !string.IsNullOrEmpty(cfg.EncryptedSessionToken),
        cfg.IsDefault, cfg.Enabled, cfg.AllowToolExecution, cfg.McpScopeCap, cfg.MaxToolSteps
    });
}).RequireAuthorization("eh-admin");

aiGroup.MapDelete("/providers/{id:long}", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    var existing = await store.GetLlmProviderByIdAsync(id, ct);
    if (existing is null) return Results.NotFound();
    if (await RequireStepUpResultAsync(ctx, $"delete AI provider '{existing.Name}'", ct) is { } stepUp) return stepUp;
    await store.DeleteLlmProviderAsync(id, ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "ai.provider.delete", Target = existing.Name, Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Ok(new { deleted = true });
}).RequireAuthorization("eh-admin");

aiGroup.MapPost("/providers/{id:long}/test", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    var uid = CurrentUserId(ctx) ?? 0;
    var uname = ctx.User.FindFirst(EhClaims.Username)?.Value;
    return Results.Json(await llmAssistant.TestProviderAsync(id, ct, uid, uname));
}).RequireAuthorization("eh-admin");

aiGroup.MapPost("/providers/test", async (HttpContext ctx, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<AiProviderProbeRequest>(cancellationToken: ct);
    if (body is null) return Results.BadRequest(new { error = "Provider configuration payload is required." });
    if (!Enum.TryParse<LlmProviderKind>(body.Kind ?? "Anthropic", true, out var kind))
        return Results.BadRequest(new { error = "Invalid provider kind." });
    var uid = CurrentUserId(ctx) ?? 0;
    var uname = ctx.User.FindFirst(EhClaims.Username)?.Value;
    return Results.Json(await llmAssistant.TestDraftProviderAsync(
        new AiProviderDraftSpec(body.Id, kind, body.BaseUrl, body.Model, body.Region,
            body.AccessKeyId, body.ApiKey, body.SecretKey, body.SessionToken),
        ct, uid, uname));
}).RequireAuthorization("eh-admin");

aiGroup.MapPost("/providers/models", async (HttpContext ctx, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<AiProviderProbeRequest>(cancellationToken: ct);
    if (body is null) return Results.BadRequest(new { error = "Provider configuration payload is required." });
    if (!Enum.TryParse<LlmProviderKind>(body.Kind ?? "Anthropic", true, out var kind))
        return Results.BadRequest(new { error = "Invalid provider kind." });
    return Results.Json(await llmAssistant.ListModelsAsync(
        new AiProviderDraftSpec(body.Id, kind, body.BaseUrl, body.Model, body.Region,
            body.AccessKeyId, body.ApiKey, body.SecretKey, body.SessionToken),
        ct));
}).RequireAuthorization("eh-admin");

aiGroup.MapGet("/tools", async (CancellationToken ct) =>
    Results.Json(await llmAssistant.ListAvailableToolsAsync(ct)))
    .RequireAuthorization("eh-admin");

aiGroup.MapGet("/guardrails", async (CancellationToken ct) =>
    Results.Json(await llmAssistant.GetGuardrailsAsync(ct)))
    .RequireAuthorization("eh-authenticated");

aiGroup.MapPut("/guardrails", async (HttpContext ctx, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<AiGuardrailsConfig>(cancellationToken: ct);
    if (body is null) return Results.BadRequest(new { error = "Guardrails payload is required." });
    var saved = await llmAssistant.SaveGuardrailsAsync(body, ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "ai.guardrails.update",
        Target = "ai.guardrails",
        Detail = $"enabled={saved.Enabled}, readOnly={saved.ReadOnlyMode}, blockDestructive={saved.BlockDestructiveTools}, maxSteps={saved.MaxToolStepsCap}, blocked={saved.BlockedTools.Count}, maxOut={saved.MaxOutputTokensPerCall}, dailyOrg={saved.DailyTokenBudgetOrg}, dailyUser={saved.DailyTokenBudgetPerUser}, monthlyOrg={saved.MonthlyTokenBudgetOrg}",
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Json(saved);
}).RequireAuthorization("eh-admin");

aiGroup.MapGet("/usage", async (HttpContext ctx, CancellationToken ct) =>
{
    var q = ctx.Request.Query;
    var days = int.TryParse(q["days"], out var d) ? Math.Clamp(d, 1, 365) : 30;
    var userFilter = string.IsNullOrWhiteSpace(q["user"]) ? null : q["user"].ToString().Trim();
    var providerFilter = string.IsNullOrWhiteSpace(q["provider"]) ? null : q["provider"].ToString().Trim();
    var modelFilter = string.IsNullOrWhiteSpace(q["model"]) ? null : q["model"].ToString().Trim();
    var format = q["format"].ToString().Trim().ToLowerInvariant();
    var limit = int.TryParse(q["limit"], out var l) ? Math.Clamp(l, 1, 500) : 100;
    var offset = int.TryParse(q["offset"], out var o) ? Math.Max(0, o) : 0;

    var toUtc = DateTimeOffset.UtcNow;
    var fromUtc = toUtc.AddDays(-days);

    if (format == "csv")
    {
        static string CsvEsc(string? s) => "\"" + (s ?? "").Replace("\"", "\"\"") + "\"";
        var (items, _) = await store.QueryAiUsageAsync(
            fromUtc, toUtc, userFilter, providerFilter, modelFilter, null, null, 5000, 0, ct);
        var sbCsv = new StringBuilder("id,timestamp,username,providerName,providerKind,model,operation,view,promptTokens,completionTokens,cachedTokens,totalTokens,isEstimated,llmCalls,toolCalls,latencyMs,success,error\n");
        foreach (var r in items)
            sbCsv.AppendLine($"{r.Id},{CsvEsc(r.Timestamp.ToString("O"))},{CsvEsc(r.Username)},{CsvEsc(r.ProviderName)},{r.ProviderKind},{CsvEsc(r.Model)},{CsvEsc(r.Operation)},{CsvEsc(r.View)},{r.PromptTokens},{r.CompletionTokens},{r.CachedTokens},{r.TotalTokens},{(r.IsEstimated ? "true" : "false")},{r.LlmCalls},{r.ToolCalls},{r.LatencyMs},{(r.Success ? "true" : "false")},{CsvEsc(r.Error)}");
        return Results.File(Encoding.UTF8.GetBytes(sbCsv.ToString()), "text/csv", "dockmanager-ai-usage.csv");
    }
    if (format == "jsonl")
    {
        var (items, _) = await store.QueryAiUsageAsync(
            fromUtc, toUtc, userFilter, providerFilter, modelFilter, null, null, 5000, 0, ct);
        var sbJsonl = new StringBuilder();
        foreach (var r in items)
            sbJsonl.AppendLine(JsonSerializer.Serialize(r));
        return Results.File(Encoding.UTF8.GetBytes(sbJsonl.ToString()), "application/x-ndjson", "dockmanager-ai-usage.jsonl");
    }

    var guardrails = await llmAssistant.GetGuardrailsAsync(ct);
    var report = await store.GetAiUsageReportAsync(
        fromUtc, toUtc, days, guardrails, CurrentUserId(ctx),
        userFilter, providerFilter, modelFilter, limit, offset, ct);
    return Results.Json(report);
}).RequireAuthorization("eh-admin");

aiGroup.MapPost("/chat/stream", async (HttpContext ctx, CancellationToken ct) =>
{
    var uid = CurrentUserId(ctx);
    if (uid is null) { ctx.Response.StatusCode = StatusCodes.Status401Unauthorized; return; }
    var user = await store.GetUserByIdAsync(uid.Value, ct);
    if (user is null) { ctx.Response.StatusCode = StatusCodes.Status401Unauthorized; return; }
    var body = await ctx.Request.ReadFromJsonAsync<AiChatRequest>(cancellationToken: ct);
    if (body is null || body.Messages is null || body.Messages.Count == 0)
    {
        ctx.Response.StatusCode = StatusCodes.Status400BadRequest;
        return;
    }

    ctx.Response.Headers["Content-Type"] = "text/event-stream; charset=utf-8";
    ctx.Response.Headers["Cache-Control"] = "no-cache";
    ctx.Response.Headers["X-Accel-Buffering"] = "no";

    async Task SendEventAsync(object payload)
    {
        var json = JsonSerializer.Serialize(payload, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });
        await ctx.Response.WriteAsync($"data: {json}\n\n", ct);
        await ctx.Response.Body.FlushAsync(ct);
    }

    await SendEventAsync(new { type = "status", message = "Thinking & inspecting live state…" });
    var resp = await llmAssistant.ChatAsync(
        user,
        body.ProviderId,
        body.Messages,
        body.Context ?? new AiPageContext("portal", null, null, null, null),
        ct,
        onStatus: msg => SendEventAsync(new { type = "status", message = msg }));

    if (resp.Ok && !string.IsNullOrEmpty(resp.Reply))
    {
        const int chunkSize = 64;
        for (var i = 0; i < resp.Reply.Length; i += chunkSize)
        {
            ct.ThrowIfCancellationRequested();
            var slice = resp.Reply.Substring(i, Math.Min(chunkSize, resp.Reply.Length - i));
            await SendEventAsync(new { type = "delta", text = slice });
        }
    }
    await SendEventAsync(new { type = "done", response = resp });
}).RequireAuthorization("eh-authenticated").RequireRateLimiting("ai");

aiGroup.MapPost("/chat", async (HttpContext ctx, CancellationToken ct) =>
{
    var uid = CurrentUserId(ctx);
    if (uid is null) return Results.Unauthorized();
    var user = await store.GetUserByIdAsync(uid.Value, ct);
    if (user is null) return Results.Unauthorized();
    var body = await ctx.Request.ReadFromJsonAsync<AiChatRequest>(cancellationToken: ct);
    if (body is null || body.Messages is null || body.Messages.Count == 0)
        return Results.BadRequest(new { error = "Messages are required." });
    var resp = await llmAssistant.ChatAsync(user, body.ProviderId, body.Messages,
        body.Context ?? new AiPageContext("dashboard"), ct);
    return Results.Json(resp);
}).RequireAuthorization("eh-authenticated").RequireRateLimiting("ai");

aiGroup.MapPost("/chat/confirm", async (HttpContext ctx, CancellationToken ct) =>
{
    var uid = CurrentUserId(ctx);
    if (uid is null) return Results.Unauthorized();
    var user = await store.GetUserByIdAsync(uid.Value, ct);
    if (user is null) return Results.Unauthorized();
    var body = await ctx.Request.ReadFromJsonAsync<AiConfirmRequest>(cancellationToken: ct);
    if (body is null || string.IsNullOrWhiteSpace(body.Token))
        return Results.BadRequest(new { error = "Token is required." });
    var guardrails = await llmAssistant.GetGuardrailsAsync(ct);
    if (body.Approved && llmAssistant.TryGetPendingCall(body.Token, user.Id, out var isDestructive, out var toolLabel)
        && isDestructive && guardrails.RequireTotpForDestructive)
    {
        if (await RequireStepUpResultAsync(ctx, $"AI action: {toolLabel}", ct) is { } stepUp) return stepUp;
    }
    var resp = await llmAssistant.ConfirmToolCallAsync(user, body.Token, body.Approved, ct);
    return Results.Json(resp);
}).RequireAuthorization("eh-authenticated").RequireRateLimiting("ai");

// ── Backup & Restore (P4.6) ──────────────────────────────────────────────────
system.MapGet("/backup", async (HttpContext ctx, CancellationToken ct) =>
{
    var tempDir = Path.Combine(Path.GetTempPath(), $"ehdm-backup-{Guid.NewGuid():N}");
    Directory.CreateDirectory(tempDir);
    var zipPath = Path.Combine(tempDir, "dockmanager-backup.zip");
    try
    {
        await SystemBackupService.CreateBackupZipAsync(store, zipPath, ct);
        var bytes = await File.ReadAllBytesAsync(zipPath, ct);
        await store.AddAuditAsync(new AuditLog
        {
            Actor = ActorKind.WebUi,
            ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
            Action = "system.backup",
            Target = "dockmanager-backup.zip",
            Detail = $"{bytes.Length} bytes",
            Timestamp = DateTimeOffset.UtcNow
        }, ct);
        var stamp = DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss");
        return Results.File(bytes, "application/zip", $"dockmanager-backup-{stamp}.zip");
    }
    finally
    {
        try { Directory.Delete(tempDir, recursive: true); } catch { }
    }
}).RequireAuthorization("eh-admin");

system.MapPost("/backup", async (HttpContext ctx, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<SystemBackupRequest>(cancellationToken: ct);
    var tempDir = Path.Combine(Path.GetTempPath(), $"ehdm-backup-{Guid.NewGuid():N}");
    Directory.CreateDirectory(tempDir);
    var zipPath = Path.Combine(tempDir, "dockmanager-backup.zip");
    try
    {
        await SystemBackupService.CreateBackupZipAsync(
            store, zipPath, ct, vault, vaultBackupService,
            body?.Passphrase, body?.IncludePki ?? false);
        var bytes = await File.ReadAllBytesAsync(zipPath, ct);
        await store.AddAuditAsync(new AuditLog
        {
            Actor = ActorKind.WebUi,
            ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
            Action = "system.backup",
            Target = "dockmanager-backup.zip",
            Detail = $"{bytes.Length} bytes, includesVault={!string.IsNullOrWhiteSpace(body?.Passphrase)}, includePki={body?.IncludePki ?? false}",
            Timestamp = DateTimeOffset.UtcNow
        }, ct);
        var stamp = DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss");
        return Results.File(bytes, "application/zip", $"dockmanager-backup-{stamp}.zip");
    }
    catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or VaultSealedException)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
    finally
    {
        try { Directory.Delete(tempDir, recursive: true); } catch { }
    }
}).RequireAuthorization("eh-admin");

system.MapPost("/restore", async (HttpContext ctx, IHostApplicationLifetime lifetime, CancellationToken ct) =>
{
    var bodySizeFeature = ctx.Features.Get<IHttpMaxRequestBodySizeFeature>();
    if (bodySizeFeature is { IsReadOnly: false }) bodySizeFeature.MaxRequestBodySize = 128L * 1024 * 1024;
    var confirm = ctx.Request.Query["confirm"].FirstOrDefault() is "1" or "true";
    var mode = ctx.Request.Query["mode"].FirstOrDefault()
               ?? ctx.Request.Headers["X-Restore-Mode"].FirstOrDefault()
               ?? "all";
    var passphrase = ctx.Request.Headers["X-Backup-Passphrase"].FirstOrDefault();
    var tempDir = Path.Combine(Path.GetTempPath(), $"ehdm-restore-{Guid.NewGuid():N}");
    Directory.CreateDirectory(tempDir);
    var zipPath = Path.Combine(tempDir, "upload.zip");
    try
    {
        await using (var fs = File.Create(zipPath))
            await ctx.Request.Body.CopyToAsync(fs, ct);

        var validation = await SystemBackupService.ValidateBackupZipAsync(zipPath, ct);
        if (!validation.Valid)
            return Results.BadRequest(new { error = validation.Error });

        if (!confirm)
        {
            return Results.Json(new
            {
                dryRun = true,
                action = "system_restore",
                hasDatabase = validation.HasDatabase,
                hasConfig = validation.HasConfig,
                hasVaultBundle = validation.HasVaultBundle,
                hasMasterKeyEnvelope = validation.HasMasterKeyEnvelope,
                hasPkiBundle = validation.HasPkiBundle,
                entryCount = validation.EntryCount,
                entries = validation.Entries,
                message = "Pass confirm=true to restore this backup and restart DockManager."
            });
        }

        if (await RequireStepUpResultAsync(ctx, "restore system backup", ct) is { } stepUp) return stepUp;

        var actorName = ctx.User.FindFirst(EhClaims.Username)?.Value;
        var restored = await SystemBackupService.RestoreBackupZipAsync(
            store, zipPath, ct, vault, vaultBackupService, vaultService, passphrase, mode, actorName);
        await store.AddAuditAsync(new AuditLog
        {
            Actor = ActorKind.WebUi,
            ActorDetail = actorName,
            Action = "system.restore",
            Target = "backup.zip",
            Detail = $"mode={restored.Mode}, entries={validation.EntryCount}, vaultRestored={restored.VaultRestored}, preRestore={restored.PreRestoreBackup}",
            Timestamp = DateTimeOffset.UtcNow
        }, ct);

        var restarting = !string.Equals(restored.Mode, "vault-only", StringComparison.OrdinalIgnoreCase);
        if (restarting)
        {
            _ = Task.Run(async () =>
            {
                await Task.Delay(750, CancellationToken.None);
                lifetime.StopApplication();
            });
        }

        return Results.Json(new
        {
            restored = true,
            mode = restored.Mode,
            vaultRestored = restored.VaultRestored,
            preRestoreBackup = restored.PreRestoreBackup,
            restarting
        });
    }
    catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.Security.Cryptography.CryptographicException)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
    finally
    {
        try { Directory.Delete(tempDir, recursive: true); } catch { }
    }
}).RequireAuthorization("eh-admin");

// ── Scheduled & Off-Site Backups (optional, off by default) ──────────────────
system.MapGet("/backup/schedule", async (ScheduledBackupService sched, CancellationToken ct) =>
{
    var config = await sched.GetConfigAsync(ct);
    var files = SystemBackupService.ListScheduledFiles(config.LocalDirectory);
    return Results.Json(new { config, files });
}).RequireAuthorization("eh-admin");

system.MapPut("/backup/schedule", async (HttpContext ctx, ScheduledBackupService sched, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<ScheduledBackupConfig>(cancellationToken: ct);
    if (body is null) return Results.BadRequest(new { error = "Invalid backup schedule payload." });
    var saved = await sched.SaveConfigAsync(body, ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "system.backup.schedule",
        Target = "schedule",
        Detail = $"enabled={saved.Enabled}, interval={saved.IntervalMinutes}m, retention={saved.RetentionCount}, s3={saved.S3Enabled}",
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Json(new { saved = true, config = saved });
}).RequireAuthorization("eh-admin");

system.MapPost("/backup/schedule/run", async (HttpContext ctx, ScheduledBackupService sched, CancellationToken ct) =>
{
    var result = await sched.RunNowAsync(ActorKind.WebUi, ctx.User.FindFirst(EhClaims.Username)?.Value, ct);
    return result.Success ? Results.Json(result) : Results.BadRequest(result);
}).RequireAuthorization("eh-admin");

system.MapPost("/backup/schedule/test-s3", async (HttpContext ctx, ScheduledBackupService sched, CancellationToken ct) =>
{
    ScheduledBackupConfig? draft = null;
    try { draft = await ctx.Request.ReadFromJsonAsync<ScheduledBackupConfig>(cancellationToken: ct); } catch { }
    var (ok, message) = await sched.TestS3Async(draft, ct);
    return Results.Json(new { ok, message });
}).RequireAuthorization("eh-admin");

system.MapGet("/backup/files", async (ScheduledBackupService sched, CancellationToken ct) =>
{
    var cfg = await sched.GetConfigAsync(ct);
    return Results.Json(new { files = SystemBackupService.ListScheduledFiles(cfg.LocalDirectory) });
}).RequireAuthorization("eh-admin");

system.MapGet("/backup/files/{name}", async (string name, ScheduledBackupService sched, CancellationToken ct) =>
{
    if (!name.StartsWith("dockmanager-sched-", StringComparison.Ordinal) || !name.EndsWith(".zip", StringComparison.Ordinal))
        return Results.BadRequest(new { error = "Invalid backup filename." });
    var cfg = await sched.GetConfigAsync(ct);
    var resolved = SystemBackupService.ResolveBackupPath(name, cfg.LocalDirectory);
    if (resolved is null || !File.Exists(resolved)) return Results.NotFound(new { error = "Backup file not found." });
    var bytes = await File.ReadAllBytesAsync(resolved, ct);
    return Results.File(bytes, "application/zip", Path.GetFileName(resolved));
}).RequireAuthorization("eh-admin");

system.MapDelete("/backup/files/{name}", async (string name, HttpContext ctx, ScheduledBackupService sched, CancellationToken ct) =>
{
    if (!name.StartsWith("dockmanager-sched-", StringComparison.Ordinal) || !name.EndsWith(".zip", StringComparison.Ordinal))
        return Results.BadRequest(new { error = "Invalid backup filename." });
    if (await RequireStepUpResultAsync(ctx, $"delete scheduled backup '{name}'", ct) is { } stepUp) return stepUp;
    var cfg = await sched.GetConfigAsync(ct);
    var resolved = SystemBackupService.ResolveBackupPath(name, cfg.LocalDirectory);
    if (resolved is null || !File.Exists(resolved)) return Results.NotFound(new { error = "Backup file not found." });
    File.Delete(resolved);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "system.backup.delete",
        Target = name,
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Json(new { deleted = true, name });
}).RequireAuthorization("eh-admin");

// ── Optional Scheduled CVE Scanner (off by default) ──────────────────────────
system.MapGet("/cve-schedule", async (ScheduledCveScanService cveSvc, CancellationToken ct) =>
{
    var config = await cveSvc.GetConfigAsync(ct);
    var items = cveSvc.GetLatestSummaries();
    return Results.Json(new { config, items });
}).RequireAuthorization("eh-admin");

system.MapPut("/cve-schedule", async (HttpContext ctx, ScheduledCveScanService cveSvc, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<ScheduledCveConfig>(cancellationToken: ct);
    if (body is null) return Results.BadRequest();
    var saved = await cveSvc.SaveConfigAsync(body, ct);
    return Results.Json(new { saved = true, config = saved });
}).RequireAuthorization("eh-admin");

system.MapPost("/cve-schedule/run", async (HttpContext ctx, ScheduledCveScanService cveSvc, CancellationToken ct) =>
{
    var (config, items) = await cveSvc.RunScanNowAsync(ActorKind.WebUi, ctx.User.FindFirst(EhClaims.Username)?.Value, ct);
    return Results.Json(new { config, items });
}).RequireAuthorization("eh-admin");

// ── Curated App Template Catalog (optional) ──────────────────────────────────
var templatesGroup = app.MapGroup("/api/templates").RequireAuthorization("eh-admin");
templatesGroup.MapGet("/", async (IHttpClientFactory httpFactory, CancellationToken ct) =>
{
    var config = await store.GetConfigObjectAsync(AppTemplateCatalog.ConfigKey, new AppTemplatesConfig(), ct);
    var items = await AppTemplateCatalog.ListAllAsync(store, httpFactory, ct);
    return Results.Json(new { config, templates = items });
});
templatesGroup.MapPut("/config", async (HttpContext ctx, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<AppTemplatesConfig>(cancellationToken: ct);
    if (body is null) return Results.BadRequest();
    await store.SetConfigObjectAsync(AppTemplateCatalog.ConfigKey, body, ct);
    return Results.Json(new { saved = true, config = body });
});
templatesGroup.MapPost("/render", async (HttpContext ctx, IHttpClientFactory httpFactory, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<TemplateRenderRequest>(cancellationToken: ct);
    if (body is null || string.IsNullOrWhiteSpace(body.TemplateId)) return Results.BadRequest(new { error = "templateId is required." });
    var all = await AppTemplateCatalog.ListAllAsync(store, httpFactory, ct);
    var tpl = all.FirstOrDefault(t => t.Id.Equals(body.TemplateId.Trim(), StringComparison.OrdinalIgnoreCase));
    if (tpl is null) return Results.NotFound(new { error = "Template not found." });
    var yaml = AppTemplateCatalog.Render(tpl, body.Values);
    return Results.Json(new { templateId = tpl.Id, stackName = tpl.DefaultStackName, yaml });
});

// ── Stacks ───────────────────────────────────────────────────────────────────
var stacks = app.MapGroup("/api/stacks").RequireAuthorization("eh-admin");

stacks.MapPost("/convert/docker-run", async (HttpContext ctx) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<ConvertRequest>(cancellationToken: ctx.RequestAborted);
    if (string.IsNullOrWhiteSpace(body?.Source)) return Results.BadRequest(new { error = "command required" });
    var doc = new DockerRunConverter().Convert(body.Source);
    return Results.Json(new { yaml = composeParser.Serialize(doc), name = doc.Name });
});

stacks.MapPost("/convert/compose-to-k8s", async (HttpContext ctx) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<ConvertRequest>(cancellationToken: ctx.RequestAborted);
    ComposeDocument doc;
    if (!string.IsNullOrWhiteSpace(body?.Source))
        doc = composeParser.Parse(body.Source, "converted");
    else if (!string.IsNullOrWhiteSpace(body?.Name))
        doc = await compose.LoadAsync(body.Name, ctx.RequestAborted);
    else
        return Results.BadRequest(new { error = "yaml or stack name required" });
    return Results.Text(new K8sConverter().ToYaml(doc), "application/yaml");
});

// Schema/value validation for the YAML editor: parse errors carry a line/column, unknown keys are
// warnings, and enum-valued properties and port syntax are checked. Warnings never block a save.
stacks.MapPost("/validate", async (HttpContext ctx) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<ValidateRequest>(cancellationToken: ctx.RequestAborted);
    var validator = ctx.RequestServices.GetRequiredService<ComposeSchemaValidator>();
    var result = validator.Validate(body?.Yaml ?? "");
    return Results.Json(new
    {
        valid = result.Valid,
        name = result.Name,
        serviceCount = result.ServiceCount,
        issues = result.Issues
    });
});

static StackMeta CreateDefaultStackMeta(string name) => new()
{
    Name = name,
    AutoUpdateEnabled = true,
    AutoUpdateIntervalMinutes = 10080,
    AutoUpdateSchedule = [new WeeklyScheduleSlot { Day = (int)DayOfWeek.Friday, Time = "04:00" }],
    KeepRollbackImages = 2,
    ScheduleBaselineAt = DateTimeOffset.UtcNow
};

stacks.MapPost("/import", async (HttpContext ctx) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<ImportRequest>(cancellationToken: ctx.RequestAborted);
    if (body is null || string.IsNullOrWhiteSpace(body.Name) || string.IsNullOrWhiteSpace(body.Url))
        return Results.BadRequest(new { error = "name and url required" });

    var candidates = UrlSecurity.ResolveComposeImportCandidates(body.Url.Trim());
    var client = services.GetRequiredService<IHttpClientFactory>().CreateClient("import");
    HttpResponseMessage? response = null;
    string? resolvedUrl = null;
    string? lastError = null;
    foreach (var candidateUrl in candidates)
    {
        var (allowed, urlError) = await UrlSecurity.ValidateOutboundUrlAsync(candidateUrl, allowPrivateNetworks: false, ctx.RequestAborted);
        if (!allowed)
        {
            lastError = urlError ?? "Invalid import URL.";
            continue;
        }
        var resp = await client.GetAsync(candidateUrl, HttpCompletionOption.ResponseHeadersRead, ctx.RequestAborted);
        if (resp.IsSuccessStatusCode)
        {
            response = resp;
            resolvedUrl = candidateUrl;
            break;
        }
        lastError = $"Remote server returned {(int)resp.StatusCode}.";
        resp.Dispose();
    }
    if (response is null || resolvedUrl is null)
        return Results.BadRequest(new { error = lastError ?? "Unable to fetch compose file from URL." });
    using var ownedResponse = response;
    const int maxImportBytes = 1024 * 1024;
    if (response.Content.Headers.ContentLength > maxImportBytes)
        return Results.BadRequest(new { error = "Remote compose file exceeds 1 MB limit." });
    await using var stream = await response.Content.ReadAsStreamAsync(ctx.RequestAborted);
    using var ms = new MemoryStream();
    var buf = new byte[8192];
    int total = 0;
    while (true)
    {
        var read = await stream.ReadAsync(buf, ctx.RequestAborted);
        if (read <= 0) break;
        total += read;
        if (total > maxImportBytes)
            return Results.BadRequest(new { error = "Remote compose file exceeds 1 MB limit." });
        ms.Write(buf, 0, read);
    }
    var yaml = Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
    var isNewStack = !compose.ListStackNames().Contains(body.Name, StringComparer.OrdinalIgnoreCase)
        && await store.GetStackAsync(body.Name, ctx.RequestAborted) is null;
    await compose.SaveAsync(body.Name, yaml, ctx.RequestAborted,
        ActorKind.WebUi, ctx.User.FindFirst(EhClaims.Username)?.Value, "import", resolvedUrl);
    if (isNewStack)
        await store.UpsertStackAsync(CreateDefaultStackMeta(body.Name), ctx.RequestAborted);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "stack.import",
        Target = body.Name,
        Detail = body.Url,
        Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    return Results.Json(new { imported = true, name = body.Name, url = resolvedUrl });
});

app.MapGet("/api/stacks/secrets", async (HttpContext ctx, CancellationToken ct) =>
{
    var eff = await rbacService.ResolveForPrincipalAsync(ctx.User, ct);
    if (!eff.Scopes.AllowsResourceAction("vault", "list") && !eff.Scopes.AllowsResourceAction("stack", "list"))
        return Results.Json(new { error = "Forbidden: requires vault:list scope." }, statusCode: StatusCodes.Status403Forbidden);
    var stack = ctx.Request.Query["stack"].FirstOrDefault();
    try
    {
        var list = await compose.ListSecretMetadataAsync(stack, ct);
        if (eff.Scopes.TargetLimited("vault"))
        {
            list = list.Where(m =>
            {
                var t = string.IsNullOrWhiteSpace(m.Stack) ? $"global/{m.Name}" : $"{m.Stack}/{m.Name}";
                return eff.Scopes.Allows("vault", "list", t) || eff.Scopes.Allows("stack", "list", m.Stack);
            }).ToList();
        }
        return Results.Json(list);
    }
    catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
}).RequireAuthorization("eh-authenticated");

app.MapPost("/api/stacks/secrets", async (HttpContext ctx) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<SecretRequest>(cancellationToken: ctx.RequestAborted);
    if (string.IsNullOrWhiteSpace(body?.Name)) return Results.BadRequest(new { error = "Secret name is required." });
    var targetScope = RbacService.VaultTarget(string.IsNullOrWhiteSpace(body.Stack) ? "global" : "stack", body.Stack, body.Name);
    if (!await rbacService.HasPermissionAsync(ctx.User, "vault", "write", targetScope, ctx.RequestAborted)
        && !await rbacService.HasPermissionAsync(ctx.User, "stack", "write", body.Stack, ctx.RequestAborted))
    {
        return Results.Json(new { error = "Forbidden: requires vault:write scope." }, statusCode: StatusCodes.Status403Forbidden);
    }
    try
    {
        if (!string.IsNullOrWhiteSpace(body.Stack))
            await compose.SetStackSecretAsync(body.Stack, body.Name, body.Value ?? "", ctx.RequestAborted);
        else
            await compose.SetSecretAsync(body.Name, body.Value ?? "", ctx.RequestAborted);
        await store.AddAuditAsync(new AuditLog
        {
            Actor = ActorKind.WebUi,
            ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
            Action = "stack.secret.save",
            Target = string.IsNullOrWhiteSpace(body.Stack) ? body.Name.Trim() : $"{body.Stack}:{body.Name.Trim()}",
            Timestamp = DateTimeOffset.UtcNow
        }, ctx.RequestAborted);
        return Results.Ok(new { saved = true });
    }
    catch (VaultSealedException ex) { return Results.Json(new { error = ex.Message }, statusCode: StatusCodes.Status423Locked); }
    catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
}).RequireAuthorization("eh-authenticated");

app.MapDelete("/api/stacks/secrets/{name}", async (string name, HttpContext ctx, CancellationToken ct) =>
{
    var stack = ctx.Request.Query["stack"].FirstOrDefault();
    var target = string.IsNullOrWhiteSpace(stack) ? name : $"{stack}:{name}";
    var targetScope = RbacService.VaultTarget(string.IsNullOrWhiteSpace(stack) ? "global" : "stack", stack, name);
    if (!await rbacService.HasPermissionAsync(ctx.User, "vault", "delete", targetScope, ct)
        && !await rbacService.HasPermissionAsync(ctx.User, "stack", "delete", stack, ct))
    {
        return Results.Json(new { error = "Forbidden: requires vault:delete scope." }, statusCode: StatusCodes.Status403Forbidden);
    }
    if (await RequireStepUpResultAsync(ctx, $"delete secret '{target}'", ct) is { } stepUp) return stepUp;
    try
    {
        var deleted = await compose.DeleteSecretAsync(name, stack, ct);
        await store.AddAuditAsync(new AuditLog
        {
            Actor = ActorKind.WebUi,
            ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
            Action = "stack.secret.delete",
            Target = target,
            Timestamp = DateTimeOffset.UtcNow
        }, ct);
        return Results.Ok(new { deleted });
    }
    catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
}).RequireAuthorization("eh-authenticated");

// ── Built-in Secret Vault API ────────────────────────────────────────────────
var vaultGroup = app.MapGroup("/api/vault").RequireAuthorization("eh-authenticated");

vaultGroup.MapGet("/status", async (HttpContext ctx, CancellationToken ct) =>
{
    var eff = await rbacService.ResolveForPrincipalAsync(ctx.User, ct);
    if (!eff.Scopes.AllowsResourceAction("vault", "list"))
        return Results.Json(new { error = "Forbidden: requires vault:list scope." }, statusCode: StatusCodes.Status403Forbidden);
    return Results.Json(await vaultService.GetStatusAsync(ct));
});

vaultGroup.MapGet("/settings", async (HttpContext ctx, CancellationToken ct) =>
{
    var eff = await rbacService.ResolveForPrincipalAsync(ctx.User, ct);
    if (!eff.Scopes.AllowsResourceAction("vault", "list"))
        return Results.Json(new { error = "Forbidden: requires vault:list scope." }, statusCode: StatusCodes.Status403Forbidden);
    return Results.Json(await vaultService.GetSettingsAsync(ct));
});

vaultGroup.MapPut("/settings", async (HttpContext ctx, CancellationToken ct) =>
{
    if (!await rbacService.HasPermissionAsync(ctx.User, "vault", "backup", "*", ct))
        return Results.Json(new { error = "Forbidden: requires vault:backup scope." }, statusCode: StatusCodes.Status403Forbidden);
    if (await RequireStepUpResultAsync(ctx, "update Vault security settings", ct) is { } stepUp) return stepUp;
    var body = await ctx.Request.ReadFromJsonAsync<VaultSettingsDto>(cancellationToken: ct);
    if (body is null) return Results.BadRequest(new { error = "Invalid settings payload." });
    var actorName = ctx.User.FindFirst(EhClaims.Username)?.Value;
    return Results.Json(await vaultService.SaveSettingsAsync(body, actorName, ct));
});

vaultGroup.MapGet("/secrets", async (HttpContext ctx, CancellationToken ct) =>
{
    var eff = await rbacService.ResolveForPrincipalAsync(ctx.User, ct);
    if (!eff.Scopes.AllowsResourceAction("vault", "list"))
        return Results.Json(new { error = "Forbidden: requires vault:list scope." }, statusCode: StatusCodes.Status403Forbidden);
    var scope = ctx.Request.Query["scope"].FirstOrDefault();
    var stack = ctx.Request.Query["stack"].FirstOrDefault();
    var kindRaw = ctx.Request.Query["kind"].FirstOrDefault();
    var health = ctx.Request.Query["health"].FirstOrDefault();
    var query = ctx.Request.Query["query"].FirstOrDefault();
    VaultSecretKind? kind = Enum.TryParse<VaultSecretKind>(kindRaw, ignoreCase: true, out var k) ? k : null;
    var list = await vaultService.ListSecretsAsync(scope, stack, kind, health, query, ct);
    if (eff.Scopes.TargetLimited("vault"))
    {
        list = list.Where(s => eff.Scopes.Allows("vault", "list", RbacService.VaultTarget(s.Scope, s.StackName, s.Name))).ToList();
    }
    return Results.Json(list);
});

vaultGroup.MapGet("/secrets/{id:long}", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    var detail = await vaultService.GetSecretDetailAsync(id, ct);
    if (detail is null) return Results.NotFound(new { error = "Vault secret not found." });
    var target = RbacService.VaultTarget(detail.Summary.Scope, detail.Summary.StackName, detail.Summary.Name);
    if (!await rbacService.HasPermissionAsync(ctx.User, "vault", "read", target, ct))
        return Results.Json(new { error = "Forbidden: requires vault:read scope." }, statusCode: StatusCodes.Status403Forbidden);
    return Results.Json(detail);
});

vaultGroup.MapGet("/secrets/{id:long}/audit", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    var sec = await store.GetVaultSecretByIdAsync(id, ct);
    if (sec is null) return Results.NotFound(new { error = "Vault secret not found." });
    var target = RbacService.VaultTarget(sec.Scope, sec.StackName, sec.Name);
    if (!await rbacService.HasPermissionAsync(ctx.User, "vault", "read", target, ct))
        return Results.Json(new { error = "Forbidden: requires vault:read scope." }, statusCode: StatusCodes.Status403Forbidden);

    var prefix = VaultService.FormatAuditTarget(sec);
    var logs = await store.GetAuditLogsAsync(250, ct);
    var matched = logs
        .Where(a => a.Action.StartsWith("vault.", StringComparison.OrdinalIgnoreCase)
            && !string.IsNullOrWhiteSpace(a.Target)
            && (a.Target.Equals(prefix, StringComparison.OrdinalIgnoreCase)
                || a.Target.StartsWith(prefix + "@", StringComparison.OrdinalIgnoreCase)))
        .Select(a => AuditLogEnricher.Enrich(a))
        .ToList();
    return Results.Json(matched);
});

vaultGroup.MapPost("/secrets", async (HttpContext ctx, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<VaultSecretCreateRequest>(cancellationToken: ct);
    if (body is null || string.IsNullOrWhiteSpace(body.Name))
        return Results.BadRequest(new { error = "Secret name is required." });
    var scope = string.Equals(body.Scope, "stack", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(body.StackName)
        ? "stack" : "global";
    var target = RbacService.VaultTarget(scope, body.StackName, body.Name);
    if (!await rbacService.HasPermissionAsync(ctx.User, "vault", "write", target, ct))
        return Results.Json(new { error = "Forbidden: requires vault:write scope." }, statusCode: StatusCodes.Status403Forbidden);
    try
    {
        var actorName = ctx.User.FindFirst(EhClaims.Username)?.Value;
        var summary = await vaultService.CreateSecretAsync(
            scope, body.StackName, body.Name, body.Kind, body.Value ?? string.Empty,
            body.Description, body.Tags, body.ExpiresAt, body.RotationIntervalDays,
            body.DefaultHook, ActorKind.WebUi, actorName, body.ChangeNote, ct);
        return Results.Json(summary);
    }
    catch (VaultSealedException ex) { return Results.Json(new { error = ex.Message }, statusCode: StatusCodes.Status423Locked); }
    catch (InvalidOperationException ex) { return Results.Conflict(new { error = ex.Message }); }
    catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
});

vaultGroup.MapPut("/secrets/{id:long}", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    var existing = await store.GetVaultSecretByIdAsync(id, ct);
    if (existing is null) return Results.NotFound(new { error = "Vault secret not found." });
    var target = RbacService.VaultTarget(existing.Scope, existing.StackName, existing.Name);
    if (!await rbacService.HasPermissionAsync(ctx.User, "vault", "write", target, ct))
        return Results.Json(new { error = "Forbidden: requires vault:write scope." }, statusCode: StatusCodes.Status403Forbidden);
    var body = await ctx.Request.ReadFromJsonAsync<VaultSecretUpdateRequest>(cancellationToken: ct);
    if (body is null) return Results.BadRequest(new { error = "Invalid payload." });
    try
    {
        var actorName = ctx.User.FindFirst(EhClaims.Username)?.Value;
        var (detail, syncResults) = await vaultService.UpdateOrRotateSecretAsync(
            id, body.Value, body.Kind, body.Description, body.Tags, body.ExpiresAt,
            body.ClearExpiresAt, body.RotationIntervalDays, body.DefaultHook,
            body.ChangeNote, body.SyncNow, ActorKind.WebUi, actorName, ct);
        return Results.Json(new { detail, syncResults });
    }
    catch (VaultSealedException ex) { return Results.Json(new { error = ex.Message }, statusCode: StatusCodes.Status423Locked); }
    catch (KeyNotFoundException ex) { return Results.NotFound(new { error = ex.Message }); }
    catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
});

vaultGroup.MapPost("/secrets/{id:long}/reveal", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    var existing = await store.GetVaultSecretByIdAsync(id, ct);
    if (existing is null) return Results.NotFound(new { error = "Vault secret not found." });
    var target = RbacService.VaultTarget(existing.Scope, existing.StackName, existing.Name);
    var actorName = ctx.User.FindFirst(EhClaims.Username)?.Value;
    if (!await rbacService.HasPermissionAsync(ctx.User, "vault", "reveal", target, ct))
    {
        await store.AddAuditAsync(new AuditLog
        {
            Actor = ActorKind.WebUi,
            ActorDetail = actorName,
            Action = "vault.secret.reveal_denied",
            Target = VaultService.FormatAuditTarget(existing, existing.CurrentVersion),
            Detail = "403 missing vault:reveal",
            Success = false,
            Timestamp = DateTimeOffset.UtcNow
        }, ct);
        return Results.Json(new { error = "Forbidden: requires explicit vault:reveal scope." }, statusCode: StatusCodes.Status403Forbidden);
    }

    var settings = await vaultService.GetSettingsAsync(ct);
    var userId = CurrentUserId(ctx);
    var user = userId is not null ? await store.GetUserByIdAsync(userId.Value, ct) : null;
    if (settings.RequireTotpForReveal && user?.TotpEnabled == true)
    {
        if (await RequireStepUpResultAsync(ctx, $"reveal secret '{existing.Name}'", ct) is { } stepUp)
        {
            await store.AddAuditAsync(new AuditLog
            {
                Actor = ActorKind.WebUi,
                ActorDetail = actorName,
                Action = "vault.secret.reveal_denied",
                Target = VaultService.FormatAuditTarget(existing, existing.CurrentVersion),
                Detail = "403 TOTP step-up required",
                Success = false,
                Timestamp = DateTimeOffset.UtcNow
            }, ct);
            return stepUp;
        }
    }

    VaultRevealRequest? body = null;
    if (ctx.Request.ContentLength is > 0)
        body = await ctx.Request.ReadFromJsonAsync<VaultRevealRequest>(cancellationToken: ct);
    try
    {
        var ip = ctx.Connection.RemoteIpAddress?.ToString();
        var res = await vaultService.RevealSecretAsync(id, body?.Version, actorName,
            ip, user?.TotpEnabled == true && settings.RequireTotpForReveal ? "totp-stepup" : "cookie",
            ct);
        return Results.Json(res);
    }
    catch (VaultSealedException ex) { return Results.Json(new { error = ex.Message }, statusCode: StatusCodes.Status423Locked); }
    catch (KeyNotFoundException ex) { return Results.NotFound(new { error = ex.Message }); }
});

vaultGroup.MapPost("/secrets/{id:long}/copy", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    var existing = await store.GetVaultSecretByIdAsync(id, ct);
    if (existing is null) return Results.NotFound(new { error = "Vault secret not found." });
    var target = RbacService.VaultTarget(existing.Scope, existing.StackName, existing.Name);
    if (!await rbacService.HasPermissionAsync(ctx.User, "vault", "reveal", target, ct))
        return Results.Json(new { error = "Forbidden: requires explicit vault:reveal scope." }, statusCode: StatusCodes.Status403Forbidden);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "vault.secret.copy",
        Target = VaultService.FormatAuditTarget(existing, existing.CurrentVersion),
        Detail = $"ip={ctx.Connection.RemoteIpAddress}",
        Success = true,
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Ok(new { logged = true });
});

vaultGroup.MapPost("/secrets/{id:long}/rollback", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    var existing = await store.GetVaultSecretByIdAsync(id, ct);
    if (existing is null) return Results.NotFound(new { error = "Vault secret not found." });
    var target = RbacService.VaultTarget(existing.Scope, existing.StackName, existing.Name);
    if (!await rbacService.HasPermissionAsync(ctx.User, "vault", "write", target, ct))
        return Results.Json(new { error = "Forbidden: requires vault:write scope." }, statusCode: StatusCodes.Status403Forbidden);
    var body = await ctx.Request.ReadFromJsonAsync<VaultRollbackRequest>(cancellationToken: ct);
    if (body is null || body.Version <= 0)
        return Results.BadRequest(new { error = "Target version >= 1 is required." });
    try
    {
        var actorName = ctx.User.FindFirst(EhClaims.Username)?.Value;
        var (detail, syncResults) = await vaultService.RollbackVersionAsync(id, body.Version, body.SyncNow, ActorKind.WebUi, actorName, ct);
        return Results.Json(new { detail, syncResults });
    }
    catch (VaultSealedException ex) { return Results.Json(new { error = ex.Message }, statusCode: StatusCodes.Status423Locked); }
    catch (KeyNotFoundException ex) { return Results.NotFound(new { error = ex.Message }); }
});

vaultGroup.MapPost("/secrets/{id:long}/prune", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    var existing = await store.GetVaultSecretByIdAsync(id, ct);
    if (existing is null) return Results.NotFound(new { error = "Vault secret not found." });
    var target = RbacService.VaultTarget(existing.Scope, existing.StackName, existing.Name);
    if (!await rbacService.HasPermissionAsync(ctx.User, "vault", "delete", target, ct))
        return Results.Json(new { error = "Forbidden: requires explicit vault:delete scope." }, statusCode: StatusCodes.Status403Forbidden);
    if (await RequireStepUpResultAsync(ctx, $"prune versions of '{existing.Name}'", ct) is { } stepUp) return stepUp;
    var body = ctx.Request.ContentLength is > 0
        ? await ctx.Request.ReadFromJsonAsync<VaultPruneVersionsRequest>(cancellationToken: ct) : null;
    var deleted = await vaultService.PruneSecretVersionsAsync(id, body?.KeepLatest ?? 5,
        ctx.User.FindFirst(EhClaims.Username)?.Value, ct);
    return Results.Json(new { deleted });
});

vaultGroup.MapDelete("/secrets/{id:long}", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    var existing = await store.GetVaultSecretByIdAsync(id, ct);
    if (existing is null) return Results.NotFound(new { error = "Vault secret not found." });
    var target = RbacService.VaultTarget(existing.Scope, existing.StackName, existing.Name);
    if (!await rbacService.HasPermissionAsync(ctx.User, "vault", "delete", target, ct))
        return Results.Json(new { error = "Forbidden: requires explicit vault:delete scope." }, statusCode: StatusCodes.Status403Forbidden);
    if (await RequireStepUpResultAsync(ctx, $"delete Vault secret '{existing.Name}'", ct) is { } stepUp) return stepUp;
    var force = ctx.Request.Query["force"].FirstOrDefault() is "1" or "true";
    try
    {
        var deleted = await vaultService.DeleteSecretAsync(id, force, ActorKind.WebUi,
            ctx.User.FindFirst(EhClaims.Username)?.Value, ct);
        return Results.Json(new { deleted });
    }
    catch (InvalidOperationException ex) { return Results.Conflict(new { error = ex.Message }); }
});

vaultGroup.MapPost("/generate", async (HttpContext ctx, CancellationToken ct) =>
{
    var eff = await rbacService.ResolveForPrincipalAsync(ctx.User, ct);
    if (!eff.Scopes.AllowsResourceAction("vault", "write"))
        return Results.Json(new { error = "Forbidden: requires vault:write scope." }, statusCode: StatusCodes.Status403Forbidden);
    var body = await ctx.Request.ReadFromJsonAsync<VaultGenerateRequest>(cancellationToken: ct);
    if (body is null) return Results.BadRequest(new { error = "Invalid generate request." });
    return Results.Json(VaultCryptoService.GenerateSecret(body));
});

vaultGroup.MapPost("/validate", async (HttpContext ctx, CancellationToken ct) =>
{
    var eff = await rbacService.ResolveForPrincipalAsync(ctx.User, ct);
    if (!eff.Scopes.AllowsResourceAction("vault", "list"))
        return Results.Json(new { error = "Forbidden: requires vault:list scope." }, statusCode: StatusCodes.Status403Forbidden);
    var body = await ctx.Request.ReadFromJsonAsync<VaultValidateRequest>(cancellationToken: ct);
    if (body is null) return Results.BadRequest(new { error = "Invalid validate request." });
    var known = (await store.GetVaultSecretsAsync(ct: ct)).Select(s => s.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
    return Results.Json(VaultCryptoService.ValidateContent(body.Kind, body.Value ?? string.Empty, known));
});

vaultGroup.MapPost("/analyze-stack", async (HttpContext ctx, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<StackAnalyzeRequest>(cancellationToken: ct);
    if (body is null) return Results.BadRequest(new { error = "Invalid analyze payload." });
    var eff = await rbacService.ResolveForPrincipalAsync(ctx.User, ct);
    if (!eff.Scopes.AllowsResourceAction("vault", "list"))
        return Results.Json(new { error = "Forbidden: requires vault:list scope." }, statusCode: StatusCodes.Status403Forbidden);
    if (!eff.Scopes.Allows("stack", "read", body.StackName ?? "*") && !ctx.User.IsInRole(nameof(UserRole.Admin)))
        return Results.Json(new { error = "Forbidden: requires stack:read scope." }, statusCode: StatusCodes.Status403Forbidden);
    return Results.Json(await stackAnalyzer.AnalyzeAsync(body, ct));
});

vaultGroup.MapPost("/migrate-stack", async (HttpContext ctx, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<StackMigrateRequest>(cancellationToken: ct);
    if (body is null) return Results.BadRequest(new { error = "Invalid migrate payload." });
    var eff = await rbacService.ResolveForPrincipalAsync(ctx.User, ct);
    var neededVaultAction = body.PreviewOnly ? "list" : "write";
    var neededStackAction = body.PreviewOnly ? "read" : "write";
    if (!eff.Scopes.AllowsResourceAction("vault", neededVaultAction))
        return Results.Json(new { error = $"Forbidden: requires vault:{neededVaultAction} scope." }, statusCode: StatusCodes.Status403Forbidden);
    if (!eff.Scopes.Allows("stack", neededStackAction, body.StackName ?? "*") && !ctx.User.IsInRole(nameof(UserRole.Admin)))
        return Results.Json(new { error = $"Forbidden: requires stack:{neededStackAction} scope." }, statusCode: StatusCodes.Status403Forbidden);
    try
    {
        var actorName = ctx.User.FindFirst(EhClaims.Username)?.Value;
        return Results.Json(await stackMigrator.MigrateAsync(body, actorName, ct));
    }
    catch (VaultSealedException ex) { return Results.Json(new { error = ex.Message }, statusCode: StatusCodes.Status423Locked); }
    catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or KeyNotFoundException)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

vaultGroup.MapPost("/stacks/{name}/sync", async (string name, HttpContext ctx, CancellationToken ct) =>
{
    if (!await rbacService.HasPermissionAsync(ctx.User, "vault", "write", $"{name}/*", ct))
        return Results.Json(new { error = "Forbidden: requires vault:write scope." }, statusCode: StatusCodes.Status403Forbidden);
    long? hostId = long.TryParse(ctx.Request.Query["hostId"].FirstOrDefault(), out var hid) ? hid : null;
    try
    {
        var actorName = ctx.User.FindFirst(EhClaims.Username)?.Value;
        return Results.Json(await vaultService.SyncStackAsync(name, ActorKind.WebUi, actorName, hostId, runHooks: true, ct));
    }
    catch (VaultSealedException ex) { return Results.Json(new { error = ex.Message }, statusCode: StatusCodes.Status423Locked); }
});

vaultGroup.MapGet("/leases", async (HttpContext ctx, CancellationToken ct) =>
{
    var eff = await rbacService.ResolveForPrincipalAsync(ctx.User, ct);
    if (!eff.Scopes.AllowsResourceAction("vault", "read"))
        return Results.Json(new { error = "Forbidden: requires vault:read scope." }, statusCode: StatusCodes.Status403Forbidden);
    var includeInactive = ctx.Request.Query["includeInactive"].FirstOrDefault() is "1" or "true";
    var stack = ctx.Request.Query["stack"].FirstOrDefault();
    var list = await vaultService.ListLeasesAsync(includeInactive, ct);
    if (!string.IsNullOrWhiteSpace(stack))
        list = list.Where(l => string.Equals(l.StackName, stack, StringComparison.OrdinalIgnoreCase)).ToList();
    if (eff.Scopes.TargetLimited("vault"))
        list = list.Where(l => eff.Scopes.Allows("vault", "read", $"{l.StackName}/*")).ToList();
    return Results.Json(list);
});

vaultGroup.MapDelete("/leases/{id}", async (string id, HttpContext ctx, CancellationToken ct) =>
{
    if (!await rbacService.HasPermissionAsync(ctx.User, "vault", "delete", "*", ct))
        return Results.Json(new { error = "Forbidden: requires explicit vault:delete scope." }, statusCode: StatusCodes.Status403Forbidden);
    if (await RequireStepUpResultAsync(ctx, $"revoke Vault lease '{id}'", ct) is { } stepUp) return stepUp;
    var ok = await vaultService.RevokeLeaseAsync(id, ctx.User.FindFirst(EhClaims.Username)?.Value, ct);
    return Results.Json(new { revoked = ok });
});

vaultGroup.MapPost("/seal", async (HttpContext ctx, CancellationToken ct) =>
{
    if (!await rbacService.HasPermissionAsync(ctx.User, "vault", "backup", "*", ct))
        return Results.Json(new { error = "Forbidden: requires vault:backup scope." }, statusCode: StatusCodes.Status403Forbidden);
    if (await RequireStepUpResultAsync(ctx, "seal Secret Vault", ct) is { } stepUp) return stepUp;
    await vaultService.SealAsync(ctx.User.FindFirst(EhClaims.Username)?.Value, ct);
    return Results.Json(new { @sealed = true });
});

vaultGroup.MapPost("/unseal", async (HttpContext ctx, CancellationToken ct) =>
{
    if (!await rbacService.HasPermissionAsync(ctx.User, "vault", "backup", "*", ct))
        return Results.Json(new { error = "Forbidden: requires vault:backup scope." }, statusCode: StatusCodes.Status403Forbidden);
    var body = ctx.Request.ContentLength is > 0
        ? await ctx.Request.ReadFromJsonAsync<VaultPassphraseRequest>(cancellationToken: ct) : null;
    var ok = await vaultService.UnsealAsync(body?.Passphrase, ctx.User.FindFirst(EhClaims.Username)?.Value, ct);
    if (!ok) return Results.Json(new { error = "Invalid Vault passphrase." }, statusCode: StatusCodes.Status403Forbidden);
    return Results.Json(new { unsealed = true });
});

vaultGroup.MapPost("/seal-mode", async (HttpContext ctx, CancellationToken ct) =>
{
    if (!await rbacService.HasPermissionAsync(ctx.User, "vault", "backup", "*", ct))
        return Results.Json(new { error = "Forbidden: requires vault:backup scope." }, statusCode: StatusCodes.Status403Forbidden);
    if (await RequireStepUpResultAsync(ctx, "change Vault seal mode", ct) is { } stepUp) return stepUp;
    var body = await ctx.Request.ReadFromJsonAsync<VaultSealModeRequest>(cancellationToken: ct);
    if (body is null) return Results.BadRequest(new { error = "Invalid seal-mode payload." });
    try
    {
        var env = await vaultService.SetSealModeAsync(body.EnableSealedMode, body.Passphrase,
            ctx.User.FindFirst(EhClaims.Username)?.Value, ct);
        return Results.Json(new { sealedMode = env.SealedMode, kekId = env.KekId });
    }
    catch (Exception ex) when (ex is ArgumentException or VaultSealedException) { return Results.BadRequest(new { error = ex.Message }); }
});

vaultGroup.MapPost("/keys/rotate-master", async (HttpContext ctx, CancellationToken ct) =>
{
    if (!await rbacService.HasPermissionAsync(ctx.User, "vault", "backup", "*", ct))
        return Results.Json(new { error = "Forbidden: requires explicit vault:backup scope." }, statusCode: StatusCodes.Status403Forbidden);
    if (await RequireStepUpResultAsync(ctx, "rotate Vault master KEK", ct) is { } stepUp) return stepUp;
    var body = ctx.Request.ContentLength is > 0
        ? await ctx.Request.ReadFromJsonAsync<VaultPassphraseRequest>(cancellationToken: ct) : null;
    try
    {
        var env = await vaultService.RotateMasterKekAsync(body?.Passphrase,
            ctx.User.FindFirst(EhClaims.Username)?.Value, ct);
        return Results.Json(new { rotated = true, kekId = env.KekId, rotatedAt = env.RotatedAt });
    }
    catch (Exception ex) when (ex is ArgumentException or VaultSealedException or System.Security.Cryptography.CryptographicException)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

vaultGroup.MapPost("/ca/rotate", async (HttpContext ctx, CancellationToken ct) =>
{
    if (!await rbacService.HasPermissionAsync(ctx.User, "vault", "backup", "*", ct))
        return Results.Json(new { error = "Forbidden: requires explicit vault:backup scope." }, statusCode: StatusCodes.Status403Forbidden);
    if (await RequireStepUpResultAsync(ctx, "rotate internal Root CA (Dual-CA grace window)", ct) is { } stepUp) return stepUp;
    var body = ctx.Request.ContentLength is > 0
        ? await ctx.Request.ReadFromJsonAsync<VaultCaRotateRequest>(cancellationToken: ct) : null;
    var (caStatus, resynced) = await vaultService.RotateCaAndResyncAsync(
        body?.GraceDays ?? 7, ctx.User.FindFirst(EhClaims.Username)?.Value, ct);
    return Results.Json(new { caStatus, resyncedStacks = resynced });
});

vaultGroup.MapPost("/ca/retire", async (HttpContext ctx, CancellationToken ct) =>
{
    if (!await rbacService.HasPermissionAsync(ctx.User, "vault", "backup", "*", ct))
        return Results.Json(new { error = "Forbidden: requires explicit vault:backup scope." }, statusCode: StatusCodes.Status403Forbidden);
    if (await RequireStepUpResultAsync(ctx, "retire previous internal Root CA", ct) is { } stepUp) return stepUp;
    var caStatus = await vaultService.RetirePreviousCaAsync(ctx.User.FindFirst(EhClaims.Username)?.Value, ct);
    return Results.Json(caStatus);
});

vaultGroup.MapPost("/backup/export", async (HttpContext ctx, CancellationToken ct) =>
{
    if (!await rbacService.HasPermissionAsync(ctx.User, "vault", "backup", "*", ct))
        return Results.Json(new { error = "Forbidden: requires explicit vault:backup scope." }, statusCode: StatusCodes.Status403Forbidden);
    if (await RequireStepUpResultAsync(ctx, "export encrypted .ehvault backup", ct) is { } stepUp) return stepUp;
    var body = await ctx.Request.ReadFromJsonAsync<VaultBackupExportRequest>(cancellationToken: ct);
    if (body is null || string.IsNullOrWhiteSpace(body.Passphrase))
        return Results.BadRequest(new { error = "Backup passphrase (min 8 chars) is required." });
    try
    {
        var actorName = ctx.User.FindFirst(EhClaims.Username)?.Value;
        var res = await vaultBackupService.ExportAsync(
            body.Passphrase, body.ScopeFilter, body.Stacks, body.IncludeHistory, body.IncludeBindings, actorName, ct);
        return Results.File(res.ArchiveBytes, "application/octet-stream", res.FileName);
    }
    catch (VaultSealedException ex) { return Results.Json(new { error = ex.Message }, statusCode: StatusCodes.Status423Locked); }
    catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
});

vaultGroup.MapPost("/backup/preview", async (HttpContext ctx, CancellationToken ct) =>
{
    if (!await rbacService.HasPermissionAsync(ctx.User, "vault", "backup", "*", ct))
        return Results.Json(new { error = "Forbidden: requires explicit vault:backup scope." }, statusCode: StatusCodes.Status403Forbidden);
    if (await RequireStepUpResultAsync(ctx, "preview .ehvault backup restore", ct) is { } stepUp) return stepUp;
    var body = await ctx.Request.ReadFromJsonAsync<VaultBackupRestoreApiRequest>(cancellationToken: ct);
    if (body is null || string.IsNullOrWhiteSpace(body.ArchiveBase64) || string.IsNullOrWhiteSpace(body.Passphrase))
        return Results.BadRequest(new { error = "Archive payload and passphrase are required." });
    byte[] bytes;
    try { bytes = Convert.FromBase64String(body.ArchiveBase64); }
    catch { return Results.BadRequest(new { error = "Invalid archive base64 encoding." }); }
    return Results.Json(await vaultBackupService.PreviewRestoreAsync(bytes, body.Passphrase, body.Mode, ct));
});

vaultGroup.MapPost("/backup/restore", async (HttpContext ctx, CancellationToken ct) =>
{
    if (!await rbacService.HasPermissionAsync(ctx.User, "vault", "backup", "*", ct))
        return Results.Json(new { error = "Forbidden: requires explicit vault:backup scope." }, statusCode: StatusCodes.Status403Forbidden);
    if (await RequireStepUpResultAsync(ctx, "restore .ehvault backup", ct) is { } stepUp) return stepUp;
    var body = await ctx.Request.ReadFromJsonAsync<VaultBackupRestoreApiRequest>(cancellationToken: ct);
    if (body is null || string.IsNullOrWhiteSpace(body.ArchiveBase64) || string.IsNullOrWhiteSpace(body.Passphrase))
        return Results.BadRequest(new { error = "Archive payload and passphrase are required." });
    byte[] bytes;
    try { bytes = Convert.FromBase64String(body.ArchiveBase64); }
    catch { return Results.BadRequest(new { error = "Invalid archive base64 encoding." }); }
    try
    {
        var actorName = ctx.User.FindFirst(EhClaims.Username)?.Value;
        var res = await vaultBackupService.RestoreAsync(
            bytes, body.Passphrase, body.Mode, body.SyncStacks, actorName, ct);
        return Results.Json(res);
    }
    catch (VaultSealedException ex) { return Results.Json(new { error = ex.Message }, statusCode: StatusCodes.Status423Locked); }
    catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.Security.Cryptography.CryptographicException)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

// ── Tier 2 Container Runtime Secret Pull API (Isolated TLS / mTLS / Wrapped Token) ─
var vaultRuntimeGroup = app.MapGroup("/api/vault/v1");

vaultRuntimeGroup.MapPost("/auth/unwrap", async (HttpContext ctx, CancellationToken ct) =>
{
    string? wrapped = ctx.Request.Headers["X-Vault-Wrapped-Token"].FirstOrDefault();
    if (string.IsNullOrWhiteSpace(wrapped) && ctx.Request.Headers.Authorization.FirstOrDefault() is { } authHdr
        && authHdr.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        wrapped = authHdr["Bearer ".Length..].Trim();
    if (string.IsNullOrWhiteSpace(wrapped) && ctx.Request.ContentLength is > 0)
    {
        try
        {
            var body = await ctx.Request.ReadFromJsonAsync<VaultUnwrapRequest>(cancellationToken: ct);
            wrapped = body?.WrappedToken;
        }
        catch { }
    }
    var ip = ctx.Connection.RemoteIpAddress?.ToString();
    var res = await vaultService.UnwrapTokenAsync(wrapped ?? string.Empty, ip, ct);
    if (res is null)
        return Results.Json(new { error = "Invalid, expired, or already-consumed wrapped token." }, statusCode: StatusCodes.Status401Unauthorized);
    var (lease, leaseToken) = res.Value;
    return Results.Json(new
    {
        leaseToken,
        leaseId = lease.Id,
        stackName = lease.StackName,
        serviceName = lease.ServiceName,
        expiresAt = lease.ExpiresAt
    });
});

async Task<IResult> HandleContainerBundleAsync(HttpContext ctx, CancellationToken ct)
{
    var token = ExtractContainerToken(ctx);
    var ip = ctx.Connection.RemoteIpAddress?.ToString();
    var lease = await vaultService.AuthenticateContainerPullAsync(ctx.Connection.ClientCertificate, token, ip, ct);
    if (lease is null)
        return Results.Json(new { error = "Unauthorized container pull request." }, statusCode: StatusCodes.Status401Unauthorized);
    try
    {
        var secrets = await vaultService.FetchBundleForLeaseAsync(lease, ip, ct);
        return Results.Json(new { stackName = lease.StackName, serviceName = lease.ServiceName, secrets });
    }
    catch (VaultSealedException ex) { return Results.Json(new { error = ex.Message }, statusCode: StatusCodes.Status503ServiceUnavailable); }
}

vaultRuntimeGroup.MapGet("/secrets/bundle", HandleContainerBundleAsync);
vaultRuntimeGroup.MapGet("/bundle", HandleContainerBundleAsync);

vaultRuntimeGroup.MapGet("/secrets/{name}", async (string name, HttpContext ctx, CancellationToken ct) =>
{
    var token = ExtractContainerToken(ctx);
    var ip = ctx.Connection.RemoteIpAddress?.ToString();
    var lease = await vaultService.AuthenticateContainerPullAsync(ctx.Connection.ClientCertificate, token, ip, ct);
    if (lease is null)
        return Results.Json(new { error = "Unauthorized container pull request." }, statusCode: StatusCodes.Status401Unauthorized);
    try
    {
        var payload = await vaultService.FetchSecretForLeaseAsync(lease, name, ip, ct);
        if (payload is null)
            return Results.Json(new { error = "Secret is missing or not bound to this service." }, statusCode: StatusCodes.Status403Forbidden);
        return Results.Json(payload);
    }
    catch (VaultSealedException ex) { return Results.Json(new { error = ex.Message }, statusCode: StatusCodes.Status503ServiceUnavailable); }
});

// Optional HashiCorp Vault KV v2 compatibility shim (outside /api/* so internal containers can speak standard KV v2)
app.MapGet("/v1/secret/data/{stack}/{name}", async (string stack, string name, HttpContext ctx, CancellationToken ct) =>
{
    var settings = await vaultService.GetSettingsAsync(ct);
    if (!settings.Kv2CompatEnabled)
        return Results.NotFound(new { errors = new[] { "KV v2 compatibility shim is disabled." } });

    var token = ExtractContainerToken(ctx);
    var ip = ctx.Connection.RemoteIpAddress?.ToString();
    var lease = await vaultService.AuthenticateContainerPullAsync(ctx.Connection.ClientCertificate, token, ip, ct);
    if (lease is null)
        return Results.Json(new { errors = new[] { "permission denied" } }, statusCode: StatusCodes.Status401Unauthorized);
    if (!string.Equals(lease.StackName, stack, StringComparison.OrdinalIgnoreCase))
        return Results.Json(new { errors = new[] { "stack scope mismatch" } }, statusCode: StatusCodes.Status403Forbidden);
    try
    {
        var payload = await vaultService.FetchSecretForLeaseAsync(lease, name, ip, ct);
        if (payload is null)
            return Results.Json(new { errors = new[] { "secret not bound to service" } }, statusCode: StatusCodes.Status403Forbidden);
        return Results.Json(new
        {
            request_id = lease.Id,
            lease_id = lease.Id,
            renewable = false,
            data = new
            {
                data = new Dictionary<string, string>
                {
                    ["value"] = payload.Value,
                    [payload.Name] = payload.Value
                },
                metadata = new
                {
                    version = payload.Version,
                    destroyed = false
                }
            }
        });
    }
    catch (VaultSealedException ex) { return Results.Json(new { errors = new[] { ex.Message } }, statusCode: StatusCodes.Status503ServiceUnavailable); }
});

static string? ExtractContainerToken(HttpContext ctx)
{
    var xvt = ctx.Request.Headers["X-Vault-Token"].FirstOrDefault();
    if (!string.IsNullOrWhiteSpace(xvt)) return xvt;
    var auth = ctx.Request.Headers.Authorization.FirstOrDefault();
    if (!string.IsNullOrWhiteSpace(auth) && auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        return auth["Bearer ".Length..].Trim();
    return null;
}

stacks.MapGet("/", async (HttpContext ctx, CancellationToken ct) =>
{
    var metas = (await store.GetStacksAsync(ct)).ToDictionary(m => m.Name);
    var containersByName = new Dictionary<string, (string State, string Status)>(StringComparer.OrdinalIgnoreCase);
    var containersByProject = new Dictionary<string, List<(string Name, string State, string Status)>>(StringComparer.OrdinalIgnoreCase);
    var dockerReachable = false;
    try
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromMilliseconds(1500));
        var client = await ClientForAsync(ctx, timeout.Token);
        using var cdoc = await client.ListContainersAsync(true, timeout.Token);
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
                    foreach (var n in namesEl.EnumerateArray())
                    {
                        var clean = n.GetString()?.TrimStart('/');
                        if (string.IsNullOrEmpty(clean)) continue;
                        primaryName ??= clean;
                        containersByName[clean] = (cState, cStatus);
                    }
                }
                if (item.TryGetProperty("Labels", out var labelsEl) && labelsEl.ValueKind == JsonValueKind.Object
                    && labelsEl.TryGetProperty("com.docker.compose.project", out var projEl)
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
    catch { /* best effort — never block stack listing if Docker is slow or unavailable */ }

    var result = new List<object>();
    foreach (var name in compose.ListStackNames())
    {
        metas.TryGetValue(name, out var meta);
        ComposeDocument? doc = null;
        int serviceCount = 0;
        try
        {
            doc = await compose.LoadAsync(name, ct);
            serviceCount = doc.Services.Count;
        }
        catch { /* ignore malformed compose when listing */ }

        var matched = new List<(string Name, string State, string Status)>();
        var seenContainers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void CollectContainer(string containerName, string cState, string cStatus)
        {
            if (seenContainers.Add(containerName))
                matched.Add((containerName, cState, cStatus));
        }

        if (containersByProject.TryGetValue(name, out var projContainers))
        {
            foreach (var (cName, cState, cStatus) in projContainers)
                CollectContainer(cName, cState, cStatus);
        }

        var missingServices = new List<string>();
        if (doc is not null)
        {
            foreach (var svc in doc.Services.Values)
            {
                var explicitName = svc.ContainerName ?? $"{name}-{svc.Name}";
                if (containersByName.TryGetValue(explicitName, out var info))
                    CollectContainer(explicitName, info.State, info.Status);
                else if (containersByName.TryGetValue($"{name}-{svc.Name}-1", out var info1))
                    CollectContainer($"{name}-{svc.Name}-1", info1.State, info1.Status);
                else if (projContainers is null || !projContainers.Any(p => p.Name.Contains(svc.Name, StringComparison.OrdinalIgnoreCase)))
                    missingServices.Add(svc.Name);
            }
        }

        // Derive live stack state directly from Docker containers when reachable so a stack
        // whose containers were started/stopped individually or via CLI never shows a stale state.
        var effectiveState = meta?.State ?? StackState.Unknown;
        if (dockerReachable)
        {
            var runningCount = 0;
            var unhealthyOrCrashCount = 0;
            foreach (var (_, cState, cStatus) in matched)
            {
                if (cState.Equals("running", StringComparison.OrdinalIgnoreCase))
                {
                    runningCount++;
                    if (cStatus.Contains("(unhealthy)", StringComparison.OrdinalIgnoreCase))
                        unhealthyOrCrashCount++;
                }
                else if (cState.Equals("restarting", StringComparison.OrdinalIgnoreCase)
                    || cState.Equals("dead", StringComparison.OrdinalIgnoreCase))
                {
                    unhealthyOrCrashCount++;
                }
            }

            if (matched.Count > 0)
            {
                var expectedTotal = Math.Max(serviceCount, matched.Count);
                if (runningCount == 0 && unhealthyOrCrashCount == 0)
                    effectiveState = StackState.Stopped;
                else if (unhealthyOrCrashCount > 0)
                    effectiveState = StackState.Degraded;
                else if (runningCount < expectedTotal)
                    effectiveState = StackState.Partial;
                else
                    effectiveState = StackState.Running;
            }
            else if (effectiveState is StackState.Running or StackState.Partial or StackState.Degraded)
            {
                effectiveState = StackState.Stopped;
            }
        }

        var issues = new List<string>();
        var expectRunning = effectiveState is StackState.Running or StackState.Degraded or StackState.Partial;
        foreach (var (cName, cState, cStatus) in matched)
        {
            if (cStatus.Contains("(unhealthy)", StringComparison.OrdinalIgnoreCase))
                issues.Add($"{cName}: unhealthy");
            else if (cState.Equals("restarting", StringComparison.OrdinalIgnoreCase)
                || cState.Equals("dead", StringComparison.OrdinalIgnoreCase))
                issues.Add($"{cName}: {cState}");
            else if (cState.Equals("exited", StringComparison.OrdinalIgnoreCase))
            {
                if (!cStatus.Contains("Exited (0)", StringComparison.OrdinalIgnoreCase) || expectRunning)
                    issues.Add($"{cName}: {(string.IsNullOrWhiteSpace(cStatus) ? "exited" : cStatus)}");
            }
            else if (expectRunning && !cState.Equals("running", StringComparison.OrdinalIgnoreCase))
                issues.Add($"{cName}: {cState}");
        }
        if (expectRunning)
        {
            foreach (var missing in missingServices)
                issues.Add($"{missing}: missing");
        }

        var containerIssueSummary = issues.Count > 0
            ? string.Join("; ", issues.Take(3)) + (issues.Count > 3 ? $" (+{issues.Count - 3} more)" : "")
            : null;

        result.Add(new
        {
            name,
            state = effectiveState.ToString(),
            serviceCount,
            autoUpdateEnabled = meta?.AutoUpdateEnabled ?? false,
            autoUpdateIntervalMinutes = meta?.AutoUpdateIntervalMinutes ?? 1440,
            autoUpdateSchedule = meta?.AutoUpdateSchedule,
            pruneOldImages = meta?.PruneOldImages ?? true,
            keepRollbackImages = meta?.KeepRollbackImages ?? 2,
            rollbackOnFailure = meta?.RollbackOnFailure ?? true,
            startDelayAfterRebootSeconds = meta?.StartDelayAfterRebootSeconds ?? 0,
            lastDeployedAt = meta?.LastDeployedAt,
            lastUpdateCheckAt = meta?.LastUpdateCheckAt,
            lastUpdateFound = meta?.LastUpdateFound,
            lastUpdatedAt = meta?.LastUpdatedAt,
            lastRollbackAt = meta?.LastRollbackAt,
            lastPreviousImageDeleted = meta?.LastPreviousImageDeleted,
            lastPreviousImageDeletedAt = meta?.LastPreviousImageDeletedAt,
            lastPreviousImageId = meta?.LastPreviousImageId,
            updateCount = meta?.UpdateCount ?? 0,
            rollbackCount = meta?.RollbackCount ?? 0,
            lastError = meta?.LastError,
            hasContainerIssues = issues.Count > 0,
            containerIssueSummary
        });
    }
    return Results.Json(result);
});

stacks.MapGet("/{name}", async (string name, CancellationToken ct) =>
{
    try
    {
        var path = compose.ComposePath(name);
        var yaml = File.Exists(path) ? await File.ReadAllTextAsync(path, ct) : "";
        var env = await compose.ReadEnvAsync(name, ct);
        var meta = await store.GetStackAsync(name, ct);
        return Results.Json(new { name, yaml, env, meta });
    }
    catch (FileNotFoundException) { return Results.NotFound(); }
    catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
});

// Per-stack operational stats: state, auto-update counters and a per-service container breakdown.
stacks.MapGet("/{name}/stats", async (string name, HttpContext ctx, CancellationToken ct) =>
{
    ComposeDocument doc;
    try { doc = await compose.LoadAsync(name, ct); }
    catch (FileNotFoundException) { return Results.NotFound(); }
    catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }

    var client = await ClientForAsync(ctx, ct);
    var meta = await store.GetStackAsync(name, ct);
    var services = new List<object>();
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
        var startedAt = (DateTimeOffset?)null;
        long restartCount = 0;
        double cpuPercent = 0, memoryMb = 0, memoryLimitMb = 0;
        double? memoryPeakMb = null;
        long sizeRwBytes = 0;
        long rx = 0, tx = 0, rxErr = 0, txErr = 0, rxDrop = 0, txDrop = 0, pids = 0;
        int cores = 1;

        try
        {
            using var inspect = await client.InspectContainerAsync(containerName, ct);
            if (inspect.RootElement.ValueKind == JsonValueKind.Object)
            {
                if (inspect.RootElement.TryGetProperty("State", out var st))
                {
                    if (st.TryGetProperty("Status", out var stx)) state = stx.GetString() ?? state;
                    if (st.TryGetProperty("Running", out var rn) && rn.GetBoolean()) { /* counted below */ }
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
                var displayStatus = inspect.RootElement.TryGetProperty("State", out var stt)
                    && stt.TryGetProperty("Status", out var sttx) ? sttx.GetString() : null;
                _ = displayStatus;
            }
        }
        catch { /* container not created yet */ }

        if (string.Equals(state, "running", StringComparison.OrdinalIgnoreCase))
        {
            running++;
            try
            {
                await using var stream = await client.GetStatsStreamAsync(containerName, stream: false, ct);
                using var reader = new StreamReader(stream);
                var payload = await reader.ReadToEndAsync(ct);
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

            try
            {
                using var inspect = await client.InspectContainerAsync(containerName, ct);
                if (inspect.RootElement.TryGetProperty("State", out var st)
                    && st.TryGetProperty("Status", out var stx) && stx.ValueKind == JsonValueKind.String)
                    status = stx.GetString() ?? status;
            }
            catch { }
        }
        else if (state != "missing")
        {
            status = state;
        }

        cpuTotal += cpuPercent;
        memTotal += memoryMb;
        memLimitTotal += memoryLimitMb;
        rxTotal += rx; txTotal += tx;
        sizeTotal += sizeRwBytes;
        restarts += restartCount;

        services.Add(new
        {
            name = svc.Name,
            container = containerName,
            image = svc.Image,
            state,
            status,
            health,
            startedAt,
            restartCount,
            cpuPercent,
            cpuCores = cores,
            memoryMb,
            memoryLimitMb,
            memoryPeakMb,
            pidsCurrent = pids,
            sizeRwBytes,
            networkRxBytes = rx,
            networkTxBytes = tx,
            networkRxErrors = rxErr,
            networkTxErrors = txErr,
            networkRxDropped = rxDrop,
            networkTxDropped = txDrop,
            ports = svc.Ports
        });
    }

    return Results.Json(new
    {
        name,
        state = (meta?.State ?? StackState.Unknown).ToString(),
        services,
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
        },
        autoUpdate = new
        {
            enabled = meta?.AutoUpdateEnabled ?? false,
            intervalMinutes = meta?.AutoUpdateIntervalMinutes ?? 1440,
            schedule = meta?.AutoUpdateSchedule,
            pruneOldImages = meta?.PruneOldImages ?? true,
            keepRollbackImages = meta?.KeepRollbackImages ?? 2,
            rollbackOnFailure = meta?.RollbackOnFailure ?? true,
            startDelayAfterRebootSeconds = meta?.StartDelayAfterRebootSeconds ?? 0,
            lastDeployedAt = meta?.LastDeployedAt,
            lastUpdatedAt = meta?.LastUpdatedAt,
            lastUpdateCheckAt = meta?.LastUpdateCheckAt,
            lastUpdateFound = meta?.LastUpdateFound,
            lastRollbackAt = meta?.LastRollbackAt,
            lastPreviousImageDeleted = meta?.LastPreviousImageDeleted,
            lastPreviousImageDeletedAt = meta?.LastPreviousImageDeletedAt,
            lastPreviousImageId = meta?.LastPreviousImageId,
            updateCount = meta?.UpdateCount ?? 0,
            rollbackCount = meta?.RollbackCount ?? 0,
            lastError = meta?.LastError
        }
    });
});

stacks.MapPut("/{name}", async (string name, HttpContext ctx) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<SaveStackRequest>(cancellationToken: ctx.RequestAborted);
    if (body is null) return Results.BadRequest();
    var isNewStack = !compose.ListStackNames().Contains(name, StringComparer.OrdinalIgnoreCase)
        && await store.GetStackAsync(name, ctx.RequestAborted) is null;
    var doc = await compose.SaveAsync(name, body.Yaml, ctx.RequestAborted,
        ActorKind.WebUi, ctx.User.FindFirst(EhClaims.Username)?.Value, "save", body.ChangeNote);
    if (body.Env is not null)
        await compose.SaveEnvAsync(doc.Name, body.Env, ctx.RequestAborted);
    if (body.AutoUpdateEnabled is not null)
    {
        var meta = await store.GetStackAsync(name, ctx.RequestAborted) ?? new StackMeta { Name = name };
        meta.AutoUpdateEnabled = body.AutoUpdateEnabled.Value;
        if (body.AutoUpdateIntervalMinutes is not null) meta.AutoUpdateIntervalMinutes = body.AutoUpdateIntervalMinutes.Value;
        if (body.AutoUpdateSchedule is not null) meta.AutoUpdateSchedule = body.AutoUpdateSchedule;
        if (body.PruneOldImages is not null) meta.PruneOldImages = body.PruneOldImages.Value;
        if (body.KeepRollbackImages is int keepRb) meta.KeepRollbackImages = Math.Clamp(keepRb, 0, 10);
        if (body.RollbackOnFailure is not null) meta.RollbackOnFailure = body.RollbackOnFailure.Value;
        await store.UpsertStackAsync(meta, ctx.RequestAborted);
    }
    else if (isNewStack)
        await store.UpsertStackAsync(CreateDefaultStackMeta(name), ctx.RequestAborted);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "stack.save",
        Target = name,
        Detail = $"{doc.Services.Count} service(s)",
        Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    return Results.Json(new { saved = true, services = doc.Services.Keys });
});

stacks.MapDelete("/{name}", async (string name, HttpContext ctx, CancellationToken ct) =>
{
    if (await RequireStepUpResultAsync(ctx, $"delete stack '{name}'", ct) is { } stepUp) return stepUp;
    await compose.DeleteAsync(name, ct, long.TryParse(ctx.Request.Query["hostId"], out var delHost) ? delHost : (long?)null);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "stack.delete",
        Target = name,
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Ok(new { deleted = true });
});

stacks.MapPost("/{name}/deploy", async (string name, HttpContext ctx) =>
{
    var hostId = long.TryParse(ctx.Request.Query["hostId"], out var h) ? h : (long?)null;
    var result = await compose.DeployAsync(name, ActorKind.WebUi,
        ctx.User.FindFirst(EhClaims.Username)?.Value, hostId: hostId, ct: ctx.RequestAborted);
    services.GetRequiredService<PortalDiscoveryService>().TriggerReconcile();
    await notifier.NotifyAsync("stack.deploy", $"Stack '{name}' deployed", result.Success ? "Deploy succeeded." : result.Error!,
        result, ctx.RequestAborted);
    return Results.Json(result);
});

stacks.MapPost("/{name}/action", async (string name, HttpContext ctx) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<StackActionRequest>(cancellationToken: ctx.RequestAborted);
    var hostId = long.TryParse(ctx.Request.Query["hostId"], out var h) ? h : (long?)null;
    if (string.Equals(body?.Action, "down", StringComparison.OrdinalIgnoreCase)
        && await RequireStepUpResultAsync(ctx, $"tear down stack '{name}'", ctx.RequestAborted) is { } stepUp)
        return stepUp;
    try
    {
        switch (body?.Action)
        {
            case "start": await compose.StartStackAsync(name, ActorKind.WebUi, ctx.RequestAborted, hostId); break;
            case "stop": await compose.StopStackAsync(name, ActorKind.WebUi, ctx.RequestAborted, hostId); break;
            case "restart": await compose.RestartStackAsync(name, ActorKind.WebUi, ctx.RequestAborted, hostId); break;
            case "down": await compose.DownStackAsync(name, ActorKind.WebUi, ctx.RequestAborted, hostId); break;
            case "update":
                var updated = await compose.AutoUpdateAsync(name, ctx.RequestAborted, hostId, ActorKind.WebUi, ctx.User.FindFirst(EhClaims.Username)?.Value ?? "webui");
                services.GetRequiredService<PortalDiscoveryService>().TriggerReconcile();
                if (updated.Recreated.Count > 0)
                {
                    await notifier.NotifyAsync("stack.update", $"Stack '{name}' updated",
                        updated.Success ? $"Recreated {updated.Recreated.Count} container(s)." : (updated.Error ?? "Update failed"), updated, ctx.RequestAborted);
                }
                return Results.Json(updated);
            default: return Results.BadRequest(new { error = "Unknown action." });
        }
    }
    catch (VaultSealedException ex)
    {
        return Results.Json(new { error = ex.Message }, statusCode: StatusCodes.Status423Locked);
    }
    catch (InvalidOperationException ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
    services.GetRequiredService<PortalDiscoveryService>().TriggerReconcile();
    return Results.Ok(new { ok = true });
});

stacks.MapPost("/{name}/check-updates", async (string name, HttpContext ctx) =>
{
    var hostId = long.TryParse(ctx.Request.Query["hostId"], out var h) ? h : (long?)null;
    try
    {
        var check = await compose.CheckUpdatesAsync(name, ActorKind.WebUi,
            ctx.User.FindFirst(EhClaims.Username)?.Value, hostId, ctx.RequestAborted);
        return Results.Json(check);
    }
    catch (FileNotFoundException) { return Results.NotFound(); }
    catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
});

stacks.MapGet("/{name}/update-history", async (string name, HttpContext ctx) =>
{
    var hostId = long.TryParse(ctx.Request.Query["hostId"], out var h) ? h : (long?)null;
    var limit = int.TryParse(ctx.Request.Query["limit"], out var l) ? Math.Clamp(l, 1, 200) : 50;
    try
    {
        var meta = await store.GetStackAsync(name, ctx.RequestAborted);
        var history = await store.QueryUpdateHistoryAsync("stack", name, null, limit, ctx.RequestAborted);
        var rollbackImages = await compose.GetRetainedRollbackImagesAsync(name, hostId, ctx.RequestAborted);
        return Results.Json(new { name, meta, rollbackImages, history });
    }
    catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
});

stacks.MapPost("/{name}/rollback", async (string name, HttpContext ctx) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<StackRollbackRequest>(cancellationToken: ctx.RequestAborted)
               ?? new StackRollbackRequest(null, null);
    if (await RequireStepUpResultAsync(ctx, $"roll back stack '{name}'", ctx.RequestAborted) is { } stepUp) return stepUp;
    var hostId = long.TryParse(ctx.Request.Query["hostId"], out var h) ? h : (long?)null;
    var ok = await compose.RollbackAsync(name, ctx.RequestAborted, hostId, body.ImageId, body.ServiceName,
        ActorKind.WebUi, ctx.User.FindFirst(EhClaims.Username)?.Value ?? "webui");
    services.GetRequiredService<PortalDiscoveryService>().TriggerReconcile();
    if (ok)
        await notifier.NotifyAsync("stack.rollback", $"Stack '{name}' rolled back",
            $"Rolled back to {body.ImageId ?? "previous snapshot"}.", new { stack = name, body.ImageId }, ctx.RequestAborted);
    return ok
        ? Results.Json(new { rolledBack = true, name, body.ImageId })
        : Results.BadRequest(new { error = "Rollback failed or no retained snapshot found." });
});

stacks.MapGet("/{name}/yaml-history", async (string name, HttpContext ctx, CancellationToken ct) =>
{
    var limit = int.TryParse(ctx.Request.Query["limit"], out var l) ? Math.Clamp(l, 1, 200) : 50;
    try
    {
        var revisions = await compose.ListYamlHistoryAsync(name, limit, ct);
        var currentHash = await compose.ReadCurrentYamlHashAsync(name, ct);
        return Results.Json(new { stack = name, currentHash, revisions });
    }
    catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
});

stacks.MapPost("/{name}/yaml-history/{id:long}/restore", async (string name, long id, HttpContext ctx, CancellationToken ct) =>
{
    RestoreStackYamlRequest? body = null;
    try { body = await ctx.Request.ReadFromJsonAsync<RestoreStackYamlRequest>(cancellationToken: ct); }
    catch (JsonException) { /* allow empty optional body */ }

    var username = ctx.User.FindFirst(EhClaims.Username)?.Value;
    try
    {
        var (_, restoredFrom, currentRev) = await compose.RestoreYamlRevisionAsync(name, id, ActorKind.WebUi, username, ct);
        StackDeployResult? deployResult = null;
        if (body?.Deploy == true)
        {
            deployResult = await compose.DeployAsync(name, ActorKind.WebUi, username, hostId: body.HostId, ct: ct);
            services.GetRequiredService<PortalDiscoveryService>().TriggerReconcile();
            await notifier.NotifyAsync("stack.deploy", $"Stack '{name}' deployed",
                deployResult.Success ? "Deploy succeeded." : (deployResult.Error ?? "Deploy failed"), deployResult, ct);
        }
        await store.AddAuditAsync(new AuditLog
        {
            Actor = ActorKind.WebUi,
            ActorDetail = username,
            Action = "stack.yaml.restore",
            Target = name,
            Detail = $"Restored from v{restoredFrom.Version} (rev #{id})" +
                     (deployResult is not null ? $"; deploy={(deployResult.Success ? "ok" : deployResult.Error)}" : ""),
            Success = deployResult?.Success ?? true,
            Timestamp = DateTimeOffset.UtcNow
        }, ct);
        return Results.Json(new
        {
            restored = true,
            stack = name,
            restoredFromVersion = restoredFrom.Version,
            currentVersion = currentRev?.Version,
            yaml = restoredFrom.YamlContent,
            deploy = deployResult
        });
    }
    catch (KeyNotFoundException ex) { return Results.NotFound(new { error = ex.Message }); }
    catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
});

stacks.MapDelete("/{name}/yaml-history/{id:long}", async (string name, long id, HttpContext ctx, CancellationToken ct) =>
{
    try
    {
        var deleted = await compose.DeleteYamlRevisionAsync(name, id, ct);
        if (!deleted) return Results.NotFound(new { error = $"YAML revision #{id} not found for stack '{name}'." });
        await store.AddAuditAsync(new AuditLog
        {
            Actor = ActorKind.WebUi,
            ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
            Action = "stack.yaml.history.delete",
            Target = name,
            Detail = $"revision #{id}",
            Timestamp = DateTimeOffset.UtcNow
        }, ct);
        return Results.Json(new { deleted = true, id });
    }
    catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
});

stacks.MapDelete("/{name}/yaml-history", async (string name, HttpContext ctx, CancellationToken ct) =>
{
    if (await RequireStepUpResultAsync(ctx, $"clear YAML history for stack '{name}'", ct) is { } stepUp) return stepUp;
    try
    {
        var deletedCount = await compose.ClearYamlHistoryAsync(name, ct);
        await store.AddAuditAsync(new AuditLog
        {
            Actor = ActorKind.WebUi,
            ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
            Action = "stack.yaml.history.clear",
            Target = name,
            Detail = $"{deletedCount} revision(s) removed",
            Timestamp = DateTimeOffset.UtcNow
        }, ct);
        return Results.Json(new { deleted = deletedCount });
    }
    catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
});

stacks.MapPut("/{name}/autoupdate", async (string name, HttpContext ctx) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<AutoUpdateRequest>(cancellationToken: ctx.RequestAborted);
    if (body is null) return Results.BadRequest();
    var meta = await store.GetStackAsync(name, ctx.RequestAborted) ?? new StackMeta { Name = name };
    meta.AutoUpdateEnabled = body.Enabled;
    meta.AutoUpdateIntervalMinutes = body.IntervalMinutes;
    meta.AutoUpdateSchedule = body.IntervalMinutes == 10080
        ? (body.Schedule is { Count: > 0 }
            ? body.Schedule
            : new List<WeeklyScheduleSlot> { new() { Day = (int)DayOfWeek.Friday, Time = "04:00" } })
        : body.Schedule;
    if (body.Enabled && meta.ScheduleBaselineAt is null)
        meta.ScheduleBaselineAt = DateTimeOffset.UtcNow;
    meta.PruneOldImages = body.PruneOldImages;
    if (body.KeepRollbackImages is int keepRb) meta.KeepRollbackImages = Math.Clamp(keepRb, 0, 10);
    meta.RollbackOnFailure = body.RollbackOnFailure;
    await store.UpsertStackAsync(meta, ctx.RequestAborted);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "stack.autoupdate.config",
        Target = name,
        Detail = $"enabled={meta.AutoUpdateEnabled}, intervalMin={meta.AutoUpdateIntervalMinutes}, keepRollbackImages={meta.KeepRollbackImages}",
        Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    return Results.Json(new { saved = true, keepRollbackImages = meta.KeepRollbackImages });
});

stacks.MapPut("/{name}/settings", async (string name, HttpContext ctx) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<StackSettingsRequest>(cancellationToken: ctx.RequestAborted);
    if (body is null) return Results.BadRequest();
    var meta = await store.GetStackAsync(name, ctx.RequestAborted) ?? new StackMeta { Name = name };
    meta.StartDelayAfterRebootSeconds = Math.Clamp(body.StartDelayAfterRebootSeconds, 0, 86400);
    await store.UpsertStackAsync(meta, ctx.RequestAborted);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "stack.settings",
        Target = name,
        Detail = $"startDelayAfterRebootSeconds={meta.StartDelayAfterRebootSeconds}",
        Success = true
    }, ctx.RequestAborted);
    return Results.Json(new { saved = true, startDelayAfterRebootSeconds = meta.StartDelayAfterRebootSeconds });
});

// ── Optional per-stack GitOps sync (off by default) ──────────────────────────
stacks.MapGet("/{name}/logs", async (string name, HttpContext ctx, CancellationToken ct) =>
{
    var client = await ClientForAsync(ctx, ct);
    var tail = int.TryParse(ctx.Request.Query["tail"].FirstOrDefault(), out var t) ? Math.Clamp(t, 10, 500) : 100;
    var timestamps = ctx.Request.Query["timestamps"].FirstOrDefault() is "1" or "true";
    using var doc = await client.ListContainersAsync(all: true, ct);
    var matches = new List<(string Id, string Service, string Name)>();
    if (doc.RootElement.ValueKind == JsonValueKind.Array)
    {
        foreach (var c in doc.RootElement.EnumerateArray())
        {
            var id = c.TryGetProperty("Id", out var idEl) ? idEl.GetString() ?? "" : "";
            var cName = c.TryGetProperty("Names", out var nEl) && nEl.ValueKind == JsonValueKind.Array
                ? nEl.EnumerateArray().FirstOrDefault().GetString()?.TrimStart('/') ?? id
                : id;
            string? project = null;
            string? service = null;
            if (c.TryGetProperty("Labels", out var lEl) && lEl.ValueKind == JsonValueKind.Object)
            {
                if (lEl.TryGetProperty("com.docker.compose.project", out var pEl)) project = pEl.GetString();
                if (lEl.TryGetProperty("com.docker.compose.service", out var sEl)) service = sEl.GetString();
            }
            if (string.Equals(project, name, StringComparison.OrdinalIgnoreCase))
                matches.Add((id, service ?? cName, cName));
        }
    }

    var lines = new List<object>();
    foreach (var m in matches)
    {
        try
        {
            await using var stream = await client.GetLogsStreamAsync(m.Id, follow: false, tail: tail, timestamps: timestamps, ct: ct);
            await foreach (var (streamType, data) in DockerStreamDemuxer.DemuxAsync(stream, ct))
            {
                var text = Encoding.UTF8.GetString(data);
                foreach (var ln in text.Split('\n'))
                {
                    if (ln.Length == 0) continue;
                    lines.Add(new { service = m.Service, container = m.Name, containerId = m.Id, stream = streamType == DockerStreamType.Stderr ? "stderr" : "stdout", line = ln });
                }
            }
        }
        catch { }
    }
    return Results.Json(new { stack = name, services = matches.Select(m => m.Service).Distinct().ToList(), lines });
});

stacks.MapGet("/{name}/gitops", async (string name, StackGitOpsService gitOps, CancellationToken ct) =>
    Results.Json(await gitOps.GetConfigAsync(name, ct)));

stacks.MapPut("/{name}/gitops", async (string name, HttpContext ctx, StackGitOpsService gitOps, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<StackGitOpsConfig>(cancellationToken: ct);
    if (body is null) return Results.BadRequest(new { error = "Invalid GitOps payload." });
    var saved = await gitOps.SaveConfigAsync(name, body, ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "stack.gitops.config",
        Target = name,
        Detail = $"enabled={saved.Enabled}, branch={saved.Branch}, autoDeploy={saved.AutoDeploy}, poll={saved.PollIntervalMinutes}m",
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Json(new { saved = true, config = saved });
});

stacks.MapPost("/{name}/gitops/check", async (string name, StackGitOpsService gitOps, CancellationToken ct) =>
    Results.Json(await gitOps.CheckDriftAsync(name, ct)));

stacks.MapPost("/{name}/gitops/sync", async (string name, HttpContext ctx, StackGitOpsService gitOps, CancellationToken ct) =>
{
    var deploy = ctx.Request.Query["deploy"].FirstOrDefault() is "1" or "true";
    long? hostId = long.TryParse(ctx.Request.Query["hostId"].FirstOrDefault(), out var hid) ? hid : null;
    var res = await gitOps.SyncAsync(name, deploy, ActorKind.WebUi, ctx.User.FindFirst(EhClaims.Username)?.Value, hostId, ct);
    return res.Success ? Results.Json(res) : Results.BadRequest(res);
});

app.MapPost("/api/stacks/{name}/gitops/webhook", async (string name, HttpContext ctx, StackGitOpsService gitOps, CancellationToken ct) =>
{
    using var ms = new MemoryStream();
    await ctx.Request.Body.CopyToAsync(ms, ct);
    var bodyBytes = ms.ToArray();
    var ghSig = ctx.Request.Headers["X-Hub-Signature-256"].FirstOrDefault();
    var tok = ctx.Request.Headers["X-Gitlab-Token"].FirstOrDefault() ?? ctx.Request.Headers["X-GitOps-Secret"].FirstOrDefault();
    if (!await gitOps.ValidateWebhookAsync(name, ghSig, tok, bodyBytes, ct))
        return Results.Unauthorized();
    var cfg = await gitOps.GetConfigAsync(name, ct);
    var res = await gitOps.SyncAsync(name, deploy: cfg.AutoDeploy, ActorKind.Updater, "gitops-webhook", ct: ct);
    return res.Success ? Results.Json(res) : Results.BadRequest(res);
}).AllowAnonymous();

// ── Containers ───────────────────────────────────────────────────────────────
var containers = app.MapGroup("/api/containers").RequireAuthorization("eh-admin");

// Create and optionally start a container from an image with command, env and port mappings.
containers.MapPost("/", async (HttpContext ctx, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<RunContainerRequest>(cancellationToken: ct);
    if (body is null || string.IsNullOrWhiteSpace(body.Image))
        return Results.BadRequest(new { error = "Image is required." });

    var name = string.IsNullOrWhiteSpace(body.Name) ? "app-" + Guid.NewGuid().ToString("n")[..8] : body.Name.Trim();

    var exposed = new Dictionary<string, object>();
    var bindings = new Dictionary<string, object>();
    foreach (var spec in body.Ports ?? Array.Empty<string>())
    {
        var raw = spec.Trim();
        if (raw.Length == 0) continue;
        var protocol = "tcp";
        var slash = raw.LastIndexOf('/');
        if (slash >= 0)
        {
            protocol = raw[(slash + 1)..].ToLowerInvariant();
            raw = raw[..slash];
        }
        string hostPort;
        string containerPort;
        var colon = raw.IndexOf(':');
        if (colon >= 0)
        {
            hostPort = raw[..colon].Trim();
            containerPort = raw[(colon + 1)..].Trim();
        }
        else
        {
            hostPort = string.Empty;
            containerPort = raw;
        }
        if (!int.TryParse(containerPort, out var parsedContainer) || parsedContainer <= 0)
            return Results.BadRequest(new { error = $"Invalid port mapping: {spec}" });
        if (hostPort.Length > 0 && (!int.TryParse(hostPort, out var parsedHost) || parsedHost <= 0))
            return Results.BadRequest(new { error = $"Invalid host port: {spec}" });
        var key = $"{parsedContainer}/{protocol}";
        exposed[key] = new { };
        bindings[key] = new[] { new { HostIp = string.Empty, HostPort = hostPort } };
    }

    var environment = (body.Env ?? Array.Empty<string>())
        .Select(entry => entry.Trim())
        .Where(entry => entry.Length > 0)
        .ToArray();
    if (environment.Any(entry => !entry.Contains('=')))
        return Results.BadRequest(new { error = "Environment entries must be KEY=VALUE." });

    var restart = string.IsNullOrWhiteSpace(body.RestartPolicy) ? "unless-stopped" : body.RestartPolicy.Trim();
    if (restart is not ("no" or "always" or "unless-stopped" or "on-failure")) restart = "unless-stopped";

    var config = JsonSerializer.Serialize(new
    {
        Image = body.Image,
        Cmd = string.IsNullOrWhiteSpace(body.Command) ? null : ShellSplit(body.Command),
        Env = environment.Length > 0 ? environment : null,
        ExposedPorts = exposed.Count > 0 ? exposed : null,
        HostConfig = new
        {
            PortBindings = bindings.Count > 0 ? bindings : null,
            RestartPolicy = new { Name = restart }
        },
        Tty = false,
        OpenStdin = false,
        AttachStdout = false,
        AttachStderr = false
    });

    var client = await ClientForAsync(ctx, ct);
    try
    {
        var id = await client.CreateContainerAsync(name, config, ct);
        if (body.Start is not false) await client.StartContainerAsync(id, ct);
        await store.AddAuditAsync(new AuditLog
        {
            Actor = ActorKind.WebUi, ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
            Action = "container.create", Target = name, Detail = body.Image, Timestamp = DateTimeOffset.UtcNow
        }, ct);
        services.GetRequiredService<PortalDiscoveryService>().TriggerReconcile();
        return Results.Json(new { id, name });
    }
    catch (DockerApiException ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

containers.MapGet("/", async (HttpContext ctx, CancellationToken ct) =>
{
    var hostParam = ctx.Request.Query["hostId"].FirstOrDefault();
    if (string.Equals(hostParam, "all", StringComparison.OrdinalIgnoreCase))
    {
        var allHosts = (await store.GetDockerHostsAsync(ct)).Where(h => h.Enabled).ToList();
        var merged = new JsonArray();
        foreach (var h in allHosts)
        {
            try
            {
                var c = await dockerFactory.GetAsync(h.Id, ct);
                using var doc = await c.ListContainersAsync(true, ct, includeSize: true);
                if (doc.RootElement.ValueKind == JsonValueKind.Array)
                {
                    foreach (var el in doc.RootElement.EnumerateArray())
                    {
                        var node = JsonNode.Parse(el.GetRawText())?.AsObject();
                        if (node is null) continue;
                        node["_hostId"] = h.Id;
                        node["_hostName"] = h.Name;
                        merged.Add(node);
                    }
                }
            }
            catch { /* skip offline host in fleet fan-out */ }
        }
        return Results.Content(merged.ToJsonString(), "application/json");
    }
    var client = await ClientForAsync(ctx, ct);
    using var singleDoc = await client.ListContainersAsync(true, ct, includeSize: true);
    return Results.Content(singleDoc.RootElement.GetRawText(), "application/json");
});

containers.MapGet("/{id}", async (string id, HttpContext ctx, CancellationToken ct) =>
{
    var client = await ClientForAsync(ctx, ct);
    using var doc = await client.InspectContainerAsync(id, ct);
    if (doc.RootElement.ValueKind == JsonValueKind.Null) return Results.NotFound();
    return Results.Content(doc.RootElement.GetRawText(), "application/json");
});

containers.MapPost("/{id}/action", async (string id, HttpContext ctx, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<ContainerActionRequest>(cancellationToken: ct);
    if (body?.Action is "remove" or "kill"
        && await RequireStepUpResultAsync(ctx, $"{body.Action} container '{id}'", ct) is { } stepUp)
        return stepUp;
    var client = await ClientForAsync(ctx, ct);
    var (containerName, containerShortId) = await ResolveContainerAuditLabelAsync(client, id, ct);
    var hostId = long.TryParse(ctx.Request.Query["hostId"].FirstOrDefault(), out var hid) ? hid : (long?)null;
    var actorName = ctx.User.FindFirst(EhClaims.Username)?.Value;
    try
    {
        switch (body?.Action)
        {
            case "start":
                await vaultService.EnsureContainerMaterializedAsync(client, id, hostId, ActorKind.WebUi, actorName, ct);
                await client.StartContainerAsync(id, ct);
                break;
            case "stop": await client.StopContainerAsync(id, 10, ct); break;
            case "restart":
                await vaultService.EnsureContainerMaterializedAsync(client, id, hostId, ActorKind.WebUi, actorName, ct);
                await client.RestartContainerAsync(id, 10, ct);
                break;
            case "kill": await client.KillContainerAsync(id, "SIGKILL", ct); break;
            case "pause": await client.PauseContainerAsync(id, ct); break;
            case "unpause": await client.UnpauseContainerAsync(id, ct); break;
            case "remove": await client.RemoveContainerAsync(id, true, true, ct); break;
            default: return Results.BadRequest(new { error = "Unknown action." });
        }
    }
    catch (VaultSealedException ex)
    {
        return Results.Json(new { error = ex.Message }, statusCode: StatusCodes.Status423Locked);
    }
    catch (InvalidOperationException ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = actorName,
        Action = "container." + body!.Action, Target = containerName, Detail = containerShortId, Timestamp = DateTimeOffset.UtcNow
    }, ct);
    services.GetRequiredService<PortalDiscoveryService>().TriggerReconcile();
    return Results.Ok(new { ok = true });
});

containers.MapPost("/{id}/rename", async (string id, HttpContext ctx, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<ContainerRenameRequest>(cancellationToken: ct);
    if (body is null || string.IsNullOrWhiteSpace(body.NewName))
        return Results.BadRequest(new { error = "newName is required." });
    var client = await ClientForAsync(ctx, ct);
    await client.RenameContainerAsync(id, body.NewName.Trim(), ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "container.rename",
        Target = body.NewName.Trim(),
        Detail = id[..Math.Min(12, id.Length)],
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Json(new { renamed = true, newName = body.NewName.Trim() });
});

containers.MapPost("/{id}/resources", async (string id, HttpContext ctx, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<ContainerResourceUpdateRequest>(cancellationToken: ct);
    if (body is null) return Results.BadRequest(new { error = "Resource limits payload required." });
    var client = await ClientForAsync(ctx, ct);
    try
    {
        await client.UpdateContainerResourcesAsync(id, body.MemoryMb, body.Cpus, body.PidsLimit, ct);
        await store.AddAuditAsync(new AuditLog
        {
            Actor = ActorKind.WebUi,
            ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
            Action = "container.resources",
            Target = id[..Math.Min(12, id.Length)],
            Detail = $"memMb={body.MemoryMb}, cpus={body.Cpus}, pids={body.PidsLimit}",
            Timestamp = DateTimeOffset.UtcNow
        }, ct);
        return Results.Json(new { updated = true });
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

containers.MapGet("/{id}/logs", async (string id, HttpContext ctx, CancellationToken ct) =>
{
    var client = await ClientForAsync(ctx, ct);
    var tail = int.TryParse(ctx.Request.Query["tail"], out var t) ? t : 300;
    var timestamps = ctx.Request.Query["timestamps"].FirstOrDefault() is not "0" and not "false";
    return TypedResults.ServerSentEvents(StreamingEndpoints.LogLinesAsync(client, id, tail, timestamps, ct));
});

// One-shot extended metrics plus the container's sampled traffic timeline (used by the inspector).
containers.MapGet("/{id}/metrics", async (string id, HttpContext ctx, CancellationToken ct) =>
{
    var client = await ClientForAsync(ctx, ct);
    var key = await ResolveContainerKeyAsync(client, id, ct);
    string? payload = null;
    try
    {
        await using var stream = await client.GetStatsStreamAsync(id, stream: false, ct);
        using var reader = new StreamReader(stream);
        payload = await reader.ReadToEndAsync(ct);
    }
    catch
    {
        /* a stopped container may not report stats */
    }
    var stats = payload is null ? null : NetworkMetricsTracker.ParseExtendedMetric(key, payload);
    var network = networkTracker.GetContainerNetworkHistory(key);
    return Results.Json(new { stats, network });
});

// Container network timeline only.
containers.MapGet("/{id}/network", async (string id, HttpContext ctx, CancellationToken ct) =>
{
    var client = await ClientForAsync(ctx, ct);
    var key = await ResolveContainerKeyAsync(client, id, ct);
    return Results.Json(networkTracker.GetContainerNetworkHistory(key));
});

containers.MapGet("/{id}/top", async (string id, HttpContext ctx, CancellationToken ct) =>
{
    var client = await ClientForAsync(ctx, ct);
    try
    {
        var (titles, processes) = await client.TopContainerAsync(id, ct);
        return Results.Json(new { titles, processes, running = true });
    }
    catch (DockerApiException ex) when (ex.StatusCode is HttpStatusCode.Conflict or HttpStatusCode.NotFound)
    {
        return Results.Json(new { titles = Array.Empty<string>(), processes = Array.Empty<string[]>(), running = false, note = "Container is not running." });
    }
    catch (Exception ex)
    {
        return Results.Json(new { titles = Array.Empty<string>(), processes = Array.Empty<string[]>(), running = false, note = ex.Message });
    }
});

containers.MapGet("/{id}/stats", async (string id, HttpContext ctx, CancellationToken ct) =>
{
    var client = await ClientForAsync(ctx, ct);
    return TypedResults.ServerSentEvents(StreamingEndpoints.StatsSamplesAsync(client, id, networkTracker, ct));
});

containers.MapGet("/{id}/archive", async (string id, HttpContext ctx, CancellationToken ct) =>
{
    var client = await ClientForAsync(ctx, ct);
    var path = ctx.Request.Query["path"].FirstOrDefault() ?? "/";
    var entries = await client.ListArchiveAsync(id, path, ct);
    return Results.Json(entries);
});

containers.MapGet("/{id}/archive/file", async (string id, HttpContext ctx, CancellationToken ct) =>
{
    var client = await ClientForAsync(ctx, ct);
    var path = ctx.Request.Query["path"].FirstOrDefault();
    if (string.IsNullOrEmpty(path)) return Results.BadRequest(new { error = "path required" });
    var bytes = await client.ReadArchiveFileAsync(id, path, ct);
    return Results.File(bytes, "application/octet-stream", Path.GetFileName(path));
});

containers.MapPut("/{id}/archive", async (string id, HttpContext ctx, CancellationToken ct) =>
{
    var bodySizeFeature = ctx.Features.Get<IHttpMaxRequestBodySizeFeature>();
    if (bodySizeFeature is { IsReadOnly: false }) bodySizeFeature.MaxRequestBodySize = 64L * 1024 * 1024;
    var client = await ClientForAsync(ctx, ct);
    var path = ctx.Request.Query["path"].FirstOrDefault() ?? "/";
    var fileName = ctx.Request.Query["fileName"].FirstOrDefault();
    if (string.IsNullOrEmpty(fileName)) return Results.BadRequest(new { error = "fileName required" });
    var (containerName, _) = await ResolveContainerAuditLabelAsync(client, id, ct);
    await client.PutArchiveAsync(id, path, fileName, ctx.Request.Body, ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "container.archive.upload",
        Target = $"{containerName}:{path}",
        Detail = fileName,
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Ok(new { uploaded = true });
});

containers.MapPost("/{id}/export-compose", async (string id, HttpContext ctx, CancellationToken ct) =>
{
    var client = await ClientForAsync(ctx, ct);
    using var doc = await client.InspectContainerAsync(id, ct);
    if (doc.RootElement.ValueKind == JsonValueKind.Null) return Results.NotFound();
    var composeDoc = exporter.ToDocument(doc.RootElement, null, null);
    return Results.Json(new { yaml = composeParser.Serialize(composeDoc), name = composeDoc.Name });
});

containers.MapPost("/{id}/cve-scan", async (string id, HttpContext ctx, CancellationToken ct) =>
{
    var hostId = long.TryParse(ctx.Request.Query["hostId"], out var h) ? h : (long?)null;
    var client = await ClientForAsync(ctx, ct);
    var (containerName, _) = await ResolveContainerAuditLabelAsync(client, id, ct);
    var result = await cveScanner.ScanDetailedAsync(id, ct, hostId);
    if (result.Findings.Count > 0)
        await notifier.NotifyAsync("cve.alert", "Vulnerabilities detected",
            $"{result.Findings.Count} findings for container {containerName}.", new { container = containerName, count = result.Findings.Count }, ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "container.cve_scan",
        Target = containerName,
        Detail = $"packages={result.PackagesScanned}, findings={result.Findings.Count}",
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Json(new
    {
        container = id,
        inventoryFound = result.InventoryFound,
        packagesScanned = result.PackagesScanned,
        ecosystem = result.Ecosystem,
        reason = result.Reason,
        count = result.Findings.Count,
        findings = result.Findings
    });
});

containers.MapPost("/{id}/recreate", async (string id, HttpContext ctx, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<RecreateContainerRequest>(cancellationToken: ct)
               ?? new RecreateContainerRequest(null, null, null, null);
    var client = await ClientForAsync(ctx, ct);
    var (containerName, _) = await ResolveContainerAuditLabelAsync(client, id, ct);
    try
    {
        var (newId, backupName, wasRunning) = await client.RecreateContainerAsync(
            id, body.Image, body.Env, body.Ports, body.RestartPolicy, ct);
        var now = DateTimeOffset.UtcNow;
        await store.AddUpdateHistoryAsync(new UpdateHistoryEntry
        {
            TargetKind = "container",
            TargetName = containerName,
            HostId = long.TryParse(ctx.Request.Query["hostId"].FirstOrDefault(), out var hid) ? hid : null,
            EventKind = "update",
            CheckedAt = now,
            UpdateAvailable = true,
            AppliedAt = now,
            NewImageRef = body.Image,
            NewImageId = newId,
            PreviousImageDeleted = true,
            PreviousImageDeletedAt = now,
            Success = true,
            Outcome = "updated",
            Detail = $"Recreated container {containerName} -> {newId[..Math.Min(12, newId.Length)]}; replaced backup {backupName} removed.",
            Actor = ActorKind.WebUi,
            ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
            CreatedAt = now
        }, ct);
        await store.AddAuditAsync(new AuditLog
        {
            Actor = ActorKind.WebUi,
            ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
            Action = "container.recreate",
            Target = containerName,
            Detail = $"newId={newId[..Math.Min(12, newId.Length)]} backup={backupName} running={wasRunning}",
            Timestamp = now
        }, ct);
        return Results.Json(new { recreated = true, id = newId, backupName, wasRunning });
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

// ── Images & registries ──────────────────────────────────────────────────────
var images = app.MapGroup("/api/images").RequireAuthorization("eh-admin");
images.MapGet("/", async (HttpContext ctx, CancellationToken ct) =>
{
    var client = await ClientForAsync(ctx, ct);
    using var doc = await client.ListImagesAsync(ct);
    return Results.Content(doc.RootElement.GetRawText(), "application/json");
});
images.MapPost("/prune", async (HttpContext ctx, CancellationToken ct) =>
{
    if (await RequireStepUpResultAsync(ctx, "prune unused images", ct) is { } stepUp) return stepUp;
    var client = await ClientForAsync(ctx, ct);
    var dangling = ctx.Request.Query["dangling"].FirstOrDefault() == "true";
    using var doc = await client.PruneImagesAsync(dangling, ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "image.prune",
        Target = dangling ? "dangling-only" : "all-unused",
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Content(doc.RootElement.GetRawText(), "application/json");
});
images.MapPost("/pull", async (HttpContext ctx, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<PullRequest>(cancellationToken: ct);
    if (string.IsNullOrWhiteSpace(body?.Image)) return Results.BadRequest(new { error = "image required" });
    var client = await ClientForAsync(ctx, ct);
    Registry? registry = body.RegistryId is not null
        ? await store.GetRegistryByIdAsync(body.RegistryId.Value, ct) : null;
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "image.pull",
        Target = $"{body.Image}:{body.Tag ?? "latest"}",
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return TypedResults.ServerSentEvents(StreamingEndpoints.PullProgressAsync(client, body.Image, body.Tag ?? "latest",
        registry, ct));
});
images.MapPost("/build", async (HttpContext ctx, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<BuildImageRequest>(cancellationToken: ct);
    if (body is null || string.IsNullOrWhiteSpace(body.Tag))
        return Results.BadRequest(new { error = "tag is required" });
    if (string.IsNullOrWhiteSpace(body.Dockerfile) && string.IsNullOrWhiteSpace(body.ContextTarBase64))
        return Results.BadRequest(new { error = "dockerfile or contextTarBase64 is required" });
    var client = await ClientForAsync(ctx, ct);
    Stream tarStream;
    if (!string.IsNullOrWhiteSpace(body.ContextTarBase64))
        tarStream = new MemoryStream(Convert.FromBase64String(body.ContextTarBase64));
    else
        tarStream = DockerSocketClient.CreateDockerfileTar(body.Dockerfile!);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "image.build",
        Target = body.Tag.Trim(),
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    var stream = await client.BuildImageAsync(tarStream, body.Tag.Trim(), "Dockerfile", body.NoCache, ct);
    return TypedResults.ServerSentEvents(StreamingEndpoints.StreamDockerJsonLinesAsync(stream, tarStream, ct));
});
images.MapPost("/{id}/tag", async (string id, HttpContext ctx, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<TagImageRequest>(cancellationToken: ct);
    if (body is null || string.IsNullOrWhiteSpace(body.Repo))
        return Results.BadRequest(new { error = "repo is required" });
    var client = await ClientForAsync(ctx, ct);
    var (srcLabel, srcShortId) = await ResolveImageAuditLabelAsync(client, id, ct);
    var tag = string.IsNullOrWhiteSpace(body.Tag) ? "latest" : body.Tag.Trim();
    await client.TagImageAsync(id, body.Repo.Trim(), tag, ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "image.tag",
        Target = $"{body.Repo.Trim()}:{tag}",
        Detail = $"{srcLabel} ({srcShortId})",
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Ok(new { tagged = true, repo = body.Repo.Trim(), tag });
});
images.MapPost("/push", async (HttpContext ctx, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<PullRequest>(cancellationToken: ct);
    if (string.IsNullOrWhiteSpace(body?.Image)) return Results.BadRequest(new { error = "image required" });
    var client = await ClientForAsync(ctx, ct);
    Registry? registry = body.RegistryId is not null
        ? await store.GetRegistryByIdAsync(body.RegistryId.Value, ct) : null;
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "image.push",
        Target = $"{body.Image}:{body.Tag ?? "latest"}",
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    var stream = await client.PushImageAsync(body.Image, body.Tag ?? "latest", registry, ct);
    return TypedResults.ServerSentEvents(StreamingEndpoints.StreamDockerJsonLinesAsync(stream, null, ct));
});
images.MapDelete("/{id}", async (string id, HttpContext ctx, CancellationToken ct) =>
{
    var client = await ClientForAsync(ctx, ct);
    var (imageLabel, imageShortId) = await ResolveImageAuditLabelAsync(client, id, ct);
    if (await RequireStepUpResultAsync(ctx, $"remove image '{imageLabel}'", ct) is { } stepUp) return stepUp;
    await client.RemoveImageAsync(id, true, ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "image.remove",
        Target = imageLabel,
        Detail = imageShortId != imageLabel ? $"id={imageShortId}" : null,
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Ok(new { removed = true });
});

// ── Volumes (P4.1) ───────────────────────────────────────────────────────────
var volumes = app.MapGroup("/api/volumes").RequireAuthorization("eh-admin");
volumes.MapGet("/", async (HttpContext ctx, CancellationToken ct) =>
{
    var client = await ClientForAsync(ctx, ct);
    using var doc = await client.ListVolumesAsync(ct);
    var usageMap = new Dictionary<string, (long Size, long RefCount)>(StringComparer.Ordinal);
    try
    {
        using var df = await client.SystemDfAsync(ct);
        if (df.RootElement.TryGetProperty("Volumes", out var dfVols) && dfVols.ValueKind == JsonValueKind.Array)
        {
            foreach (var v in dfVols.EnumerateArray())
            {
                var vName = v.TryGetProperty("Name", out var np) ? np.GetString() : null;
                if (string.IsNullOrEmpty(vName) || !v.TryGetProperty("UsageData", out var ud) || ud.ValueKind != JsonValueKind.Object)
                    continue;
                var size = ud.TryGetProperty("Size", out var sp) && sp.ValueKind == JsonValueKind.Number ? sp.GetInt64() : -1;
                var refs = ud.TryGetProperty("RefCount", out var rp) && rp.ValueKind == JsonValueKind.Number ? rp.GetInt64() : -1;
                usageMap[vName] = (size, refs);
            }
        }
    }
    catch { /* best effort size enrichment */ }

    var list = new List<object>();
    if (doc.RootElement.TryGetProperty("Volumes", out var volsEl) && volsEl.ValueKind == JsonValueKind.Array)
    {
        foreach (var v in volsEl.EnumerateArray())
        {
            var vName = v.TryGetProperty("Name", out var np) ? np.GetString() ?? "" : "";
            var driver = v.TryGetProperty("Driver", out var dp) ? dp.GetString() ?? "" : "";
            var mountpoint = v.TryGetProperty("Mountpoint", out var mp) ? mp.GetString() ?? "" : "";
            var createdAt = v.TryGetProperty("CreatedAt", out var cp) ? cp.GetString() : null;
            var scope = v.TryGetProperty("Scope", out var scp) ? scp.GetString() : null;
            usageMap.TryGetValue(vName, out var usage);
            list.Add(new
            {
                name = vName,
                driver,
                mountpoint,
                createdAt,
                scope,
                sizeBytes = usage.Size,
                refCount = usage.RefCount
            });
        }
    }
    return Results.Json(new { volumes = list });
});

volumes.MapGet("/{name}", async (string name, HttpContext ctx, CancellationToken ct) =>
{
    var client = await ClientForAsync(ctx, ct);
    using var doc = await client.InspectVolumeAsync(name, ct);
    return doc.RootElement.ValueKind == JsonValueKind.Null
        ? Results.NotFound(new { error = $"Volume '{name}' not found." })
        : Results.Content(doc.RootElement.GetRawText(), "application/json");
});

volumes.MapPost("/", async (HttpContext ctx, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<VolumeCreateRequest>(cancellationToken: ct);
    if (body is null || string.IsNullOrWhiteSpace(body.Name))
        return Results.BadRequest(new { error = "name is required" });
    var client = await ClientForAsync(ctx, ct);
    using var doc = await client.CreateVolumeAsync(body.Name.Trim(), body.Driver, body.Labels, body.DriverOpts, ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "volume.create",
        Target = body.Name.Trim(),
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Content(doc.RootElement.GetRawText(), "application/json");
});

volumes.MapDelete("/{name}", async (string name, HttpContext ctx, CancellationToken ct) =>
{
    var confirm = ctx.Request.Query["confirm"].FirstOrDefault() is "1" or "true";
    var force = ctx.Request.Query["force"].FirstOrDefault() is "1" or "true";
    var client = await ClientForAsync(ctx, ct);
    if (!confirm)
    {
        using var doc = await client.InspectVolumeAsync(name, ct);
        if (doc.RootElement.ValueKind == JsonValueKind.Null)
            return Results.NotFound(new { error = $"Volume '{name}' not found." });
        return Results.Json(new { dryRun = true, action = "remove_volume", name, message = "Pass confirm=true to remove this volume." });
    }
    if (await RequireStepUpResultAsync(ctx, $"remove volume '{name}'", ct) is { } stepUp) return stepUp;
    await client.RemoveVolumeAsync(name, force, ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "volume.remove",
        Target = name,
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Ok(new { removed = true, name });
});

volumes.MapGet("/{name}/files", async (string name, HttpContext ctx, CancellationToken ct) =>
{
    var path = ctx.Request.Query["path"].FirstOrDefault() ?? "/";
    var client = await ClientForAsync(ctx, ct);
    try
    {
        var entries = await client.ListVolumeFilesAsync(name, path, ct);
        return Results.Json(new { volume = name, path, entries });
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

volumes.MapGet("/{name}/backup", async (string name, HttpContext ctx, CancellationToken ct) =>
{
    var client = await ClientForAsync(ctx, ct);
    try
    {
        var bytes = await client.ExportVolumeTarGzAsync(name, ct);
        await store.AddAuditAsync(new AuditLog
        {
            Actor = ActorKind.WebUi,
            ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
            Action = "volume.backup",
            Target = name,
            Detail = $"{bytes.Length} bytes",
            Timestamp = DateTimeOffset.UtcNow
        }, ct);
        var safeName = string.Concat(name.Select(c => char.IsLetterOrDigit(c) || c is '-' or '_' or '.' ? c : '_'));
        return Results.File(bytes, "application/gzip", $"{safeName}-{DateTimeOffset.UtcNow:yyyyMMdd-HHmmss}.tar.gz");
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

volumes.MapPost("/{name}/restore", async (string name, HttpContext ctx, CancellationToken ct) =>
{
    var bodySizeFeature = ctx.Features.Get<IHttpMaxRequestBodySizeFeature>();
    if (bodySizeFeature is { IsReadOnly: false }) bodySizeFeature.MaxRequestBodySize = 256L * 1024 * 1024;
    if (await RequireStepUpResultAsync(ctx, $"restore volume '{name}'", ct) is { } stepUp) return stepUp;
    var client = await ClientForAsync(ctx, ct);
    var fileName = ctx.Request.Query["filename"].FirstOrDefault() ?? "";
    var isGzip = fileName.EndsWith(".gz", StringComparison.OrdinalIgnoreCase)
        || fileName.EndsWith(".tgz", StringComparison.OrdinalIgnoreCase)
        || (ctx.Request.ContentType?.Contains("gzip", StringComparison.OrdinalIgnoreCase) ?? false);
    try
    {
        await client.ImportVolumeTarAsync(name, ctx.Request.Body, isGzip, ct);
        await store.AddAuditAsync(new AuditLog
        {
            Actor = ActorKind.WebUi,
            ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
            Action = "volume.restore",
            Target = name,
            Detail = isGzip ? "tar.gz restored" : "tar restored",
            Timestamp = DateTimeOffset.UtcNow
        }, ct);
        return Results.Json(new { restored = true, name });
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

volumes.MapPost("/prune", async (HttpContext ctx, CancellationToken ct) =>
{
    var confirm = ctx.Request.Query["confirm"].FirstOrDefault() is "1" or "true";
    var client = await ClientForAsync(ctx, ct);
    if (!confirm)
    {
        var unused = new List<object>();
        long totalBytes = 0;
        try
        {
            using var df = await client.SystemDfAsync(ct);
            if (df.RootElement.TryGetProperty("Volumes", out var dfVols) && dfVols.ValueKind == JsonValueKind.Array)
            {
                foreach (var v in dfVols.EnumerateArray())
                {
                    if (!v.TryGetProperty("UsageData", out var ud) || ud.ValueKind != JsonValueKind.Object) continue;
                    var refs = ud.TryGetProperty("RefCount", out var rp) && rp.ValueKind == JsonValueKind.Number ? rp.GetInt64() : -1;
                    if (refs == 0)
                    {
                        var vName = v.TryGetProperty("Name", out var np) ? np.GetString() ?? "" : "";
                        var sz = ud.TryGetProperty("Size", out var sp) && sp.ValueKind == JsonValueKind.Number ? sp.GetInt64() : 0;
                        if (sz > 0) totalBytes += sz;
                        unused.Add(new { name = vName, sizeBytes = sz });
                    }
                }
            }
        }
        catch { }
        return Results.Json(new { dryRun = true, danglingOnly = true, count = unused.Count, reclaimableBytes = totalBytes, volumes = unused });
    }
    if (await RequireStepUpResultAsync(ctx, "prune dangling volumes", ct) is { } stepUp) return stepUp;
    using var doc = await client.PruneVolumesAsync(danglingOnly: true, ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "volume.prune",
        Target = "dangling",
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Content(doc.RootElement.GetRawText(), "application/json");
});

// ── Networks (P4.2) ──────────────────────────────────────────────────────────
var networks = app.MapGroup("/api/networks").RequireAuthorization("eh-admin");
networks.MapGet("/", async (HttpContext ctx, CancellationToken ct) =>
{
    var client = await ClientForAsync(ctx, ct);
    using var doc = await client.ListNetworksAsync(ct);
    return Results.Content(doc.RootElement.GetRawText(), "application/json");
});

networks.MapGet("/{id}", async (string id, HttpContext ctx, CancellationToken ct) =>
{
    var client = await ClientForAsync(ctx, ct);
    using var doc = await client.InspectNetworkAsync(id, ct);
    return doc.RootElement.ValueKind == JsonValueKind.Null
        ? Results.NotFound(new { error = $"Network '{id}' not found." })
        : Results.Content(doc.RootElement.GetRawText(), "application/json");
});

networks.MapPost("/", async (HttpContext ctx, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<NetworkCreateRequest>(cancellationToken: ct);
    if (body is null || string.IsNullOrWhiteSpace(body.Name))
        return Results.BadRequest(new { error = "name is required" });
    var client = await ClientForAsync(ctx, ct);
    using var doc = await client.CreateNetworkAsync(body.Name.Trim(), body.Driver, body.Internal, body.Attachable, body.Subnet, body.Gateway, ct: ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "network.create",
        Target = body.Name.Trim(),
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Content(doc.RootElement.GetRawText(), "application/json");
});

networks.MapPost("/{id}/connect", async (string id, HttpContext ctx, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<NetworkContainerRequest>(cancellationToken: ct);
    if (body is null || string.IsNullOrWhiteSpace(body.ContainerId))
        return Results.BadRequest(new { error = "containerId is required" });
    var client = await ClientForAsync(ctx, ct);
    var (netName, _) = await ResolveNetworkAuditLabelAsync(client, id, ct);
    var (contName, _) = await ResolveContainerAuditLabelAsync(client, body.ContainerId.Trim(), ct);
    await client.ConnectNetworkAsync(id, body.ContainerId.Trim(), body.Ipv4Address, ct: ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "network.connect",
        Target = $"{netName} <- {contName}",
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Ok(new { connected = true });
});

networks.MapPost("/{id}/disconnect", async (string id, HttpContext ctx, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<NetworkContainerRequest>(cancellationToken: ct);
    if (body is null || string.IsNullOrWhiteSpace(body.ContainerId))
        return Results.BadRequest(new { error = "containerId is required" });
    var client = await ClientForAsync(ctx, ct);
    var (netName, _) = await ResolveNetworkAuditLabelAsync(client, id, ct);
    var (contName, _) = await ResolveContainerAuditLabelAsync(client, body.ContainerId.Trim(), ct);
    await client.DisconnectNetworkAsync(id, body.ContainerId.Trim(), body.Force, ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "network.disconnect",
        Target = $"{netName} -> {contName}",
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Ok(new { disconnected = true });
});

networks.MapDelete("/{id}", async (string id, HttpContext ctx, CancellationToken ct) =>
{
    var confirm = ctx.Request.Query["confirm"].FirstOrDefault() is "1" or "true";
    var client = await ClientForAsync(ctx, ct);
    using var doc = await client.InspectNetworkAsync(id, ct);
    if (doc.RootElement.ValueKind == JsonValueKind.Null)
        return Results.NotFound(new { error = $"Network '{id}' not found." });
    var netName = doc.RootElement.TryGetProperty("Name", out var nEl) && nEl.GetString() is { Length: > 0 } nn ? nn : id;
    var attachedCount = doc.RootElement.TryGetProperty("Containers", out var contEl) && contEl.ValueKind == JsonValueKind.Object
        ? contEl.EnumerateObject().Count()
        : 0;
    if (attachedCount > 0)
        return Results.Conflict(new { error = $"Network '{netName}' still has {attachedCount} attached container(s). Disconnect them first." });
    if (!confirm)
        return Results.Json(new { dryRun = true, action = "remove_network", id = netName, attachedContainers = attachedCount, message = "Pass confirm=true to remove this network." });
    if (await RequireStepUpResultAsync(ctx, $"remove network '{netName}'", ct) is { } stepUp) return stepUp;
    await client.RemoveNetworkAsync(id, ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "network.remove",
        Target = netName,
        Detail = id != netName ? $"id={ShortDockerHex(id)}" : null,
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Ok(new { removed = true, id = netName });
});

var registries = app.MapGroup("/api/registries").RequireAuthorization("eh-admin");
registries.MapGet("/", async (CancellationToken ct) =>
    Results.Json((await store.GetRegistriesAsync(ct)).Select(r => new
    {
        r.Id, r.Name, r.Url, r.Username, r.IgnoreSslErrors, r.IsDefault, hasPassword = !string.IsNullOrEmpty(r.EncryptedPassword)
    })));
registries.MapPost("/", async (HttpContext ctx) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<RegistryRequest>(cancellationToken: ctx.RequestAborted);
    if (body is null) return Results.BadRequest();
    var registry = new Registry
    {
        Id = body.Id ?? 0, Name = body.Name, Url = body.Url, Username = body.Username,
        IgnoreSslErrors = body.IgnoreSslErrors, IsDefault = body.IsDefault
    };
    if (!string.IsNullOrEmpty(body.Password)) registry.EncryptedPassword = vault.EncryptString(body.Password);
    else if (body.Id is not null)
    {
        var existing = await store.GetRegistryByIdAsync(body.Id.Value, ctx.RequestAborted);
        registry.EncryptedPassword = existing?.EncryptedPassword;
    }
    await store.UpsertRegistryAsync(registry, ctx.RequestAborted);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "registry.save",
        Target = registry.Name,
        Detail = registry.Url,
        Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    return Results.Json(new { registry.Id });
});
registries.MapDelete("/{id:long}", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    if (await RequireStepUpResultAsync(ctx, $"delete registry #{id}", ct) is { } stepUp) return stepUp;
    await store.DeleteRegistryAsync(id, ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "registry.delete",
        Target = $"registry #{id}",
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Ok(new { deleted = true });
});

// ── Docker hosts ─────────────────────────────────────────────────────────────
var hosts = app.MapGroup("/api/hosts").RequireAuthorization("eh-admin");
hosts.MapGet("/", async (CancellationToken ct) =>
    Results.Json((await store.GetDockerHostsAsync(ct)).Select(h => new
    {
        h.Id, h.Name, Kind = h.Kind.ToString(), h.Endpoint, h.Enabled, h.WakeOnLanMac,
        h.LastSeenAt, h.LastError
    })));
hosts.MapPost("/", async (HttpContext ctx) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<DockerHostRequest>(cancellationToken: ctx.RequestAborted);
    if (body is null) return Results.BadRequest();
    var host = new DockerHost
    {
        Id = body.Id ?? 0, Name = body.Name, Endpoint = body.Endpoint,
        Kind = Enum.TryParse<DockerHostKind>(body.Kind, true, out var k) ? k : DockerHostKind.UnixSocket,
        Enabled = body.Enabled, WakeOnLanMac = body.WakeOnLanMac, WakeOnLanBroadcast = body.WakeOnLanBroadcast,
        ClientCertPem = body.ClientCertPem, ClientKeyPem = vault.ProtectSecret(body.ClientKeyPem), CaCertPem = body.CaCertPem
    };
    if (host.Kind != DockerHostKind.UnixSocket)
        host.Endpoint = DockerSocketClient.NormalizeEndpoint(host.Endpoint);
    // The UI never receives the certificate PEMs (they are [JsonIgnore]), so a blank field on
    // edit means "keep what is stored" rather than "clear it".
    if (host.Id != 0 && await store.GetDockerHostByIdAsync(host.Id, ctx.RequestAborted) is { } previous)
    {
        if (string.IsNullOrEmpty(host.ClientCertPem)) host.ClientCertPem = previous.ClientCertPem;
        if (string.IsNullOrEmpty(host.ClientKeyPem)) host.ClientKeyPem = previous.ClientKeyPem;
        if (string.IsNullOrEmpty(host.CaCertPem)) host.CaCertPem = previous.CaCertPem;
    }
    await store.UpsertDockerHostAsync(host, ctx.RequestAborted);
    dockerFactory.Invalidate(host.Id);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "host.save",
        Target = host.Name,
        Detail = $"{host.Kind}:{host.Endpoint}",
        Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    return Results.Json(new { host.Id });
});
hosts.MapDelete("/{id:long}", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    var existing = await store.GetDockerHostByIdAsync(id, ct);
    if (existing is null) return Results.NotFound(new { error = $"Host #{id} not found." });
    if (existing.Kind == DockerHostKind.UnixSocket)
        return Results.Conflict(new { error = "The local Docker host that owns DockManager cannot be deleted." });
    if (await RequireStepUpResultAsync(ctx, $"delete Docker host #{id}", ct) is { } stepUp) return stepUp;
    await store.DeleteDockerHostAsync(id, ct);
    dockerFactory.Invalidate(id);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "host.delete",
        Target = existing.Name,
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Ok(new { deleted = true });
});
hosts.MapPost("/{id:long}/test", async (long id, CancellationToken ct) =>
{
    var client = await dockerFactory.GetAsync(id, ct);
    var ok = await client.PingAsync(ct);
    return Results.Json(new { online = ok });
});
hosts.MapPost("/{id:long}/wake", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    var host = await store.GetDockerHostByIdAsync(id, ct);
    if (host?.WakeOnLanMac is null) return Results.BadRequest(new { error = "No Wake-on-LAN MAC configured." });
    var ok = await wol.WakeAsync(host.WakeOnLanMac, host.WakeOnLanBroadcast ?? "255.255.255.255", host.WakeOnLanPort, ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "host.wake",
        Target = host.Name,
        Detail = host.WakeOnLanMac,
        Success = ok,
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Json(new { sent = ok });
});
hosts.MapPost("/agent/enroll", async (HttpContext ctx) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<EnrollRequest>(cancellationToken: ctx.RequestAborted);
    if (string.IsNullOrWhiteSpace(body?.Name)) return Results.BadRequest(new { error = "name required" });
    var port = body.Port ?? 2376;
    var (cert, certPem, keyPem) = certificateManager.IssueClientCertificate(body.Name);
    // The agent presents a CA-issued server certificate; DockManager already trusts that CA,
    // so the mTLS handshake validates in both directions without any host-level trust setup.
    var (_, serverCertPem, serverKeyPem) = certificateManager.IssueAgentServerCertificate(
        body.Name, dnsNames: string.IsNullOrWhiteSpace(body.Host) ? null : new[] { body.Host.Trim() });
    var composeSnippet = EhAgent.BuildAgentCompose(body.Name, serverCertPem, serverKeyPem,
        certificateManager.CaCertificatePem, port);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "host.agent.enroll",
        Target = body.Name,
        Detail = $"port={port}, thumbprint={cert.Thumbprint}",
        Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    return Results.Json(new
    {
        commonName = body.Name,
        thumbprint = cert.Thumbprint,
        clientCertificatePem = certPem,
        clientKeyPem = keyPem,
        serverCertificatePem = serverCertPem,
        serverKeyPem = serverKeyPem,
        caCertificatePem = certificateManager.CaCertificatePem,
        endpoint = $"https://{body.Host ?? "agent-host"}:{port}",
        compose = composeSnippet
    });
});

// ── Host Monitor metrics, history, capabilities & alerts (P5.5) ──────────────
hosts.MapGet("/{id:long}/capabilities", async (long id, HostMetricsCollector collector, CancellationToken ct) =>
    Results.Json(await collector.GetCapabilitiesAsync(id == 0 ? null : id, ct)));

hosts.MapGet("/{id:long}/metrics", async (long id, HostMetricsCollector collector, CancellationToken ct) =>
{
    var sample = await collector.SampleOnceAsync(id == 0 ? null : id, ct);
    var (_, rules) = await collector.GetAlertRulesAsync(sample.HostId, ct);
    var alertItems = collector.EvaluateAlertItems(sample, rules);
    var alerts = alertItems.Select(a => a.Message).ToList();
    return Results.Json(new { sample, alerts, alertItems });
});

hosts.MapGet("/{id:long}/metrics/history", async (long id, HttpContext ctx, HostMetricsCollector collector, CancellationToken ct) =>
{
    var range = HostMetricsCollector.NormalizeHistoryRange(ctx.Request.Query["range"].FirstOrDefault(), "15m");
    var (resolvedHostId, sinceUtc, points) = await collector.GetHistoryWithMetaAsync(id == 0 ? null : id, range, ct);
    return Results.Json(new { hostId = resolvedHostId, range, sinceUtc, points });
});

hosts.MapGet("/{id:long}/processes", async (long id, HttpContext ctx, HostMetricsCollector collector, CancellationToken ct) =>
{
    var sample = await collector.SampleOnceAsync(id == 0 ? null : id, ct);
    if (!sample.Capabilities.Processes.Available || sample.Processes is null)
        return Results.Json(new { available = false, reason = sample.Capabilities.Processes.Reason, processes = Array.Empty<object>() });
    var sort = ctx.Request.Query["sort"].FirstOrDefault() ?? "name";
    var filter = ctx.Request.Query["filter"].FirstOrDefault()?.Trim();
    var limit = int.TryParse(ctx.Request.Query["limit"].FirstOrDefault(), out var l) ? Math.Clamp(l, 1, 50) : 50;
    IEnumerable<HostProcessSample> filtered = sample.Processes;
    if (!string.IsNullOrEmpty(filter))
        filtered = filtered.Where(p =>
            p.Name.Contains(filter, StringComparison.OrdinalIgnoreCase)
            || p.User.Contains(filter, StringComparison.OrdinalIgnoreCase)
            || p.Pid.ToString(System.Globalization.CultureInfo.InvariantCulture).Contains(filter, StringComparison.OrdinalIgnoreCase)
            || p.State.Contains(filter, StringComparison.OrdinalIgnoreCase));
    IEnumerable<HostProcessSample> ordered = sort.ToLowerInvariant() switch
    {
        "name" => filtered.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase).ThenBy(p => p.Pid),
        "pid" => filtered.OrderBy(p => p.Pid),
        "user" => filtered.OrderBy(p => p.User, StringComparer.OrdinalIgnoreCase).ThenBy(p => p.Name, StringComparer.OrdinalIgnoreCase),
        "mem" => filtered.OrderByDescending(p => p.MemPercent),
        "rss" => filtered.OrderByDescending(p => p.RssBytes),
        "threads" => filtered.OrderByDescending(p => p.Threads),
        _ => filtered.OrderByDescending(p => p.CpuPercent)
    };
    return Results.Json(new { available = true, processes = ordered.Take(limit) });
});

hosts.MapGet("/{id:long}/sensors", async (long id, HostMetricsCollector collector, CancellationToken ct) =>
{
    var sample = await collector.SampleOnceAsync(id == 0 ? null : id, ct);
    return Results.Json(new { available = sample.Capabilities.Sensors.Available, reason = sample.Capabilities.Sensors.Reason, sensors = sample.Sensors ?? Array.Empty<HostSensorSample>() });
});

hosts.MapGet("/{id:long}/disks", async (long id, HostMetricsCollector collector, CancellationToken ct) =>
{
    var sample = await collector.SampleOnceAsync(id == 0 ? null : id, ct);
    return Results.Json(new
    {
        diskIoAvailable = sample.Capabilities.DiskIo.Available,
        mountsAvailable = sample.Capabilities.Mounts.Available,
        mountsReason = sample.Capabilities.Mounts.Reason,
        diskIo = sample.DiskIo ?? Array.Empty<HostDiskIoSample>(),
        mounts = sample.Mounts ?? Array.Empty<HostMountSample>()
    });
});

hosts.MapGet("/{id:long}/network", async (long id, HostMetricsCollector collector, CancellationToken ct) =>
{
    var sample = await collector.SampleOnceAsync(id == 0 ? null : id, ct);
    return Results.Json(new
    {
        available = sample.Capabilities.Network.Available,
        reason = sample.Capabilities.Network.Reason,
        interfaces = sample.Network ?? Array.Empty<HostNetworkSample>()
    });
});

hosts.MapGet("/{id:long}/alert-rules", async (long id, HostMetricsCollector collector, CancellationToken ct) =>
{
    var (_, rules) = await collector.GetAlertRulesAsync(id == 0 ? null : id, ct);
    return Results.Json(rules);
});

hosts.MapPut("/{id:long}/alert-rules", async (long id, HttpContext ctx, HostMetricsCollector collector, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<HostAlertRules>(cancellationToken: ct);
    if (body is null) return Results.BadRequest();
    var resolvedId = await collector.SaveAlertRulesAsync(id == 0 ? null : id, body, ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "host.alert_rules.save", Target = $"host:{resolvedId}", Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Ok(new { saved = true, hostId = resolvedId });
});

hosts.MapPost("/{id:long}/processes/{pid:int}/signal", async (long id, int pid, HttpContext ctx, HostMetricsCollector collector, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<ProcessSignalRequest>(cancellationToken: ct);
    var signal = body?.Signal ?? "SIGTERM";
    var confirm = body?.Confirm == true || ctx.Request.Query["confirm"].FirstOrDefault() is "1" or "true";
    if (!confirm)
        return Results.Json(new { dryRun = true, action = "signal_host_process", hostId = id, pid, signal, message = "Pass confirm=true to send signal." });
    if (await RequireStepUpResultAsync(ctx, $"send {signal} to PID {pid} on host {id}", ct) is { } stepUp) return stepUp;
    DockerHost? host = id > 0 ? await store.GetDockerHostByIdAsync(id, ct) : null;
    DockerSocketClient? client = host is not null ? await dockerFactory.GetAsync(host.Id, ct) : null;
    var source = collector.GetSourceFor(host, client);
    var ok = await source.SignalProcessAsync(pid, signal, ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "host.process.signal", Target = $"host:{id}/pid:{pid}", Detail = signal, Success = ok, Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Json(new { ok, pid, signal });
});

// ── Kubernetes clusters ──────────────────────────────────────────────────────
var clusters = app.MapGroup("/api/clusters").RequireAuthorization("eh-admin");
clusters.MapGet("/", async (CancellationToken ct) =>
    Results.Json((await store.GetKubeClustersAsync(ct)).Select(c => new
    {
        c.Id, c.Name, c.Enabled, c.ServerUrl, c.Context, c.LastSeenAt, c.LastError
    })));
clusters.MapPost("/", async (HttpContext ctx) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<KubeClusterRequest>(cancellationToken: ctx.RequestAborted);
    if (body is null) return Results.BadRequest();
    var cluster = new KubeCluster
    {
        Id = body.Id ?? 0, Name = body.Name, Enabled = body.Enabled,
        KubeConfigYaml = vault.ProtectSecret(body.KubeConfigYaml), Token = vault.ProtectSecret(body.Token),
        ClientCertPem = body.ClientCertPem, ClientKeyPem = vault.ProtectSecret(body.ClientKeyPem),
        CaCertPem = body.CaCertPem, ServerUrl = body.ServerUrl, Context = body.Context
    };
    if (cluster.Id != 0 && await store.GetKubeClusterByIdAsync(cluster.Id, ctx.RequestAborted) is { } prevCluster)
    {
        if (string.IsNullOrEmpty(cluster.KubeConfigYaml)) cluster.KubeConfigYaml = prevCluster.KubeConfigYaml;
        if (string.IsNullOrEmpty(cluster.Token)) cluster.Token = prevCluster.Token;
        if (string.IsNullOrEmpty(cluster.ClientCertPem)) cluster.ClientCertPem = prevCluster.ClientCertPem;
        if (string.IsNullOrEmpty(cluster.ClientKeyPem)) cluster.ClientKeyPem = prevCluster.ClientKeyPem;
        if (string.IsNullOrEmpty(cluster.CaCertPem)) cluster.CaCertPem = prevCluster.CaCertPem;
    }
    await store.UpsertKubeClusterAsync(cluster, ctx.RequestAborted);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "cluster.save",
        Target = cluster.Name,
        Detail = cluster.ServerUrl,
        Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    return Results.Json(new { cluster.Id });
});
clusters.MapDelete("/{id:long}", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    if (await RequireStepUpResultAsync(ctx, $"delete Kubernetes cluster #{id}", ct) is { } stepUp) return stepUp;
    await store.DeleteKubeClusterAsync(id, ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "cluster.delete",
        Target = $"cluster #{id}",
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Ok(new { deleted = true });
});
clusters.MapPost("/{id:long}/test", async (long id, CancellationToken ct) =>
{
    var cluster = await store.GetKubeClusterByIdAsync(id, ct);
    if (cluster is null) return Results.NotFound();
    return Results.Json(new { online = await kube.TestAsync(cluster, ct) });
});
clusters.MapGet("/{id:long}/pods", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    var cluster = await store.GetKubeClusterByIdAsync(id, ct) ?? throw new InvalidOperationException("Cluster not found");
    return Results.Json(await kube.ListPodsAsync(cluster, ctx.Request.Query["namespace"].FirstOrDefault(), ct));
});
clusters.MapGet("/{id:long}/deployments", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    var cluster = await store.GetKubeClusterByIdAsync(id, ct) ?? throw new InvalidOperationException("Cluster not found");
    return Results.Json(await kube.ListDeploymentsAsync(cluster, ctx.Request.Query["namespace"].FirstOrDefault(), ct));
});
clusters.MapGet("/{id:long}/services", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    var cluster = await store.GetKubeClusterByIdAsync(id, ct) ?? throw new InvalidOperationException("Cluster not found");
    return Results.Json(await kube.ListServicesAsync(cluster, ctx.Request.Query["namespace"].FirstOrDefault(), ct));
});
clusters.MapGet("/{id:long}/httproutes", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    var cluster = await store.GetKubeClusterByIdAsync(id, ct) ?? throw new InvalidOperationException("Cluster not found");
    return Results.Json(await kube.ListHttpRoutesAsync(cluster, ctx.Request.Query["namespace"].FirstOrDefault(), ct));
});
clusters.MapGet("/{id:long}/statefulsets", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    var cluster = await store.GetKubeClusterByIdAsync(id, ct) ?? throw new InvalidOperationException("Cluster not found");
    return Results.Json(await kube.ListStatefulSetsAsync(cluster, ctx.Request.Query["namespace"].FirstOrDefault(), ct));
});
clusters.MapGet("/{id:long}/daemonsets", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    var cluster = await store.GetKubeClusterByIdAsync(id, ct) ?? throw new InvalidOperationException("Cluster not found");
    return Results.Json(await kube.ListDaemonSetsAsync(cluster, ctx.Request.Query["namespace"].FirstOrDefault(), ct));
});
clusters.MapGet("/{id:long}/jobs", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    var cluster = await store.GetKubeClusterByIdAsync(id, ct) ?? throw new InvalidOperationException("Cluster not found");
    return Results.Json(await kube.ListJobsAsync(cluster, ctx.Request.Query["namespace"].FirstOrDefault(), ct));
});
clusters.MapGet("/{id:long}/cronjobs", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    var cluster = await store.GetKubeClusterByIdAsync(id, ct) ?? throw new InvalidOperationException("Cluster not found");
    return Results.Json(await kube.ListCronJobsAsync(cluster, ctx.Request.Query["namespace"].FirstOrDefault(), ct));
});
clusters.MapGet("/{id:long}/configmaps", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    var cluster = await store.GetKubeClusterByIdAsync(id, ct) ?? throw new InvalidOperationException("Cluster not found");
    return Results.Json(await kube.ListConfigMapsAsync(cluster, ctx.Request.Query["namespace"].FirstOrDefault(), ct));
});
clusters.MapGet("/{id:long}/secrets", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    var cluster = await store.GetKubeClusterByIdAsync(id, ct) ?? throw new InvalidOperationException("Cluster not found");
    return Results.Json(await kube.ListSecretsMetadataAsync(cluster, ctx.Request.Query["namespace"].FirstOrDefault(), ct));
});
clusters.MapGet("/{id:long}/ingresses", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    var cluster = await store.GetKubeClusterByIdAsync(id, ct) ?? throw new InvalidOperationException("Cluster not found");
    return Results.Json(await kube.ListIngressesAsync(cluster, ctx.Request.Query["namespace"].FirstOrDefault(), ct));
});
clusters.MapGet("/{id:long}/nodes", async (long id, CancellationToken ct) =>
{
    var cluster = await store.GetKubeClusterByIdAsync(id, ct) ?? throw new InvalidOperationException("Cluster not found");
    return Results.Json(await kube.ListNodesAsync(cluster, ct));
});
clusters.MapGet("/{id:long}/pvcs", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    var cluster = await store.GetKubeClusterByIdAsync(id, ct) ?? throw new InvalidOperationException("Cluster not found");
    return Results.Json(await kube.ListPvcsAsync(cluster, ctx.Request.Query["namespace"].FirstOrDefault(), ct));
});
clusters.MapGet("/{id:long}/events", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    var cluster = await store.GetKubeClusterByIdAsync(id, ct) ?? throw new InvalidOperationException("Cluster not found");
    return Results.Json(await kube.ListEventsAsync(cluster, ctx.Request.Query["namespace"].FirstOrDefault(), ct));
});
clusters.MapGet("/{id:long}/yaml", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    var cluster = await store.GetKubeClusterByIdAsync(id, ct);
    if (cluster is null) return Results.NotFound();
    var kind = ctx.Request.Query["kind"].FirstOrDefault() ?? "Deployment";
    var ns = ctx.Request.Query["namespace"].FirstOrDefault() ?? "default";
    var name = ctx.Request.Query["name"].FirstOrDefault() ?? "";
    if (string.IsNullOrWhiteSpace(name)) return Results.BadRequest(new { error = "name is required." });
    try
    {
        var yaml = await kube.GetResourceYamlAsync(cluster, kind, ns, name, ct);
        return Results.Json(new { kind, @namespace = ns, name, yaml });
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});
clusters.MapPost("/{id:long}/namespaces", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<KubeNamespaceRequest>(cancellationToken: ct);
    if (body is null || string.IsNullOrWhiteSpace(body.Name))
        return Results.BadRequest(new { error = "name is required" });
    var cluster = await store.GetKubeClusterByIdAsync(id, ct) ?? throw new InvalidOperationException("Cluster not found");
    var ok = await kube.CreateNamespaceAsync(cluster, body.Name.Trim(), ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "cluster.namespace.create", Target = $"{cluster.Name}/{body.Name.Trim()}", Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Json(new { ok });
});
clusters.MapDelete("/{id:long}/pods/{ns}/{name}", async (long id, string ns, string name, HttpContext ctx, CancellationToken ct) =>
{
    var confirm = ctx.Request.Query["confirm"].FirstOrDefault() is "1" or "true";
    if (!confirm)
        return Results.Json(new { dryRun = true, action = "delete_pod", namespaceName = ns, name, message = "Pass confirm=true to delete this pod." });
    var cluster = await store.GetKubeClusterByIdAsync(id, ct) ?? throw new InvalidOperationException("Cluster not found");
    var ok = await kube.DeletePodAsync(cluster, name, ns, ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "cluster.pod.delete", Target = $"{cluster.Name}/{ns}/{name}", Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Json(new { ok });
});
clusters.MapDelete("/{id:long}/deployments/{ns}/{name}", async (long id, string ns, string name, HttpContext ctx, CancellationToken ct) =>
{
    var confirm = ctx.Request.Query["confirm"].FirstOrDefault() is "1" or "true";
    if (!confirm)
        return Results.Json(new { dryRun = true, action = "delete_deployment", namespaceName = ns, name, message = "Pass confirm=true to delete this deployment." });
    if (await RequireStepUpResultAsync(ctx, $"delete deployment {ns}/{name}", ct) is { } stepUp) return stepUp;
    var cluster = await store.GetKubeClusterByIdAsync(id, ct) ?? throw new InvalidOperationException("Cluster not found");
    var ok = await kube.DeleteDeploymentAsync(cluster, name, ns, ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "cluster.deployment.delete", Target = $"{cluster.Name}/{ns}/{name}", Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Json(new { ok });
});
clusters.MapPost("/{id:long}/statefulsets/{ns}/{name}/restart", async (long id, string ns, string name, HttpContext ctx, CancellationToken ct) =>
{
    var cluster = await store.GetKubeClusterByIdAsync(id, ct) ?? throw new InvalidOperationException("Cluster not found");
    var ok = await kube.RestartStatefulSetAsync(cluster, name, ns, ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "cluster.statefulset.restart", Target = $"{cluster.Name}/{ns}/{name}", Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Json(new { ok });
});
clusters.MapPost("/{id:long}/deployments/{ns}/{name}/image", async (long id, string ns, string name, HttpContext ctx, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<KubeImageRequest>(cancellationToken: ct);
    if (body is null || string.IsNullOrWhiteSpace(body.Image))
        return Results.BadRequest(new { error = "image is required" });
    var cluster = await store.GetKubeClusterByIdAsync(id, ct) ?? throw new InvalidOperationException("Cluster not found");
    var ok = await kube.SetDeploymentImageAsync(cluster, name, ns, body.Container, body.Image.Trim(), ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "cluster.deployment.set_image", Target = $"{cluster.Name}/{ns}/{name}", Detail = body.Image.Trim(), Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Json(new { ok });
});
clusters.MapGet("/{id:long}/namespaces", async (long id, CancellationToken ct) =>
{
    var cluster = await store.GetKubeClusterByIdAsync(id, ct) ?? throw new InvalidOperationException("Cluster not found");
    return Results.Json(await kube.ListNamespacesAsync(cluster, ct));
});
clusters.MapPost("/{id:long}/apply", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    var cluster = await store.GetKubeClusterByIdAsync(id, ct) ?? throw new InvalidOperationException("Cluster not found");
    var body = await ctx.Request.ReadFromJsonAsync<ApplyManifestRequest>(cancellationToken: ct);
    if (string.IsNullOrWhiteSpace(body?.Yaml)) return Results.BadRequest(new { error = "yaml required" });
    var applied = await kube.ApplyManifestAsync(cluster, body.Yaml, body.Namespace ?? "default", ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "cluster.apply",
        Target = $"{cluster.Name}/{body.Namespace ?? "default"}",
        Detail = $"applied={applied}",
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Json(new { applied });
});
clusters.MapPost("/{id:long}/deployments/{ns}/{name}/restart", async (long id, string ns, string name, HttpContext ctx, CancellationToken ct) =>
{
    var cluster = await store.GetKubeClusterByIdAsync(id, ct) ?? throw new InvalidOperationException("Cluster not found");
    var ok = await kube.RestartDeploymentAsync(cluster, name, ns, ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "cluster.deployment.restart",
        Target = $"{cluster.Name}/{ns}/{name}",
        Success = ok,
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Json(new { ok });
});
clusters.MapPost("/{id:long}/deployments/{ns}/{name}/scale", async (long id, string ns, string name, HttpContext ctx, CancellationToken ct) =>
{
    var cluster = await store.GetKubeClusterByIdAsync(id, ct) ?? throw new InvalidOperationException("Cluster not found");
    var body = await ctx.Request.ReadFromJsonAsync<ScaleRequest>(cancellationToken: ct);
    var replicas = body?.Replicas ?? 1;
    var ok = await kube.ScaleDeploymentAsync(cluster, name, ns, replicas, ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "cluster.deployment.scale",
        Target = $"{cluster.Name}/{ns}/{name}",
        Detail = $"replicas={replicas}",
        Success = ok,
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Json(new { ok });
});
clusters.MapGet("/{id:long}/pods/{ns}/{name}/logs", async (long id, string ns, string name, HttpContext ctx, CancellationToken ct) =>
{
    var cluster = await store.GetKubeClusterByIdAsync(id, ct) ?? throw new InvalidOperationException("Cluster not found");
    var podTimestamps = ctx.Request.Query["timestamps"].FirstOrDefault() is not "0" and not "false";
    var logs = await kube.GetPodLogsAsync(cluster, name, ns, ctx.Request.Query["container"].FirstOrDefault(), 500, ct, podTimestamps);
    return Results.Text(logs, "text/plain");
});

// ── Portal ───────────────────────────────────────────────────────────────────
var portal = app.MapGroup("/api/portal");
portal.MapGet("/uptime", async (PortalUptimeMonitor uptime, CancellationToken ct) =>
{
    var config = await uptime.GetConfigAsync(ct);
    var summaries = uptime.GetSummaries();
    return Results.Json(new { config, summaries });
}).RequireAuthorization("eh-authenticated");

portal.MapPut("/uptime", async (HttpContext ctx, PortalUptimeMonitor uptime, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<PortalUptimeConfig>(cancellationToken: ct);
    if (body is null) return Results.BadRequest();
    var saved = await uptime.SaveConfigAsync(body, ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "portal.uptime.config",
        Target = "uptime",
        Detail = $"enabled={saved.Enabled}, interval={saved.IntervalSeconds}s",
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Json(new { saved = true, config = saved });
}).RequireAuthorization("eh-admin");

portal.MapPost("/uptime/probe", async (PortalUptimeMonitor uptime, CancellationToken ct) =>
{
    var summaries = await uptime.ProbeAllNowAsync(ct);
    return Results.Json(new { summaries });
}).RequireAuthorization("eh-admin");

portal.MapGet("/apps", async (CancellationToken ct) => Results.Json(await store.GetPortalAppsAsync(ct)))
    .RequireAuthorization("eh-admin");
portal.MapPut("/apps", async (HttpContext ctx) =>
{
    var app = await ctx.Request.ReadFromJsonAsync<PortalApp>(cancellationToken: ctx.RequestAborted);
    if (app is null) return Results.BadRequest();
    app.Subdomain = app.Subdomain.Trim().Trim('/');
    if (string.IsNullOrWhiteSpace(app.Subdomain)) return Results.BadRequest();
    if (!string.IsNullOrWhiteSpace(app.ExternalUrl) && !UrlSecurity.IsSafeHttpUrl(app.ExternalUrl))
        return Results.BadRequest(new { error = "External URL must use http:// or https://." });
    if (!string.IsNullOrWhiteSpace(app.Icon) && !UrlSecurity.IsSafeHttpUrl(app.Icon) && !app.Icon.Trim().StartsWith('/'))
        return Results.BadRequest(new { error = "Icon must be an http(s) URL or relative path." });
    if (app.TargetPort is < 1 or > 65535)
        return Results.BadRequest(new { error = "Target port must be between 1 and 65535." });
    app.TargetScheme = string.Equals(app.TargetScheme?.Trim(), "https", StringComparison.OrdinalIgnoreCase) ? "https" : "http";
    app.ExpectedHost = string.IsNullOrWhiteSpace(app.ExpectedHost) ? null : app.ExpectedHost.Trim();
    if (app.ExpectedHost is not null && (app.ExpectedHost.Any(char.IsWhiteSpace) || app.ExpectedHost.Contains('/') || app.ExpectedHost.Contains("://", StringComparison.Ordinal)))
        return Results.BadRequest(new { error = "Expected host must be a hostname (optionally with :port), without scheme or path." });
    app.Manual = true;
    await store.UpsertPortalAppAsync(app, ctx.RequestAborted);
    services.GetRequiredService<PortalAppIconService>().Invalidate(app.Subdomain);
    await portalConfigurator.RebuildAsync(ctx.RequestAborted);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "portal.app.save",
        Target = app.Subdomain,
        Detail = $"{app.Name} ({app.Auth})",
        Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    return Results.Json(new { app.Id, app.Subdomain });
}).RequireAuthorization("eh-admin");
portal.MapDelete("/apps/{subdomain}", async (string subdomain, HttpContext ctx, CancellationToken ct) =>
{
    // DockManager's own entry is the management interface; never let a stray call remove it.
    var existing = await store.GetPortalAppBySubdomainAsync(subdomain, ct);
    if (existing is not null && PortalSelf.IsSelf(existing))
        return Results.Conflict(new { error = "DockManager's own portal app cannot be deleted." });
    if (await RequireStepUpResultAsync(ctx, $"delete portal app '{subdomain}'", ct) is { } stepUp) return stepUp;
    await store.DeletePortalAppAsync(subdomain, ct);
    await portalConfigurator.RebuildAsync(ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "portal.app.delete",
        Target = subdomain,
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Ok(new { deleted = true });
}).RequireAuthorization("eh-admin");
// Persists a manual order. The list is the subdomains in display order; each gets SortOrder = index.
// Reordering never flips an auto-discovered app to Manual.
portal.MapGet("/apps/{subdomain}/icon", async (string subdomain, HttpContext ctx, PortalAppIconService iconService, CancellationToken ct) =>
{
    var app = await store.GetPortalAppBySubdomainAsync(subdomain, ct);
    if (app is null) return Results.NotFound();
    var isAdmin = ctx.User.IsInRole(nameof(UserRole.Admin));
    var isAuth = ctx.User.Identity?.IsAuthenticated == true;
    var permitted = app.Auth switch
    {
        PortalAuthMode.Admin => isAdmin,
        PortalAuthMode.Sso => isAuth,
        _ => true
    };
    if (!permitted) return Results.Unauthorized();
    var icon = await iconService.GetDefaultIconAsync(app, ct);
    if (icon is null) return Results.NotFound();
    ctx.Response.Headers.CacheControl = "private, max-age=300";
    return Results.File(icon.Value.Bytes, icon.Value.ContentType);
});

portal.MapGet("/apps/{subdomain}/logs", (string subdomain, HttpContext ctx, PortalProxyLogService proxyLogs) =>
{
    var limit = int.TryParse(ctx.Request.Query["limit"], out var l) ? Math.Clamp(l, 1, 250) : 100;
    return Results.Json(proxyLogs.GetLogs(subdomain, limit));
}).RequireAuthorization("eh-admin");

portal.MapDelete("/apps/{subdomain}/logs", async (string subdomain, HttpContext ctx, PortalProxyLogService proxyLogs, CancellationToken ct) =>
{
    proxyLogs.Clear(subdomain);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "portal.logs.clear",
        Target = subdomain,
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Ok(new { cleared = true });
}).RequireAuthorization("eh-admin");

portal.MapPost("/apps/reorder", async (HttpContext ctx, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<ReorderRequest>(cancellationToken: ct);
    if (body?.Order is null || body.Order.Count == 0)
        return Results.BadRequest(new { error = "order required" });
    var updated = 0;
    for (var index = 0; index < body.Order.Count; index++)
    {
        var app = await store.GetPortalAppBySubdomainAsync(body.Order[index], ct);
        if (app is null) continue;
        app.SortOrder = index;
        await store.UpsertPortalAppAsync(app, ct);
        updated++;
    }
    await portalConfigurator.RebuildAsync(ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "portal.reorder",
        Target = $"{updated} apps",
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Ok(new { reordered = updated });
}).RequireAuthorization("eh-admin");
portal.MapPost("/refresh", async (HttpContext ctx, CancellationToken ct) =>
{
    var discovery = services.GetRequiredService<PortalDiscoveryService>();
    await discovery.ReconcileAsync(ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "portal.refresh",
        Target = "portal",
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Ok(new { refreshed = true });
}).RequireAuthorization("eh-admin");

// Available (not-yet-catalogued) apps for one Docker host or Kubernetes cluster, used by the
// Portal's bulk-add dialog. The client passes exactly one of hostId / clusterId.
portal.MapGet("/available", async (HttpContext ctx, CancellationToken ct) =>
{
    var candidates = services.GetRequiredService<PortalCandidateService>();
    var hostId = ctx.Request.Query["hostId"].FirstOrDefault();
    var clusterId = ctx.Request.Query["clusterId"].FirstOrDefault();
    if (long.TryParse(hostId, out var hid))
    {
        var result = await candidates.ForDockerHostAsync(hid, ct);
        return result is null ? Results.NotFound(new { error = "Docker host not found" }) : Results.Json(result);
    }
    if (long.TryParse(clusterId, out var cid))
    {
        var result = await candidates.ForClusterAsync(cid, ct);
        return result is null ? Results.NotFound(new { error = "Cluster not found" }) : Results.Json(result);
    }
    return Results.BadRequest(new { error = "hostId or clusterId is required" });
}).RequireAuthorization("eh-admin");

// Bulk-add manual portal apps (the "Add selected" action of the available-apps dialog). Any
// empty or duplicate subdomain rejects the whole batch so nothing is half-added.
portal.MapPost("/apps/bulk", async (HttpContext ctx, CancellationToken ct) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<BulkPortalAppsRequest>(cancellationToken: ct);
    if (body?.Apps is null || body.Apps.Count == 0)
        return Results.BadRequest(new { error = "apps required" });
    var candidates = services.GetRequiredService<PortalCandidateService>();
    var result = await candidates.AddBulkAsync(body.Apps, ct);
    if (result.Conflicts.Count > 0)
        return Results.Conflict(new { error = "Subdomain already in use or invalid", conflicts = result.Conflicts });
    await portalConfigurator.RebuildAsync(ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "portal.bulk_add",
        Target = string.Join(",", body.Apps.Select(a => PortalDiscoveryService.Slug(a.Subdomain ?? "")).Where(s => s.Length > 0)),
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Json(new { added = result.Added });
}).RequireAuthorization("eh-admin");

var portalStateCacheLock = new SemaphoreSlim(1, 1);
DateTimeOffset portalStateCacheAt = DateTimeOffset.MinValue;
Dictionary<string, string> portalStateCache = new(StringComparer.OrdinalIgnoreCase);

async Task<Dictionary<string, string>> GetPortalContainerStatesAsync(CancellationToken ct)
{
    if ((DateTimeOffset.UtcNow - portalStateCacheAt).TotalSeconds < 3) return portalStateCache;
    if (!await portalStateCacheLock.WaitAsync(TimeSpan.FromMilliseconds(250), ct)) return portalStateCache;
    try
    {
        if ((DateTimeOffset.UtcNow - portalStateCacheAt).TotalSeconds < 3) return portalStateCache;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromMilliseconds(1500));
        var client = await dockerFactory.GetDefaultAsync(timeout.Token);
        using var doc = await client.ListContainersAsync(true, timeout.Token);
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (doc.RootElement.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in doc.RootElement.EnumerateArray())
            {
                var state = item.TryGetProperty("State", out var st) ? st.GetString() : null;
                if (string.IsNullOrWhiteSpace(state)) continue;
                if (item.TryGetProperty("Id", out var idEl) && idEl.GetString() is { Length: > 0 } cid)
                    map[cid] = state;
                if (item.TryGetProperty("Names", out var namesEl) && namesEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (var n in namesEl.EnumerateArray())
                    {
                        var clean = n.GetString()?.TrimStart('/');
                        if (!string.IsNullOrEmpty(clean)) map[clean] = state;
                    }
                }
            }
        }
        portalStateCache = map;
        portalStateCacheAt = DateTimeOffset.UtcNow;
    }
    catch
    {
        /* best effort — never stall /api/portal/landing if Docker is slow or unavailable */
    }
    finally { portalStateCacheLock.Release(); }
    return portalStateCache;
}

portal.MapGet("/landing", async (HttpContext ctx, CancellationToken ct) =>
{
    var isAdmin = ctx.User.IsInRole(nameof(UserRole.Admin));
    var isAuthed = ctx.User.Identity?.IsAuthenticated == true;
    // Hidden apps stay proxied (see PortalProxyConfigurator); they are only omitted from the
    // list unless an administrator asks for them via the Portal "Show hidden" toggle.
    var includeHidden = isAdmin
        && ctx.Request.Query["includeHidden"].FirstOrDefault() is "1" or "true";
    var apps = (await store.GetPortalAppsAsync(ct))
        .Where(a => includeHidden || !a.Hidden)
        .ToList();
    var visible = apps.Where(a => a.Auth switch
    {
        PortalAuthMode.Admin => isAdmin,
        PortalAuthMode.Sso => isAuthed,
        _ => true
    });
    var states = await GetPortalContainerStatesAsync(ct);
    string? StateFor(PortalApp app)
    {
        if (!string.IsNullOrWhiteSpace(app.ContainerName) && states.TryGetValue(app.ContainerName.TrimStart('/'), out var s1))
            return s1;
        if (!string.IsNullOrWhiteSpace(app.ContainerId) && states.TryGetValue(app.ContainerId, out var s2))
            return s2;
        return null;
    }
    // DockManager's own catalogue entry is flagged and protected — see PortalSelf.
    string UrlFor(PortalApp app) =>
        !string.IsNullOrWhiteSpace(app.ExternalUrl)
            ? app.ExternalUrl
            : PortalSelf.IsSelf(app)
                ? $"https://{portalConfigurator.PortalDomain}"
                : $"https://{portalConfigurator.PortalDomain}/{app.Subdomain}/";
    return Results.Json(new
    {
        domain = portalConfigurator.PortalDomain,
        authenticated = isAuthed,
        apps = visible.Select(a => new
        {
            a.Id, a.Subdomain, a.Name, a.Icon, a.Category, Auth = a.Auth.ToString(),
            Autoscale = a.Autoscale.ToString(),
            TargetPort = isAdmin ? a.TargetPort : null,
            TargetScheme = isAdmin ? a.TargetScheme : null,
            IgnoreSslErrors = isAdmin && a.IgnoreSslErrors,
            ExpectedHost = isAdmin ? a.ExpectedHost : null,
            ContainerName = isAdmin ? a.ContainerName : null,
            containerState = StateFor(a),
            a.ExternalUrl,
            a.SortOrder, a.Hidden, a.DisableOpen, a.Manual, a.AutoDiscovered, a.CreatedAt, a.UpdatedAt,
            self = PortalSelf.IsSelf(a), url = UrlFor(a)
        })
    });
}).AllowAnonymous();

// ── Webhooks ─────────────────────────────────────────────────────────────────
var webhooks = app.MapGroup("/api/webhooks").RequireAuthorization("eh-admin");
webhooks.MapGet("/", async (CancellationToken ct) =>
    Results.Json((await store.GetWebhooksAsync(ct)).Select(w => new
    {
        w.Id, w.Name, Kind = w.Kind.ToString(), w.Url, w.ChatId, w.Enabled, w.Events,
        hasSecret = !string.IsNullOrEmpty(w.Secret), w.LastFiredAt, w.LastStatus
    })));
webhooks.MapPost("/", async (HttpContext ctx) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<WebhookUpsertRequest>(cancellationToken: ctx.RequestAborted);
    if (body is null || string.IsNullOrWhiteSpace(body.Url)) return Results.BadRequest();
    var (urlOk, urlErr) = await UrlSecurity.ValidateOutboundUrlAsync(body.Url, allowPrivateNetworks: true, ctx.RequestAborted);
    if (!urlOk) return Results.BadRequest(new { error = urlErr ?? "Invalid webhook URL." });

    var existing = body.Id is > 0
        ? (await store.GetWebhooksAsync(ctx.RequestAborted)).FirstOrDefault(w => w.Id == body.Id.Value)
        : null;
    var hook = existing ?? new Webhook();
    hook.Id = body.Id ?? 0;
    hook.Name = body.Name ?? string.Empty;
    hook.Kind = Enum.TryParse<WebhookKind>(body.Kind, true, out var kind) ? kind : hook.Kind;
    hook.Url = body.Url.Trim();
    hook.ChatId = body.ChatId;
    hook.Enabled = body.Enabled ?? hook.Enabled;
    if (!string.IsNullOrWhiteSpace(body.Events)) hook.Events = body.Events;
    if (!string.IsNullOrEmpty(body.Secret)) hook.Secret = vault.ProtectSecret(body.Secret);
    await store.UpsertWebhookAsync(hook, ctx.RequestAborted);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "webhook.save",
        Target = hook.Name,
        Detail = $"{hook.Kind}:{hook.Url}",
        Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    return Results.Json(new { hook.Id });
});
webhooks.MapDelete("/{id:long}", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    if (await RequireStepUpResultAsync(ctx, $"delete webhook #{id}", ct) is { } stepUp) return stepUp;
    await store.DeleteWebhookAsync(id, ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "webhook.delete",
        Target = $"webhook #{id}",
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Ok(new { deleted = true });
});
webhooks.MapPost("/{id:long}/test", async (long id, HttpContext ctx, CancellationToken ct) =>
{
    var hooks = await store.GetWebhooksAsync(ct);
    var hook = hooks.FirstOrDefault(h => h.Id == id);
    if (hook is null) return Results.NotFound();
    // Test with the outbound secret decrypted in memory only.
    var result = await notifier.TestAsync(hook, ct);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "webhook.test",
        Target = hook.Name,
        Detail = result.LastStatus,
        Success = result.LastStatus?.StartsWith("OK", StringComparison.OrdinalIgnoreCase) == true || result.LastStatus?.Contains("200") == true,
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Json(new { result.LastStatus });
});

// ── Live provenance event feed (SSE) & recent ring ───────────────────────────
app.MapGet("/api/events/stream", (HttpContext ctx, HostMetricsCollector hostCollector, WebhookNotifier pushNotifier, CancellationToken ct) =>
{
    long? hostMetricsId = long.TryParse(ctx.Request.Query["hostId"].FirstOrDefault(), out var hid) ? hid : null;
    return TypedResults.ServerSentEvents(StreamingEndpoints.AuditAndHostEventsAsync(store, hostCollector, hostMetricsId, pushNotifier, ct));
}).RequireAuthorization("eh-admin");

app.MapGet("/api/events/recent", async (HttpContext ctx, EventRingBuffer ring, CancellationToken ct) =>
{
    await ring.EnsureSeededAsync(ct);
    long? sinceId = long.TryParse(ctx.Request.Query["sinceId"].FirstOrDefault(), out var s) ? s : null;
    var limit = int.TryParse(ctx.Request.Query["limit"].FirstOrDefault(), out var l) ? Math.Clamp(l, 1, EventRingBuffer.Capacity) : 100;
    var kind = ctx.Request.Query["kind"].FirstOrDefault();
    var level = ctx.Request.Query["level"].FirstOrDefault();
    var (events, latestId, truncated) = ring.GetRecent(sinceId, limit, kind, level);
    var nameLookup = await BuildAuditNameLookupAsync(events.Select(e => e.Target), ct);
    return Results.Json(new
    {
        latestId,
        truncated,
        events = events.Select(e =>
        {
            var enriched = AuditLogEnricher.Enrich(new AuditLog
            {
                Id = e.Id,
                Actor = e.Actor,
                ActorDetail = e.ActorDetail,
                Action = e.Action,
                Target = e.Target,
                Detail = e.Detail,
                Success = e.Success,
                Timestamp = e.Timestamp
            }, nameLookup);
            return new
            {
                id = e.Id,
                level = e.Level,
                kind = e.Kind,
                actor = e.Actor.ToString(),
                actorDetail = e.ActorDetail,
                action = e.Action,
                target = e.Target,
                displayTarget = enriched.DisplayTarget,
                title = enriched.Title,
                category = enriched.Category,
                explanation = enriched.Explanation,
                detail = e.Detail,
                success = e.Success,
                timestamp = e.Timestamp
            };
        })
    });
}).RequireAuthorization("eh-admin");

// ── HTTP fallback terminal (SSE + Long-Poll auto-downgrade for blocked WebSockets) ─
var terminal = app.MapGroup("/api/terminal").RequireAuthorization("eh-admin");

terminal.MapPost("/sessions", async (HttpContext ctx, CancellationToken ct) =>
{
    var uid = CurrentUserId(ctx) ?? 0;
    var body = await ctx.Request.ReadFromJsonAsync<TerminalSessionCreateRequest>(cancellationToken: ct);
    if (body is null) return Results.BadRequest(new { error = "Invalid request." });

    var kind = (body.Kind ?? "docker").Trim().ToLowerInvariant();
    var command = string.IsNullOrWhiteSpace(body.Cmd) ? new[] { "/bin/sh" } : ShellSplit(body.Cmd);
    HttpTerminalSession session;
    string target;
    if (kind == "k8s")
    {
        if (body.ClusterId is null || string.IsNullOrWhiteSpace(body.Namespace) || string.IsNullOrWhiteSpace(body.Pod))
            return Results.BadRequest(new { error = "clusterId, namespace and pod are required for k8s terminal." });
        var cluster = await store.GetKubeClusterByIdAsync(body.ClusterId.Value, ct);
        if (cluster is null) return Results.NotFound(new { error = "Cluster not found." });
        session = await terminalSessions.CreateK8sSessionAsync(
            uid, kube, cluster, body.Namespace, body.Pod, body.Container, command, ct);
        target = $"{cluster.Name}/{body.Namespace}/{body.Pod}";
    }
    else
    {
        if (string.IsNullOrWhiteSpace(body.ContainerId))
            return Results.BadRequest(new { error = "containerId is required for docker terminal." });
        var client = body.HostId.HasValue
            ? await dockerFactory.GetAsync(body.HostId.Value, ct)
            : await dockerFactory.GetDefaultAsync(ct);
        var (containerName, _) = await ResolveContainerAuditLabelAsync(client, body.ContainerId, ct);
        session = await terminalSessions.CreateDockerSessionAsync(uid, client, body.ContainerId, command, ct);
        target = containerName;
    }

    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "terminal.session.open",
        Target = target,
        Detail = $"HTTP fallback session {session.SessionId[..8]} ({string.Join(' ', command)})",
        Timestamp = DateTimeOffset.UtcNow
    }, ct);

    return Results.Json(new { sessionId = session.SessionId, label = session.Label });
});

terminal.MapGet("/sessions/{sid}/stream", async (string sid, HttpContext ctx, CancellationToken ct) =>
{
    var uid = CurrentUserId(ctx) ?? 0;
    if (!terminalSessions.TryGetOwned(sid, uid, out var session) || session is null)
    {
        ctx.Response.StatusCode = StatusCodes.Status404NotFound;
        return;
    }
    ctx.Response.Headers.ContentType = "text/event-stream; charset=utf-8";
    ctx.Response.Headers.CacheControl = "no-cache";
    ctx.Response.Headers["X-Accel-Buffering"] = "no";

    long seq = long.TryParse(ctx.Request.Query["afterSeq"].FirstOrDefault(), out var s) ? s : 0;
    await ctx.Response.WriteAsync(": connected\n\n", ct);
    await ctx.Response.Body.FlushAsync(ct);

    while (!ct.IsCancellationRequested)
    {
        var (chunks, closed) = await session.ReadChunksAsync(seq, TimeSpan.FromSeconds(15), ct);
        if (chunks.Count == 0 && !closed)
        {
            await ctx.Response.WriteAsync(": keepalive\n\n", ct);
            await ctx.Response.Body.FlushAsync(ct);
            continue;
        }
        foreach (var ch in chunks)
        {
            seq = Math.Max(seq, ch.Seq);
            var json = JsonSerializer.Serialize(new { seq = ch.Seq, b64 = ch.Base64Data });
            await ctx.Response.WriteAsync($"event: data\ndata: {json}\n\n", ct);
        }
        if (closed)
        {
            await ctx.Response.WriteAsync("event: close\ndata: {}\n\n", ct);
            await ctx.Response.Body.FlushAsync(ct);
            break;
        }
        await ctx.Response.Body.FlushAsync(ct);
    }
});

terminal.MapGet("/sessions/{sid}/poll", async (string sid, HttpContext ctx, CancellationToken ct) =>
{
    var uid = CurrentUserId(ctx) ?? 0;
    if (!terminalSessions.TryGetOwned(sid, uid, out var session) || session is null)
        return Results.NotFound(new { error = "Terminal session not found or expired." });
    long afterSeq = long.TryParse(ctx.Request.Query["afterSeq"].FirstOrDefault(), out var s) ? s : 0;
    var (chunks, closed) = await session.ReadChunksAsync(afterSeq, TimeSpan.FromSeconds(15), ct);
    return Results.Json(new
    {
        chunks = chunks.Select(c => new { seq = c.Seq, b64 = c.Base64Data }),
        closed
    });
});

terminal.MapPost("/sessions/{sid}/input", async (string sid, HttpContext ctx, CancellationToken ct) =>
{
    var uid = CurrentUserId(ctx) ?? 0;
    if (!terminalSessions.TryGetOwned(sid, uid, out var session) || session is null)
        return Results.NotFound(new { error = "Terminal session not found." });
    var body = await ctx.Request.ReadFromJsonAsync<TerminalInputRequest>(cancellationToken: ct);
    if (body is null) return Results.BadRequest();
    byte[] bytes;
    if (!string.IsNullOrEmpty(body.Base64Data))
        bytes = Convert.FromBase64String(body.Base64Data);
    else if (body.Data is not null)
        bytes = Encoding.UTF8.GetBytes(body.Data);
    else
        bytes = Array.Empty<byte>();
    if (bytes.Length > 0)
        await session.WriteInputAsync(bytes, ct);
    return Results.Ok(new { ok = true });
});

terminal.MapDelete("/sessions/{sid}", async (string sid, HttpContext ctx, CancellationToken ct) =>
{
    var uid = CurrentUserId(ctx) ?? 0;
    var closed = await terminalSessions.CloseAsync(sid, uid);
    if (!closed) return Results.NotFound();
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi,
        ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "terminal.session.close",
        Target = sid[..Math.Min(12, sid.Length)],
        Timestamp = DateTimeOffset.UtcNow
    }, ct);
    return Results.Ok(new { closed = true });
});

// ── WebSocket: Docker exec ───────────────────────────────────────────────────
app.Map("/ws/exec/{id}", async (HttpContext ctx, string id) =>
{
    if (!ctx.WebSockets.IsWebSocketRequest) { ctx.Response.StatusCode = StatusCodes.Status400BadRequest; return; }
    using var socket = await ctx.WebSockets.AcceptWebSocketAsync(
        new WebSocketAcceptContext { DangerousEnableCompression = true });
    var shell = ctx.Request.Query["cmd"].FirstOrDefault();
    var command = string.IsNullOrWhiteSpace(shell) ? new[] { "/bin/sh" } : ShellSplit(shell);
    var label = string.Join(' ', command);
    try
    {
        var client = await ClientForAsync(ctx, ctx.RequestAborted);
        var (containerName, _) = await ResolveContainerAuditLabelAsync(client, id, ctx.RequestAborted);
        await store.AddAuditAsync(new AuditLog
        {
            Actor = ActorKind.WebUi, ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
            Action = "container.exec", Target = containerName, Detail = label, Timestamp = DateTimeOffset.UtcNow
        }, ctx.RequestAborted);
        var session = await client.CreateExecAsync(id, command, true, ct: ctx.RequestAborted);
        await using var hijack = await client.StartExecAsync(session, ctx.RequestAborted);
        await WebSocketBridge.BridgeAsync(socket, hijack, ctx.RequestAborted, label);
    }
    catch (Exception ex)
    {
        await WebSocketBridge.TrySendTextAsync(socket, BuildExecError(ex, label));
        await WebSocketBridge.CloseAsync(socket, 4001, "exec-failed");
    }
}).RequireAuthorization("eh-admin");

// ── WebSocket: Kubernetes pod exec ───────────────────────────────────────────
app.Map("/ws/k8s-exec/{clusterId:long}/{ns}/{pod}", async (HttpContext ctx, long clusterId, string ns, string pod) =>
{
    if (!ctx.WebSockets.IsWebSocketRequest) { ctx.Response.StatusCode = StatusCodes.Status400BadRequest; return; }
    var cluster = await store.GetKubeClusterByIdAsync(clusterId, ctx.RequestAborted);
    if (cluster is null) { ctx.Response.StatusCode = StatusCodes.Status404NotFound; return; }
    var container = ctx.Request.Query["container"].FirstOrDefault() ?? "";
    var shell = ctx.Request.Query["cmd"].FirstOrDefault();
    var command = string.IsNullOrWhiteSpace(shell) ? new[] { "/bin/sh" } : ShellSplit(shell);
    await store.AddAuditAsync(new AuditLog
    {
        Actor = ActorKind.WebUi, ActorDetail = ctx.User.FindFirst(EhClaims.Username)?.Value,
        Action = "cluster.pod.exec", Target = $"{cluster.Name}/{ns}/{pod}", Detail = string.Join(' ', command),
        Timestamp = DateTimeOffset.UtcNow
    }, ctx.RequestAborted);
    using var upstream = await kube.ExecAsync(cluster, pod, ns, container, command, ctx.RequestAborted);
    using var socket = await ctx.WebSockets.AcceptWebSocketAsync(new WebSocketAcceptContext { DangerousEnableCompression = true });
    await WebSocketBridge.BridgeK8sAsync(socket, upstream, ctx.RequestAborted);
}).RequireAuthorization("eh-admin");

// ── MCP server endpoint ──────────────────────────────────────────────────────
app.MapGet("/mcp", () => Results.Json(new
{
    server = "eh.DockManager",
    protocol = "JSON-RPC 2.0 Streamable HTTP",
    transport = "POST /mcp with Authorization: Bearer ehdm_..."
}));

app.MapPost("/mcp", async (HttpContext ctx, CancellationToken ct) =>
{
    var authHeader = ctx.Request.Headers.Authorization.FirstOrDefault() ?? string.Empty;
    var bearer = authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)
        ? authHeader["Bearer ".Length..].Trim()
        : string.Empty;
    var key = await mcpKeys.ValidateAsync(bearer, ct);
    if (key is null) return Results.Json(new { error = "invalid_token" }, statusCode: StatusCodes.Status401Unauthorized);

    using var doc = await JsonDocument.ParseAsync(ctx.Request.Body, cancellationToken: ct);
    var response = await mcpServer.HandleAsync(doc.RootElement, key, ctx.RequestAborted);
    return response is null ? Results.Accepted() : Results.Content(response.ToJsonString(), "application/json");
}).RequireRateLimiting("mcp");

app.MapReverseProxy();

await app.RunAsync();

// ──────────────────────────────────────────────────────────────────────────────
// Startup helpers
// ──────────────────────────────────────────────────────────────────────────────
async Task EnsureLocalDockerHostAsync()
{
    var existing = await store.GetDockerHostsAsync();
    if (existing.Count > 0) return;
    await store.UpsertDockerHostAsync(new DockerHost
    {
        Name = "local",
        Kind = DockerHostKind.UnixSocket,
        Endpoint = "unix:///var/run/docker.sock",
        Enabled = true
    });
    startupLog.LogInformation("Seeded the local Docker host (unix:///var/run/docker.sock).");
}

static string[] ShellSplit(string command) => ComposeStackService.ShellSplit(command).ToArray();

/// <summary>The build-stamped, date-based version (yyyy.M.d.buildNumber) baked into the assembly
/// by the <c>ResolveBuildVersion</c> MSBuild target.</summary>
static string BuildVersion()
{
    var version = System.Reflection.Assembly.GetEntryAssembly()?.GetName().Version;
    if (version is null) return "1.0.0";
    var build = version.Build < 0 ? 0 : version.Build;
    var revision = version.Revision < 0 ? 0 : version.Revision;
    return $"{version.Major}.{version.Minor}.{build}.{revision}";
}

/// <summary>A version token derived from the built UI entry document, so a redeploy that ships new
/// static resources is detectable by an open client (which reloads and refreshes the worker).</summary>
static string ComputeAppVersion(string webRoot)
{
    try
    {
        var index = Path.Combine(webRoot, "index.html");
        if (!File.Exists(index)) return "1.0.0";
        var html = File.ReadAllText(index);
        using var sha = System.Security.Cryptography.SHA256.Create();
        var hash = sha.ComputeHash(Encoding.UTF8.GetBytes(html));
        return "1.0.0+" + Convert.ToHexString(hash)[..12].ToLowerInvariant();
    }
    catch
    {
        return "1.0.0";
    }
}

static string BuildExecError(Exception ex, string label)
{
    var raw = ex.Message ?? string.Empty;
    var noShell = raw.Contains("no such file or directory", StringComparison.OrdinalIgnoreCase)
        || raw.Contains("executable file not found", StringComparison.OrdinalIgnoreCase)
        || raw.Contains("stat /bin", StringComparison.OrdinalIgnoreCase)
        || raw.Contains("exec: \"", StringComparison.OrdinalIgnoreCase);
    var sb = new StringBuilder();
    sb.Append("\r\n\x1b[33m[exec] ")
      .Append(noShell ? "No usable shell was found in this container." : $"Could not start `{label}`.")
      .Append("\x1b[0m\r\n");
    if (noShell)
    {
        sb.Append("This image may be distroless and ship no shell (for example the DockManager container itself).\r\n");
        sb.Append("Try another interpreter from the Exec menu in Inspect: \x1b[36m/bin/bash\x1b[0m, \x1b[36m/bin/ash\x1b[0m, ")
          .Append("\x1b[36m/bin/busybox sh\x1b[0m.\r\n");
        sb.Append("If none exist, use \x1b[36mInspect \u2192 Files\x1b[0m to browse and download files instead.\r\n");
    }
    if (raw.Length > 0)
    {
        var trimmed = raw.Length > 500 ? raw[..500] + "\u2026" : raw;
        sb.Append("\x1b[90m").Append(trimmed.Replace("\r", string.Empty)).Append("\x1b[0m\r\n");
    }
    return sb.ToString();
}

// ──────────────────────────────────────────────────────────────────────────────
// Request/response DTOs
// ──────────────────────────────────────────────────────────────────────────────
internal sealed record LoginRequest(string Username, string Password, string? TotpCode);
internal sealed record ChangePasswordRequest(string CurrentPassword, string NewPassword, string? TotpCode);
internal sealed record TotpRequest(string Code);
internal sealed record TotpDisableRequest(string? Code);
internal sealed record OidcProviderUpdateRequest(bool Enabled, string? ClientId, string? ClientSecret,
    string? Authority, string? TenantId, string? DisplayName);
internal sealed record WebhookUpsertRequest(long? Id, string? Name, string? Kind, string Url, string? ChatId,
    string? Secret, bool? Enabled, string? Events);
internal sealed record PasskeyCompleteRequest(string FlowId, string Credential, string? Name);
internal sealed record PasskeyLoginBeginRequest(string? Username);
internal sealed record ApproveRequest(string? Role);
internal sealed record UpdateUserRequest(string? Role, bool? Disabled, long? CustomRoleId = null, bool ClearCustomRole = false, List<long>? TeamIds = null);
internal sealed record CreateUserRequest(string Username, string Password, string? Email, string? Role, long? CustomRoleId = null, List<long>? TeamIds = null);
internal sealed record SystemSettingsRequest(
    string? PortalDomain,
    string? LanIp,
    bool RegenerateCertificate,
    int? AuditRetentionDays = null,
    string? DefaultTheme = null,
    string? DefaultDensity = null);
internal sealed record TerminalSessionCreateRequest(
    string? Kind,
    string? ContainerId,
    long? HostId,
    long? ClusterId,
    string? Namespace,
    string? Pod,
    string? Container,
    string? Cmd);
internal sealed record TerminalInputRequest(string? Data, string? Base64Data);
internal sealed record CustomRoleRequest(string? Name, string? Description, string? Scopes);
internal sealed record TeamRequest(string? Name, string? Description, long? RoleId, string? Scopes, string? ExternalGroup, List<long>? MemberIds);
internal sealed record LlmProviderUpsertRequest(long? Id, string Name, string? Kind, string? BaseUrl, string Model,
    string? Region, string? AccessKeyId, string? ApiKey, string? SecretKey, string? SessionToken,
    bool IsDefault, bool Enabled, bool AllowToolExecution, string? McpScopeCap, int? MaxToolSteps);
internal sealed record AiProviderProbeRequest(long? Id, string? Kind, string? BaseUrl, string? Model,
    string? Region, string? AccessKeyId, string? ApiKey, string? SecretKey, string? SessionToken);
internal sealed record AiChatRequest(long? ProviderId, List<AiInputMessage> Messages, AiPageContext? Context);
internal sealed record AiConfirmRequest(string Token, bool Approved);
internal sealed record StackRollbackRequest(string? ImageId, string? ServiceName);
internal sealed record SelfRollbackRequest(string ImageId);
internal sealed record CreateKeyRequest(string Name, string? Scopes);
internal sealed record UpdateMcpKeyRequest(string? Name, bool? Enabled, string? Scopes);
internal sealed record RegenerateCertRequest
{
    public List<string>? DnsNames { get; init; }
    public List<string>? IpAddresses { get; init; }
}
internal sealed record ConvertRequest(string? Source, string? Name);
internal sealed record ImportRequest(string Name, string Url);
internal sealed record ValidateRequest(string? Yaml);
internal sealed record SecretRequest(string Name, string? Value, string? Stack = null);
internal sealed record SystemBackupRequest(bool Pin = false, string? Passphrase = null, bool IncludePki = false);
internal sealed record ContainerRenameRequest(string NewName);
internal sealed record ContainerResourceUpdateRequest(long? MemoryMb, double? Cpus, long? PidsLimit);
internal sealed record TemplateRenderRequest(string TemplateId, Dictionary<string, string>? Values);
internal sealed record VaultSecretCreateRequest(
    string Scope,
    string? StackName,
    string Name,
    VaultSecretKind Kind,
    string? Value,
    string? Description,
    List<string>? Tags,
    DateTimeOffset? ExpiresAt,
    int? RotationIntervalDays,
    VaultRotationHook DefaultHook,
    string? ChangeNote = null);
internal sealed record VaultSecretUpdateRequest(
    string? Value,
    VaultSecretKind? Kind,
    string? Description,
    List<string>? Tags,
    DateTimeOffset? ExpiresAt,
    bool ClearExpiresAt,
    int? RotationIntervalDays,
    VaultRotationHook? DefaultHook,
    string? ChangeNote,
    bool SyncNow = true);
internal sealed record VaultRevealRequest(int? Version = null);
internal sealed record VaultRollbackRequest(int Version, bool SyncNow = true);
internal sealed record VaultPruneVersionsRequest(int KeepLatest = 5);
internal sealed record VaultValidateRequest(VaultSecretKind Kind, string? Value);
internal sealed record VaultPassphraseRequest(string? Passphrase);
internal sealed record VaultSealModeRequest(bool EnableSealedMode, string? Passphrase);
internal sealed record VaultCaRotateRequest(int GraceDays = 7);
internal sealed record VaultBackupExportRequest(
    string Passphrase,
    string? ScopeFilter = null,
    List<string>? Stacks = null,
    bool IncludeHistory = true,
    bool IncludeBindings = true);
internal sealed record VaultBackupRestoreApiRequest(
    string ArchiveBase64,
    string Passphrase,
    VaultBackupConflictMode Mode = VaultBackupConflictMode.OverwriteAsNewVersion,
    bool SyncStacks = true);
internal sealed record VaultUnwrapRequest(string? WrappedToken);
internal sealed record SaveStackRequest
{
    public string Yaml { get; init; } = "";
    public string? Env { get; init; }
    public string? ChangeNote { get; init; }
    public bool? AutoUpdateEnabled { get; init; }
    public int? AutoUpdateIntervalMinutes { get; init; }
    public List<WeeklyScheduleSlot>? AutoUpdateSchedule { get; init; }
    public bool? PruneOldImages { get; init; }
    public int? KeepRollbackImages { get; init; }
    public bool? RollbackOnFailure { get; init; }
}
internal sealed record RestoreStackYamlRequest(bool Deploy = false, long? HostId = null);
internal sealed record StackActionRequest(string Action);
internal sealed record AutoUpdateRequest(bool Enabled, int IntervalMinutes, bool PruneOldImages, bool RollbackOnFailure,
    List<WeeklyScheduleSlot>? Schedule = null, int? KeepRollbackImages = null);
internal sealed record StackSettingsRequest(int StartDelayAfterRebootSeconds);
internal sealed record SelfUpdateRequest(bool Enabled, int IntervalMinutes, string? DailyTime,
    List<WeeklyScheduleSlot>? Schedule, bool PruneOldImages, int? KeepRollbackImages = null);
internal sealed record ContainerActionRequest(string Action);
internal sealed record RunContainerRequest(string Image, string? Name, string? Command, string[]? Env, string[]? Ports, string? RestartPolicy, bool? Start);
internal sealed record PullRequest(string Image, string? Tag, long? RegistryId);
internal sealed record BuildImageRequest(string Tag, string? Dockerfile, string? ContextTarBase64, bool NoCache = false);
internal sealed record TagImageRequest(string Repo, string? Tag);
internal sealed record RecreateContainerRequest(string? Image, List<string>? Env, List<string>? Ports, string? RestartPolicy);
internal sealed record KubeNamespaceRequest(string Name);
internal sealed record KubeImageRequest(string Image, string? Container = null);
internal sealed record ProcessSignalRequest(string? Signal, bool Confirm = false);
internal sealed record VolumeCreateRequest(string Name, string? Driver, Dictionary<string, string>? Labels, Dictionary<string, string>? DriverOpts);
internal sealed record NetworkCreateRequest(string Name, string? Driver, bool Internal = false, bool Attachable = true, string? Subnet = null, string? Gateway = null);
internal sealed record NetworkContainerRequest(string ContainerId, string? Ipv4Address = null, bool Force = false);
internal sealed record RegistryRequest(long? Id, string Name, string Url, string? Username, string? Password,
    bool IgnoreSslErrors, bool IsDefault);
internal sealed record DockerHostRequest(long? Id, string Name, string Endpoint, string Kind, bool Enabled,
    string? WakeOnLanMac, string? WakeOnLanBroadcast, string? ClientCertPem, string? ClientKeyPem, string? CaCertPem);
internal sealed record EnrollRequest(string Name, string? Host, int? Port);
internal sealed record KubeClusterRequest(long? Id, string Name, bool Enabled, string? KubeConfigYaml, string? Token,
    string? ClientCertPem, string? ClientKeyPem, string? CaCertPem, string ServerUrl, string? Context);
internal sealed record ApplyManifestRequest(string Yaml, string? Namespace);
internal sealed record ScaleRequest(int Replicas);
internal sealed record ReorderRequest(List<string>? Order);

/// <summary>One parsed Docker stats sample (CPU %, memory MB, network bytes).</summary>
internal readonly record struct ContainerMetric(string ContainerId, double CpuPercent, double MemoryMb,
    double MemoryLimitMb, long NetworkRxBytes, long NetworkTxBytes);

/// <summary>Per-container row returned by <c>GET /api/system/dashboard</c>.</summary>
internal sealed record DashboardContainer(string Id, string Name, string Image, string State, string Status,
    double CpuPercent, int CpuCores, long CpuThrottledPeriods, double CpuThrottledMs,
    double MemoryMb, double MemoryLimitMb, double? MemoryPeakMb, long MemoryFailCount,
    long PidsCurrent, long PidsLimit,
    long BlockReadBytes, long BlockWriteBytes,
    long NetworkRxBytes, long NetworkTxBytes, long NetworkRxPackets, long NetworkTxPackets,
    long NetworkRxErrors, long NetworkTxErrors, long NetworkRxDropped, long NetworkTxDropped,
    long SizeRwBytes, long SizeRootFsBytes, string[] Ports, string Created);

/// <summary>Aggregated totals for the selected host.</summary>
internal sealed record DashboardOverall(int ContainersTotal, int ContainersRunning, int ContainersPaused,
    int ContainersStopped, int Images,
    double CpuPercent, int CpuCores, double MemoryUsedMb, double MemoryTotalMb,
    long NetworkRxBytes, long NetworkTxBytes, int PublishedPorts,
    long DiskImagesBytes, long DiskContainersBytes, long DiskVolumesBytes, long DiskBuildCacheBytes,
    long DiskTotalBytes);

/// <summary>One host panel (local or remote) in the dashboard.</summary>
internal sealed record DashboardHost(long? Id, string Name, string Kind, bool Enabled, bool Online,
    int ContainersTotal, int ContainersRunning, int Images, double CpuPercent, int CpuCores,
    double MemoryUsedMb, double MemoryTotalMb, long DiskUsedBytes, string? Error);

// ──────────────────────────────────────────────────────────────────────────────
// Streaming helpers (SSE sources)
// ──────────────────────────────────────────────────────────────────────────────
internal static class StreamingEndpoints
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public static async IAsyncEnumerable<string> LogLinesAsync(DockerSocketClient client, string id, int tail,
        bool timestamps, [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct)
    {
        Stream? stream = null;
        string? openError = null;
        try { stream = await client.GetLogsStreamAsync(id, true, tail, timestamps, ct).ConfigureAwait(false); }
        catch (Exception ex) { openError = ex.Message; }

        if (openError is not null || stream is null)
        {
            yield return JsonSerializer.Serialize(new { error = openError ?? "Unable to open log stream." }, Json);
            yield break;
        }

        await using (stream)
        {
            var pending = new StringBuilder();
            var enumerator = DockerStreamDemuxer.DemuxAsync(stream, ct).GetAsyncEnumerator(ct);
            string? streamError = null;
            try
            {
                while (true)
                {
                    bool hasNext;
                    try { hasNext = await enumerator.MoveNextAsync().ConfigureAwait(false); }
                    catch (Exception ex) { streamError = ex.Message; break; }
                    if (!hasNext) break;

                    var (type, data) = enumerator.Current;
                    var streamName = type.ToString().ToLowerInvariant();
                    pending.Append(Encoding.UTF8.GetString(data));
                    // Cap unbounded newline-free binary log lines at 64 KB to prevent OOM.
                    const int maxPendingChars = 65536;
                    if (pending.Length > maxPendingChars && pending.ToString().IndexOf('\n') < 0)
                    {
                        yield return JsonSerializer.Serialize(new
                        {
                            stream = streamName,
                            line = pending.ToString(0, maxPendingChars)
                        }, Json);
                        pending.Clear();
                        continue;
                    }
                    var buffered = pending.ToString();
                    int start = 0;
                    int idx;
                    while ((idx = buffered.IndexOf('\n', start)) >= 0)
                    {
                        var line = buffered[start..idx];
                        start = idx + 1;
                        yield return JsonSerializer.Serialize(new
                        {
                            stream = streamName,
                            line
                        }, Json);
                    }
                    pending.Clear();
                    if (start < buffered.Length)
                        pending.Append(buffered, start, buffered.Length - start);
                }

                if (streamError is not null)
                    yield return JsonSerializer.Serialize(new { error = "stream: " + streamError }, Json);
                else if (pending.Length > 0)
                    yield return JsonSerializer.Serialize(new { stream = "stdout", line = pending.ToString() }, Json);
            }
            finally
            {
                await enumerator.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    public static async IAsyncEnumerable<string> StatsSamplesAsync(DockerSocketClient client, string id,
        NetworkMetricsTracker? tracker,
        [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct)
    {
        // Emit cached in-memory history immediately so sparklines & charts render on first paint (0ms wait).
        if (tracker is not null)
        {
            var recent = tracker.GetRecentContainerMetrics(id, 15);
            foreach (var item in recent)
            {
                if (ct.IsCancellationRequested) yield break;
                yield return SerializeMetricSample(item.Metric, item.Timestamp, cached: true);
            }
        }

        // Stream live stats from a single persistent Docker /stats?stream=true connection.
        Stream? stream = null;
        string? openError = null;
        try
        {
            stream = await client.GetStatsStreamAsync(id, stream: true, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            openError = ex.Message;
        }

        if (openError is not null || stream is null)
        {
            yield return JsonSerializer.Serialize(new { error = openError ?? "Unable to open container stats stream." }, Json);
            yield break;
        }

        await using (stream)
        {
            using var reader = new StreamReader(stream);
            var lastEmit = DateTimeOffset.MinValue;
            while (!ct.IsCancellationRequested)
            {
                string? line = null;
                string? readError = null;
                bool canceled = false;
                try
                {
                    line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    canceled = true;
                }
                catch (Exception ex)
                {
                    readError = ex.Message;
                }

                if (canceled) yield break;
                if (readError is not null)
                {
                    yield return JsonSerializer.Serialize(new { error = readError }, Json);
                    yield break;
                }

                if (line is null) yield break;
                if (line.Length == 0) continue;

                var now = DateTimeOffset.UtcNow;
                if (lastEmit != DateTimeOffset.MinValue && (now - lastEmit).TotalMilliseconds < 1500)
                    continue;

                if (NetworkMetricsTracker.ParseExtendedMetric(id, line) is not { } metric)
                    continue;

                lastEmit = now;
                tracker?.RecordContainerMetric(id, metric);
                yield return SerializeMetricSample(metric, now, cached: false);
            }
        }
    }

    /// <summary>Parses one Docker <c>/stats</c> payload into a metric, or <c>null</c> when it is
    /// unreadable. Shared by the SSE stats stream and the dashboard aggregate.</summary>
    public static ContainerMetric? TryComputeMetric(string id, string payload)
    {
        try
        {
            using var doc = JsonDocument.Parse(payload);
            var root = doc.RootElement;
            double cpuPercent = 0;
            if (root.TryGetProperty("cpu_stats", out var cpu) && root.TryGetProperty("precpu_stats", out var pre)
                && cpu.TryGetProperty("cpu_usage", out var cpuUsage)
                && pre.TryGetProperty("cpu_usage", out var preUsage))
            {
                double cpuDelta = cpuUsage.GetProperty("total_usage").GetDouble()
                                  - preUsage.GetProperty("total_usage").GetDouble();
                double systemDelta = cpu.GetProperty("system_cpu_usage").GetDouble()
                                     - pre.GetProperty("system_cpu_usage").GetDouble();
                int cores = cpu.TryGetProperty("online_cpus", out var oc) && oc.ValueKind == JsonValueKind.Number
                    ? oc.GetInt32()
                    : (cpuUsage.TryGetProperty("percpu_usage", out var per) && per.ValueKind == JsonValueKind.Array
                        ? per.GetArrayLength() : 1);
                if (systemDelta > 0 && cpuDelta >= 0) cpuPercent = cpuDelta / systemDelta * cores * 100.0;
            }
            double memMb = 0, limitMb = 0;
            if (root.TryGetProperty("memory_stats", out var mem))
            {
                if (mem.TryGetProperty("usage", out var usage)) memMb = usage.GetDouble() / 1024.0 / 1024.0;
                if (mem.TryGetProperty("limit", out var limit)) limitMb = limit.GetDouble() / 1024.0 / 1024.0;
            }
            long rx = 0, tx = 0;
            if (root.TryGetProperty("networks", out var networks) && networks.ValueKind == JsonValueKind.Object)
            {
                foreach (var net in networks.EnumerateObject())
                {
                    if (net.Value.TryGetProperty("rx_bytes", out var r)) rx += r.GetInt64();
                    if (net.Value.TryGetProperty("tx_bytes", out var t)) tx += t.GetInt64();
                }
            }
            return new ContainerMetric(id, Math.Round(cpuPercent, 2), Math.Round(memMb, 1),
                Math.Round(limitMb, 1), rx, tx);
        }
        catch
        {
            return null;
        }
    }

    private static string SerializeMetricSample(ExtendedContainerMetric metric, DateTimeOffset timestamp, bool cached)
        => JsonSerializer.Serialize(new
        {
            containerId = metric.ContainerId,
            cpuPercent = metric.CpuPercent,
            cpuCores = metric.CpuCores,
            perCorePercent = metric.PerCorePercent,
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
            timestamp,
            cached
        }, Json);

    private static string ComputeMetricJson(string id, string payload)
    {
        if (NetworkMetricsTracker.ParseExtendedMetric(id, payload) is not { } metric)
            return JsonSerializer.Serialize(new { error = "Unable to parse container stats." }, Json);
        return SerializeMetricSample(metric, DateTimeOffset.UtcNow, cached: false);
    }

    public static async IAsyncEnumerable<string> StreamDockerJsonLinesAsync(Stream stream, Stream? extraToDispose,
        [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct)
    {
        await using var s = stream;
        await using var extra = extraToDispose;
        using var reader = new StreamReader(s);
        while (!ct.IsCancellationRequested)
        {
            var line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
            if (line is null) break;
            if (line.Length > 0) yield return line;
        }
    }

    public static async IAsyncEnumerable<string> PullProgressAsync(DockerSocketClient client, string image, string tag,
        Registry? registry, [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct)
    {
        Stream? stream = null;
        string? error = null;
        try { stream = await client.PullImageAsync(image, tag, registry, ct).ConfigureAwait(false); }
        catch (Exception ex) { error = ex.Message; }

        if (error is not null || stream is null)
        {
            yield return JsonSerializer.Serialize(new { error = error ?? "Unable to start pull." }, Json);
            yield break;
        }

        await using (stream)
        {
            using var reader = new StreamReader(stream);
            while (!ct.IsCancellationRequested)
            {
                string? line = null;
                bool canceled = false;
                try { line = await reader.ReadLineAsync(ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { canceled = true; }
                if (canceled) yield break;
                if (line is null) break;
                if (line.Length > 0) yield return line;
            }
        }
        yield return JsonSerializer.Serialize(new { status = "Pull complete", done = true }, Json);
    }

    public static async IAsyncEnumerable<System.Net.ServerSentEvents.SseItem<string>> AuditAndHostEventsAsync(
        SqliteWalStore store, HostMetricsCollector hostCollector, long? hostMetricsId, WebhookNotifier? pushNotifier,
        [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct)
    {
        long lastId = 0;
        var initial = await store.GetAuditLogsAsync(1, ct).ConfigureAwait(false);
        if (initial.Count > 0) lastId = initial[0].Id;
        long lastPushSeq = pushNotifier?.LatestSeq ?? 0;

        while (!ct.IsCancellationRequested)
        {
            List<AuditLog>? logs = null;
            try { logs = await store.GetAuditLogsSinceAsync(lastId, 100, ct).ConfigureAwait(false); }
            catch (Exception) { logs = null; }
            if (logs is null) yield break;

            foreach (var log in logs)
            {
                lastId = Math.Max(lastId, log.Id);
                var enriched = AuditLogEnricher.Enrich(log);
                var payload = JsonSerializer.Serialize(new
                {
                    id = enriched.Id,
                    actor = enriched.Actor.ToString(),
                    actorDetail = enriched.ActorDetail,
                    action = enriched.Action,
                    target = enriched.DisplayTarget is { Length: > 0 } dt ? dt : enriched.Target,
                    detail = enriched.Detail,
                    success = enriched.Success,
                    timestamp = enriched.Timestamp,
                    category = enriched.Category,
                    title = enriched.Title,
                    explanation = enriched.Explanation,
                    severity = enriched.Severity
                }, Json);
                yield return new System.Net.ServerSentEvents.SseItem<string>(payload);
            }

            if (pushNotifier is not null)
            {
                foreach (var push in pushNotifier.GetEventsSince(lastPushSeq))
                {
                    lastPushSeq = Math.Max(lastPushSeq, push.Seq);
                    var pushJson = JsonSerializer.Serialize(new
                    {
                        eventType = push.EventType,
                        title = push.Title,
                        message = push.Message,
                        timestamp = push.Timestamp
                    }, Json);
                    yield return new System.Net.ServerSentEvents.SseItem<string>(pushJson, "push");
                }
            }

            if (hostMetricsId.HasValue)
            {
                HostMetricsSample? sample = null;
                try { sample = await hostCollector.SampleOnceAsync(hostMetricsId.Value == 0 ? null : hostMetricsId.Value, ct).ConfigureAwait(false); }
                catch { }
                if (sample is not null)
                {
                    var json = JsonSerializer.Serialize(new { hostId = hostMetricsId.Value, sample }, Json);
                    yield return new System.Net.ServerSentEvents.SseItem<string>(json, "host.metrics");
                }
            }

            bool canceled = false;
            try { await Task.Delay(TimeSpan.FromSeconds(2), ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { canceled = true; }
            if (canceled) yield break;
        }
    }

    public static async IAsyncEnumerable<string> AuditEventsAsync(SqliteWalStore store,
        [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct)
    {
        long lastId = 0;
        var initial = await store.GetAuditLogsAsync(1, ct).ConfigureAwait(false);
        if (initial.Count > 0) lastId = initial[0].Id;

        while (!ct.IsCancellationRequested)
        {
            List<AuditLog>? logs = null;
            try { logs = await store.GetAuditLogsSinceAsync(lastId, 100, ct).ConfigureAwait(false); }
            catch (Exception) { logs = null; }
            if (logs is null) yield break;

            foreach (var log in logs)
            {
                lastId = Math.Max(lastId, log.Id);
                var enriched = AuditLogEnricher.Enrich(log);
                // Emit the same shape as GET /api/system/audit so the live feed and the
                // initial fetch agree (id, actor, actorDetail, action, target, detail, ...).
                yield return JsonSerializer.Serialize(new
                {
                    id = enriched.Id,
                    actor = enriched.Actor.ToString(),
                    actorDetail = enriched.ActorDetail,
                    action = enriched.Action,
                    target = enriched.Target,
                    detail = enriched.Detail,
                    success = enriched.Success,
                    timestamp = enriched.Timestamp,
                    category = enriched.Category,
                    title = enriched.Title,
                    explanation = enriched.Explanation,
                    severity = enriched.Severity
                }, Json);
            }

            bool canceled = false;
            try { await Task.Delay(TimeSpan.FromSeconds(2), ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { canceled = true; }
            if (canceled) yield break;
        }
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// Dashboard aggregate: overall totals + per-container rows + one panel per host
// ──────────────────────────────────────────────────────────────────────────────
internal static class DashboardAggregator
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    // Bounded fan-out: at most 8 concurrent Docker stats calls regardless of host count.
    private static readonly SemaphoreSlim Gate = new(8, 8);
    private static readonly object CacheLock = new();
    private static readonly Dictionary<string, (DateTimeOffset At, string Payload)> Cache = new();
    private static readonly Dictionary<string, (DateTimeOffset At, long Images, long Containers, long Volumes, long Build)> DfCache = new();
    private static readonly Dictionary<string, (DateTimeOffset At, Dictionary<string, (long SizeRw, long SizeRootFs)> Sizes)> SizeCache = new();
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, Task<string>> InFlight = new();
    private static readonly TimeSpan Ttl = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan DfTtl = TimeSpan.FromSeconds(120);
    private static readonly TimeSpan SizeTtl = TimeSpan.FromSeconds(120);
    // Strictly greater than NetworkMetricsTracker's 30 s cadence so Dashboard reuses warm samples
    // instead of triggering redundant Docker /stats?stream=0 fan-outs.
    private static readonly TimeSpan WarmMetricTtl = TimeSpan.FromSeconds(45);
    private static readonly DashboardOverall EmptyOverall =
        new(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    public static async Task<string> BuildAsync(DockerClientFactory factory, SqliteWalStore store,
        NetworkMetricsTracker tracker, long? hostId, bool fresh, CancellationToken ct)
    {
        var key = hostId?.ToString() ?? "default";
        if (!fresh)
        {
            lock (CacheLock)
            {
                if (Cache.TryGetValue(key, out var cached) && DateTimeOffset.UtcNow - cached.At < Ttl)
                    return cached.Payload;
            }
        }

        // Single-flight coalesce concurrent callers for the same hostId/fresh key.
        var flightKey = fresh ? key + ":fresh" : key;
        var task = InFlight.GetOrAdd(flightKey, _ => BuildAndCacheAsync(factory, store, tracker, hostId, key, fresh, flightKey));
        return await task.WaitAsync(ct).ConfigureAwait(false);
    }

    private static async Task<string> BuildAndCacheAsync(DockerClientFactory factory, SqliteWalStore store,
        NetworkMetricsTracker tracker, long? hostId, string cacheKey, bool fresh, string flightKey)
    {
        try
        {
            using var timeoutCts = new CancellationTokenSource(TimeSpan.FromSeconds(25));
            var payload = await BuildUncachedAsync(factory, store, tracker, hostId, fresh, timeoutCts.Token).ConfigureAwait(false);
            lock (CacheLock)
            {
                Cache[cacheKey] = (DateTimeOffset.UtcNow, payload);
            }
            return payload;
        }
        finally
        {
            InFlight.TryRemove(flightKey, out _);
        }
    }

    private static async Task<string> BuildUncachedAsync(DockerClientFactory factory, SqliteWalStore store,
        NetworkMetricsTracker tracker, long? hostId, bool fresh, CancellationToken ct)
    {
        var hosts = await store.GetDockerHostsAsync(ct).ConfigureAwait(false);
        var snapshots = new List<(DockerHost Host, DashboardHost Panel, DashboardOverall Overall,
            List<DashboardContainer> Containers)>();

        if (hosts.Count == 0)
        {
            var only = await SnapshotAsync(factory, tracker, null, null, fresh, ct).ConfigureAwait(false);
            snapshots.Add((new DockerHost { Name = "local", Kind = DockerHostKind.UnixSocket, Enabled = true },
                only.Panel, only.Overall, only.Containers));
        }
        else
        {
            var tasks = hosts.Select(async host =>
            {
                if (!host.Enabled)
                {
                    var disabledPanel = new DashboardHost(host.Id, host.Name, host.Kind.ToString(), false, false,
                        0, 0, 0, 0, 0, 0, 0, 0, "Disabled");
                    return (host, disabledPanel, EmptyOverall, new List<DashboardContainer>());
                }
                try
                {
                    // Only bypass warm container metrics for the actively selected host.
                    var hostFresh = fresh && (hostId is null ? host.Kind == DockerHostKind.UnixSocket : host.Id == hostId);
                    var snapshot = await SnapshotAsync(factory, tracker, host.Id, host, hostFresh, ct).ConfigureAwait(false);
                    return (host, snapshot.Panel, snapshot.Overall, snapshot.Containers);
                }
                catch (Exception ex)
                {
                    var panel = new DashboardHost(host.Id, host.Name, host.Kind.ToString(), host.Enabled, false,
                        0, 0, 0, 0, 0, 0, 0, 0, ex.Message);
                    return (host, panel, EmptyOverall, new List<DashboardContainer>());
                }
            }).ToArray();
            var results = await Task.WhenAll(tasks).ConfigureAwait(false);
            snapshots.AddRange(results);
        }

        var selected = hostId is null
            ? snapshots.FirstOrDefault(s => s.Host.Kind == DockerHostKind.UnixSocket)
            : snapshots.FirstOrDefault(s => s.Host.Id == hostId);
        if (selected.Host is null) selected = snapshots[0];

        // Traffic timeline / counter health, sampled by NetworkMetricsTracker in the background.
        var network = tracker.GetHostNetworkSummary(selected.Host.Id);
        return JsonSerializer.Serialize(new
        {
            generatedAt = DateTimeOffset.UtcNow,
            hostId = selected.Host.Id,
            hostName = selected.Host.Name,
            overall = selected.Overall,
            containers = selected.Containers,
            hosts = snapshots.Select(s => s.Panel).ToArray(),
            network
        }, Json);
    }

    private static async Task<(DashboardOverall Overall, List<DashboardContainer> Containers, DashboardHost Panel)>
        SnapshotAsync(DockerClientFactory factory, NetworkMetricsTracker tracker, long? hostId, DockerHost? host, bool fresh, CancellationToken ct)
    {
        var client = hostId is null
            ? await factory.GetDefaultAsync(ct).ConfigureAwait(false)
            : await factory.GetAsync(hostId.Value, ct).ConfigureAwait(false);

        var dfKey = hostId?.ToString() ?? "default";
        (long Images, long Containers, long Volumes, long Build)? cachedDf = null;
        Dictionary<string, (long SizeRw, long SizeRootFs)>? cachedSizes = null;
        lock (CacheLock)
        {
            var nowUtc = DateTimeOffset.UtcNow;
            if (DfCache.TryGetValue(dfKey, out var dfEntry) && nowUtc - dfEntry.At < DfTtl)
                cachedDf = (dfEntry.Images, dfEntry.Containers, dfEntry.Volumes, dfEntry.Build);
            if (SizeCache.TryGetValue(dfKey, out var szEntry) && nowUtc - szEntry.At < SizeTtl)
                cachedSizes = szEntry.Sizes;
        }

        // Only pass size=1 when our 60 s container-size cache is cold; otherwise avoid forcing
        // dockerd to walk every container's overlayfs layer on every dashboard poll.
        var fetchSizes = cachedSizes is null;
        var infoTask = client.GetJsonAsync("/info", ct);
        var listTask = client.GetJsonAsync(fetchSizes ? "/containers/json?all=1&size=1" : "/containers/json?all=1", ct);
        Task<(long Images, long Containers, long Volumes, long Build)> dfTask = cachedDf.HasValue
            ? Task.FromResult(cachedDf.Value)
            : FetchDfAsync(client, dfKey, ct);

        JsonDocument? info = null;
        JsonDocument? list = null;
        (long Images, long Containers, long Volumes, long Build) dfResult;
        try
        {
            await Task.WhenAll(infoTask, listTask, dfTask).ConfigureAwait(false);
            info = await infoTask.ConfigureAwait(false);
            list = await listTask.ConfigureAwait(false);
            dfResult = await dfTask.ConfigureAwait(false);
        }
        catch
        {
            if (infoTask.IsCompletedSuccessfully) infoTask.Result.Dispose();
            if (listTask.IsCompletedSuccessfully) listTask.Result.Dispose();
            throw;
        }
        using var infoGuard = info;
        using var listGuard = list;
        var (diskImages, diskContainers, diskVolumes, diskBuild) = dfResult;

        var cpuCores = GetInt(info.RootElement, "NCPU");
        var memTotalBytes = GetLong(info.RootElement, "MemTotal");
        var imageCount = GetInt(info.RootElement, "Images");

        var rows = new List<DashboardContainer>();
        var running = new List<string>();
        var freshSizes = fetchSizes ? new Dictionary<string, (long SizeRw, long SizeRootFs)>(StringComparer.Ordinal) : null;
        var publishedPorts = 0;
        int paused = 0, stopped = 0;
        foreach (var container in list.RootElement.EnumerateArray())
        {
            var id = GetString(container, "Id");
            var name = FirstName(container) ?? (id.Length > 12 ? id[..12] : id);
            tracker.RegisterContainerAlias(name, id);
            var state = GetString(container, "State");
            var (ports, hostPorts) = ReadPorts(container);
            var created = GetLong(container, "Created");
            long sizeRw, sizeRootFs;
            if (fetchSizes)
            {
                sizeRw = GetLong(container, "SizeRw");
                sizeRootFs = GetLong(container, "SizeRootFs");
                freshSizes![id] = (sizeRw, sizeRootFs);
            }
            else if (cachedSizes is not null && cachedSizes.TryGetValue(id, out var cachedSz))
            {
                sizeRw = cachedSz.SizeRw;
                sizeRootFs = cachedSz.SizeRootFs;
            }
            else
            {
                sizeRw = 0;
                sizeRootFs = 0;
            }
            rows.Add(new DashboardContainer(id, name, GetString(container, "Image"), state, GetString(container, "Status"), 0, cpuCores, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, sizeRw, sizeRootFs, ports, created > 0 ? DateTimeOffset.FromUnixTimeSeconds(created).ToString("o") : string.Empty));
            var lowered = state.ToLowerInvariant();
            if (lowered == "running")
            {
                running.Add(id);
                publishedPorts += hostPorts;
            }
            else if (lowered == "paused")
            {
                paused++;
            }
            else
            {
                stopped++;
            }
        }
        if (freshSizes is not null)
        {
            lock (CacheLock)
            {
                SizeCache[dfKey] = (DateTimeOffset.UtcNow, freshSizes);
            }
        }

        // Reuse fresh in-memory tracker metrics when available (!fresh) so dashboard loads stay sub-second;
        // fetch only stale/missing containers with bounded concurrency and feed them back into the tracker.
        var metrics = new System.Collections.Concurrent.ConcurrentDictionary<string, ExtendedContainerMetric>();
        var toFetch = new List<string>();
        foreach (var id in running)
        {
            if (!fresh && tracker.TryGetLatestContainerMetric(id, WarmMetricTtl, out var cachedMetric))
                metrics[id] = cachedMetric;
            else
                toFetch.Add(id);
        }

        if (toFetch.Count > 0)
        {
            var fetched = new System.Collections.Concurrent.ConcurrentBag<ExtendedContainerMetric>();
            var tasks = toFetch.Select(async id =>
            {
                await Gate.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    using var perCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    perCts.CancelAfter(TimeSpan.FromSeconds(5));
                    await using var stream = await client.GetStatsStreamAsync(id, stream: false, perCts.Token).ConfigureAwait(false);
                    using var reader = new StreamReader(stream);
                    var payload = await reader.ReadToEndAsync(perCts.Token).ConfigureAwait(false);
                    if (NetworkMetricsTracker.ParseExtendedMetric(id, payload) is { } metric)
                    {
                        metrics[id] = metric;
                        fetched.Add(metric);
                    }
                }
                catch
                {
                    // A single container's stats failing must not fail the whole dashboard.
                }
                finally
                {
                    Gate.Release();
                }
            }).ToArray();
            await Task.WhenAll(tasks).ConfigureAwait(false);
            if (!fetched.IsEmpty)
            {
                foreach (var m in fetched) tracker.RecordContainerMetric(m.ContainerId, m);
            }
        }

        double cpuTotal = 0, memUsed = 0;
        long rxTotal = 0, txTotal = 0, rxPktTotal = 0, txPktTotal = 0,
             rxErrTotal = 0, txErrTotal = 0, rxDropTotal = 0, txDropTotal = 0,
             blkReadTotal = 0, blkWriteTotal = 0;
        var detailed = new List<DashboardContainer>(rows.Count);
        foreach (var row in rows)
        {
            if (metrics.TryGetValue(row.Id, out var metric))
            {
                cpuTotal += metric.CpuPercent;
                memUsed += metric.MemoryMb;
                rxTotal += metric.NetworkRxBytes;
                txTotal += metric.NetworkTxBytes;
                rxPktTotal += metric.NetworkRxPackets;
                txPktTotal += metric.NetworkTxPackets;
                rxErrTotal += metric.NetworkRxErrors;
                txErrTotal += metric.NetworkTxErrors;
                rxDropTotal += metric.NetworkRxDropped;
                txDropTotal += metric.NetworkTxDropped;
                blkReadTotal += metric.BlockReadBytes;
                blkWriteTotal += metric.BlockWriteBytes;
                detailed.Add(row with
                {
                    CpuPercent = metric.CpuPercent,
                    CpuCores = metric.CpuCores,
                    CpuThrottledPeriods = metric.CpuThrottledPeriods,
                    CpuThrottledMs = metric.CpuThrottledMs,
                    MemoryMb = metric.MemoryMb,
                    MemoryLimitMb = metric.MemoryLimitMb,
                    MemoryPeakMb = metric.MemoryPeakMb,
                    MemoryFailCount = metric.MemoryFailCount,
                    PidsCurrent = metric.PidsCurrent,
                    PidsLimit = metric.PidsLimit,
                    BlockReadBytes = metric.BlockReadBytes,
                    BlockWriteBytes = metric.BlockWriteBytes,
                    NetworkRxBytes = metric.NetworkRxBytes,
                    NetworkTxBytes = metric.NetworkTxBytes,
                    NetworkRxPackets = metric.NetworkRxPackets,
                    NetworkTxPackets = metric.NetworkTxPackets,
                    NetworkRxErrors = metric.NetworkRxErrors,
                    NetworkTxErrors = metric.NetworkTxErrors,
                    NetworkRxDropped = metric.NetworkRxDropped,
                    NetworkTxDropped = metric.NetworkTxDropped
                });
            }
            else
            {
                detailed.Add(row);
            }
        }

        var diskTotal = diskImages + diskContainers + diskVolumes + diskBuild;
        var memTotalMb = Math.Round(memTotalBytes / 1048576.0, 1);
        var overall = new DashboardOverall(detailed.Count, running.Count, paused, stopped, imageCount,
            Math.Round(cpuTotal, 2), cpuCores, Math.Round(memUsed, 1), memTotalMb,
            rxTotal, txTotal, publishedPorts,
            diskImages, diskContainers, diskVolumes, diskBuild, diskTotal);
        var panel = new DashboardHost(hostId, host?.Name ?? "local", host?.Kind.ToString() ?? "UnixSocket",
            host?.Enabled ?? true, true, detailed.Count, running.Count, imageCount,
            Math.Round(cpuTotal, 2), cpuCores, Math.Round(memUsed, 1), memTotalMb, diskTotal, null);
        return (overall, detailed, panel);
    }

    private static async Task<(long Images, long Containers, long Volumes, long Build)> FetchDfAsync(
        DockerSocketClient client, string dfKey, CancellationToken ct)
    {
        try
        {
            using var df = await client.SystemDfAsync(ct).ConfigureAwait(false);
            var result = (
                SumArray(df.RootElement, "Images", "Size"),
                SumArray(df.RootElement, "Containers", "SizeRw"),
                SumNested(df.RootElement, "Volumes", "UsageData", "Size"),
                SumArray(df.RootElement, "BuildCache", "Size"));
            lock (CacheLock)
            {
                DfCache[dfKey] = (DateTimeOffset.UtcNow, result.Item1, result.Item2, result.Item3, result.Item4);
            }
            return result;
        }
        catch
        {
            // /system/df is best-effort; the rest of the dashboard still renders.
            return (0, 0, 0, 0);
        }
    }

    private static string GetString(JsonElement element, string name)
        => element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString() ?? string.Empty : string.Empty;

    private static int GetInt(JsonElement element, string name)
        => element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number
            ? value.GetInt32() : 0;

    private static long GetLong(JsonElement element, string name)
        => element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number
            ? value.GetInt64() : 0;

    private static string? FirstName(JsonElement container)
        => container.TryGetProperty("Names", out var names) && names.ValueKind == JsonValueKind.Array
            ? names.EnumerateArray().Select(n => (n.GetString() ?? string.Empty).TrimStart('/'))
                .FirstOrDefault(n => n.Length > 0)
            : null;

    private static long SumArray(JsonElement root, string arrayName, string propertyName)
    {
        if (!root.TryGetProperty(arrayName, out var array) || array.ValueKind != JsonValueKind.Array) return 0;
        long total = 0;
        foreach (var item in array.EnumerateArray())
            if (item.TryGetProperty(propertyName, out var size) && size.ValueKind == JsonValueKind.Number)
                total += size.GetInt64();
        return total;
    }

    private static long SumNested(JsonElement root, string arrayName, string objectName, string propertyName)
    {
        if (!root.TryGetProperty(arrayName, out var array) || array.ValueKind != JsonValueKind.Array) return 0;
        long total = 0;
        foreach (var item in array.EnumerateArray())
            if (item.TryGetProperty(objectName, out var nested) && nested.ValueKind == JsonValueKind.Object
                && nested.TryGetProperty(propertyName, out var size) && size.ValueKind == JsonValueKind.Number)
                total += size.GetInt64();
        return total;
    }

    /// <summary>Docker port list rendered as "8080→80/tcp" (published) or "80/tcp" (exposed),
    /// deduplicated across dual-stack (IPv4/IPv6) bindings and ordered by container port.</summary>
    private static (string[] Labels, int HostPorts) ReadPorts(JsonElement container)
    {
        if (!container.TryGetProperty("Ports", out var ports) || ports.ValueKind != JsonValueKind.Array)
            return (Array.Empty<string>(), 0);
        var unique = new SortedSet<(int PrivatePort, int PublicPort, string Protocol)>();
        foreach (var port in ports.EnumerateArray())
        {
            var privatePort = GetInt(port, "PrivatePort");
            var publicPort = GetInt(port, "PublicPort");
            var type = GetString(port, "Type");
            var protocol = (type.Length > 0 ? type : "tcp").ToLowerInvariant();
            unique.Add((privatePort, publicPort, protocol));
        }
        var labels = new List<string>(unique.Count);
        var hostPorts = 0;
        foreach (var (privatePort, publicPort, protocol) in unique)
        {
            if (publicPort > 0)
            {
                hostPorts++;
                labels.Add($"{publicPort}\u2192{privatePort}/{protocol}");
            }
            else
            {
                labels.Add($"{privatePort}/{protocol}");
            }
        }
        return (labels.ToArray(), hostPorts);
    }
}

internal static class FormExtensions
{
    public static System.Collections.Specialized.NameValueCollection AsNameValueCollection(this IFormCollection form)
    {
        var nvc = new System.Collections.Specialized.NameValueCollection();
        foreach (var kv in form) nvc[kv.Key] = kv.Value.ToString();
        return nvc;
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// Zero-CPU pre-compressed static file middleware (.zst / .br served directly)
// ──────────────────────────────────────────────────────────────────────────────
internal sealed class PrecompressedStaticMiddleware
{
    private readonly RequestDelegate _next;
    private readonly string _webRoot;
    private readonly PortalProxyConfigurator _portalConfigurator;
    private readonly DynamicProxyConfigProvider _proxyConfig;
    private readonly ILogger<PrecompressedStaticMiddleware> _log;

    public PrecompressedStaticMiddleware(RequestDelegate next, IWebHostEnvironment env,
        PortalProxyConfigurator portalConfigurator, DynamicProxyConfigProvider proxyConfig,
        ILogger<PrecompressedStaticMiddleware> log)
    {
        _next = next;
        _webRoot = env.WebRootPath ?? Path.Combine(env.ContentRootPath, "wwwroot");
        _portalConfigurator = portalConfigurator;
        _proxyConfig = proxyConfig;
        _log = log;
    }

    public async Task InvokeAsync(HttpContext ctx)
    {
        if (!HttpMethods.IsGet(ctx.Request.Method) && !HttpMethods.IsHead(ctx.Request.Method))
        {
            await _next(ctx).ConfigureAwait(false);
            return;
        }
        if (ctx.Request.Path.StartsWithSegments("/api")
            || ctx.Request.Path.StartsWithSegments("/mcp")
            || ctx.Request.Path.StartsWithSegments("/ws")
            || ctx.Request.Path.StartsWithSegments("/signin-"))
        {
            await _next(ctx).ConfigureAwait(false);
            return;
        }
        if (PortalHostHelper.ShouldBypassStaticFiles(
            ctx.Request.Host.Host,
            ctx.Request.Path.Value,
            _portalConfigurator.PortalDomain,
            _proxyConfig.GetConfig().Routes))
        {
            await _next(ctx).ConfigureAwait(false);
            return;
        }

        if (!Directory.Exists(_webRoot))
        {
            await _next(ctx).ConfigureAwait(false);
            return;
        }

        var relative = (ctx.Request.Path.Value ?? "/").TrimStart('/');
        string candidate;
        try
        {
            candidate = Path.GetFullPath(Path.Combine(_webRoot, relative));
        }
        catch
        {
            await _next(ctx).ConfigureAwait(false);
            return;
        }

        var webRootFull = Path.TrimEndingDirectorySeparator(Path.GetFullPath(_webRoot));
        var webRootPrefix = webRootFull + Path.DirectorySeparatorChar;
        if (!string.Equals(candidate, webRootFull, StringComparison.Ordinal)
            && !candidate.StartsWith(webRootPrefix, StringComparison.Ordinal))
        {
            await _next(ctx).ConfigureAwait(false);
            return;
        }

        if (Directory.Exists(candidate)) candidate = Path.Combine(candidate, "index.html");
        if (!File.Exists(candidate)) candidate = Path.Combine(_webRoot, "index.html");
        if (!File.Exists(candidate))
        {
            await _next(ctx).ConfigureAwait(false);
            return;
        }

        var accept = ctx.Request.Headers.AcceptEncoding.ToString();
        var path = candidate;
        string? encoding = null;
        if (accept.Contains("zstd", StringComparison.OrdinalIgnoreCase) && File.Exists(candidate + ".zst"))
        {
            path = candidate + ".zst";
            encoding = "zstd";
        }
        else if (accept.Contains("br", StringComparison.OrdinalIgnoreCase) && File.Exists(candidate + ".br"))
        {
            path = candidate + ".br";
            encoding = "br";
        }

        ctx.Response.ContentType = ContentTypeFor(candidate);
        if (encoding is not null)
        {
            ctx.Response.Headers.ContentEncoding = encoding;
            ctx.Response.Headers.Vary = "Accept-Encoding";
        }
        // The entry document, the service worker and the manifest must never be cached (a redeploy
        // has to be picked up immediately); Vite's hashed assets are content-addressed, so immutable.
        var fileName = Path.GetFileName(candidate);
        var revalidate = fileName.Equals("index.html", StringComparison.OrdinalIgnoreCase)
            || fileName.Equals("sw.js", StringComparison.OrdinalIgnoreCase)
            || fileName.Equals("manifest.webmanifest", StringComparison.OrdinalIgnoreCase)
            || fileName.Equals("theme-init.js", StringComparison.OrdinalIgnoreCase);
        ctx.Response.Headers.CacheControl = revalidate
            ? "no-cache"
            : "public, max-age=604800, immutable";

        await ctx.Response.SendFileAsync(path).ConfigureAwait(false);
    }

    private static string ContentTypeFor(string path) => Path.GetExtension(path).ToLowerInvariant() switch
    {
        ".html" => "text/html; charset=utf-8",
        ".js" or ".mjs" => "text/javascript; charset=utf-8",
        ".css" => "text/css; charset=utf-8",
        ".json" => "application/json",
        ".svg" => "image/svg+xml",
        ".png" => "image/png",
        ".jpg" or ".jpeg" => "image/jpeg",
        ".gif" => "image/gif",
        ".ico" => "image/x-icon",
        ".woff" => "font/woff",
        ".woff2" => "font/woff2",
        ".map" => "application/json",
        ".txt" => "text/plain; charset=utf-8",
        ".webmanifest" => "application/manifest+json",
        _ => "application/octet-stream"
    };
}

// ──────────────────────────────────────────────────────────────────────────────
// WebSocket <-> duplex stream bridges (Docker exec and Kubernetes exec)
// ──────────────────────────────────────────────────────────────────────────────
internal static class WebSocketBridge
{
    public static async Task BridgeAsync(WebSocket socket, Stream stream, CancellationToken ct, string? shellLabel = null)
    {
        var clientToStream = PumpSocketToStreamAsync(socket, stream, ct);
        var streamToClient = PumpStreamToSocketAsync(stream, socket, ct, shellLabel);
        await Task.WhenAny(clientToStream, streamToClient).ConfigureAwait(false);
        try
        {
            await socket.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "closed", CancellationToken.None)
                .ConfigureAwait(false);
        }
        catch (Exception) { /* socket already closed */ }
    }

    /// <summary>Turns a raw Docker exec failure into an actionable terminal message.</summary>
    public static string FormatExecError(string raw, string label)
    {
        var noShell = raw.Contains("no such file or directory", StringComparison.OrdinalIgnoreCase)
            || raw.Contains("executable file not found", StringComparison.OrdinalIgnoreCase)
            || raw.Contains("stat /bin", StringComparison.OrdinalIgnoreCase);
        var sb = new StringBuilder();
        sb.Append("\r\n\x1b[33m[exec] ")
          .Append(noShell ? "No usable shell was found in this container." : $"Could not start `{label}`.")
          .Append("\x1b[0m\r\n");
        if (noShell)
        {
            sb.Append("This image may be distroless and ship no shell (for example the DockManager container itself).\r\n");
            sb.Append("Try another interpreter from the Exec menu in Inspect: \x1b[36m/bin/bash\x1b[0m, \x1b[36m/bin/ash\x1b[0m, ")
              .Append("\x1b[36m/bin/busybox sh\x1b[0m.\r\n");
            sb.Append("If none exist, use \x1b[36mInspect \u2192 Files\x1b[0m to browse and download files instead.\r\n");
        }
        var trimmed = raw.Length > 500 ? raw[..500] + "\u2026" : raw;
        sb.Append("\x1b[90m").Append(trimmed.Replace("\r", string.Empty)).Append("\x1b[0m\r\n");
        return sb.ToString();
    }

    private static bool LooksLikeExecError(string text)
        => text.Contains("exec failed", StringComparison.OrdinalIgnoreCase)
        || text.Contains("no such file or directory", StringComparison.OrdinalIgnoreCase)
        || text.Contains("executable file not found", StringComparison.OrdinalIgnoreCase)
        || text.Contains("stat /bin", StringComparison.OrdinalIgnoreCase);

    private static async Task PumpSocketToStreamAsync(WebSocket socket, Stream stream, CancellationToken ct)
    {
        var buffer = new byte[16384];
        try
        {
            while (socket.State == WebSocketState.Open && !ct.IsCancellationRequested)
            {
                var result = await socket.ReceiveAsync(buffer, ct).ConfigureAwait(false);
                if (result.MessageType == WebSocketMessageType.Close) break;
                if (result.Count > 0)
                {
                    await stream.WriteAsync(buffer.AsMemory(0, result.Count), ct).ConfigureAwait(false);
                    await stream.FlushAsync(ct).ConfigureAwait(false);
                }
            }
        }
        catch (Exception) { /* peer disconnected */ }
    }

    private static async Task PumpStreamToSocketAsync(Stream stream, WebSocket socket, CancellationToken ct, string? shellLabel = null)
    {
        var buffer = new byte[16384];
        var first = true;
        try
        {
            while (socket.State == WebSocketState.Open && !ct.IsCancellationRequested)
            {
                int read = await stream.ReadAsync(buffer, ct).ConfigureAwait(false);
                if (read <= 0) break;
                if (first && shellLabel is not null)
                {
                    first = false;
                    var text = Encoding.UTF8.GetString(buffer, 0, read);
                    if (LooksLikeExecError(text))
                    {
                        await TrySendTextAsync(socket, FormatExecError(text, shellLabel)).ConfigureAwait(false);
                        return;
                    }
                }
                first = false;
                await socket.SendAsync(buffer.AsMemory(0, read), WebSocketMessageType.Binary, true, ct)
                    .ConfigureAwait(false);
            }
        }
        catch (Exception) { /* stream ended */ }
    }

    /// <summary>Sends a text frame if the socket is still open; failures are ignored.</summary>
    public static async Task TrySendTextAsync(WebSocket socket, string text)
    {
        try
        {
            if (socket.State == WebSocketState.Open)
                await socket.SendAsync(Encoding.UTF8.GetBytes(text), WebSocketMessageType.Text, true,
                    CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception) { /* peer gone */ }
    }

    /// <summary>Closes the socket with a specific status code/reason; failures are ignored.</summary>
    public static async Task CloseAsync(WebSocket socket, int code, string reason)
    {
        try
        {
            if (socket.State is WebSocketState.Open or WebSocketState.CloseReceived)
                await socket.CloseAsync((WebSocketCloseStatus)code, reason, CancellationToken.None)
                    .ConfigureAwait(false);
        }
        catch (Exception) { /* socket already closed */ }
    }

    /// <summary>Bridges a Kubernetes v4 channel-protocol exec WebSocket to the browser.</summary>
    public static async Task BridgeK8sAsync(WebSocket browser, WebSocket upstream, CancellationToken ct)
    {
        var browserToPod = Task.Run(async () =>
        {
            var buffer = new byte[16384];
            try
            {
                while (browser.State == WebSocketState.Open && upstream.State == WebSocketState.Open
                       && !ct.IsCancellationRequested)
                {
                    var result = await browser.ReceiveAsync(buffer, ct).ConfigureAwait(false);
                    if (result.MessageType == WebSocketMessageType.Close) break;
                    // Prefix stdin channel byte (0) for the v4 protocol.
                    var framed = new byte[result.Count + 1];
                    framed[0] = 0;
                    Buffer.BlockCopy(buffer, 0, framed, 1, result.Count);
                    await upstream.SendAsync(framed, WebSocketMessageType.Binary, true, ct).ConfigureAwait(false);
                }
            }
            catch (Exception) { }
        }, ct);

        var podToBrowser = Task.Run(async () =>
        {
            var buffer = new byte[16384];
            try
            {
                while (browser.State == WebSocketState.Open && upstream.State == WebSocketState.Open
                       && !ct.IsCancellationRequested)
                {
                    var result = await upstream.ReceiveAsync(buffer, ct).ConfigureAwait(false);
                    if (result.MessageType == WebSocketMessageType.Close) break;
                    if (result.Count <= 1) continue;
                    await browser.SendAsync(buffer.AsMemory(1, result.Count - 1), WebSocketMessageType.Binary, true, ct)
                        .ConfigureAwait(false);
                }
            }
            catch (Exception) { }
        }, ct);

        await Task.WhenAny(browserToPod, podToBrowser).ConfigureAwait(false);
        try { await browser.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "closed", CancellationToken.None); }
        catch (Exception) { }
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// Single-binary agent mode (--agent): mTLS front-door for a remote Docker socket
// ──────────────────────────────────────────────────────────────────────────────
internal static class EhAgent
{
    public static async Task RunAsync(string[] args)
    {
        var port = GetIntArg(args, "--port", 2376);
        var socket = GetStringArg(args, "--socket", "/var/run/docker.sock");

        using var loggerFactory = LoggerFactory.Create(b => b.AddSimpleConsole(o => o.SingleLine = true));
        var log = loggerFactory.CreateLogger("agent");

        var certPath = GetStringArg(args, "--tls-cert", "/certs/server.crt");
        var keyPath = GetStringArg(args, "--tls-key", "/certs/server.key");
        var caPath = GetStringArg(args, "--tls-ca", "/certs/ca.crt");

        // Preferred: the CA-issued server certificate and the internal CA shipped by the
        // enrollment flow (compose mounts them at /certs). Then DockManager trusts this
        // endpoint through the internal root CA, and we validate its client certificate
        // against that same CA. Fallback: a self-signed certificate with no client-cert trust.
        System.Security.Cryptography.X509Certificates.X509Certificate2 serverCert;
        var clientCas = new System.Security.Cryptography.X509Certificates.X509Certificate2Collection();
        if (File.Exists(certPath) && File.Exists(keyPath))
        {
            var pem = System.Security.Cryptography.X509Certificates.X509Certificate2.CreateFromPemFile(certPath, keyPath);
            serverCert = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadPkcs12(
                pem.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Pfx), null);
            if (File.Exists(caPath))
            {
                try { clientCas.ImportFromPemFile(caPath); }
                catch
                {
                    clientCas.Add(System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadCertificateFromFile(caPath));
                }
            }
            log.LogInformation("Agent loaded server certificate {Cert} (client CAs: {Count} from {Ca}).",
                certPath, clientCas.Count, clientCas.Count == 0 ? "none" : caPath);
        }
        else
        {
            serverCert = CreateSelfSigned();
            log.LogWarning("No server certificate at {Cert}; using a self-signed certificate.", certPath);
        }

        var builder = WebApplication.CreateBuilder([]);
        builder.WebHost.ConfigureKestrel(k =>
        {
            k.AddServerHeader = false;
            k.ListenAnyIP(port, lo => lo.UseHttps(https =>
            {
                https.ServerCertificate = serverCert;
                https.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
                https.ClientCertificateMode = Microsoft.AspNetCore.Server.Kestrel.Https.ClientCertificateMode.RequireCertificate;
                https.ClientCertificateValidation = (cert, chain, errors) =>
                {
                    // Never accept arbitrary system-CA certificates: require the enrolled internal CA(s)
                    // and a clientAuth EKU so only DockManager's enrolled client cert can reach Docker.
                    if (clientCas.Count == 0)
                    {
                        log.LogWarning("Rejected agent client certificate: no --tls-ca configured.");
                        return false;
                    }
                    if (cert is System.Security.Cryptography.X509Certificates.X509Certificate2 presented)
                    {
                        foreach (var trustedCa in clientCas)
                        {
                            if (CertificateManager.ValidateChainWithEku(presented, trustedCa, "1.3.6.1.5.5.7.3.2"))
                                return true;
                        }
                    }
                    log.LogWarning("Rejected agent client certificate: {Errors}", errors);
                    return false;
                };
            }));
        });

        using var unixHandler = new SocketsHttpHandler
        {
            ConnectCallback = async (_, ct) =>
            {
                var s = new System.Net.Sockets.Socket(System.Net.Sockets.AddressFamily.Unix,
                    System.Net.Sockets.SocketType.Stream, System.Net.Sockets.ProtocolType.Unspecified);
                await s.ConnectAsync(new System.Net.Sockets.UnixDomainSocketEndPoint(socket), ct).ConfigureAwait(false);
                return new System.Net.Sockets.NetworkStream(s, ownsSocket: true);
            }
        };
        using var docker = new HttpClient(unixHandler) { BaseAddress = new Uri("http://docker") };

        var hostSource = new LinuxProcHostSource(
            Environment.GetEnvironmentVariable("EHDM_HOST_ROOT"), isDirectHost: true);
        var materializer = new VaultTmpfsMaterializer(loggerFactory.CreateLogger<VaultTmpfsMaterializer>());
        if (VaultTmpfsMaterializer.DetectRunningInContainer())
        {
            foreach (var candidate in VaultTmpfsMaterializer.CollectSelfContainerCandidates(fallbackName: null))
            {
                try
                {
                    using var resp = await docker.GetAsync($"/v1.45/containers/{Uri.EscapeDataString(candidate)}/json").ConfigureAwait(false);
                    if (!resp.IsSuccessStatusCode) continue;
                    var inspectJson = await resp.Content.ReadAsStringAsync().ConfigureAwait(false);
                    using var inspectDoc = JsonDocument.Parse(inspectJson);
                    if (inspectDoc.RootElement.ValueKind == JsonValueKind.Object && inspectDoc.RootElement.TryGetProperty("Id", out _))
                    {
                        materializer.SetHostMounts(VaultTmpfsMaterializer.ParseContainerHostMounts(inspectDoc.RootElement));
                        break;
                    }
                }
                catch { }
            }
        }

        var app = builder.Build();
        app.Run(async ctx =>
        {
            var reqPath = ctx.Request.Path.Value ?? string.Empty;
            if (reqPath.Length > 3 && reqPath.StartsWith("/v", StringComparison.OrdinalIgnoreCase) && char.IsDigit(reqPath[2]))
            {
                var agentIdx = reqPath.IndexOf("/agent/", StringComparison.OrdinalIgnoreCase);
                if (agentIdx > 0) reqPath = reqPath[agentIdx..];
            }

            if (reqPath.Equals("/agent/host-capabilities", StringComparison.OrdinalIgnoreCase))
            {
                await ctx.Response.WriteAsJsonAsync(hostSource.GetCapabilities(), ctx.RequestAborted).ConfigureAwait(false);
                return;
            }
            if (reqPath.Equals("/agent/host-metrics", StringComparison.OrdinalIgnoreCase))
            {
                var sample = await hostSource.SampleAsync(0, ctx.RequestAborted).ConfigureAwait(false);
                await ctx.Response.WriteAsJsonAsync(sample, ctx.RequestAborted).ConfigureAwait(false);
                return;
            }
            if (ctx.Request.Method.Equals("POST", StringComparison.OrdinalIgnoreCase)
                && reqPath.Equals("/agent/secrets/sync", StringComparison.OrdinalIgnoreCase))
            {
                var payload = await ctx.Request.ReadFromJsonAsync<RemoteSecretSyncPayload>(ctx.RequestAborted).ConfigureAwait(false);
                if (payload is null || string.IsNullOrWhiteSpace(payload.StackName) || string.IsNullOrWhiteSpace(payload.ServiceName))
                {
                    ctx.Response.StatusCode = StatusCodes.Status400BadRequest;
                    return;
                }
                var files = payload.Files.Select(f => new MaterializedSecretFile(
                    f.TargetName,
                    Encoding.UTF8.GetString(Convert.FromBase64String(f.ContentBase64)),
                    f.FileMode,
                    null, null,
                    f.CustomContainerPath)).ToList();
                var res = materializer.MaterializeService(payload.StackName, payload.ServiceName, files, payload.EnvBridge, payload.Tls);
                await ctx.Response.WriteAsJsonAsync(res, ctx.RequestAborted).ConfigureAwait(false);
                return;
            }
            if (ctx.Request.Method.Equals("DELETE", StringComparison.OrdinalIgnoreCase)
                && reqPath.StartsWith("/agent/secrets/", StringComparison.OrdinalIgnoreCase))
            {
                var stack = Uri.UnescapeDataString(reqPath["/agent/secrets/".Length..]);
                if (!string.IsNullOrWhiteSpace(stack)) materializer.WipeStack(stack);
                await ctx.Response.WriteAsJsonAsync(new { wiped = true }, ctx.RequestAborted).ConfigureAwait(false);
                return;
            }
            if (ctx.Request.Method.Equals("POST", StringComparison.OrdinalIgnoreCase)
                && reqPath.StartsWith("/agent/processes/", StringComparison.OrdinalIgnoreCase)
                && reqPath.EndsWith("/signal", StringComparison.OrdinalIgnoreCase))
            {
                var segs = reqPath.Split('/', StringSplitOptions.RemoveEmptyEntries);
                if (segs.Length == 4 && int.TryParse(segs[2], out var pid))
                {
                    var req = await ctx.Request.ReadFromJsonAsync<ProcessSignalRequest>(ctx.RequestAborted).ConfigureAwait(false);
                    var ok = await hostSource.SignalProcessAsync(pid, req?.Signal ?? "SIGTERM", ctx.RequestAborted).ConfigureAwait(false);
                    await ctx.Response.WriteAsJsonAsync(new { ok }, ctx.RequestAborted).ConfigureAwait(false);
                    return;
                }
            }

            var request = new HttpRequestMessage(new HttpMethod(ctx.Request.Method),
                ctx.Request.Path + ctx.Request.QueryString);
            if (ctx.Request.ContentLength > 0 || ctx.Request.Headers.ContainsKey("Transfer-Encoding"))
                request.Content = new StreamContent(ctx.Request.Body);
            foreach (var header in ctx.Request.Headers)
            {
                if (header.Key.Equals("Host", StringComparison.OrdinalIgnoreCase)) continue;
                request.Headers.TryAddWithoutValidation(header.Key, header.Value.ToArray());
            }
            using var response = await docker.SendAsync(request, HttpCompletionOption.ResponseHeadersRead,
                ctx.RequestAborted).ConfigureAwait(false);
            ctx.Response.StatusCode = (int)response.StatusCode;
            foreach (var header in response.Headers)
                ctx.Response.Headers[header.Key] = header.Value.ToArray();
            foreach (var header in response.Content.Headers)
                ctx.Response.Headers[header.Key] = header.Value.ToArray();
            await response.Content.CopyToAsync(ctx.Response.Body, ctx.RequestAborted).ConfigureAwait(false);
        });

        log.LogInformation("eh.DockManager agent listening on :{Port} (mTLS) -> {Socket}", port, socket);
        await app.RunAsync();
    }

    public static string BuildAgentCompose(string name, string serverCertPem, string serverKeyPem, string caPem, int port)
    {
        var indent = (string s) => string.Join('\n', s.Split('\n').Select(l => "      " + l));
        return "# File: agent-compose.yml\n" +
               "services:\n" +
               $"  {name}:\n" +
               "    image: ehudhazan/dockmanager:latest\n" +
               $"    container_name: {name}\n" +
               "    restart: unless-stopped\n" +
               "    command: [\"/app/eh-dockmanager\", \"--agent\", \"--port\", \"" + port + "\",\n" +
               "              \"--tls-cert\", \"/certs/server.crt\", \"--tls-key\", \"/certs/server.key\",\n" +
               "              \"--tls-ca\", \"/certs/ca.crt\"]\n" +
               "    ports:\n" +
               $"      - \"{port}:{port}\"\n" +
               "    volumes:\n" +
               "      - /var/run/docker.sock:/var/run/docker.sock:ro\n" +
               "      - /run/ehdm-secrets:/run/ehdm-secrets:rw\n" +
               "      - ./agent-certs:/certs:ro\n" +
               "    environment:\n" +
               "      - EHDM_DATA_DIR=/data\n" +
               "      - EHDM_SECRETS_DIR=/run/ehdm-secrets\n" +
               "      - EHDM_HOST_SECRETS_DIR=/run/ehdm-secrets\n" +
               "    read_only: true\n" +
               "    security_opt: [no-new-privileges:true]\n" +
               "    cap_drop: [ALL]\n" +
               "    tmpfs:\n" +
               "      - /run/ehdm-secrets:rw,noexec,nosuid,size=16m,mode=0755\n" +
               "# Save these three files into ./agent-certs on the remote host (the agent reads /certs):\n" +
               "#   server.crt (server certificate, signed by the DockManager internal CA):\n" + indent(serverCertPem) + "\n" +
               "#   server.key (its private key):\n" + indent(serverKeyPem) + "\n" +
               "#   ca.crt (internal CA, to validate DockManager's client certificate):\n" + indent(caPem) + "\n";
    }

    private static X509Certificate2 CreateSelfSigned()
    {
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        var req = new System.Security.Cryptography.X509Certificates.CertificateRequest(
            "CN=eh.DockManager Agent", rsa, System.Security.Cryptography.HashAlgorithmName.SHA256,
            System.Security.Cryptography.RSASignaturePadding.Pkcs1);
        var san = new System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder();
        san.AddDnsName(Environment.MachineName);
        san.AddDnsName("localhost");
        san.AddIpAddress(IPAddress.Loopback);
        req.CertificateExtensions.Add(san.Build());
        var now = DateTimeOffset.UtcNow.AddDays(-1);
        using var cert = req.CreateSelfSigned(now, now.AddYears(5));
        return X509CertificateLoader.LoadPkcs12(cert.Export(X509ContentType.Pfx), null);
    }

    private static int GetIntArg(string[] args, string flag, int fallback)
    {
        var index = Array.IndexOf(args, flag);
        return index >= 0 && index + 1 < args.Length && int.TryParse(args[index + 1], out var value) ? value : fallback;
    }

    private static string GetStringArg(string[] args, string flag, string fallback)
    {
        var index = Array.IndexOf(args, flag);
        return index >= 0 && index + 1 < args.Length ? args[index + 1] : fallback;
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// Tier-3 legacy container bridge (--vault-exec): reads RAM secrets -> child env
// ──────────────────────────────────────────────────────────────────────────────
internal static class VaultExecBridge
{
    public static int Run(string[] args)
    {
        var mapPath = "/run/secrets/.bridge-map.json";
        int cmdStart = 0;
        for (int i = 0; i < args.Length; i++)
        {
            if (args[i] == "--")
            {
                cmdStart = i + 1;
                break;
            }
            if (args[i] == "--map" && i + 1 < args.Length)
            {
                mapPath = args[++i];
                cmdStart = i + 1;
                continue;
            }
            cmdStart = i;
            break;
        }

        if (cmdStart >= args.Length || string.IsNullOrWhiteSpace(args[cmdStart]))
        {
            Console.Error.WriteLine("Usage: eh-dockmanager --vault-exec [--map /run/secrets/.bridge-map.json] [--] <command> [args...]");
            return 2;
        }

        var exe = args[cmdStart];
        var psi = new System.Diagnostics.ProcessStartInfo
        {
            FileName = exe,
            UseShellExecute = false
        };
        for (int i = cmdStart + 1; i < args.Length; i++)
            psi.ArgumentList.Add(args[i]);

        if (File.Exists(mapPath))
        {
            var rawMap = JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(mapPath));
            if (rawMap is not null)
            {
                foreach (var kv in rawMap)
                {
                    if (!string.IsNullOrWhiteSpace(kv.Key) && !string.IsNullOrWhiteSpace(kv.Value) && File.Exists(kv.Value))
                        psi.Environment[kv.Key] = File.ReadAllText(kv.Value);
                }
            }
        }
        else if (File.Exists("/run/secrets/.bridge-map.env"))
        {
            foreach (var line in File.ReadAllLines("/run/secrets/.bridge-map.env"))
            {
                var eq = line.IndexOf('=');
                if (eq <= 0 || eq >= line.Length - 1) continue;
                var k = line[..eq].Trim();
                var f = Path.Combine("/run/secrets", line[(eq + 1)..].Trim());
                if (File.Exists(f)) psi.Environment[k] = File.ReadAllText(f);
            }
        }

        using var proc = System.Diagnostics.Process.Start(psi);
        if (proc is null) return 127;
        proc.WaitForExit();
        return proc.ExitCode;
    }
}

