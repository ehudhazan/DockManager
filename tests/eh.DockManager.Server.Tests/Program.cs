// File: tests/eh.DockManager.Server.Tests/Program.cs
// Zero-dependency .NET 11 security regression test suite for eh.DockManager.Server.
using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Xml.Linq;
using eh.DockManager.Server.Ai;
using eh.DockManager.Server.Data;
using eh.DockManager.Server.Docker;
using eh.DockManager.Server.Kubernetes;
using eh.DockManager.Server.McpAndWebhooks;
using eh.DockManager.Server.Models;
using eh.DockManager.Server.Portal;
using eh.DockManager.Server.Security;
using eh.DockManager.Server.Stacks;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

var tempRoot = Path.Combine(Path.GetTempPath(), "ehdm-sec-tests-" + Guid.NewGuid().ToString("N")[..8]);
Directory.CreateDirectory(tempRoot);
Environment.SetEnvironmentVariable("EHDM_DATA_DIR", tempRoot);

int passed = 0;
int failed = 0;

async Task TestAsync(string name, Func<Task> body)
{
    try
    {
        await body();
        passed++;
        Console.WriteLine($"  [PASS] {name}");
    }
    catch (Exception ex)
    {
        failed++;
        Console.WriteLine($"  [FAIL] {name}: {ex.GetType().Name}: {ex.Message}");
    }
}

void Assert(bool condition, string message)
{
    if (!condition) throw new InvalidOperationException(message);
}

void AssertThrows<TException>(Action action, string message) where TException : Exception
{
    try { action(); }
    catch (TException) { return; }
    throw new InvalidOperationException($"Expected {typeof(TException).Name}: {message}");
}

async Task AssertThrowsAsync<TException>(Func<Task> action, string message) where TException : Exception
{
    try { await action(); }
    catch (TException) { return; }
    throw new InvalidOperationException($"Expected {typeof(TException).Name}: {message}");
}

try
{
    var loggerFactory = NullLoggerFactory.Instance;
    var vault = new CryptoVault(Path.Combine(tempRoot, ".master.key"));
    var certs = new CertificateManager(loggerFactory.CreateLogger<CertificateManager>(),
        Path.Combine(tempRoot, "certs"), "test.dock.lan", vault);
    var store = new SqliteWalStore(Path.Combine(tempRoot, "dockmanager.db"));
    await store.InitializeAsync();
    var dockerFactory = new DockerClientFactory(store, vault, certs, loggerFactory,
        loggerFactory.CreateLogger<DockerClientFactory>());
    var parser = new ComposeParser();
    var compose = new ComposeStackService(store, dockerFactory, vault, parser,
        loggerFactory.CreateLogger<ComposeStackService>());

    Console.WriteLine("Running eh.DockManager server security regression tests...");

    // 1. CryptoVault & atomic 0600 permissions + VaultXmlRepository
    await TestAsync("CryptoVault creates .master.key with 0600 and ProtectSecret round-trips + legacy fallback", () =>
    {
        var keyPath = Path.Combine(tempRoot, ".master.key");
        if (!OperatingSystem.IsWindows())
        {
            var mode = File.GetUnixFileMode(keyPath);
            Assert(mode == (UnixFileMode.UserRead | UnixFileMode.UserWrite), $"Unexpected key mode: {mode}");
        }
        var enc = vault.ProtectSecret("super-secret-value")!;
        Assert(enc.StartsWith("enc:v1:", StringComparison.Ordinal), "Missing enc:v1: prefix");
        Assert(vault.ProtectSecret(enc) == enc, "ProtectSecret double-encrypted value");
        Assert(vault.UnprotectSecret(enc) == "super-secret-value", "UnprotectSecret mismatch");
        Assert(vault.UnprotectSecret("legacy-plaintext") == "legacy-plaintext", "Legacy plaintext fallback failed");
        return Task.CompletedTask;
    });

    await TestAsync("VaultXmlRepository encrypts DataProtection keys at rest and reads legacy plaintext XML", () =>
    {
        var keysDir = Path.Combine(tempRoot, "dp-keys");
        var repo = new VaultXmlRepository(keysDir, vault);
        repo.StoreElement(new XElement("key", new XAttribute("id", "k1"), new XElement("secret", "top-secret")), "key-1");
        var storedRaw = File.ReadAllText(Path.Combine(keysDir, "key-1.xml"));
        Assert(storedRaw.StartsWith("enc:v1:", StringComparison.Ordinal), "DataProtection key not encrypted on disk");
        Assert(!storedRaw.Contains("top-secret", StringComparison.Ordinal), "Plaintext leaked in DataProtection XML");

        // Also drop a legacy plaintext XML file and confirm both load cleanly.
        File.WriteAllText(Path.Combine(keysDir, "legacy.xml"), "<key id=\"k0\"><secret>old</secret></key>");
        var all = repo.GetAllElements();
        Assert(all.Count == 2, $"Expected 2 keys, got {all.Count}");
        return Task.CompletedTask;
    });

    // 2. PKI & mTLS EKU / SAN validation
    await TestAsync("CertificateManager enforces EKU (clientAuth vs serverAuth) and foreign CA rejection", () =>
    {
        var (clientCert, _, _) = certs.IssueClientCertificate("agent-client-1");
        var (serverCert, _, _) = certs.IssueAgentServerCertificate("agent-srv-1", dnsNames: new[] { "node1.lan", "10.10.1.50" });

        Assert(certs.ValidateClientCertificate(clientCert), "Valid client cert rejected");
        Assert(!certs.ValidateClientCertificate(serverCert), "Server cert should NOT validate as clientAuth");
        Assert(certs.ValidateServerCertificate(serverCert, "node1.lan"), "Valid DNS SAN rejected");
        Assert(certs.ValidateServerCertificate(serverCert, "10.10.1.50"), "Valid IP SAN rejected");
        Assert(!certs.ValidateServerCertificate(serverCert, "evil.lan"), "Mismatched host SAN accepted");
        Assert(!certs.ValidateServerCertificate(clientCert, "agent-client-1"), "Client cert accepted as serverAuth");

        // Foreign self-signed certificate must never validate against internal CA.
        using var foreignKey = RSA.Create(2048);
        var foreignReq = new CertificateRequest("CN=foreign", foreignKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        foreignReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid("1.3.6.1.5.5.7.3.2") }, false));
        using var foreignCert = foreignReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        Assert(!CertificateManager.ValidateChainWithEku(foreignCert, certs.CaCertificate, "1.3.6.1.5.5.7.3.2"),
            "Foreign CA certificate accepted");
        return Task.CompletedTask;
    });

    // 3. Compose stack path containment, env_file isolation, stack-scoped secrets, and YAML limits
    await TestAsync("ComposeStackService blocks path traversal and rooted stack names", async () =>
    {
        AssertThrows<ArgumentException>(() => compose.StackDirectory(".."), "dot-dot allowed");
        AssertThrows<ArgumentException>(() => compose.StackDirectory("../certs"), "relative traversal allowed");
        AssertThrows<ArgumentException>(() => compose.StackDirectory("/data/keys"), "rooted path allowed");
        AssertThrows<ArgumentException>(() => compose.StackDirectory("..."), "dots-only allowed");
        await AssertThrowsAsync<ArgumentException>(() => compose.DeleteAsync(".."), "DeleteAsync allowed ..");
        await AssertThrowsAsync<ArgumentException>(() => compose.DeleteAsync("/data/keys"), "DeleteAsync allowed /data/keys");
        await AssertThrowsAsync<ArgumentException>(() => compose.SaveAsync("...", "services: {}"), "SaveAsync allowed ...");
    });

    await TestAsync("ComposeStackService confines env_file inside stack directory and isolates stack secrets", async () =>
    {
        await compose.SaveAsync("app-a", "services:\n  web:\n    image: nginx:alpine\n");
        var escapingRooted = new ComposeService { Name = "web", EnvFiles = new List<string> { "/etc/passwd" } };
        await AssertThrowsAsync<InvalidOperationException>(
            () => compose.ResolveEnvironmentAsync(escapingRooted, stackName: "app-a"),
            "Rooted env_file allowed");

        var escapingRel = new ComposeService { Name = "web", EnvFiles = new List<string> { "../../.master.key" } };
        await AssertThrowsAsync<InvalidOperationException>(
            () => compose.ResolveEnvironmentAsync(escapingRel, stackName: "app-a"),
            "Traversal env_file allowed");

        await compose.SetSecretAsync("SHARED_KEY", "global-val");
        await compose.SetStackSecretAsync("app-a", "SHARED_KEY", "scoped-a-val");
        Assert(await compose.GetSecretAsync("SHARED_KEY", stackName: "app-a") == "scoped-a-val", "Stack A secret mismatch");
        Assert(await compose.GetSecretAsync("SHARED_KEY", stackName: "app-b") == "global-val", "Stack A overwrote global/Stack B secret");
    });

    await TestAsync("ComposeParser enforces max YAML size limit", () =>
    {
        var huge = new string('a', (1024 * 1024) + 64);
        AssertThrows<InvalidOperationException>(() => parser.Parse(huge, "huge"), "Oversized YAML accepted");
        return Task.CompletedTask;
    });

    // 4. SAML IdP SP allowlist & AudienceRestriction
    await TestAsync("SamlIdpService rejects unregistered/HTTP ACS URLs and enforces AudienceRestriction", async () =>
    {
        var idp = new SamlIdpService(store, certs, vault, loggerFactory.CreateLogger<SamlIdpService>());
        await store.SetConfigObjectAsync("saml.idp", new SamlIdpConfig
        {
            Enabled = true,
            EntityId = "https://test.dock.lan/saml/idp",
            SsoUrl = "https://test.dock.lan/api/saml/idp/sso",
            AllowedSps = new List<SamlAllowedSp>
            {
                new() { EntityId = "https://grafana.lan/saml", AcsUrl = "https://grafana.lan/login/saml" }
            }
        });
        await idp.ReloadAsync();

        Assert(idp.ValidateSpTarget("https://attacker.example/steal", null) is null, "Unregistered ACS accepted");
        Assert(idp.ValidateSpTarget("http://grafana.lan/login/saml", null) is null, "Non-HTTPS ACS accepted");
        Assert(idp.ValidateSpTarget("javascript:alert(1)", null) is null, "javascript: ACS accepted");
        Assert(idp.ValidateSpTarget("https://grafana.lan/login/saml", "https://wrong-sp") is null, "Mismatched EntityId accepted");

        var matched = idp.ValidateSpTarget("https://grafana.lan/login/saml", "https://grafana.lan/saml");
        Assert(matched is not null, "Valid registered SP rejected");

        var b64 = idp.BuildSignedResponse(matched!.AcsUrl, matched.EntityId, null, "alice@lan",
            new Dictionary<string, string> { ["email"] = "alice@lan" });
        var xml = Encoding.UTF8.GetString(Convert.FromBase64String(b64));
        Assert(xml.Contains("<Audience>https://grafana.lan/saml</Audience>", StringComparison.Ordinal), "Missing AudienceRestriction");
        Assert(!xml.Contains("InResponseTo=\"\"", StringComparison.Ordinal), "Emitted empty InResponseTo attribute");
    });

    // 5. SAML SP deflate bomb, XXE guard, and durable SQLite replay protection
    await TestAsync("SamlSpService blocks deflate bombs and XXE, and replay protector persists across restarts", () =>
    {
        // Build a >512 KB compressed deflate payload (1 MB of zeros compresses to ~1 KB).
        using var ms = new MemoryStream();
        using (var deflate = new DeflateStream(ms, CompressionLevel.Optimal, leaveOpen: true))
        {
            var zeros = new byte[1024 * 1024];
            deflate.Write(zeros, 0, zeros.Length);
        }
        var bomb = Convert.ToBase64String(ms.ToArray());
        AssertThrows<InvalidOperationException>(() => SamlSpService.DecodeRedirect(bomb), "Deflate bomb accepted");

        var xxe = "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><root>&xxe;</root>";
        AssertThrows<System.Xml.XmlException>(() => SamlSpService.GuardXml(xxe), "XXE DTD accepted");

        var replay1 = new SamlAssertionReplayProtector(store, loggerFactory.CreateLogger<SamlAssertionReplayProtector>());
        var exp = DateTimeOffset.UtcNow.AddMinutes(5);
        Assert(replay1.RecordResponseId("resp-unique-1", "https://idp.example", exp), "First response id rejected");
        Assert(!replay1.RecordResponseId("resp-unique-1", "https://idp.example", exp), "In-memory replay allowed");

        // Fresh instance simulates a server restart: durable SQLite must still reject the replay.
        var replay2 = new SamlAssertionReplayProtector(store, loggerFactory.CreateLogger<SamlAssertionReplayProtector>());
        Assert(replay2.TryFind("resp:resp-unique-1"), "Durable TryFind missed replayed response");
        Assert(!replay2.RecordResponseId("resp-unique-1", "https://idp.example", exp), "Cross-restart replay allowed");
        return Task.CompletedTask;
    });

    // 6. External identity auto-linking & TOTP staged setup + replay guard
    await TestAsync("ExternalIdentityService blocks Local Admin auto-link and unverified email linking", async () =>
    {
        var auth = new AuthService(store, vault, loggerFactory.CreateLogger<AuthService>());
        var admin = await auth.EnsureBootstrapAdminAsync("admin@local.lan", "StrongPass123!");
        Assert(admin is not null, "Bootstrap admin not created");

        var ext = new ExternalIdentityService(store, loggerFactory.CreateLogger<ExternalIdentityService>());
        await AssertThrowsAsync<InvalidOperationException>(
            () => ext.ResolveAsync(IdentityProvider.Microsoft, "admin@local.lan", "Attacker", emailVerified: true),
            "External login linked into local Admin");

        var viewer = new User
        {
            Username = "bob",
            Email = "bob@local.lan",
            Role = UserRole.Viewer,
            Provider = IdentityProvider.Local,
            Approved = true
        };
        await store.UpsertUserAsync(viewer);
        await AssertThrowsAsync<InvalidOperationException>(
            () => ext.ResolveAsync(IdentityProvider.Google, "bob@local.lan", "Bob", emailVerified: false),
            "Unverified email linked into local account");
    });

    await TestAsync("AuthService stages TOTP safely and rejects replayed TOTP codes", () =>
    {
        var auth = new AuthService(store, vault, loggerFactory.CreateLogger<AuthService>());
        var secret = TotpService.GenerateSecret();
        auth.StageTotpSetup(42, secret);
        Assert(auth.GetStagedTotpSecret(42) == secret, "Staged TOTP secret missing");

        var protectedSecret = vault.ProtectSecret(secret)!;
        var code = TotpService.ComputeCode(secret, DateTimeOffset.UtcNow);
        Assert(auth.ValidateTotpWithReplayGuard(42, protectedSecret, code), "Fresh TOTP code rejected");
        Assert(!auth.ValidateTotpWithReplayGuard(42, protectedSecret, code), "Replayed TOTP code accepted");
        return Task.CompletedTask;
    });

    // 7. Registry credential isolation
    await TestAsync("GetRegistryForHostAsync never leaks private credentials to unmatched registries", async () =>
    {
        await store.UpsertRegistryAsync(new Registry
        {
            Name = "Corp GHCR",
            Url = "https://ghcr.io",
            Username = "corp",
            EncryptedPassword = vault.EncryptString("ghp_secret"),
            IsDefault = true
        });
        Assert(await store.GetRegistryForHostAsync("ghcr.io") is not null, "Exact registry match failed");
        Assert(await store.GetRegistryForHostAsync("untrusted.registry.example") is null, "Leaked default registry to unrelated host");
        Assert(await store.GetRegistryForHostAsync("io") is null, "Substring registry match leaked credentials");
    });

    // 8. UrlSecurity SSRF & URL scheme validation
    await TestAsync("UrlSecurity blocks javascript: schemes, cloud metadata, and private/loopback SSRF", async () =>
    {
        Assert(UrlSecurity.IsSafeHttpUrl("https://app.example.com"), "Valid HTTPS rejected");
        Assert(!UrlSecurity.IsSafeHttpUrl("javascript:alert(1)"), "javascript: accepted");
        Assert(!UrlSecurity.IsSafeHttpUrl("data:text/html,hi"), "data: accepted");
        Assert(!UrlSecurity.IsSafeHttpUrl("http://app.example.com", requireHttps: true), "HTTP accepted when HTTPS required");

        var (imdsOk, _) = await UrlSecurity.ValidateOutboundUrlAsync("http://169.254.169.254/latest/meta-data/", allowPrivateNetworks: true);
        Assert(!imdsOk, "Cloud metadata IP allowed");
        var (loopOk, _) = await UrlSecurity.ValidateOutboundUrlAsync("http://127.0.0.1:8080/compose.yml", allowPrivateNetworks: false);
        Assert(!loopOk, "Loopback allowed for public import");
        var (lanOk, _) = await UrlSecurity.ValidateOutboundUrlAsync("http://10.10.1.5:8080/hook", allowPrivateNetworks: true);
        Assert(lanOk, "Private LAN webhook blocked when allowPrivateNetworks=true");
    });

    // 9. MCP Scopes enforcement
    await TestAsync("McpScopes enforces target isolation and independent delete grants", () =>
    {
        var scopes = McpScopes.Parse("stack:write:app-*;container:read:web-1");
        Assert(scopes.Allows("stack", "write", "app-prod"), "Glob target denied");
        Assert(scopes.Allows("stack", "read", "app-prod"), "write should imply read");
        Assert(!scopes.Allows("stack", "delete", "app-prod"), "write must NOT imply delete");
        Assert(!scopes.Allows("stack", "write", "other"), "Out-of-scope target allowed");
        Assert(scopes.Allows("container", "read", "web-1"), "Container read denied");
        Assert(!scopes.Allows("container", "write", "web-1"), "Container write allowed on read scope");
        return Task.CompletedTask;
    });

    // 10. Step-up TOTP confirmation for destructive actions
    await TestAsync("AuthService enforces step-up TOTP for TOTP-enabled users and supports bulk window + clear", async () =>
    {
        var auth = new AuthService(store, vault, loggerFactory.CreateLogger<AuthService>());
        var noTotpUser = new User
        {
            Username = "stepup-off",
            Email = "off@local.lan",
            Role = UserRole.Admin,
            Provider = IdentityProvider.Local,
            Approved = true,
            TotpEnabled = false
        };
        await store.UpsertUserAsync(noTotpUser);
        var (noTotpOutcome, _) = await auth.RequireStepUpAsync(noTotpUser.Id, null);
        Assert(noTotpOutcome == AuthService.StepUpOutcome.Allowed, "User without TOTP should pass step-up immediately");

        var secret = TotpService.GenerateSecret();
        var totpUser = new User
        {
            Username = "stepup-on",
            Email = "on@local.lan",
            Role = UserRole.Admin,
            Provider = IdentityProvider.Local,
            Approved = true,
            TotpEnabled = true,
            TotpSecret = vault.ProtectSecret(secret)
        };
        await store.UpsertUserAsync(totpUser);

        var (missingOutcome, _) = await auth.RequireStepUpAsync(totpUser.Id, null);
        Assert(missingOutcome == AuthService.StepUpOutcome.Required, "Missing step-up code should be required");

        var (badOutcome, _) = await auth.RequireStepUpAsync(totpUser.Id, "000000");
        Assert(badOutcome == AuthService.StepUpOutcome.InvalidCode, "Invalid TOTP code should be rejected");

        var freshCode = TotpService.ComputeCode(secret, DateTimeOffset.UtcNow);
        var (okOutcome, verifiedNow) = await auth.RequireStepUpAsync(totpUser.Id, freshCode);
        Assert(okOutcome == AuthService.StepUpOutcome.Allowed && verifiedNow, "Valid step-up code should be accepted");
        Assert(auth.GetStepUpExpiry(totpUser.Id) is not null, "Step-up window should be active");

        // Follow-up bulk call without header passes within the active step-up window.
        var (windowOutcome, verifiedAgain) = await auth.RequireStepUpAsync(totpUser.Id, null);
        Assert(windowOutcome == AuthService.StepUpOutcome.Allowed && !verifiedAgain, "Active step-up window should allow follow-up action");

        // Replaying the same code explicitly must still fail.
        var (replayOutcome, _) = await auth.RequireStepUpAsync(totpUser.Id, freshCode);
        Assert(replayOutcome == AuthService.StepUpOutcome.InvalidCode, "Replayed TOTP code should fail");

        // Clearing step-up (e.g. logout / TOTP disable) revokes the window.
        auth.ClearStepUp(totpUser.Id);
        var (afterClear, _) = await auth.RequireStepUpAsync(totpUser.Id, null);
        Assert(afterClear == AuthService.StepUpOutcome.Required, "Cleared step-up should require fresh code");
    });

    // 11. MCP multi-host hostId schema & validation
    await TestAsync("McpServer advertises hostId on Docker/stack tools and rejects unknown/invalid hostId", async () =>
    {
        var validator = new ComposeSchemaValidator();
        var kube = new KubeClusterService(store, vault, loggerFactory.CreateLogger<KubeClusterService>());
        var portalCfg = new PortalProxyConfigurator(store, new DynamicProxyConfigProvider(),
            new ConfigurationBuilder().Build(), loggerFactory.CreateLogger<PortalProxyConfigurator>());
        var wol = new WakeOnLanService(loggerFactory.CreateLogger<WakeOnLanService>());
        var mcp = new McpServer(compose, parser, validator, dockerFactory, kube, store, portalCfg, null!,
            certs, vault, null!, wol, loggerFactory.CreateLogger<McpServer>());
        var key = new McpApiKey { Id = 1, Name = "test-key", Scopes = "*:*", Enabled = true };

        using var listReq = JsonDocument.Parse("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}");
        var listResp = await mcp.HandleAsync(listReq.RootElement, key, CancellationToken.None);
        var tools = listResp!["result"]!["tools"]!.AsArray();
        var expectedHostIdTools = new[]
        {
            "list_containers", "get_container", "container_action", "get_container_logs", "exec_command",
            "create_container", "list_container_files", "read_container_file",
            "list_images", "get_image", "pull_image", "remove_image", "prune_unused_images",
            "deploy_stack", "stack_action"
        };
        foreach (var toolName in expectedHostIdTools)
        {
            var tool = tools.FirstOrDefault(t => t?["name"]?.GetValue<string>() == toolName);
            Assert(tool is not null, $"Missing tool {toolName}");
            Assert(tool!["inputSchema"]!["properties"]!["hostId"] is not null, $"Tool {toolName} missing hostId schema property");
        }

        using var unknownHostReq = JsonDocument.Parse(
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"list_containers\",\"arguments\":{\"hostId\":9999}}}");
        var unknownResp = await mcp.HandleAsync(unknownHostReq.RootElement, key, CancellationToken.None);
        Assert(unknownResp!["error"]!["code"]!.GetValue<int>() == -32602, "Unknown hostId should return -32602");
        Assert(unknownResp["error"]!["message"]!.GetValue<string>().Contains("9999", StringComparison.Ordinal),
            "Unknown hostId message should mention host id");

        using var negHostReq = JsonDocument.Parse(
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"list_images\",\"arguments\":{\"hostId\":-5}}}");
        var negResp = await mcp.HandleAsync(negHostReq.RootElement, key, CancellationToken.None);
        Assert(negResp!["error"]!["code"]!.GetValue<int>() == -32602, "Negative hostId should return -32602");
    });

    await TestAsync("16. Stack .env read/write & path containment", async () =>
    {
        await compose.SaveAsync("demo-env", "services:\n  web:\n    image: nginx:alpine\n");
        Assert(await compose.ReadEnvAsync("demo-env") == "", "Missing .env should read as empty string");
        await compose.SaveEnvAsync("demo-env", "TZ=UTC\nAPI_KEY=${VAULT:DEMO_KEY}\n");
        var readBack = await compose.ReadEnvAsync("demo-env");
        Assert(readBack.Contains("TZ=UTC", StringComparison.Ordinal) && readBack.Contains("${VAULT:DEMO_KEY}", StringComparison.Ordinal),
            ".env should round-trip verbatim");
        await AssertThrowsAsync<ArgumentException>(() => compose.SaveEnvAsync("../escape", "X=1"),
            "SaveEnvAsync must reject path traversal");
        await AssertThrowsAsync<ArgumentException>(() => compose.ReadEnvAsync("../escape"),
            "ReadEnvAsync must reject path traversal");
    });

    await TestAsync("17. Vault secret metadata listing, scoping, validation & deletion", async () =>
    {
        await compose.SetSecretAsync("GLOBAL_TOKEN", "super-secret-global");
        await compose.SetStackSecretAsync("alpha", "DB_PASS", "alpha-pass");
        await compose.SetStackSecretAsync("beta", "DB_PASS", "beta-pass");

        await AssertThrowsAsync<ArgumentException>(() => compose.SetSecretAsync("bad:name", "x"),
            "Secret names containing ':' must be rejected");

        var alphaList = await compose.ListSecretMetadataAsync("alpha");
        Assert(alphaList.Any(s => s.Name == "DB_PASS" && s.Scope == "stack" && s.Stack == "alpha"),
            "Alpha stack list should include alpha's DB_PASS");
        Assert(alphaList.Any(s => s.Name == "GLOBAL_TOKEN" && s.Scope == "global" && s.Stack is null),
            "Alpha stack list should include global secrets");
        Assert(!alphaList.Any(s => s.Stack == "beta"), "Alpha stack list must not include beta secrets");
        var serialized = JsonSerializer.Serialize(alphaList);
        Assert(!serialized.Contains("super-secret-global", StringComparison.Ordinal) && !serialized.Contains("alpha-pass", StringComparison.Ordinal),
            "Metadata list must never expose secret plaintext");

        Assert(await compose.DeleteSecretAsync("DB_PASS", "alpha"), "Deleting alpha DB_PASS should succeed");
        Assert(await compose.GetSecretAsync("DB_PASS", default, "alpha") is null, "Deleted alpha secret should be gone");
        Assert(await compose.GetSecretAsync("DB_PASS", default, "beta") == "beta-pass", "Deleting alpha secret must not affect beta");
        Assert(await compose.DeleteSecretAsync("GLOBAL_TOKEN", null), "Deleting global secret should succeed");
        Assert(await compose.GetSecretAsync("GLOBAL_TOKEN") is null, "Deleted global secret should be gone");
    });

    await TestAsync("18. ComposeSchemaValidator accepts variable interpolation and protocol on ports", async () =>
    {
        var validator = new ComposeSchemaValidator();
        var valid = validator.Validate("""
            services:
              gateway:
                image: ghcr.io/example/gateway:latest
                ports:
                  - "${GATEWAY_PORT:-8642}:8642"
                  - "${HOST_IP:-127.0.0.1}:${PORT:-8080}:80/tcp"
                  - "$PORT:8080"
                  - "8080:80/udp"
            """);
        Assert(valid.Valid && valid.Issues.Count == 0,
            $"Expected interpolated ports to be valid, got: {string.Join("; ", valid.Issues.Select(i => i.Message))}");

        var invalid = validator.Validate("""
            services:
              gateway:
                image: ghcr.io/example/gateway:latest
                ports:
                  - "not-a-port"
                  - "${GATEWAY_PORT:-8642}:not-a-port"
            """);
        Assert(!invalid.Valid && invalid.Issues.Count == 2,
            $"Expected 2 invalid port errors, got {invalid.Issues.Count}");
        await Task.CompletedTask;
    });

    await TestAsync("19. PortalHostHelper formats hyphenated hosts for subdomain portals and extracts subdomains", async () =>
    {
        Assert(PortalHostHelper.AppHost("grafana", "ehapdm.duckdns.org") == "grafana-ehapdm.duckdns.org",
            "3-label portal domain should produce hyphenated app host");
        Assert(PortalHostHelper.AppHost("grafana", "dock.lan") == "grafana.dock.lan",
            "2-label portal domain should produce dotted app host");
        Assert(PortalHostHelper.TryExtractSubdomain("grafana-ehapdm.duckdns.org", "ehapdm.duckdns.org", out var sub1) && sub1 == "grafana",
            "Should extract subdomain from hyphenated host");
        Assert(PortalHostHelper.TryExtractSubdomain("grafana.ehapdm.duckdns.org", "ehapdm.duckdns.org", out var sub2) && sub2 == "grafana",
            "Should still extract subdomain from legacy dotted host");
        Assert(!PortalHostHelper.TryExtractSubdomain("ehapdm.duckdns.org", "ehapdm.duckdns.org", out _),
            "Portal root domain should not match as app subdomain");
        var sans = PortalHostHelper.DefaultDnsSans("ehapdm.duckdns.org");
        Assert(sans.Contains("*.duckdns.org") && sans.Contains("ehapdm.duckdns.org"),
            "DefaultDnsSans should include parent wildcard for 3-label domain");
        Assert(PortalHostHelper.ExtractPathSubdomain("/myapp/dashboard") == "myapp",
            "Should extract app slug from path-based route");
        Assert(PortalHostHelper.ExtractPathSubdomain("/api/system/health") is null,
            "Reserved /api path should not be treated as app route");
        await Task.CompletedTask;
    });

    await TestAsync("20. StackAutoUpdateWorker.IsDue evaluates weekly day/time schedules (default Friday 04:00)", async () =>
    {
        var fridayBefore4 = new DateTimeOffset(2026, 11, 27, 3, 55, 0, TimeZoneInfo.Local.GetUtcOffset(new DateTime(2026, 11, 27, 3, 55, 0)));
        var fridayAfter4 = new DateTimeOffset(2026, 11, 27, 4, 5, 0, TimeZoneInfo.Local.GetUtcOffset(new DateTime(2026, 11, 27, 4, 5, 0)));
        var meta = new StackMeta
        {
            Name = "weekly-test",
            AutoUpdateEnabled = true,
            AutoUpdateIntervalMinutes = 10080,
            LastUpdateCheckAt = new DateTimeOffset(2026, 11, 20, 4, 5, 0, TimeZoneInfo.Local.GetUtcOffset(new DateTime(2026, 11, 20, 4, 5, 0)))
        };
        Assert(!StackAutoUpdateWorker.IsDue(meta, fridayBefore4), "Should not be due before Friday 04:00");
        Assert(StackAutoUpdateWorker.IsDue(meta, fridayAfter4), "Should be due after Friday 04:00");
        meta.LastUpdateCheckAt = fridayAfter4;
        Assert(!StackAutoUpdateWorker.IsDue(meta, fridayAfter4.AddMinutes(5)), "Should not re-run in the same scheduled window");
        await Task.CompletedTask;
    });

    await TestAsync("21. ScheduleEvaluator supports daily HH:mm schedules", async () =>
    {
        var tz = TimeZoneInfo.Local;
        var before4 = new DateTimeOffset(2026, 11, 28, 3, 50, 0, tz.GetUtcOffset(new DateTime(2026, 11, 28, 3, 50, 0)));
        var after4 = new DateTimeOffset(2026, 11, 28, 4, 5, 0, tz.GetUtcOffset(new DateTime(2026, 11, 28, 4, 5, 0)));
        var yesterdayAfter4 = after4.AddDays(-1);
        Assert(!ScheduleEvaluator.IsDue(true, 1440, null, "04:00", yesterdayAfter4, before4), "Should not be due before today's 04:00");
        Assert(ScheduleEvaluator.IsDue(true, 1440, null, "04:00", yesterdayAfter4, after4), "Should be due after today's 04:00");
        Assert(!ScheduleEvaluator.IsDue(true, 1440, null, "04:00", after4, after4.AddMinutes(10)), "Should not re-run on same day");
        await Task.CompletedTask;
    });

    await TestAsync("22. SelfUpdateService.BuildCloneCreateConfig clones binds, env, ports and custom networks", async () =>
    {
        using var doc = JsonDocument.Parse("""
            {
              "Id": "abc123def456",
              "Name": "/eh-dockmanager",
              "Config": {
                "Image": "ehudhazan/dockmanager:latest",
                "Env": ["EHDM_PORTAL_DOMAIN=ehapdm.duckdns.org"],
                "Labels": {"com.docker.compose.project": "eh-dockmanager"},
                "ExposedPorts": {"443/tcp": {}}
              },
              "HostConfig": {
                "Binds": ["/var/run/docker.sock:/var/run/docker.sock", "./data:/data"],
                "PortBindings": {"443/tcp": [{"HostIp": "", "HostPort": "443"}]},
                "GroupAdd": ["999"],
                "ReadonlyRootfs": true
              },
              "NetworkSettings": {
                "Networks": {"eh-dockmanager_default": {}, "bridge": {}}
              }
            }
            """);
        var json = SelfUpdateService.BuildCloneCreateConfig(doc.RootElement, "ehudhazan/dockmanager:latest");
        using var cloned = JsonDocument.Parse(json);
        Assert(cloned.RootElement.GetProperty("Image").GetString() == "ehudhazan/dockmanager:latest", "Cloned image should match");
        Assert(cloned.RootElement.GetProperty("HostConfig").GetProperty("ReadonlyRootfs").GetBoolean(), "ReadonlyRootfs should be preserved");
        Assert(cloned.RootElement.GetProperty("HostConfig").GetProperty("GroupAdd")[0].GetString() == "999", "GroupAdd should be preserved");
        Assert(cloned.RootElement.GetProperty("NetworkingConfig").GetProperty("EndpointsConfig").TryGetProperty("eh-dockmanager_default", out _),
            "Custom compose network should be preserved");
        Assert(!cloned.RootElement.GetProperty("NetworkingConfig").GetProperty("EndpointsConfig").TryGetProperty("bridge", out _),
            "Default bridge network should not be duplicated in EndpointsConfig");
        await Task.CompletedTask;
    });

    await TestAsync("23. PortalProxyConfigurator generates valid YARP routes and transforms", async () =>
    {
        await store.UpsertPortalAppAsync(new PortalApp
        {
            Name = "Nextcloud",
            Subdomain = "nextcloud",
            ContainerName = "nextcloud",
            TargetPort = 80,
            Auth = PortalAuthMode.Public
        });
        var provider = new DynamicProxyConfigProvider();
        var cfg = new PortalProxyConfigurator(store, provider,
            new ConfigurationBuilder().Build(), loggerFactory.CreateLogger<PortalProxyConfigurator>());
        await cfg.RebuildAsync();

        var config = provider.GetConfig();
        Assert(config.Routes.Any(r => r.RouteId == "portal-path-nextcloud"), "Missing path-based portal route");

        var sc = new ServiceCollection();
        sc.AddLogging();
        sc.AddReverseProxy();
        await using var sp = sc.BuildServiceProvider();
        var yarpValidator = sp.GetRequiredService<Yarp.ReverseProxy.Configuration.IConfigValidator>();

        foreach (var route in config.Routes)
        {
            var errs = await yarpValidator.ValidateRouteAsync(route);
            Assert(errs.Count == 0, $"Route {route.RouteId} invalid: {string.Join("; ", errs.Select(e => e.Message))}");
        }
        foreach (var cluster in config.Clusters)
        {
            var errs = await yarpValidator.ValidateClusterAsync(cluster);
            Assert(errs.Count == 0, $"Cluster {cluster.ClusterId} invalid: {string.Join("; ", errs.Select(e => e.Message))}");
        }
    });

    await TestAsync("24. PortalHostHelper.ShouldBypassStaticFiles passes portal app routes to YARP and keeps /_dm/ for SPA", async () =>
    {
        var provider = new DynamicProxyConfigProvider();
        var cfg = new PortalProxyConfigurator(store, provider,
            new ConfigurationBuilder().Build(), loggerFactory.CreateLogger<PortalProxyConfigurator>());
        await cfg.SetPortalDomainAsync("ehapdm.duckdns.org");
        var routes = provider.GetConfig().Routes;

        Assert(PortalHostHelper.IsDockManagerOwnPath("/_dm/"), "/_dm/ should be treated as DockManager own path");
        Assert(!PortalHostHelper.ShouldBypassStaticFiles("ehapdm.duckdns.org", "/", cfg.PortalDomain, routes),
            "Root portal path should serve DockManager SPA");
        Assert(!PortalHostHelper.ShouldBypassStaticFiles("ehapdm.duckdns.org", "/_dm/", cfg.PortalDomain, routes),
            "PWA scope /_dm/ should serve DockManager SPA");
        Assert(PortalHostHelper.ShouldBypassStaticFiles("ehapdm.duckdns.org", "/nextcloud/", cfg.PortalDomain, routes),
            "Path-based portal app route should bypass static SPA fallback");
        Assert(PortalHostHelper.ShouldBypassStaticFiles("ehapdm.duckdns.org", "/nextcloud/assets/app.js", cfg.PortalDomain, routes),
            "Nested path under portal app route should bypass static SPA fallback");
        Assert(PortalHostHelper.ShouldBypassStaticFiles("nextcloud-ehapdm.duckdns.org", "/", cfg.PortalDomain, routes),
            "Hyphenated host route should bypass static SPA fallback");
        Assert(!PortalHostHelper.ShouldBypassStaticFiles("ehapdm.duckdns.org", "/unknown-path/", cfg.PortalDomain, routes),
            "Non-portal paths should not bypass static middleware");
    });

    await TestAsync("25. DynamicProxyConfigProvider hot-updates on route rename and honors per-app proxy settings", async () =>
    {
        var provider = new DynamicProxyConfigProvider();
        var initialToken = provider.GetConfig().ChangeToken;
        var cfg = new PortalProxyConfigurator(store, provider,
            new ConfigurationBuilder().Build(), loggerFactory.CreateLogger<PortalProxyConfigurator>());

        var app = new PortalApp
        {
            Name = "RenameMe",
            Subdomain = "oldapp",
            ExternalUrl = "https://10.10.1.50:9443",
            IgnoreSslErrors = true,
            ExpectedHost = "internal.example.lan",
            Auth = PortalAuthMode.Public,
            Manual = true
        };
        await store.UpsertPortalAppAsync(app);
        await cfg.RebuildAsync();
        Assert(initialToken.HasChanged, "Initial ChangeToken should fire when RebuildAsync updates YARP");
        Assert(provider.GetConfig().Clusters.Any(c => c.ClusterId == "portal-oldapp" && c.HttpClient?.DangerousAcceptAnyServerCertificate == true),
            "Cluster should accept self-signed upstream HTTPS certificates when IgnoreSslErrors is true");
        var oldPathRoute = provider.GetConfig().Routes.FirstOrDefault(r => r.RouteId == "portal-path-oldapp");
        Assert(oldPathRoute?.Transforms?.Any(t => t.TryGetValue("RequestHeader", out var h) && h == "Host" && t.TryGetValue("Set", out var v) && v == "internal.example.lan") == true,
            "Path route should set Host header to ExpectedHost");

        var secondToken = provider.GetConfig().ChangeToken;
        app.Subdomain = "newapp";
        app.IgnoreSslErrors = false;
        await store.UpsertPortalAppAsync(app);
        await cfg.RebuildAsync();
        Assert(secondToken.HasChanged, "ChangeToken should fire on hot update");
        var routes = provider.GetConfig().Routes;
        Assert(routes.Any(r => r.RouteId == "portal-path-newapp"), "Renamed path route should be present");
        Assert(!routes.Any(r => r.RouteId == "portal-path-oldapp"), "Old path route should be removed on rename");
        Assert(provider.GetConfig().Clusters.Any(c => c.ClusterId == "portal-newapp" && c.HttpClient?.DangerousAcceptAnyServerCertificate != true),
            "Cluster should validate upstream HTTPS certificates when IgnoreSslErrors is false");

        var httpsContainer = new PortalApp
        {
            Name = "HttpsContainer",
            Subdomain = "httpssvc",
            ContainerName = "httpssvc",
            TargetScheme = "https",
            Auth = PortalAuthMode.Public,
            Manual = true
        };
        await store.UpsertPortalAppAsync(httpsContainer);
        await cfg.RebuildAsync();
        var httpsCluster = provider.GetConfig().Clusters.FirstOrDefault(c => c.ClusterId == "portal-httpssvc");
        Assert(httpsCluster?.Destinations?["primary"].Address == "https://httpssvc:443",
            "HTTPS container target without explicit port should default to https://...:443");
    });

    await TestAsync("26. Phase 1 MCP tools: catalog completeness, schema snapshot, and secret redaction", async () =>
    {
        var validator = new ComposeSchemaValidator();
        var kube = new KubeClusterService(store, vault, loggerFactory.CreateLogger<KubeClusterService>());
        var portalCfg = new PortalProxyConfigurator(store, new DynamicProxyConfigProvider(),
            new ConfigurationBuilder().Build(), loggerFactory.CreateLogger<PortalProxyConfigurator>());
        var wol = new WakeOnLanService(loggerFactory.CreateLogger<WakeOnLanService>());
        var mcp = new McpServer(compose, parser, validator, dockerFactory, kube, store, portalCfg, null!,
            certs, vault, null!, wol, loggerFactory.CreateLogger<McpServer>());
        var key = new McpApiKey { Id = 1, Name = "phase1-test", Scopes = "*:*", Enabled = true };

        using var listReq = JsonDocument.Parse("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}");
        var listResp = await mcp.HandleAsync(listReq.RootElement, key, CancellationToken.None);
        var tools = listResp!["result"]!["tools"]!.AsArray();
        Assert(tools.Count == 159, $"Expected 159 MCP tools after security policy + P8.13 + Rev5 + Vault + AppTemplates, got {tools.Count}");
        foreach (var t in tools)
        {
            var name = t?["name"]?.GetValue<string>();
            var desc = t?["description"]?.GetValue<string>();
            var schema = t?["inputSchema"];
            Assert(!string.IsNullOrWhiteSpace(name), "Every tool must have a name");
            Assert(!string.IsNullOrWhiteSpace(desc), $"Tool {name} missing description");
            Assert(schema is not null && schema["properties"] is not null, $"Tool {name} missing inputSchema.properties");
        }

        var expectedNewTools = new[]
        {
            "get_container_stats", "get_container_metrics", "get_container_network", "scan_container_cves",
            "export_container_compose", "write_container_file", "download_container_file",
            "import_stack", "get_stack_stats", "list_stack_secrets", "delete_stack_secret",
            "list_portal_candidates", "bulk_add_portal_apps", "reorder_portal_apps", "get_portal_app_logs", "get_portal_landing",
            "enroll_host_agent", "test_cluster",
            "get_system_info", "get_system_health", "get_system_dashboard", "get_system_network",
            "regenerate_certificate", "get_certificate_download", "get_acme_settings", "update_acme_settings", "issue_acme_certificate",
            "get_self_update", "update_self_update", "check_self_update", "apply_self_update",
            "get_oidc_provider", "save_oidc_provider", "get_saml_sp", "save_saml_sp", "get_saml_idp", "save_saml_idp"
        };
        foreach (var expected in expectedNewTools)
            Assert(tools.Any(t => t?["name"]?.GetValue<string>() == expected), $"Missing Phase 1 tool {expected}");

        // Secret redaction: save_oidc_provider with a secret must never return the secret in get_oidc_provider.
        using var saveOidcReq = JsonDocument.Parse(
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"save_oidc_provider\",\"arguments\":{\"provider\":\"google\",\"enabled\":true,\"clientId\":\"cid-1\",\"clientSecret\":\"super-secret-oidc-val\"}}}");
        var saveOidcResp = await mcp.HandleAsync(saveOidcReq.RootElement, key, CancellationToken.None);
        Assert(saveOidcResp!["result"] is not null, "save_oidc_provider should succeed");

        using var getOidcReq = JsonDocument.Parse(
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"get_oidc_provider\",\"arguments\":{\"provider\":\"google\"}}}");
        var getOidcResp = await mcp.HandleAsync(getOidcReq.RootElement, key, CancellationToken.None);
        var oidcText = getOidcResp!["result"]!["content"]![0]!["text"]!.GetValue<string>();
        Assert(!oidcText.Contains("super-secret-oidc-val", StringComparison.Ordinal), "get_oidc_provider must not leak clientSecret");
        Assert(oidcText.Contains("\"hasSecret\":true", StringComparison.Ordinal), "get_oidc_provider should report hasSecret:true");

        // Stack secrets metadata: list_stack_secrets never returns secret values, and delete_stack_secret requires delete grant.
        await compose.SetStackSecretAsync("p1stack", "API_TOKEN", "secret-token-value");
        using var listSecReq = JsonDocument.Parse(
            "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"list_stack_secrets\",\"arguments\":{\"stack\":\"p1stack\"}}}");
        var listSecResp = await mcp.HandleAsync(listSecReq.RootElement, key, CancellationToken.None);
        var secText = listSecResp!["result"]!["content"]![0]!["text"]!.GetValue<string>();
        Assert(secText.Contains("API_TOKEN", StringComparison.Ordinal), "list_stack_secrets should include secret name");
        Assert(!secText.Contains("secret-token-value", StringComparison.Ordinal), "list_stack_secrets must not leak secret value");

        var writeOnlyKey = new McpApiKey { Id = 2, Name = "write-only", Scopes = "stack:write", Enabled = true };
        using var delSecReq = JsonDocument.Parse(
            "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"delete_stack_secret\",\"arguments\":{\"name\":\"API_TOKEN\",\"stack\":\"p1stack\"}}}");
        var deniedDel = await mcp.HandleAsync(delSecReq.RootElement, writeOnlyKey, CancellationToken.None);
        Assert(deniedDel!["error"]!["code"]!.GetValue<int>() == -32003, "delete_stack_secret must require delete grant");

        // Health & info & cert download work without extra host/docker dependencies.
        using var healthReq = JsonDocument.Parse("{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"get_system_health\",\"arguments\":{}}}");
        var healthResp = await mcp.HandleAsync(healthReq.RootElement, key, CancellationToken.None);
        Assert(healthResp!["result"]!["content"]![0]!["text"]!.GetValue<string>().Contains("\"status\":\"ok\"", StringComparison.Ordinal),
            "get_system_health should return ok");
    });

    await TestAsync("27. Phase 2 shape fixes: pagination, stack revision conflict, audit filters, and event ring", async () =>
    {
        // 1. PaginateList: small list without limit/cursor returns plain JsonArray; >500 caps and sets truncated:true.
        var small = new JsonArray(Enumerable.Range(1, 5).Select(i => (JsonNode)new JsonObject { ["name"] = $"app-{i}", ["state"] = i % 2 == 0 ? "running" : "stopped" }).ToArray());
        using var emptyArgs = JsonDocument.Parse("{}");
        var plainResult = McpServer.PaginateList(small, emptyArgs.RootElement, 500, ["name"], ["state"]);
        Assert(plainResult is JsonArray && plainResult.AsArray().Count == 5, "Default call shape should return plain JsonArray");

        var large = new JsonArray(Enumerable.Range(1, 510).Select(i => (JsonNode)new JsonObject { ["name"] = $"c-{i}", ["state"] = "running" }).ToArray());
        var capped = McpServer.PaginateList(large, emptyArgs.RootElement, 500, ["name"], ["state"]);
        Assert(capped is JsonObject && capped["items"]!.AsArray().Count == 500 && capped["truncated"]!.GetValue<bool>() && capped["nextCursor"]!.GetValue<string>() == "500",
            "Oversized list must be capped at 500 with truncated=true and nextCursor=500");

        using var filteredArgs = JsonDocument.Parse("{\"status\":\"running\",\"limit\":1,\"cursor\":\"1\"}");
        var paged = McpServer.PaginateList(small, filteredArgs.RootElement, 500, ["name"], ["state"]);
        Assert(paged is JsonObject && paged["items"]!.AsArray().Count == 1 && paged["items"]![0]!["name"]!.GetValue<string>() == "app-4",
            "Filter/status/limit/cursor should paginate accurately");

        // 2. Stack revision + hostId validation on save_stack.
        var validator = new ComposeSchemaValidator();
        var kube = new KubeClusterService(store, vault, loggerFactory.CreateLogger<KubeClusterService>());
        var portalCfg = new PortalProxyConfigurator(store, new DynamicProxyConfigProvider(),
            new ConfigurationBuilder().Build(), loggerFactory.CreateLogger<PortalProxyConfigurator>());
        var wol = new WakeOnLanService(loggerFactory.CreateLogger<WakeOnLanService>());
        var ring = new EventRingBuffer(store);
        var sp = new ServiceCollection().AddSingleton(ring).BuildServiceProvider();
        var mcp = new McpServer(compose, parser, validator, dockerFactory, kube, store, portalCfg, null!,
            certs, vault, null!, wol, loggerFactory.CreateLogger<McpServer>(), sp);
        var key = new McpApiKey { Id = 1, Name = "phase2-test", Scopes = "*:*", Enabled = true };

        using var save1 = JsonDocument.Parse("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"save_stack\",\"arguments\":{\"name\":\"p2stack\",\"yaml\":\"services:\\n  web:\\n    image: nginx:latest\\n\"}}}");
        var save1Resp = await mcp.HandleAsync(save1.RootElement, key, CancellationToken.None);
        var save1Json = JsonNode.Parse(save1Resp!["result"]!["content"]![0]!["text"]!.GetValue<string>())!;
        var rev1 = save1Json["revision"]!.GetValue<string>();
        Assert(!string.IsNullOrWhiteSpace(rev1), "save_stack should return revision");

        using var badRev = JsonDocument.Parse("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"save_stack\",\"arguments\":{\"name\":\"p2stack\",\"yaml\":\"services:\\n  web:\\n    image: nginx:alpine\\n\",\"expectedRevision\":\"deadbeef\"}}}");
        var badRevResp = await mcp.HandleAsync(badRev.RootElement, key, CancellationToken.None);
        Assert(badRevResp!["error"]!["code"]!.GetValue<int>() == -32602, "Stale expectedRevision must be rejected");

        using var badHost = JsonDocument.Parse("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"save_stack\",\"arguments\":{\"name\":\"p2stack\",\"yaml\":\"services:\\n  web:\\n    image: nginx:alpine\\n\",\"hostId\":9999}}}");
        var badHostResp = await mcp.HandleAsync(badHost.RootElement, key, CancellationToken.None);
        Assert(badHostResp!["error"]!["code"]!.GetValue<int>() == -32602, "Unknown hostId on save_stack must return -32602");

        // 3. list_audit filters + EventRingBuffer + get_events.
        await store.AddAuditAsync(new AuditLog { Actor = ActorKind.Mcp, ActorDetail = "phase2-test", Action = "container.stop", Target = "p2-box", Timestamp = DateTimeOffset.UtcNow });
        using var auditReq = JsonDocument.Parse("{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"list_audit\",\"arguments\":{\"actor\":\"phase2-test\",\"action\":\"container.stop\",\"limit\":10}}}");
        var auditResp = await mcp.HandleAsync(auditReq.RootElement, key, CancellationToken.None);
        var auditText = auditResp!["result"]!["content"]![0]!["text"]!.GetValue<string>();
        Assert(auditText.Contains("p2-box", StringComparison.Ordinal), "list_audit should filter by actor and action");

        using var eventsReq = JsonDocument.Parse("{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"get_events\",\"arguments\":{\"kind\":\"container.stop\",\"limit\":10}}}");
        var eventsResp = await mcp.HandleAsync(eventsReq.RootElement, key, CancellationToken.None);
        var eventsJson = JsonNode.Parse(eventsResp!["result"]!["content"]![0]!["text"]!.GetValue<string>())!;
        Assert(eventsJson["events"]!.AsArray().Any(e => e?["target"]?.GetValue<string>() == "p2-box"),
            "get_events should return the container.stop event from the ring");
    });

    await TestAsync("28. Phase 4: persisted events (level/kind/retention), backup snapshot, and K8s dry-run", async () =>
    {
        var ring = new EventRingBuffer(store);
        await store.AddAuditAsync(new AuditLog
        {
            Actor = ActorKind.Mcp,
            ActorDetail = "p4-key",
            Action = "volume.remove",
            Target = "vol-test",
            Success = true,
            Timestamp = DateTimeOffset.UtcNow
        });
        await Task.Delay(100);
        await ring.EnsureSeededAsync();
        var (warnEvents, _, _) = ring.GetRecent(null, 50, "volume", "warn");
        Assert(warnEvents.Any(e => e.Target == "vol-test" && e.Level == "warn" && e.Kind == "volume"),
            "EventRingBuffer should classify volume.remove as level=warn, kind=volume");

        var persisted = await store.GetPersistedEventsAsync(50);
        Assert(persisted.Any(p => p.Log.Target == "vol-test"), "Events table should persist events to SQLite");

        // Backup snapshot creates a valid SQLite file.
        var backupFile = Path.Combine(tempRoot, "snapshot-test.db");
        await store.CreateBackupSnapshotAsync(backupFile);
        Assert(File.Exists(backupFile) && new FileInfo(backupFile).Length > 0, "CreateBackupSnapshotAsync should produce a non-empty SQLite file");

        // K8s destructive tools require confirm: true (dry-run without confirm).
        var validator = new ComposeSchemaValidator();
        var kube = new KubeClusterService(store, vault, loggerFactory.CreateLogger<KubeClusterService>());
        await store.UpsertKubeClusterAsync(new KubeCluster { Name = "p4-cluster", Enabled = true, ServerUrl = "https://127.0.0.1:6443" });
        var portalCfg = new PortalProxyConfigurator(store, new DynamicProxyConfigProvider(),
            new ConfigurationBuilder().Build(), loggerFactory.CreateLogger<PortalProxyConfigurator>());
        var wol = new WakeOnLanService(loggerFactory.CreateLogger<WakeOnLanService>());
        var mcp = new McpServer(compose, parser, validator, dockerFactory, kube, store, portalCfg, null!,
            certs, vault, null!, wol, loggerFactory.CreateLogger<McpServer>());
        var key = new McpApiKey { Id = 1, Name = "p4-test", Scopes = "*:*", Enabled = true };

        using var dryPod = JsonDocument.Parse("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"delete_pod\",\"arguments\":{\"cluster\":\"p4-cluster\",\"namespace\":\"default\",\"name\":\"web-0\"}}}");
        var dryPodResp = await mcp.HandleAsync(dryPod.RootElement, key, CancellationToken.None);
        var dryPodText = dryPodResp!["result"]!["content"]![0]!["text"]!.GetValue<string>();
        Assert(dryPodText.Contains("\"dryRun\":true", StringComparison.Ordinal), "delete_pod without confirm must return dryRun:true");
    });

    await TestAsync("29. Phase 5: host metrics capability gating, downsampling, SQLite retention, and alerts", async () =>
    {
        // 1. Containerized without host root must return null + explicit reason for namespace-scoped metrics.
        var noRootSource = new LinuxProcHostSource(hostRoot: null, isDirectHost: false);
        var noRootCaps = noRootSource.GetCapabilities();
        Assert(!noRootCaps.Network.Available && !string.IsNullOrWhiteSpace(noRootCaps.Network.Reason),
            "Network must be unavailable with reason when containerized without host root");
        Assert(!noRootCaps.Mounts.Available && !noRootCaps.Processes.Available && !noRootCaps.Identity.Available,
            "Mounts, Processes, and Identity must be unavailable without host root");
        var noRootSample = await noRootSource.SampleAsync(0, CancellationToken.None);
        Assert(noRootSample.Network is null && noRootSample.Mounts is null && noRootSample.Processes is null && noRootSample.Identity is null,
            "Namespace-scoped fields must be null (never container-relative) when host root is missing");

        // 2. Downsampling caps 500 samples to <= 360 points.
        var baseTime = DateTimeOffset.UtcNow.AddMinutes(-30);
        var many = Enumerable.Range(0, 500).Select(i => new HostMetricsSample(
            0, baseTime.AddSeconds(i * 2), noRootCaps,
            new HostCpuSample(20 + (i % 10), 10, 5, 0, 1, 0, 0, 0, 0, Array.Empty<HostCpuCoreSample>(), 2, 4, "TestCPU", 2400),
            new HostMemorySample(16_000_000_000, 8_000_000_000, 8_000_000_000, 4_000_000_000, 1_000_000_000, 3_000_000_000, 0, 0, 0, 0, 0, 50, 0),
            null, null, null, null, null, null, null, null)).ToList();
        var downsampled = HostMetricsCollector.Downsample(many, 360);
        Assert(downsampled.Count <= 360 && downsampled.Count > 0, $"Downsample must cap at 360, got {downsampled.Count}");

        // 3. SQLite host_samples_10s / host_samples_1m persistence + query.
        await store.InsertHostSampleAsync("host_samples_10s", 0, many[^1].TimestampUtc, many[^1]);
        var queried = await store.QueryHostSamplesAsync("host_samples_10s", 0, baseTime.AddHours(-1));
        Assert(queried.Count >= 1, "QueryHostSamplesAsync should return inserted host sample");

        // 4. Alert evaluation + signal_host_process dry-run.
        var collector = new HostMetricsCollector(dockerFactory, store, new WebhookNotifier(store, null!, vault, loggerFactory.CreateLogger<WebhookNotifier>()),
            loggerFactory.CreateLogger<HostMetricsCollector>());
        var hotSample = many[^1] with
        {
            Cpu = many[^1].Cpu! with { Total = 95 },
            Mem = many[^1].Mem! with { UsedPercent = 91 }
        };
        var triggered = collector.EvaluateAlerts(hotSample, new HostAlertRules(CpuWarnPercent: 85, MemWarnPercent: 85));
        Assert(triggered.Count >= 2, "EvaluateAlerts should trigger CPU and Memory alerts");

        var validator = new ComposeSchemaValidator();
        var kube = new KubeClusterService(store, vault, loggerFactory.CreateLogger<KubeClusterService>());
        var portalCfg = new PortalProxyConfigurator(store, new DynamicProxyConfigProvider(),
            new ConfigurationBuilder().Build(), loggerFactory.CreateLogger<PortalProxyConfigurator>());
        var wol = new WakeOnLanService(loggerFactory.CreateLogger<WakeOnLanService>());
        var sp = new ServiceCollection().AddSingleton(collector).BuildServiceProvider();
        var mcp = new McpServer(compose, parser, validator, dockerFactory, kube, store, portalCfg, null!,
            certs, vault, null!, wol, loggerFactory.CreateLogger<McpServer>(), sp);
        var key = new McpApiKey { Id = 1, Name = "p5-test", Scopes = "*:*", Enabled = true };

        using var drySig = JsonDocument.Parse("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"signal_host_process\",\"arguments\":{\"pid\":1234,\"signal\":\"SIGTERM\"}}}");
        var drySigResp = await mcp.HandleAsync(drySig.RootElement, key, CancellationToken.None);
        Assert(drySigResp!["result"]!["content"]![0]!["text"]!.GetValue<string>().Contains("\"dryRun\":true", StringComparison.Ordinal),
            "signal_host_process without confirm must return dryRun:true");
    });

    // ── 30. Phase 6: HostCapabilities invariant (P6.18), backup/restore, system settings, alert rules, delete guards ──
    await TestAsync("30. Phase 6: HostCapabilities invariant, backup/restore, system settings, alert rules & delete guards", async () =>
    {
        // P6.18: CapabilityField invariant Available == (Reason == null)
        var forcedTrue = new CapabilityField(true, "should be cleared");
        Assert(forcedTrue.Available && forcedTrue.Reason is null, "CapabilityField(true, reason) must clear Reason");
        var forcedFalse = new CapabilityField(false, null);
        Assert(!forcedFalse.Available && !string.IsNullOrWhiteSpace(forcedFalse.Reason), "CapabilityField(false, null) must provide a Reason");

        void AssertCapInvariant(HostCapabilities c, string label)
        {
            var fields = new (string Name, CapabilityField Field)[]
            {
                ("Cpu", c.Cpu), ("Memory", c.Memory), ("Pressure", c.Pressure), ("Load", c.Load),
                ("DiskIo", c.DiskIo), ("Mounts", c.Mounts), ("Network", c.Network),
                ("Sensors", c.Sensors), ("Identity", c.Identity), ("Processes", c.Processes)
            };
            foreach (var (name, f) in fields)
                Assert(f.Available == (f.Reason is null), $"{label}.{name}: Available={f.Available} contradicts Reason='{f.Reason}'");
        }

        AssertCapInvariant(new LinuxProcHostSource(hostRoot: null, isDirectHost: false).GetCapabilities(), "ContainerFallback");
        AssertCapInvariant(new LinuxProcHostSource(hostRoot: null, isDirectHost: true).GetCapabilities(), "DirectProc");
        var fakeHostRoot = Path.Combine(tempRoot, "fake-host-root");
        Directory.CreateDirectory(Path.Combine(fakeHostRoot, "proc"));
        await File.WriteAllTextAsync(Path.Combine(fakeHostRoot, "proc", "stat"), "cpu  0 0 0 0 0 0 0 0 0 0\n");
        var hostRootCaps = new LinuxProcHostSource(hostRoot: fakeHostRoot, isDirectHost: false).GetCapabilities();
        Assert(hostRootCaps.SourceKind == "HostRoot", $"Expected HostRoot, got {hostRootCaps.SourceKind}");
        AssertCapInvariant(hostRootCaps, "HostRoot");
        AssertCapInvariant(new AgentHostMetricsSource(new DockerHost { Id = 99, Name = "remote" }, null!).GetCapabilities(), "Agent");

        // Phase 6 MCP surface tests on an isolated scratch store + backup dir
        var p6Dir = Path.Combine(tempRoot, "p6-data");
        Directory.CreateDirectory(p6Dir);
        var backupDir = Path.Combine(p6Dir, "backups");
        Environment.SetEnvironmentVariable("EHDM_BACKUP_DIR", backupDir);

        var p6Store = new SqliteWalStore(Path.Combine(p6Dir, "dockmanager.db"));
        await p6Store.InitializeAsync();
        var p6Vault = new CryptoVault(Path.Combine(p6Dir, ".master.key"));
        var p6Certs = new CertificateManager(loggerFactory.CreateLogger<CertificateManager>(), Path.Combine(p6Dir, "certs"));
        var p6Docker = new DockerClientFactory(p6Store, p6Vault, p6Certs, loggerFactory, loggerFactory.CreateLogger<DockerClientFactory>());
        var p6Parser = new ComposeParser();
        var p6Compose = new ComposeStackService(p6Store, p6Docker, p6Vault, p6Parser, loggerFactory.CreateLogger<ComposeStackService>());
        var p6Validator = new ComposeSchemaValidator();
        var p6Kube = new KubeClusterService(p6Store, p6Vault, loggerFactory.CreateLogger<KubeClusterService>());
        var p6Portal = new PortalProxyConfigurator(p6Store, new DynamicProxyConfigProvider(),
            new ConfigurationBuilder().Build(), loggerFactory.CreateLogger<PortalProxyConfigurator>());
        var p6Wol = new WakeOnLanService(loggerFactory.CreateLogger<WakeOnLanService>());
        var mcp = new McpServer(p6Compose, p6Parser, p6Validator, p6Docker, p6Kube, p6Store, p6Portal, null!,
            p6Certs, p6Vault, null!, p6Wol, loggerFactory.CreateLogger<McpServer>());
        var fullKey = new McpApiKey { Id = 1, Name = "p6-admin", Scopes = "*:*", Enabled = true };

        // Tool count & descriptions
        using var listReq = JsonDocument.Parse("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}");
        var listResp = await mcp.HandleAsync(listReq.RootElement, fullKey, CancellationToken.None);
        var tools = listResp!["result"]!["tools"]!.AsArray();
        Assert(tools.Count == 159, $"Expected 159 MCP tools, got {tools.Count}");
        var byName = tools.ToDictionary(t => t!["name"]!.GetValue<string>(), t => t!["description"]!.GetValue<string>());
        Assert(byName["get_settings"].Contains("get_system_settings", StringComparison.Ordinal), "get_settings description must clarify difference from get_system_settings");
        Assert(byName["get_system_settings"].Contains("get_settings", StringComparison.Ordinal), "get_system_settings description must clarify difference from get_settings");

        // get_system_settings & update_system_settings
        using var updSysReq = JsonDocument.Parse("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"update_system_settings\",\"arguments\":{\"settings\":{\"portalDomain\":\"p6.test.lan\",\"lanIp\":\"10.10.2.5\"}}}}");
        var updSysResp = await mcp.HandleAsync(updSysReq.RootElement, fullKey, CancellationToken.None);
        Assert(updSysResp!["result"]!["content"]![0]!["text"]!.GetValue<string>().Contains("p6.test.lan", StringComparison.Ordinal), "update_system_settings must apply portalDomain");

        using var getSysReq = JsonDocument.Parse("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"get_system_settings\",\"arguments\":{}}}");
        var getSysResp = await mcp.HandleAsync(getSysReq.RootElement, fullKey, CancellationToken.None);
        var getSysText = getSysResp!["result"]!["content"]![0]!["text"]!.GetValue<string>();
        Assert(getSysText.Contains("portalDomainSource", StringComparison.Ordinal) && getSysText.Contains("p6.test.lan", StringComparison.Ordinal),
            "get_system_settings must return full settings object");

        // get_host_alert_rules & update_host_alert_rules
        using var updRulesReq = JsonDocument.Parse("{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"update_host_alert_rules\",\"arguments\":{\"hostId\":0,\"rules\":{\"cpuWarnPercent\":77,\"tempWarnCelsius\":75,\"forwardToWebhooks\":true}}}}");
        var updRulesResp = await mcp.HandleAsync(updRulesReq.RootElement, fullKey, CancellationToken.None);
        Assert(updRulesResp!["result"]!["content"]![0]!["text"]!.GetValue<string>().Contains("\"saved\":true", StringComparison.Ordinal), "update_host_alert_rules must succeed");

        using var getRulesReq = JsonDocument.Parse("{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"get_host_alert_rules\",\"arguments\":{\"hostId\":0}}}");
        var getRulesResp = await mcp.HandleAsync(getRulesReq.RootElement, fullKey, CancellationToken.None);
        var getRulesText = getRulesResp!["result"]!["content"]![0]!["text"]!.GetValue<string>();
        Assert(getRulesText.Contains("77", StringComparison.Ordinal) && getRulesText.Contains("75", StringComparison.Ordinal),
            "get_host_alert_rules must return persisted thresholds");

        // create_backup & restore_backup (dry-run + confirm round-trip)
        using var bkReq = JsonDocument.Parse("{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"create_backup\",\"arguments\":{\"pin\":true}}}");
        var bkResp = await mcp.HandleAsync(bkReq.RootElement, fullKey, CancellationToken.None);
        var bkJson = JsonNode.Parse(bkResp!["result"]!["content"]![0]!["text"]!.GetValue<string>())!;
        var bkPath = bkJson["path"]!.GetValue<string>();
        var bkSha = bkJson["sha256"]!.GetValue<string>();
        Assert(File.Exists(bkPath), $"Backup file must exist at {bkPath}");
        var actualSha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(await File.ReadAllBytesAsync(bkPath))).ToLowerInvariant();
        Assert(bkSha == actualSha, $"Backup sha256 mismatch: {bkSha} vs {actualSha}");

        var auditBeforeDry = (await p6Store.GetAuditLogsAsync(100)).Count;
        using var dryResReq = JsonDocument.Parse(JsonSerializer.Serialize(new { jsonrpc = "2.0", id = 7, method = "tools/call", @params = new { name = "restore_backup", arguments = new { path = bkPath } } }));
        var dryResResp = await mcp.HandleAsync(dryResReq.RootElement, fullKey, CancellationToken.None);
        var dryResText = dryResResp!["result"]!["content"]![0]!["text"]!.GetValue<string>();
        Assert(dryResText.Contains("\"dryRun\":true", StringComparison.Ordinal) && dryResText.Contains("\"hasConfig\":true", StringComparison.Ordinal),
            "restore_backup without confirm must return dryRun:true and hasConfig:true");
        Assert((await p6Store.GetAuditLogsAsync(100)).Count == auditBeforeDry, "restore_backup dry-run must not write an audit row");

        // Mutate a config value, then restore and confirm it reverts
        await p6Store.SetConfigAsync("portal.lanIp", "10.99.99.99");
        using var doResReq = JsonDocument.Parse(JsonSerializer.Serialize(new { jsonrpc = "2.0", id = 8, method = "tools/call", @params = new { name = "restore_backup", arguments = new { path = bkPath, confirm = true } } }));
        var doResResp = await mcp.HandleAsync(doResReq.RootElement, fullKey, CancellationToken.None);
        var doResText = doResResp!["result"]!["content"]![0]!["text"]!.GetValue<string>();
        Assert(doResText.Contains("\"restored\":true", StringComparison.Ordinal) && doResText.Contains(".pre-restore-", StringComparison.Ordinal),
            "restore_backup with confirm must succeed and create pre-restore backup");
        var restoredIp = await p6Store.GetConfigAsync("portal.lanIp");
        Assert(restoredIp == "10.10.2.5", $"Expected restored lanIp '10.10.2.5', got '{restoredIp}'");

        // delete_host: local UnixSocket refused (-32003), remote requires confirm
        var localHost = new DockerHost { Name = "local", Endpoint = "unix:///var/run/docker.sock", Kind = DockerHostKind.UnixSocket, Enabled = true };
        await p6Store.UpsertDockerHostAsync(localHost);
        var remoteHost = new DockerHost { Name = "remote-1", Endpoint = "https://10.10.2.99:2376", Kind = DockerHostKind.AgentMtls, Enabled = true };
        await p6Store.UpsertDockerHostAsync(remoteHost);

        using var delLocalReq = JsonDocument.Parse(JsonSerializer.Serialize(new { jsonrpc = "2.0", id = 9, method = "tools/call", @params = new { name = "delete_host", arguments = new { id = localHost.Id, confirm = true } } }));
        var delLocalResp = await mcp.HandleAsync(delLocalReq.RootElement, fullKey, CancellationToken.None);
        Assert(delLocalResp!["error"]!["code"]!.GetValue<int>() == -32003, "delete_host on local UnixSocket host must return -32003");

        using var delRemoteDry = JsonDocument.Parse(JsonSerializer.Serialize(new { jsonrpc = "2.0", id = 10, method = "tools/call", @params = new { name = "delete_host", arguments = new { id = remoteHost.Id } } }));
        var delRemoteDryResp = await mcp.HandleAsync(delRemoteDry.RootElement, fullKey, CancellationToken.None);
        Assert(delRemoteDryResp!["result"]!["content"]![0]!["text"]!.GetValue<string>().Contains("\"dryRun\":true", StringComparison.Ordinal), "delete_host without confirm must return dryRun:true");
        Assert(await p6Store.GetDockerHostByIdAsync(remoteHost.Id) is not null, "delete_host dry-run must not delete host");

        using var delRemoteDo = JsonDocument.Parse(JsonSerializer.Serialize(new { jsonrpc = "2.0", id = 11, method = "tools/call", @params = new { name = "delete_host", arguments = new { id = remoteHost.Id, confirm = true } } }));
        await mcp.HandleAsync(delRemoteDo.RootElement, fullKey, CancellationToken.None);
        Assert(await p6Store.GetDockerHostByIdAsync(remoteHost.Id) is null, "delete_host with confirm must delete remote host");

        // delete_cluster: dry-run without confirm, deletes with confirm
        var cluster = new KubeCluster { Name = "test-k8s", Enabled = true };
        await p6Store.UpsertKubeClusterAsync(cluster);
        using var delClDry = JsonDocument.Parse(JsonSerializer.Serialize(new { jsonrpc = "2.0", id = 12, method = "tools/call", @params = new { name = "delete_cluster", arguments = new { id = cluster.Id } } }));
        var delClDryResp = await mcp.HandleAsync(delClDry.RootElement, fullKey, CancellationToken.None);
        Assert(delClDryResp!["result"]!["content"]![0]!["text"]!.GetValue<string>().Contains("\"dryRun\":true", StringComparison.Ordinal), "delete_cluster without confirm must return dryRun:true");
        Assert(await p6Store.GetKubeClusterByIdAsync(cluster.Id) is not null, "delete_cluster dry-run must not delete cluster");

        using var delClDo = JsonDocument.Parse(JsonSerializer.Serialize(new { jsonrpc = "2.0", id = 13, method = "tools/call", @params = new { name = "delete_cluster", arguments = new { id = cluster.Id, confirm = true } } }));
        await mcp.HandleAsync(delClDo.RootElement, fullKey, CancellationToken.None);
        Assert(await p6Store.GetKubeClusterByIdAsync(cluster.Id) is null, "delete_cluster with confirm must delete cluster");
    });

    // ── 31. Phase 6 (P6.20): Route-vs-MCP-tool CI regression guard ───────────
    await TestAsync("31. Phase 6 (P6.20): Route-vs-MCP-tool CI regression guard", async () =>
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        string? repoRoot = null;
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "src", "eh.DockManager.Server", "Program.cs")))
            {
                repoRoot = dir.FullName;
                break;
            }
            dir = dir.Parent;
        }
        Assert(repoRoot is not null, "Could not locate repository root containing src/eh.DockManager.Server/Program.cs");

        var programCs = await File.ReadAllTextAsync(Path.Combine(repoRoot!, "src", "eh.DockManager.Server", "Program.cs"));
        var allowlistPath = Path.Combine(repoRoot!, "tests", "eh.DockManager.Server.Tests", "route-tool-allowlist.json");
        Assert(File.Exists(allowlistPath), $"Missing allowlist file at {allowlistPath}");

        using var allowDoc = JsonDocument.Parse(await File.ReadAllTextAsync(allowlistPath));
        var routeToTool = allowDoc.RootElement.GetProperty("routeToTool").EnumerateObject()
            .ToDictionary(p => p.Name, p => p.Value.GetString()!, StringComparer.Ordinal);
        var allowlist = allowDoc.RootElement.GetProperty("allowlist").EnumerateObject()
            .ToDictionary(p => p.Name, p => p.Value.GetString()!, StringComparer.Ordinal);

        // Extract MapGroup prefixes and all /api/* routes from Program.cs
        var groups = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (System.Text.RegularExpressions.Match gm in System.Text.RegularExpressions.Regex.Matches(
                     programCs, @"var\s+(\w+)\s*=\s*app\.MapGroup\(""([^""]+)""\)"))
            groups[gm.Groups[1].Value] = gm.Groups[2].Value;

        var discoveredRoutes = new HashSet<string>(StringComparer.Ordinal);
        foreach (System.Text.RegularExpressions.Match rm in System.Text.RegularExpressions.Regex.Matches(
                     programCs, @"\b(\w+)\.Map(Get|Post|Put|Delete|Patch)\(""([^""]+)"""))
        {
            var varName = rm.Groups[1].Value;
            var method = rm.Groups[2].Value.ToUpperInvariant();
            var path = rm.Groups[3].Value;
            string? full = null;
            if (varName == "app" && path.StartsWith("/api/", StringComparison.Ordinal))
                full = path;
            else if (groups.TryGetValue(varName, out var prefix) && prefix.StartsWith("/api", StringComparison.Ordinal))
                full = prefix.TrimEnd('/') + (path is "" or "/" ? "" : "/" + path.TrimStart('/'));
            if (full is not null)
                discoveredRoutes.Add($"{method} {full}");
        }
        Assert(discoveredRoutes.Count >= 160, $"Expected >= 160 /api/* routes, parsed {discoveredRoutes.Count}");

        // Query live tools/list from McpServer
        var guardStore = new SqliteWalStore(Path.Combine(tempRoot, "p6-guard.db"));
        await guardStore.InitializeAsync();
        var gVault = new CryptoVault(Path.Combine(tempRoot, "p6-guard.key"));
        var gCerts = new CertificateManager(loggerFactory.CreateLogger<CertificateManager>(), Path.Combine(tempRoot, "p6-guard-certs"));
        var gDocker = new DockerClientFactory(guardStore, gVault, gCerts, loggerFactory, loggerFactory.CreateLogger<DockerClientFactory>());
        var gParser = new ComposeParser();
        var gCompose = new ComposeStackService(guardStore, gDocker, gVault, gParser, loggerFactory.CreateLogger<ComposeStackService>());
        var gValidator = new ComposeSchemaValidator();
        var gKube = new KubeClusterService(guardStore, gVault, loggerFactory.CreateLogger<KubeClusterService>());
        var gPortal = new PortalProxyConfigurator(guardStore, new DynamicProxyConfigProvider(),
            new ConfigurationBuilder().Build(), loggerFactory.CreateLogger<PortalProxyConfigurator>());
        var gWol = new WakeOnLanService(loggerFactory.CreateLogger<WakeOnLanService>());
        var mcp = new McpServer(gCompose, gParser, gValidator, gDocker, gKube, guardStore, gPortal, null!,
            gCerts, gVault, null!, gWol, loggerFactory.CreateLogger<McpServer>());
        var fullKey = new McpApiKey { Id = 1, Name = "guard", Scopes = "*:*", Enabled = true };

        using var listReq = JsonDocument.Parse("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}");
        var listResp = await mcp.HandleAsync(listReq.RootElement, fullKey, CancellationToken.None);
        var liveTools = listResp!["result"]!["tools"]!.AsArray()
            .Select(t => t!["name"]!.GetValue<string>())
            .ToHashSet(StringComparer.Ordinal);

        var uncovered = new List<string>();
        var brokenTools = new List<string>();
        foreach (var route in discoveredRoutes.OrderBy(r => r, StringComparer.Ordinal))
        {
            if (routeToTool.TryGetValue(route, out var toolName))
            {
                if (!liveTools.Contains(toolName))
                    brokenTools.Add($"{route} -> missing MCP tool '{toolName}'");
            }
            else if (allowlist.TryGetValue(route, out var justification))
            {
                if (string.IsNullOrWhiteSpace(justification))
                    uncovered.Add($"{route} (empty allowlist justification)");
            }
            else
            {
                uncovered.Add(route);
            }
        }

        Assert(uncovered.Count == 0, $"Unmapped /api/* routes without MCP tool or allowlist entry:\n  {string.Join("\n  ", uncovered)}");
        Assert(brokenTools.Count == 0, $"Routes mapped to missing MCP tools:\n  {string.Join("\n  ", brokenTools)}");
    });

    // ── 32. HostRoot metrics: procfs 0-byte reader, Mounts, Network, Capabilities & ContainerFallback ──
    await TestAsync("32. HostRoot metrics (H2–H8): ReadProcText, mountinfo, proc/1/net/dev, capabilities, negative test", async () =>
    {
        // (H5) Procfs-safe reader on a real 0-byte st_size procfs file
        if (OperatingSystem.IsLinux() && File.Exists("/proc/loadavg"))
        {
            var fi = new FileInfo("/proc/loadavg");
            Assert(fi.Length == 0, $"Expected /proc/loadavg st_size == 0, got {fi.Length}");
            var text = LinuxProcHostSource.ReadProcText("/proc/loadavg");
            Assert(!string.IsNullOrWhiteSpace(text), "ReadProcText must read non-empty content from 0-byte procfs file /proc/loadavg");
        }

        // (H8a) Fixture tests: mountinfo unescaping & pseudo-fs filtering + interface role classification
        var fixtureMountInfo = new[]
        {
            "27 32 0:24 / /sys rw,nosuid,nodev,noexec,relatime shared:7 - sysfs sysfs rw",
            "28 32 0:25 / /proc rw,nosuid,nodev,noexec,relatime shared:13 - proc proc rw",
            "29 32 0:26 / /dev/shm rw,nosuid,nodev shared:4 - tmpfs tmpfs rw",
            "30 32 0:27 / /sys/fs/cgroup rw,nosuid,nodev,noexec shared:8 - cgroup2 cgroup2 rw",
            "31 32 0:28 / /var/lib/docker/overlay2/abc/merged rw - overlay overlay rw",
            "32 0 252:0 / / rw,relatime shared:1 - ext4 /dev/mapper/ubuntu--vg-ubuntu--lv rw",
            "104 32 8:2 / /boot rw,relatime shared:58 - ext4 /dev/sda2 rw",
            "107 104 8:1 / /boot/efi rw,relatime shared:60 - vfat /dev/sda1 rw,fmask=0022",
            "108 32 8:16 / /mnt/my\\040media rw,relatime shared:61 - ext4 /dev/sdb1 rw"
        };
        var parsedMounts = LinuxProcHostSource.ParseMountInfoLines(fixtureMountInfo);
        Assert(parsedMounts.Count == 4, $"Expected 4 real mounts, got {parsedMounts.Count}");
        Assert(parsedMounts.Any(m => m.MountPoint == "/" && m.MajorMinor == "252:0" && m.FsType == "ext4"), "Missing / mount");
        Assert(parsedMounts.Any(m => m.MountPoint == "/boot" && m.Source == "/dev/sda2"), "Missing /boot mount");
        Assert(parsedMounts.Any(m => m.MountPoint == "/boot/efi" && m.FsType == "vfat"), "Missing /boot/efi mount");
        Assert(parsedMounts.Any(m => m.MountPoint == "/mnt/my media" && m.Source == "/dev/sdb1"), "Failed to unescape \\040 in mountinfo");

        Assert(LinuxProcHostSource.ClassifyInterfaceRole("lo") == "loopback", "lo must be loopback");
        Assert(LinuxProcHostSource.ClassifyInterfaceRole("veth9a8b7c") == "veth", "veth* must be veth");
        Assert(LinuxProcHostSource.ClassifyInterfaceRole("docker0") == "container", "docker0 must be container");
        Assert(LinuxProcHostSource.ClassifyInterfaceRole("hassio") == "container", "hassio must be container");
        Assert(LinuxProcHostSource.ClassifyInterfaceRole("br-461b6ea3aeb3") == "bridge", "br-* must be bridge");
        Assert(LinuxProcHostSource.ClassifyInterfaceRole("eno1") == "physical", "eno1 must be physical");

        // (H8b) Integration test with synthetic EHDM_HOST_ROOT tree
        var fakeRoot = Path.Combine(tempRoot, "fake-host-root");
        Directory.CreateDirectory(Path.Combine(fakeRoot, "proc", "1", "net"));
        Directory.CreateDirectory(Path.Combine(fakeRoot, "proc", "100"));
        Directory.CreateDirectory(Path.Combine(fakeRoot, "proc", "pressure"));
        Directory.CreateDirectory(Path.Combine(fakeRoot, "proc", "sys", "kernel"));
        Directory.CreateDirectory(Path.Combine(fakeRoot, "sys", "class", "net", "eno1", "device"));
        Directory.CreateDirectory(Path.Combine(fakeRoot, "sys", "class", "thermal", "thermal_zone0"));
        Directory.CreateDirectory(Path.Combine(fakeRoot, "etc"));
        Directory.CreateDirectory(Path.Combine(fakeRoot, "boot", "efi"));

        await File.WriteAllTextAsync(Path.Combine(fakeRoot, "proc", "stat"), "cpu  100 0 50 1000 10 0 0 0 0 0\ncpu0 50 0 25 500 5 0 0 0 0 0\n");
        await File.WriteAllTextAsync(Path.Combine(fakeRoot, "proc", "cpuinfo"), "processor\t: 0\nmodel name\t: Intel Test CPU\ncpu MHz\t\t: 2400.0\nphysical id\t: 0\n");
        await File.WriteAllTextAsync(Path.Combine(fakeRoot, "proc", "meminfo"), "MemTotal: 16384000 kB\nMemFree: 8192000 kB\nMemAvailable: 10240000 kB\nBuffers: 100000 kB\nCached: 500000 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n");
        await File.WriteAllTextAsync(Path.Combine(fakeRoot, "proc", "loadavg"), "0.25 0.30 0.35 1/200 1234\n");
        await File.WriteAllTextAsync(Path.Combine(fakeRoot, "proc", "uptime"), "3600.5 7200.0\n");
        await File.WriteAllTextAsync(Path.Combine(fakeRoot, "proc", "sys", "kernel", "osrelease"), "6.8.0-test\n");
        await File.WriteAllTextAsync(Path.Combine(fakeRoot, "proc", "sys", "kernel", "pid_max"), "4194304\n");
        await File.WriteAllTextAsync(Path.Combine(fakeRoot, "proc", "pressure", "cpu"), "some avg10=0.12 avg60=0.08 avg300=0.05 total=12345\n");
        await File.WriteAllTextAsync(Path.Combine(fakeRoot, "proc", "diskstats"), "   8       0 sda 100 0 2000 50 50 0 1000 25 0 40 75\n");
        await File.WriteAllLinesAsync(Path.Combine(fakeRoot, "proc", "1", "mountinfo"), fixtureMountInfo);
        await File.WriteAllTextAsync(Path.Combine(fakeRoot, "proc", "1", "net", "dev"),
            "Inter-|   Receive                                                |  Transmit\n" +
            " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n" +
            "    lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0\n" +
            "  eno1: 500000 400 0 1 0 0 0 0 250000 200 0 0 0 0 0 0\n" +
            "docker0: 20000 20 0 0 0 0 0 0 10000 10 0 0 0 0 0 0\n" +
            "br-461b6ea3aeb3: 100 1 0 0 0 0 0 0 200 2 0 0 0 0 0 0\n" +
            "veth1234: 50 1 0 0 0 0 0 0 50 1 0 0 0 0 0 0\n");
        await File.WriteAllTextAsync(Path.Combine(fakeRoot, "proc", "1", "net", "route"),
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n" +
            "eno1\t00000000\t01010A0A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n");
        await File.WriteAllTextAsync(Path.Combine(fakeRoot, "sys", "class", "net", "eno1", "operstate"), "up\n");
        await File.WriteAllTextAsync(Path.Combine(fakeRoot, "sys", "class", "net", "eno1", "speed"), "1000\n");
        await File.WriteAllTextAsync(Path.Combine(fakeRoot, "sys", "class", "net", "eno1", "mtu"), "1500\n");
        await File.WriteAllTextAsync(Path.Combine(fakeRoot, "sys", "class", "net", "eno1", "address"), "aa:bb:cc:dd:ee:ff\n");
        await File.WriteAllTextAsync(Path.Combine(fakeRoot, "sys", "class", "thermal", "thermal_zone0", "type"), "pch_skylake\n");
        await File.WriteAllTextAsync(Path.Combine(fakeRoot, "sys", "class", "thermal", "thermal_zone0", "temp"), "57500\n");
        await File.WriteAllTextAsync(Path.Combine(fakeRoot, "etc", "hostname"), "nuc-hap\n");
        await File.WriteAllTextAsync(Path.Combine(fakeRoot, "etc", "os-release"), "PRETTY_NAME=\"Ubuntu 24.04 LTS\"\n");
        await File.WriteAllTextAsync(Path.Combine(fakeRoot, "etc", "passwd"), "root:x:0:0:root:/root:/bin/bash\nhermes:x:10000:10000::/home/hermes:/bin/bash\n");
        await File.WriteAllTextAsync(Path.Combine(fakeRoot, "proc", "100", "stat"), "100 (hermes) S 1 100 100 0 -1 4194304 0 0 0 0 50 10 0 0 20 0 4 0 1000 1048576 256 18446744073709551615\n");
        await File.WriteAllTextAsync(Path.Combine(fakeRoot, "proc", "100", "status"), "Name:\thermes\nUid:\t10000\t10000\t10000\t10000\n");

        var hostSrc = new LinuxProcHostSource(
            fakeRoot,
            isDirectHost: false,
            statDev: p =>
            {
                if (p == fakeRoot || p == $"{fakeRoot}/proc/1/root") return new StatDevResult(true, 252, 0, 0);
                if (p == $"{fakeRoot}/boot" || p == $"{fakeRoot}/proc/1/root/boot") return new StatDevResult(true, 8, 2, 0);
                if (p == $"{fakeRoot}/boot/efi" || p == $"{fakeRoot}/proc/1/root/boot/efi") return new StatDevResult(true, 8, 1, 0);
                return new StatDevResult(false, 0, 0, 2);
            },
            statVfs: p =>
            {
                if (p.EndsWith("/boot/efi", StringComparison.Ordinal))
                    return new StatVfsResult(true, 4096, 280000, 278400, 278400, 0, 0, 0x801, 0, 0);
                if (p.EndsWith("/boot", StringComparison.Ordinal))
                    return new StatVfsResult(true, 4096, 512000, 460000, 434000, 131072, 130759, 0x802, 0, 0);
                return new StatVfsResult(true, 4096, 25690112, 19922944, 18612224, 6553600, 6000683, 0xfc00, 0, 0);
            });
        Assert(hostSrc.SourceKind == "HostRoot", $"Expected HostRoot, got {hostSrc.SourceKind}");
        var hostCaps = hostSrc.GetCapabilities();
        foreach (var cf in new[] { hostCaps.Cpu, hostCaps.Memory, hostCaps.Pressure, hostCaps.Load, hostCaps.DiskIo, hostCaps.Mounts, hostCaps.Network, hostCaps.Sensors, hostCaps.Identity, hostCaps.Processes })
        {
            Assert(cf.Available == (cf.Reason is null), $"Capability invariant violated: Available={cf.Available}, Reason={cf.Reason}");
            Assert(cf.Available, $"Expected all capabilities available on fake host root, got Reason={cf.Reason}");
            Assert(cf.SourcePath is not null && cf.SourcePath.StartsWith(fakeRoot, StringComparison.Ordinal),
                $"Expected SourcePath under fakeRoot, got '{cf.SourcePath}'");
        }

        var s1 = await hostSrc.SampleAsync(1, CancellationToken.None);
        Assert(s1.Mounts is not null && s1.Mounts.Count == 4, $"Expected 4 mounts (3 accessible + 1 missing with usage=null), got {s1.Mounts?.Count}");
        var missingMnt = s1.Mounts!.Single(m => m.Path == "/mnt/my media");
        Assert(missingMnt.Usage is null && !string.IsNullOrEmpty(missingMnt.UsageReason),
            "Inaccessible mount must be retained with Usage == null and a UsageReason");
        var rootMnt = s1.Mounts!.Single(m => m.Path == "/");
        Assert(rootMnt.Usage is not null && rootMnt.SizeBytes > 0, "Accessible / mount must report statvfs Usage");

        Assert(s1.Network is not null && s1.Network.Count == 5, $"Expected all 5 interfaces reported, got {s1.Network?.Count}");
        Assert(!s1.Network!.Any(n => n.Interface == "eth0"), "Container NIC eth0 must never appear in HostRoot network list");
        var eno1 = s1.Network!.Single(n => n.Interface == "eno1");
        Assert(eno1.IsDefaultRoute && eno1.Role == "physical" && eno1.SpeedMbps == 1000 && eno1.Mtu == 1500 && eno1.Address == "aa:bb:cc:dd:ee:ff",
            $"Unexpected eno1 metadata: {eno1}");
        Assert(s1.Identity?.Hostname == "nuc-hap", $"Expected hostname nuc-hap, got {s1.Identity?.Hostname}");
        Assert(s1.Sensors is { Count: 1 } && Math.Abs(s1.Sensors[0].ValueCelsius - 57.5) < 0.1, "Expected thermal_zone0 57.5C");
        Assert(s1.Processes is { Count: 1 } && s1.Processes[0].Name == "hermes" && s1.Processes[0].User == "hermes", "Expected host process hermes");

        // (H8c) Negative test: ContainerFallback (no host root)
        var fbSrc = new LinuxProcHostSource(hostRoot: null, isDirectHost: false);
        Assert(fbSrc.SourceKind == "ContainerFallback", $"Expected ContainerFallback, got {fbSrc.SourceKind}");
        var fbCaps = fbSrc.GetCapabilities();
        foreach (var cf in new[] { fbCaps.Cpu, fbCaps.Memory, fbCaps.Pressure, fbCaps.Load, fbCaps.DiskIo, fbCaps.Mounts, fbCaps.Network, fbCaps.Sensors, fbCaps.Identity, fbCaps.Processes })
            Assert(cf.Available == (cf.Reason is null), $"ContainerFallback capability invariant violated: Available={cf.Available}, Reason={cf.Reason}");
        Assert(!fbCaps.Mounts.Available && fbCaps.Mounts.Reason is not null, "Mounts must be unavailable in ContainerFallback");
        Assert(!fbCaps.Network.Available && fbCaps.Network.Reason is not null, "Network must be unavailable in ContainerFallback");
        var fbSample = await fbSrc.SampleAsync(1, CancellationToken.None);
        Assert(fbSample.Mounts is null, "Mounts must be null in ContainerFallback");
        Assert(fbSample.Network is null, "Network must be null in ContainerFallback (no container NIC leak)");
    });

    // ── 33. Phase 7 & 10: Mount identity invariant, honest nulls, persistent short-range history & alert agreement ──
    await TestAsync("33. Phase 7 & 10 (P7.1–P7.10, P10.1, P10.2): mount identity, vfat inodes, alert suppression, history & peak null", async () =>
    {
        var p7Root = Path.Combine(tempRoot, "p7-host-root");
        Directory.CreateDirectory(Path.Combine(p7Root, "proc", "1", "net"));
        Directory.CreateDirectory(Path.Combine(p7Root, "etc"));
        await File.WriteAllTextAsync(Path.Combine(p7Root, "proc", "stat"), "cpu  100 0 50 1000 10 0 0 0 0 0\n");
        await File.WriteAllTextAsync(Path.Combine(p7Root, "proc", "meminfo"), "MemTotal: 16384000 kB\nMemFree: 8192000 kB\nMemAvailable: 10240000 kB\n");
        await File.WriteAllTextAsync(Path.Combine(p7Root, "proc", "loadavg"), "0.25 0.30 0.35 1/200 1234\n");
        await File.WriteAllTextAsync(Path.Combine(p7Root, "proc", "1", "mountinfo"), string.Join('\n', new[]
        {
            "26 1 252:0 / / rw,relatime shared:1 - ext4 /dev/mapper/ubuntu--vg-ubuntu--lv rw",
            "54 26 8:2 / /boot rw,relatime shared:29 - ext4 /dev/sda2 rw",
            "55 54 8:1 / /boot/efi rw,relatime shared:30 - vfat /dev/sda1 rw",
            "56 26 8:3 / /mnt/ro ro,relatime shared:31 - ext4 /dev/sda3 ro"
        }));

        // (a) Candidate A (/host/proc/1/root) succeeds with distinct fsIds; vfat has null inodes; ro at 100% does NOT alert
        var srcA = new LinuxProcHostSource(
            p7Root,
            isDirectHost: false,
            statDev: p =>
            {
                if (p == $"{p7Root}/proc/1/root") return new StatDevResult(true, 252, 0, 0);
                if (p == $"{p7Root}/proc/1/root/boot") return new StatDevResult(true, 8, 2, 0);
                if (p == $"{p7Root}/proc/1/root/boot/efi") return new StatDevResult(true, 8, 1, 0);
                if (p == $"{p7Root}/proc/1/root/mnt/ro") return new StatDevResult(true, 8, 3, 0);
                return new StatDevResult(false, 0, 0, 2);
            },
            statVfs: p =>
            {
                if (p.EndsWith("/boot/efi", StringComparison.Ordinal))
                    return new StatVfsResult(true, 4096, 280000, 278400, 278400, 0, 0, 0x801, 0, 0);
                if (p.EndsWith("/boot", StringComparison.Ordinal))
                    return new StatVfsResult(true, 4096, 512000, 460000, 434000, 131072, 130759, 0x802, 0, 0);
                if (p.EndsWith("/mnt/ro", StringComparison.Ordinal))
                    return new StatVfsResult(true, 4096, 10000, 0, 0, 1000, 0, 0x803, 1, 0); // 100% used, read-only
                return new StatVfsResult(true, 4096, 25690112, 19922944, 18612224, 6553600, 6000683, 0xfc00, 0, 0);
            });
        var sampleA = await srcA.SampleAsync(1, CancellationToken.None);
        Assert(sampleA.Mounts is { Count: 4 }, $"Expected 4 mounts, got {sampleA.Mounts?.Count}");
        var fsIds = sampleA.Mounts!.Select(m => m.FsId).ToHashSet(StringComparer.Ordinal);
        Assert(fsIds.Count == 4, $"Expected 4 distinct fsIds, got {fsIds.Count}");
        var efi = sampleA.Mounts!.Single(m => m.Path == "/boot/efi");
        Assert(efi.Usage is not null && efi.Usage.InodesTotal is null && efi.Usage.InodePercent is null && efi.InodePercent is null,
            "vfat /boot/efi must report null inodes, not 0%");
        var roMount = sampleA.Mounts!.Single(m => m.Path == "/mnt/ro");
        Assert(roMount.ReadOnly && !roMount.Warn && !roMount.Crit, "100% read-only mount must never fire Warn/Crit");
        Assert(sampleA.Mounts!.All(m => !m.Warn && !m.Crit), "No mount should fire Warn/Crit at rest");

        // (b) Snap-Docker simulation: Candidate A EACCES, Candidate B returns wrong st_dev (7:7) for /boot -> Usage == null, no copy, no alert
        var srcB = new LinuxProcHostSource(
            p7Root,
            isDirectHost: false,
            statDev: p =>
            {
                if (p.Contains("/proc/1/root", StringComparison.Ordinal)) return new StatDevResult(false, 0, 0, 13); // EACCES
                if (p == p7Root) return new StatDevResult(true, 252, 0, 0);
                return new StatDevResult(true, 7, 7, 0); // wrong squashfs device
            },
            statVfs: _ => new StatVfsResult(true, 4096, 1000, 50, 50, 100, 0, 0x707, 0, 0)); // 95% used
        var sampleB = await srcB.SampleAsync(1, CancellationToken.None);
        var rootB = sampleB.Mounts!.Single(m => m.Path == "/");
        var bootB = sampleB.Mounts!.Single(m => m.Path == "/boot");
        Assert(rootB.Usage is not null && rootB.IdentityVerified && rootB.Crit, "Verified 95% writable / must fire Crit");
        Assert(bootB.Usage is null && bootB.SizeBytes is null && !bootB.Warn && !bootB.Crit && !bootB.IdentityVerified
            && bootB.UsageReason is not null && bootB.UsageReason.Contains("submount", StringComparison.OrdinalIgnoreCase),
            $"Mismatched st_dev /boot must emit Usage=null + reason and never alert (got {bootB})");

        // (c) P10.1 Data-honesty contract & P10.2 Alert-rule -> payload agreement
        var dbP7 = Path.Combine(tempRoot, "p7.db");
        var storeP7 = new SqliteWalStore(dbP7);
        await storeP7.InitializeAsync();
        var localHost = new DockerHost { Name = "local", Endpoint = "/var/run/docker.sock", Kind = DockerHostKind.UnixSocket, Enabled = true };
        await storeP7.UpsertDockerHostAsync(localHost);
        var vaultP7 = new CryptoVault(Path.Combine(tempRoot, "p7.master.key"));
        var dockerFactoryP7 = new DockerClientFactory(storeP7, vaultP7, certs, loggerFactory, loggerFactory.CreateLogger<DockerClientFactory>());
        var notifierP7 = new WebhookNotifier(storeP7, null!, vaultP7, NullLogger<WebhookNotifier>.Instance);
        var collectorP7 = new HostMetricsCollector(dockerFactoryP7, storeP7, notifierP7, NullLogger<HostMetricsCollector>.Instance);

        var rulesP7 = new HostAlertRules(MountWarnPercent: 85, MountCritPercent: 92);
        var itemsB = collectorP7.EvaluateAlertItems(sampleB, rulesP7);
        Assert(itemsB.Any(a => a.RuleId == "mount_crit" && a.Target == "/" && a.Severity == "critical"),
            "Verified 95% writable mount must produce mount_crit alert item");
        Assert(!itemsB.Any(a => a.Target == "/boot"), "Unverified Usage=null mount must never produce an alert");
        var itemsA = collectorP7.EvaluateAlertItems(sampleA, rulesP7);
        Assert(!itemsA.Any(a => a.Target == "/mnt/ro"), "Read-only 100% mount must never produce an alert");

        // (d) P7.7 hostId identity & P7.8 persistent 10m history across restart
        var resolvedId = await collectorP7.SaveAlertRulesAsync(0, new HostAlertRules(CpuWarnPercent: 77), CancellationToken.None);
        Assert(resolvedId == localHost.Id, $"Expected hostId=0 alias to resolve to {localHost.Id}, got {resolvedId}");
        var (gotId, gotRules) = await collectorP7.GetAlertRulesAsync(0, CancellationToken.None);
        Assert(gotId == localHost.Id && Math.Abs(gotRules.CpuWarnPercent - 77) < 0.01, "GetAlertRulesAsync must resolve 0 to local hostId");

        var oldTs = DateTimeOffset.UtcNow.AddMinutes(-7);
        await storeP7.InsertHostSampleAsync("host_samples_10s", localHost.Id, oldTs, sampleA with { HostId = localHost.Id, TimestampUtc = oldTs });
        var (histHostId, sinceUtc, histPoints) = await collectorP7.GetHistoryWithMetaAsync(0, "10m", CancellationToken.None);
        Assert(histHostId == localHost.Id, $"Expected history hostId {localHost.Id}, got {histHostId}");
        Assert(histPoints.Count >= 1 && sinceUtc is not null && sinceUtc.Value <= oldTs.AddSeconds(1),
            "10m history must include SQLite-persisted points older than process start");

        // (e) P7.9 container memoryPeakMb is null when Docker omits max_usage (cgroup v2)
        var cgroupV2Stats = """{"cpu_stats":{"cpu_usage":{"total_usage":100},"system_cpu_usage":1000,"online_cpus":2},"precpu_stats":{"cpu_usage":{"total_usage":50},"system_cpu_usage":500},"memory_stats":{"usage":10485760,"limit":104857600}}""";
        var parsedMetric = NetworkMetricsTracker.ParseExtendedMetric("cid1", cgroupV2Stats);
        Assert(parsedMetric is not null && parsedMetric.MemoryPeakMb is null,
            $"Expected MemoryPeakMb == null on cgroup v2 stats without max_usage, got {parsedMetric?.MemoryPeakMb}");

        // (f) Live kernel statx() P/Invoke sanity check on Linux
        if (OperatingSystem.IsLinux())
        {
            var liveRoot = LinuxProcHostSource.DefaultStatDev("/");
            Assert(liveRoot.Ok, $"DefaultStatDev('/') failed with errno {liveRoot.Errno}");
            var liveMounts = LinuxProcHostSource.ParseMountInfoLines(
                (LinuxProcHostSource.ReadProcText("/proc/1/mountinfo") ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries));
            var liveRootEntry = liveMounts.FirstOrDefault(m => m.MountPoint == "/");
            if (liveRootEntry is not null && !string.IsNullOrEmpty(liveRootEntry.MajorMinor))
                Assert($"{liveRoot.Major}:{liveRoot.Minor}" == liveRootEntry.MajorMinor,
                    $"Live statx('/') returned {liveRoot.Major}:{liveRoot.Minor}, expected {liveRootEntry.MajorMinor}");
        }
    });

    // ── 34. Phase 8 + security policy: disable-only users, no user delete/activate, no MCP token tools, stack settings & portal logs clear ──
    await TestAsync("34. Phase 8 + security policy: disable-only users, no user delete/activate, no MCP token tools, stack settings & portal logs clear", async () =>
    {
        var dbP8 = Path.Combine(tempRoot, "p8.db");
        var storeP8 = new SqliteWalStore(dbP8);
        await storeP8.InitializeAsync();
        var vaultP8 = new CryptoVault(Path.Combine(tempRoot, "p8.master.key"));
        var dockerFactoryP8 = new DockerClientFactory(storeP8, vaultP8, certs, loggerFactory, loggerFactory.CreateLogger<DockerClientFactory>());
        var composeParserP8 = new ComposeParser();
        var composeSvcP8 = new ComposeStackService(storeP8, dockerFactoryP8, vaultP8, composeParserP8, NullLogger<ComposeStackService>.Instance);
        var kubeP8 = new KubeClusterService(storeP8, vaultP8, NullLogger<KubeClusterService>.Instance);
        var proxyCfgP8 = new DynamicProxyConfigProvider();
        var portalCfgP8 = new PortalProxyConfigurator(storeP8, proxyCfgP8, new ConfigurationBuilder().Build(), NullLogger<PortalProxyConfigurator>.Instance);
        var notifierP8 = new WebhookNotifier(storeP8, null!, vaultP8, NullLogger<WebhookNotifier>.Instance);
        var wolP8 = new WakeOnLanService(NullLogger<WakeOnLanService>.Instance);
        var keySvcP8 = new McpApiKeyService(storeP8);
        var proxyLogsP8 = new PortalProxyLogService();
        var collectorP8 = new HostMetricsCollector(dockerFactoryP8, storeP8, notifierP8, NullLogger<HostMetricsCollector>.Instance);

        var spP8 = new ServiceCollection()
            .AddSingleton(keySvcP8)
            .AddSingleton(proxyLogsP8)
            .AddSingleton(collectorP8)
            .BuildServiceProvider();
        var mcpP8 = new McpServer(composeSvcP8, composeParserP8, new ComposeSchemaValidator(), dockerFactoryP8,
            kubeP8, storeP8, portalCfgP8, null!, certs, vaultP8, notifierP8, wolP8, NullLogger<McpServer>.Instance, spP8);

        var (callerKey, _) = await keySvcP8.CreateAsync("caller-admin", "*:*");

        async Task<JsonNode?> CallP8(McpApiKey k, string tool, object? argObj = null)
        {
            var payload = JsonSerializer.Serialize(new { jsonrpc = "2.0", id = 1, method = "tools/call", @params = new { name = tool, arguments = argObj ?? new { } } });
            using var doc = JsonDocument.Parse(payload);
            return await mcpP8.HandleAsync(doc.RootElement, k, CancellationToken.None);
        }

        // tools/list count == 145 and forbidden tools must not exist
        using (var listDoc = JsonDocument.Parse("""{"jsonrpc":"2.0","id":1,"method":"tools/list"}"""))
        {
            var listRes = await mcpP8.HandleAsync(listDoc.RootElement, callerKey, CancellationToken.None);
            var toolsArr = listRes!["result"]!["tools"]!.AsArray();
            var toolNames = toolsArr.Select(t => t!["name"]!.GetValue<string>()).ToHashSet(StringComparer.Ordinal);
            Assert(toolsArr.Count == 159, $"Expected 159 MCP tools, got {toolsArr.Count}");
            foreach (var forbidden in new[] { "delete_user", "approve_user", "list_mcp_keys", "create_mcp_key", "update_mcp_key", "rotate_mcp_key", "delete_mcp_key", "clear_portal_app_logs" })
                Assert(!toolNames.Contains(forbidden), $"Forbidden tool '{forbidden}' must not be exposed via MCP");
        }

        // Calling forbidden tools must return an error
        foreach (var forbidden in new[] { "delete_user", "approve_user", "list_mcp_keys", "create_mcp_key", "update_mcp_key", "rotate_mcp_key", "delete_mcp_key", "clear_portal_app_logs" })
        {
            var errResp = await CallP8(callerKey, forbidden, new { id = 1 });
            Assert(errResp!["error"] is not null, $"Calling forbidden tool '{forbidden}' must return an error");
        }

        // Users: list_pending_users works; update_user can disable non-admin, but cannot activate/enable or approve
        var viewerUser = new User { Username = "alice", Email = "a@example.com", Role = UserRole.Viewer, Approved = true, Disabled = false, Provider = IdentityProvider.Local };
        await storeP8.UpsertUserAsync(viewerUser);
        var pendingUser = new User { Username = "newbie", Email = "n@example.com", Role = UserRole.Pending, Approved = false, Disabled = false, Provider = IdentityProvider.Local };
        await storeP8.UpsertUserAsync(pendingUser);

        var pendText = (await CallP8(callerKey, "list_pending_users"))!["result"]!["content"]![0]!["text"]!.GetValue<string>();
        Assert(pendText.Contains("newbie", StringComparison.Ordinal) && !pendText.Contains("PasswordHash", StringComparison.OrdinalIgnoreCase),
            "list_pending_users must include newbie without hash");

        // Disable viewer succeeds
        var disableOk = await CallP8(callerKey, "update_user", new { id = viewerUser.Id, disabled = true });
        Assert(disableOk!["error"] is null, "MCP must be able to disable a non-admin user");
        var disabledViewer = await storeP8.GetUserByIdAsync(viewerUser.Id);
        Assert(disabledViewer is { Disabled: true }, "Viewer must be disabled in DB");

        // Activating / re-enabling disabled user is refused (-32003)
        var enableDenied1 = await CallP8(callerKey, "update_user", new { id = viewerUser.Id, disabled = false });
        Assert(enableDenied1!["error"]!["code"]!.GetValue<int>() == -32003, "MCP must refuse disabled:false (activating user)");
        var enableDenied2 = await CallP8(callerKey, "update_user", new { id = viewerUser.Id, enabled = true });
        Assert(enableDenied2!["error"]!["code"]!.GetValue<int>() == -32003, "MCP must refuse enabled:true (activating user)");

        // Approving/activating pending user via update_user is refused (-32003)
        var approveDenied1 = await CallP8(callerKey, "update_user", new { id = pendingUser.Id, approved = true });
        Assert(approveDenied1!["error"]!["code"]!.GetValue<int>() == -32003, "MCP must refuse approved:true");
        var approveDenied2 = await CallP8(callerKey, "update_user", new { id = pendingUser.Id, role = "Viewer" });
        Assert(approveDenied2!["error"]!["code"]!.GetValue<int>() == -32003, "MCP must refuse promoting Pending to Viewer");

        // set_stack_settings
        await CallP8(callerKey, "set_stack_settings", new { name = "demo", startDelayAfterRebootSeconds = 45 });
        var stackMeta = await storeP8.GetStackAsync("demo");
        Assert(stackMeta is { StartDelayAfterRebootSeconds: 45 }, "set_stack_settings must persist startDelayAfterRebootSeconds");

        // Portal proxy logs: read allowed via get_portal_app_logs, delete/clear forbidden via MCP
        var httpCtx = new Microsoft.AspNetCore.Http.DefaultHttpContext();
        httpCtx.Request.Method = "GET";
        httpCtx.Request.Path = "/";
        httpCtx.Response.StatusCode = 200;
        proxyLogsP8.Record("app1", httpCtx, TimeSpan.FromMilliseconds(12));
        var readLogs = (await CallP8(callerKey, "get_portal_app_logs", new { subdomain = "app1" }))!["result"]!["content"]![0]!["text"]!.GetValue<string>();
        Assert(readLogs.Contains("\"statusCode\":200", StringComparison.OrdinalIgnoreCase) || readLogs.Contains("200", StringComparison.Ordinal),
            "get_portal_app_logs must allow reading proxy logs");
        var clearDenied = await CallP8(callerKey, "clear_portal_app_logs", new { subdomain = "app1", confirm = true });
        Assert(clearDenied!["error"] is not null && proxyLogsP8.GetLogs("app1", 10).Count == 1,
            "clear_portal_app_logs must be refused via MCP and leave logs intact");
    });

    // ── 35. Phase 9 (P9.1–P9.3): Compose devices, privileged, device_cgroup_rules, argv fidelity & unsupported-key warnings ──
    await TestAsync("35. Phase 9 (P9.1–P9.3): Compose HostConfig fidelity, list-form argv & unsupported-key warnings", () =>
    {
        var parser = new ComposeParser();
        var validator = new ComposeSchemaValidator();
        var yaml1 = """
            services:
              app:
                image: alpine:latest
                privileged: true
                devices:
                  - "/dev/null:/dev/null"
                  - "/dev/ttyUSB0:/dev/ttyUSB0:rw"
                device_cgroup_rules:
                  - "c 189:* rmw"
                cap_add:
                  - NET_ADMIN
                command: ["sh", "-c", "echo A B; sleep 3"]
                shm_size: 128m
                blkio_config: { weight: 300 }
            """;
        var doc1 = parser.Parse(yaml1, "fidelity-test");
        var svc1 = doc1.Services["app"];
        Assert(svc1.Privileged == true, $"Expected Privileged == true (parsed from YAML), got {svc1.Privileged}");
        Assert(svc1.ShmSize == 128L * 1024 * 1024, $"Expected ShmSize == 134217728 (128m), got {svc1.ShmSize}");
        Assert(svc1.Devices.Count == 2, $"Expected 2 devices, got {svc1.Devices.Count}");
        Assert(svc1.DeviceCgroupRules.Count == 1 && svc1.DeviceCgroupRules[0] == "c 189:* rmw", "Expected device_cgroup_rules parsed");
        Assert(svc1.CommandArgs is { Count: 3 } && svc1.CommandArgs[2] == "echo A B; sleep 3",
            $"List-form command must preserve spaces 1:1, got: {string.Join("|", svc1.CommandArgs ?? new())}");
        Assert(!svc1.UnsupportedKeys.Contains("shm_size"), "shm_size is now supported and must not be in UnsupportedKeys");
        Assert(svc1.UnsupportedKeys.Contains("blkio_config"), "Unsupported key blkio_config must be recorded on ComposeService");

        var createJson = ComposeStackService.BuildCreateConfig("fidelity-test", svc1, new Dictionary<string, string>(), doc1.ComputeHash(), ActorKind.Mcp, "test");
        using var createDoc = JsonDocument.Parse(createJson);
        var hostCfg = createDoc.RootElement.GetProperty("HostConfig");
        Assert(hostCfg.GetProperty("Privileged").GetBoolean(), "HostConfig.Privileged must be true");
        Assert(hostCfg.GetProperty("ShmSize").GetInt64() == 128L * 1024 * 1024, "HostConfig.ShmSize must be 134217728 (128m)");
        var devs = hostCfg.GetProperty("Devices");
        Assert(devs.GetArrayLength() == 2, "HostConfig.Devices must contain 2 entries");
        Assert(devs[0].GetProperty("PathOnHost").GetString() == "/dev/null"
            && devs[0].GetProperty("PathInContainer").GetString() == "/dev/null"
            && devs[0].GetProperty("CgroupPermissions").GetString() == "rwm",
            "First device mapping must default permissions to rwm");
        Assert(devs[1].GetProperty("CgroupPermissions").GetString() == "rw", "Second device mapping must preserve :rw");
        Assert(hostCfg.GetProperty("DeviceCgroupRules")[0].GetString() == "c 189:* rmw", "HostConfig.DeviceCgroupRules must match");

        var cmd = createDoc.RootElement.GetProperty("Cmd");
        Assert(cmd.GetArrayLength() == 3 && cmd[0].GetString() == "sh" && cmd[1].GetString() == "-c" && cmd[2].GetString() == "echo A B; sleep 3",
            "Config.Cmd must NOT word-split list-form command entries");

        // Config hash must change when devices or privileged changes
        var yamlNoDev = string.Join('\n', yaml1.Split('\n').Where(l => !l.Contains("/dev/ttyUSB0", StringComparison.Ordinal)));
        var docNoDev = parser.Parse(yamlNoDev, "fidelity-test");
        Assert(doc1.ComputeHash() != docNoDev.ComputeHash(), "Config hash must change when devices change");
        var yamlNoPriv = yaml1.Replace("privileged: true", "privileged: false");
        var docNoPriv = parser.Parse(yamlNoPriv, "fidelity-test");
        Assert(doc1.ComputeHash() != docNoPriv.ComputeHash(), "Config hash must change when privileged changes");

        // String-form command still shell-splits properly
        var yamlStrCmd = """
            services:
              app:
                image: alpine:latest
                command: "sh -c 'echo A B'"
            """;
        var docStr = parser.Parse(yamlStrCmd, "str-cmd");
        var createStrJson = ComposeStackService.BuildCreateConfig("str-cmd", docStr.Services["app"], new Dictionary<string, string>(), docStr.ComputeHash(), ActorKind.WebUi, "admin");
        using var createStrDoc = JsonDocument.Parse(createStrJson);
        var strCmd = createStrDoc.RootElement.GetProperty("Cmd");
        Assert(strCmd.GetArrayLength() == 3 && strCmd[2].GetString() == "echo A B", "String-form command must shell-split respecting quotes");

        // validate_stack must warn on unsupported key blkio_config
        var valRes = validator.Validate(yaml1);
        Assert(valRes.Issues.Any(i => i.Severity == "warning" && i.Message.Contains("blkio_config", StringComparison.Ordinal)),
            "ComposeSchemaValidator must warn when a compose key is not applied by the deploy engine");
        return Task.CompletedTask;
    });

    // 36. Revision 4 (P7.2 Candidate B, P10.3/P12.6 self-update labels, P12.1-P12.4, P12.7, P8.13)
    await TestAsync("36. Rev 4: P7.2 mount helper fallback, P10.3/P12.6 self-update image config, P12.1-P12.4/P12.7 & P8.13", async () =>
    {
        // (a) P7.2 Candidate B: ProbeHostMountsJson + ParseHelperOutput round-trip & HostRoot Snap fallback
        var fakeRoot = Path.Combine(tempRoot, "rev4-hostroot");
        Directory.CreateDirectory(Path.Combine(fakeRoot, "proc", "1"));
        File.WriteAllText(Path.Combine(fakeRoot, "proc", "stat"), "cpu  10 0 5 100 0 0 0 0 0 0\n");
        File.WriteAllText(Path.Combine(fakeRoot, "proc", "1", "mountinfo"), string.Join('\n',
            "26 1 252:0 / / rw,relatime shared:1 - ext4 /dev/vda2 rw",
            "27 26 8:2 / /boot rw,relatime shared:2 - ext4 /dev/sda2 rw",
            "28 27 8:1 / /boot/efi rw,relatime shared:3 - vfat /dev/sda1 rw"));

        var probeJson = LinuxProcHostSource.ProbeHostMountsJson(
            new[] { "/", "/boot", "/boot/efi" },
            rootPrefix: "/proc/1/root",
            statDev: p => p switch
            {
                "/proc/1/root" => new StatDevResult(true, 252, 0, 0),
                "/proc/1/root/boot" => new StatDevResult(true, 8, 2, 0),
                "/proc/1/root/boot/efi" => new StatDevResult(true, 8, 1, 0),
                _ => new StatDevResult(false, 0, 0, 2)
            },
            statVfs: p => p switch
            {
                "/proc/1/root" => new StatVfsResult(true, 4096, 25_000_000, 19_250_000, 19_250_000, 6_000_000, 5_500_000, 0xaaa1UL, 0, 0),
                "/proc/1/root/boot" => new StatVfsResult(true, 4096, 524_288, 466_000, 466_000, 131_072, 130_000, 0xbbb2UL, 0, 0),
                "/proc/1/root/boot/efi" => new StatVfsResult(true, 4096, 262_144, 260_000, 260_000, 0, 0, 0xccc3UL, 0, 0),
                _ => new StatVfsResult(false, 0, 0, 0, 0, 0, 0, 0, 0, 2)
            });
        var parsedProbes = DockerHostMountHelper.ParseHelperOutput(probeJson);
        Assert(parsedProbes.Count == 3, $"Expected 3 parsed helper probes, got {parsedProbes.Count}");

        // Simulate Snap Docker where Candidate A always sees wrong device 0:45, then Candidate B resolves all 3.
        var snapSrcWithHelper = new LinuxProcHostSource(
            hostRoot: fakeRoot,
            isDirectHost: false,
            statDev: _ => new StatDevResult(true, 0, 45, 0),
            mountHelper: _ => (parsedProbes, null));
        var sampleWithHelper = await snapSrcWithHelper.SampleAsync(1, CancellationToken.None);
        Assert(sampleWithHelper.Mounts is { Count: 3 }, "Expected 3 mounts resolved via Candidate B");
        var mRoot = sampleWithHelper.Mounts!.First(m => m.Path == "/");
        var mBoot = sampleWithHelper.Mounts!.First(m => m.Path == "/boot");
        var mEfi = sampleWithHelper.Mounts!.First(m => m.Path == "/boot/efi");
        Assert(mRoot.IdentityVerified && mRoot.Usage is not null && mRoot.Usage.FsId == "0xaaa1" && !mRoot.Warn && !mRoot.Crit,
            "Root mount must resolve cleanly via Candidate B");
        Assert(mBoot.IdentityVerified && mBoot.Usage is not null && mBoot.Usage.FsId == "0xbbb2",
            "/boot mount must resolve cleanly via Candidate B");
        Assert(mEfi.IdentityVerified && mEfi.Usage is not null && mEfi.Usage.InodesTotal is null && mEfi.InodePercent is null,
            "/boot/efi vfat inodes must be null");

        // When Candidate B is denied, mounts stay Usage=null with reason and no alerts.
        var snapSrcDenied = new LinuxProcHostSource(
            hostRoot: fakeRoot,
            isDirectHost: false,
            statDev: _ => new StatDevResult(true, 0, 45, 0),
            mountHelper: _ => (null, "host-namespace helper denied"));
        var sampleDenied = await snapSrcDenied.SampleAsync(1, CancellationToken.None);
        Assert(sampleDenied.Mounts!.All(m => m.Usage is null && !m.Warn && !m.Crit && (m.UsageReason?.Contains("denied") ?? false)),
            "Denied Candidate B must keep Usage=null, no alerts, and include denial reason");

        // (b) P10.3 + P12.6: SelfUpdateService.BuildCloneCreateConfig adopts new image labels/config
        using var oldContainerDoc = JsonDocument.Parse("""
        {
          "Id": "old123",
          "Config": {
            "Image": "ehudhazan/dockmanager:latest",
            "Env": ["EHDM_PORTAL_DOMAIN=home.lan", "APP_UID=64198"],
            "Labels": {
              "org.opencontainers.image.version": "2026.12.1.43",
              "com.docker.compose.project": "eh-dockmanager",
              "com.docker.compose.image": "sha256:oldimage000"
            },
            "User": "64198",
            "WorkingDir": "/app",
            "Cmd": null,
            "Entrypoint": ["/app/eh.DockManager.Server"]
          },
          "HostConfig": {
            "Binds": ["/var/run/docker.sock:/var/run/docker.sock:ro", "./data:/data"],
            "RestartPolicy": { "Name": "unless-stopped" }
          }
        }
        """);
        using var newImageDoc = JsonDocument.Parse("""
        {
          "Id": "sha256:newimage999",
          "Config": {
            "Env": ["APP_UID=64198", "DOTNET_VERSION=11.0"],
            "Labels": {
              "org.opencontainers.image.version": "2026.12.2.50",
              "org.opencontainers.image.title": "eh.DockManager"
            },
            "User": "64198",
            "WorkingDir": "/app",
            "Entrypoint": ["/app/eh.DockManager.Server"],
            "Healthcheck": { "Test": ["CMD", "/app/eh.DockManager.Server", "--health-probe"] }
          }
        }
        """);
        var clonedJson = SelfUpdateService.BuildCloneCreateConfig(
            oldContainerDoc.RootElement, "ehudhazan/dockmanager:latest", newImageDoc.RootElement, "sha256:newimage999");
        using var clonedDoc = JsonDocument.Parse(clonedJson);
        var clonedLabels = clonedDoc.RootElement.GetProperty("Labels");
        Assert(clonedLabels.GetProperty("org.opencontainers.image.version").GetString() == "2026.12.2.50",
            "P10.3: org.opencontainers.image.version must match the newly pulled image");
        Assert(clonedLabels.GetProperty("com.docker.compose.image").GetString() == "sha256:newimage999",
            "P12.6: com.docker.compose.image must update to the new image ID");
        Assert(clonedLabels.GetProperty("com.docker.compose.project").GetString() == "eh-dockmanager",
            "User/compose project label must be preserved");
        var clonedEnv = clonedDoc.RootElement.GetProperty("Env").EnumerateArray().Select(e => e.GetString()).ToList();
        Assert(clonedEnv.Contains("EHDM_PORTAL_DOMAIN=home.lan") && clonedEnv.Contains("DOTNET_VERSION=11.0"),
            "Merged Env must keep user overrides and adopt new image env vars");
        Assert(clonedDoc.RootElement.TryGetProperty("Healthcheck", out _),
            "P12.6: Healthcheck from newly pulled image must be applied");

        // (c) P12.1, P12.2, P12.3, P12.4, P12.7, P8.13 via live McpServer
        var proxyProvider = new DynamicProxyConfigProvider();
        var cfgR4 = new ConfigurationBuilder().Build();
        var portalCfg = new PortalProxyConfigurator(store, proxyProvider, cfgR4,
            loggerFactory.CreateLogger<PortalProxyConfigurator>(), dockerFactory);
        var kube = new KubeClusterService(store, vault, loggerFactory.CreateLogger<KubeClusterService>());
        var notifier = new WebhookNotifier(store, new ServiceCollection().AddHttpClient().BuildServiceProvider().GetRequiredService<IHttpClientFactory>(),
            vault, loggerFactory.CreateLogger<WebhookNotifier>());
        var wol = new WakeOnLanService(loggerFactory.CreateLogger<WakeOnLanService>());
        var mcp = new McpServer(compose, parser, new ComposeSchemaValidator(), dockerFactory,
            kube, store, portalCfg, null!, certs, vault, notifier, wol, loggerFactory.CreateLogger<McpServer>());
        var fullKey = new McpApiKey { Id = 1, Name = "rev4-key", Scopes = "*:*", Enabled = true };

        async Task<JsonNode?> CallRev4(string json)
        {
            using var d = JsonDocument.Parse(json);
            return await mcp.HandleAsync(d.RootElement, fullKey, CancellationToken.None);
        }

        // tools/list assertions: P8.13 (test_oidc_provider, test_saml_sp), P12.2 (hostId), P12.3 (create_container), P12.7 (deprecated alias)
        var listResp = await CallRev4("""{"jsonrpc":"2.0","id":1,"method":"tools/list"}""");
        var toolsArr = listResp!["result"]!["tools"]!.AsArray();
        var toolMap = toolsArr.ToDictionary(t => t!["name"]!.GetValue<string>(), t => t!.AsObject());
        Assert(toolMap.ContainsKey("test_oidc_provider") && toolMap.ContainsKey("test_saml_sp"),
            "P8.13: test_oidc_provider and test_saml_sp must be registered");
        foreach (var stackTool in new[] { "get_stack", "delete_stack", "save_stack_secret", "delete_stack_secret" })
            Assert(toolMap[stackTool]["inputSchema"]!["properties"]!["hostId"] is not null,
                $"P12.2: {stackTool} must advertise optional hostId");
        var createProps = toolMap["create_container"]["inputSchema"]!["properties"]!.AsObject();
        foreach (var f in new[] { "volumes", "networks", "labels", "devices", "privileged", "memoryLimitMb", "cpuLimit", "healthcheck" })
            Assert(createProps.ContainsKey(f), $"P12.3: create_container must advertise {f}");
        Assert(toolMap["get_settings"]["description"]!.GetValue<string>().Contains("Deprecated alias", StringComparison.OrdinalIgnoreCase),
            "P12.7: get_settings must be documented as deprecated alias");

        // P12.1: list_portal_apps round-trip fields
        await CallRev4("""
        {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"save_portal_app","arguments":{
          "subdomain":"rt-app","name":"RoundTrip","category":"Tools","icon":"https://example.com/i.png",
          "auth":"Sso","autoscale":"Idle15m","targetPort":8080,"targetScheme":"https",
          "expectedHost":"rt.internal","ignoreSslErrors":true,"containerName":"rt-ctr",
          "hidden":false,"disableOpen":true,"sortOrder":42
        }}}
        """);
        var appsResp = await CallRev4("""{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_portal_apps","arguments":{"filter":"rt-app"}}}""");
        var appsJson = appsResp!["result"]!["content"]![0]!["text"]!.GetValue<string>();
        using var appsDoc = JsonDocument.Parse(appsJson);
        var appsRoot = appsDoc.RootElement.ValueKind == JsonValueKind.Array
            ? appsDoc.RootElement
            : appsDoc.RootElement.GetProperty("items");
        var rtItem = appsRoot.EnumerateArray().First(x => x.GetProperty("subdomain").GetString() == "rt-app");
        Assert(rtItem.GetProperty("targetPort").GetInt32() == 8080
            && rtItem.GetProperty("targetScheme").GetString() == "https"
            && rtItem.GetProperty("expectedHost").GetString() == "rt.internal"
            && rtItem.GetProperty("ignoreSslErrors").GetBoolean()
            && rtItem.GetProperty("containerName").GetString() == "rt-ctr"
            && rtItem.GetProperty("icon").GetString() == "https://example.com/i.png"
            && rtItem.GetProperty("disableOpen").GetBoolean()
            && rtItem.GetProperty("sortOrder").GetInt32() == 42,
            "P12.1: list_portal_apps must return every field save_portal_app writes");

        // P12.4: delete_portal_app without confirm -> dry run, no audit row, resource still exists
        var auditBefore = (await store.GetAuditLogsAsync(500)).Count;
        var dryDelPortal = await CallRev4("""{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"delete_portal_app","arguments":{"subdomain":"rt-app"}}}""");
        Assert(dryDelPortal!["result"]!["content"]![0]!["text"]!.GetValue<string>().Contains("\"dryRun\":true"),
            "P12.4: delete_portal_app without confirm must return dryRun:true");
        Assert((await store.GetAuditLogsAsync(500)).Count == auditBefore,
            "P12.4: dry-run delete must not write an audit row");
        Assert(await store.GetPortalAppBySubdomainAsync("rt-app") is not null,
            "P12.4: dry-run delete must not remove the portal app");

        // With confirm: true -> actually deletes
        await CallRev4("""{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"delete_portal_app","arguments":{"subdomain":"rt-app","confirm":true}}}""");
        Assert(await store.GetPortalAppBySubdomainAsync("rt-app") is null,
            "P12.4: delete_portal_app with confirm:true must delete the app");

        // P12.2: get_stack with invalid hostId returns -32602
        var badHostStack = await CallRev4("""{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"get_stack","arguments":{"name":"any","hostId":99999}}}""");
        Assert(badHostStack!["error"]!["code"]!.GetValue<int>() == -32602,
            "P12.2: get_stack with unknown hostId must return -32602");
    });

    // 37. Enterprise UpdateHistory, rollback retention clamping & honest check timestamps
    await TestAsync("37. UpdateHistory persistence/filtering & KeepRollbackImages clamping", async () =>
    {
        var meta = new StackMeta
        {
            Name = "test-retention-stack",
            KeepRollbackImages = 15, // upper clamp must be 10
            AutoUpdateEnabled = true,
            LastUpdateCheckAt = DateTimeOffset.UtcNow,
            LastUpdateFound = true,
            LastPreviousImageDeleted = false,
            LastPreviousImageId = "sha256:previmg001"
        };
        await store.UpsertStackAsync(meta);
        var loadedMeta = await store.GetStackAsync("test-retention-stack");
        Assert(loadedMeta is not null && loadedMeta.KeepRollbackImages == 10,
            $"StackMeta.KeepRollbackImages must clamp to [0..10], got {loadedMeta?.KeepRollbackImages}");
        Assert(loadedMeta!.LastUpdateFound == true && loadedMeta.LastPreviousImageId == "sha256:previmg001",
            "StackMeta must persist LastUpdateFound and LastPreviousImageId");

        var selfSvc = new SelfUpdateService(dockerFactory, store, loggerFactory.CreateLogger<SelfUpdateService>());
        await selfSvc.SaveConfigAsync(new SelfUpdateConfig
        {
            Enabled = true,
            KeepRollbackImages = -3 // lower clamp must be 0
        });
        var suCfg = await selfSvc.GetConfigAsync();
        Assert(suCfg.KeepRollbackImages == 0,
            $"SelfUpdateConfig.KeepRollbackImages must clamp negative to 0, got {suCfg.KeepRollbackImages}");

        var now = DateTimeOffset.UtcNow;
        await store.AddUpdateHistoryAsync(new UpdateHistoryEntry
        {
            TargetKind = "stack",
            TargetName = "test-retention-stack",
            EventKind = "apply",
            CheckedAt = now.AddMinutes(-1),
            UpdateAvailable = true,
            AppliedAt = now,
            PreviousImageRef = "nginx:1.25",
            PreviousImageId = "sha256:old111",
            NewImageRef = "nginx:1.27",
            NewImageId = "sha256:new222",
            PreviousImageDeleted = true,
            PreviousImageDeletedAt = now.AddSeconds(2),
            Outcome = "updated",
            Success = true,
            Detail = "Retained 2 rollback images",
            Actor = ActorKind.Updater,
            ActorDetail = "stack-updater"
        });
        var matches = await store.QueryUpdateHistoryAsync("stack", null, null, 20, CancellationToken.None, filter: "nginx:1.27");
        Assert(matches.Count == 1 && matches[0].PreviousImageDeleted && matches[0].PreviousImageDeletedAt is not null,
            "QueryUpdateHistoryAsync filter must match newImageRef and return PreviousImageDeletedAt");
    });

    // 38. Revocable SQLite UserSessions & Enterprise RBAC effective scopes
    await TestAsync("38. UserSessions revoke/revoke-all & RBAC CustomRole/Team effective scopes", async () =>
    {
        var sessionSvc = new SessionService(store);
        var rbacSvc = new RbacService(store);

        var (pwHash, pwSalt) = PasswordHasher.Hash("EnterprisePass123!");
        var devUser = new User
        {
            Username = "rbac-dev",
            Email = "rbac-dev@example.com",
            Role = UserRole.Viewer,
            Provider = IdentityProvider.Local,
            PasswordHash = pwHash,
            PasswordSalt = pwSalt,
            Approved = true,
            Disabled = false
        };
        var role = new CustomRole
        {
            Name = "StackDeployerTest",
            Description = "Can read everything and deploy stacks",
            Scopes = "stacks:write"
        };
        await store.UpsertCustomRoleAsync(role);
        devUser.CustomRoleId = role.Id;
        await store.UpsertUserAsync(devUser);

        var team = new Team
        {
            Name = "OpsTeamTest",
            Description = "Container restart privileges",
            Scopes = "containers:write"
        };
        await store.UpsertTeamAsync(team);
        await store.SetTeamMembersAsync(team.Id, new[] { devUser.Id });

        var effective = await rbacSvc.ResolveEffectiveAsync(devUser);
        Assert(effective.CustomRoleName == "StackDeployerTest", "Effective RBAC must report CustomRoleName");
        Assert(effective.TeamNames.Contains("OpsTeamTest"), "Effective RBAC must include TeamNames");
        Assert(effective.Scopes.Allows("stacks", "write", "*") && effective.Scopes.Allows("containers", "write", "*"),
            $"Effective RBAC must merge custom role + team scopes, got {effective.ScopeString}");

        var sid1 = await sessionSvc.CreateSessionAsync(devUser, "127.0.0.1", "TestUA/1", "pwd");
        var sid2 = await sessionSvc.CreateSessionAsync(devUser, "127.0.0.1", "TestUA/2", "pwd");
        Assert(await sessionSvc.ValidateSessionAsync(sid1, devUser.Id), "Fresh session sid1 must validate");
        Assert(await sessionSvc.ValidateSessionAsync(sid2, devUser.Id), "Fresh session sid2 must validate");

        await sessionSvc.RevokeSessionAsync(sid1);
        Assert(!await sessionSvc.ValidateSessionAsync(sid1, devUser.Id), "Revoked session sid1 must fail immediately");
        Assert(await sessionSvc.ValidateSessionAsync(sid2, devUser.Id), "Other session sid2 must remain valid");

        var revokedCount = await sessionSvc.RevokeAllUserSessionsAsync(devUser.Id);
        Assert(revokedCount >= 1 && !await sessionSvc.ValidateSessionAsync(sid2, devUser.Id),
            "RevokeAllUserSessionsAsync must revoke remaining active sessions");
    });

    // 39. LLM provider encryption/redaction, AWS SigV4 signing, SSRF block & RecommendationsEngine
    await TestAsync("39. LLM encrypted storage, AWS SigV4 signing, SSRF guard & RecommendationsEngine", async () =>
    {
        var providerCfg = new LlmProviderConfig
        {
            Name = "bedrock-prod",
            Kind = LlmProviderKind.Bedrock,
            Region = "us-east-1",
            AccessKeyId = "AKIAEXAMPLEKEY1234",
            Model = "global.anthropic.claude-sonnet-5-5",
            EncryptedApiKey = vault.ProtectSecret("super-secret-api-key"),
            EncryptedSecretKey = vault.ProtectSecret("super-secret-aws-secret"),
            Enabled = true,
            IsDefault = true
        };
        await store.UpsertLlmProviderAsync(providerCfg);
        var fetched = await store.GetLlmProviderByIdAsync(providerCfg.Id);
        Assert(fetched is not null && fetched.EncryptedApiKey != "super-secret-api-key",
            "EncryptedApiKey must be encrypted in SQLite");
        Assert(vault.UnprotectSecret(fetched!.EncryptedSecretKey, tryLegacyCiphertext: true) == "super-secret-aws-secret",
            "EncryptedSecretKey must round-trip via CryptoVault");

        var serialized = JsonSerializer.Serialize(fetched);
        Assert(!serialized.Contains("super-secret-api-key") && !serialized.Contains("super-secret-aws-secret"),
            "Serialized LlmProviderConfig must NEVER leak secrets ([JsonIgnore])");

        using var req = new HttpRequestMessage(HttpMethod.Post, "https://bedrock-runtime.us-east-1.amazonaws.com/model/claude/converse");
        var bodyBytes = Encoding.UTF8.GetBytes("""{"messages":[]}""");
        req.Content = new ByteArrayContent(bodyBytes);
        req.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json");
        AwsSigV4Signer.SignRequest(
            req,
            bodyBytes,
            "us-east-1",
            "bedrock",
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            utcNowOverride: new DateTimeOffset(2026, 12, 1, 12, 0, 0, TimeSpan.Zero));
        var authHeader = req.Headers.TryGetValues("Authorization", out var authVals)
            ? string.Join(", ", authVals)
            : "";
        Assert(authHeader.StartsWith("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261201/us-east-1/bedrock/aws4_request", StringComparison.Ordinal)
               && authHeader.Contains("SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date", StringComparison.Ordinal)
               && authHeader.Contains("Signature="),
            $"AwsSigV4Signer must produce valid AWS4-HMAC-SHA256 authorization header, got: {authHeader}");
        Assert(req.Headers.Contains("x-amz-date") && req.Headers.Contains("x-amz-content-sha256"),
            "AwsSigV4Signer must attach x-amz-date and x-amz-content-sha256 headers");

        var (metaBlocked, metaErr) = await LlmAssistantService.ValidateProviderUrlAsync("http://169.254.169.254/latest/meta-data/", CancellationToken.None);
        Assert(!metaBlocked && !string.IsNullOrWhiteSpace(metaErr),
            "SSRF guard must block cloud metadata IP 169.254.169.254");
        var (googleMetaBlocked, _) = await LlmAssistantService.ValidateProviderUrlAsync("http://metadata.google.internal/computeMetadata/v1/", CancellationToken.None);
        Assert(!googleMetaBlocked, "SSRF guard must block metadata.google.internal");

        var notifierRec = new WebhookNotifier(store, new ServiceCollection().AddHttpClient().BuildServiceProvider().GetRequiredService<IHttpClientFactory>(),
            vault, loggerFactory.CreateLogger<WebhookNotifier>());
        var hostMetrics = new HostMetricsCollector(dockerFactory, store, notifierRec, loggerFactory.CreateLogger<HostMetricsCollector>());
        var selfUpdateRec = new SelfUpdateService(dockerFactory, store, loggerFactory.CreateLogger<SelfUpdateService>());
        var recEngine = new RecommendationsEngine(store, compose, dockerFactory, hostMetrics, selfUpdateRec, certs);
        var recs = await recEngine.GetRecommendationsAsync("security", null, null);
        Assert(recs.Count > 0, "RecommendationsEngine should generate actionable security/config recommendations on baseline store");
    });

    // 40. Self-explained AuditLogEnricher, server-side SQLite search/category/facets & HttpTerminalSessionManager
    await TestAsync("40. AuditLogEnricher, server-side audit queries, AuditContext & HttpTerminalSessionManager", async () =>
    {
        var flag = AuditContext.BeginRequest();
        try
        {
            Assert(!flag[0], "Fresh AuditContext flag must start false");
            await store.AddAuditAsync(new AuditLog
            {
                Actor = ActorKind.Updater,
                ActorDetail = "stack-updater",
                Action = "stack.update.apply",
                Target = "media-stack",
                Detail = "Recreated 2 services, kept 2 rollback images",
                Success = true,
                Timestamp = DateTimeOffset.UtcNow
            });
            Assert(flag[0], "SqliteWalStore.AddAuditAsync must mark AuditContext flag as audited");
        }
        finally
        {
            AuditContext.Clear();
        }

        var (catItems, catTotal) = await store.QueryAuditLogsAsync(
            limit: 20, offset: 0, actor: "updater", action: null, from: null, to: null,
            filter: "stack.update.apply", ct: CancellationToken.None, target: "media-stack",
            success: true, actionPrefixes: AuditLogEnricher.ActionPrefixesForCategory("Updates & Rollbacks"));
        Assert(catTotal >= 1 && catItems.Count >= 1 && catItems[0].Action == "stack.update.apply",
            "QueryAuditLogsAsync must filter by Action, filter keyword, actor=updater, and category actionPrefixes");

        var enriched = AuditLogEnricher.Enrich(catItems[0]);
        Assert(enriched.Category == "Updates & Rollbacks"
               && !string.IsNullOrWhiteSpace(enriched.Title)
               && enriched.Explanation.Contains("media-stack")
               && enriched.Explanation.Contains("Auto-Updater"),
            $"Enriched audit item must include category, plain-English title and explanation, got '{enriched.Explanation}'");

        var (byActor, _, allTotal) = await store.GetAuditFacetsAsync();
        Assert(allTotal >= 1 && byActor.ContainsKey("Updater"),
            "GetAuditFacetsAsync must return non-zero Updater count");

        using var termMgr = new HttpTerminalSessionManager();
        using var pipeStream = new MemoryStream(Encoding.UTF8.GetBytes("hello from fallback shell\n"));
        var sess = new HttpTerminalSession("sid-test-1234", ownerUserId: 77, label: "sh", dockerStream: pipeStream, upstreamWs: null, () => { });
        sess.StartPump();
        var (chunks, _) = await sess.ReadChunksAsync(0, TimeSpan.FromSeconds(2), CancellationToken.None);
        Assert(chunks.Count >= 1 && Encoding.UTF8.GetString(Convert.FromBase64String(chunks[0].Base64Data)).Contains("hello from fallback shell"),
            "HttpTerminalSession must stream buffered output chunks as base64");
        await sess.DisposeAsync();
    });

    // 41. New Enterprise & Update History MCP tools are exposed and schema-valid
    await TestAsync("41. MCP exposes all 9 new Update/RBAC/Recommendation tools", async () =>
    {
        var proxyProvider = new DynamicProxyConfigProvider();
        var cfgR5 = new ConfigurationBuilder().Build();
        var portalCfg = new PortalProxyConfigurator(store, proxyProvider, cfgR5,
            loggerFactory.CreateLogger<PortalProxyConfigurator>(), dockerFactory);
        var kube = new KubeClusterService(store, vault, loggerFactory.CreateLogger<KubeClusterService>());
        var notifier = new WebhookNotifier(store, new ServiceCollection().AddHttpClient().BuildServiceProvider().GetRequiredService<IHttpClientFactory>(),
            vault, loggerFactory.CreateLogger<WebhookNotifier>());
        var wol = new WakeOnLanService(loggerFactory.CreateLogger<WakeOnLanService>());
        var mcp = new McpServer(compose, parser, new ComposeSchemaValidator(), dockerFactory,
            kube, store, portalCfg, null!, certs, vault, notifier, wol, loggerFactory.CreateLogger<McpServer>());
        var fullKey = new McpApiKey { Id = 2, Name = "rev5-key", Scopes = "*:*", Enabled = true };

        using var listDoc = JsonDocument.Parse("""{"jsonrpc":"2.0","id":10,"method":"tools/list"}""");
        var listResp = await mcp.HandleAsync(listDoc.RootElement, fullKey, CancellationToken.None);
        var names = listResp!["result"]!["tools"]!.AsArray()
            .Select(t => t!["name"]!.GetValue<string>())
            .ToHashSet(StringComparer.Ordinal);

        foreach (var expected in new[]
        {
            "check_stack_updates", "get_stack_update_history", "rollback_stack",
            "get_self_update_history", "rollback_self_update", "list_update_history",
            "get_recommendations", "list_rbac_roles", "list_rbac_teams"
        })
        {
            Assert(names.Contains(expected), $"Missing new MCP tool '{expected}' in tools/list");
        }
    });

    // 42. AI guardrails, limitations, secret redaction & human-readable target formatting
    await TestAsync("42. AI guardrails policy, secret redaction & readable event target formatting", async () =>
    {
        var httpFactory42 = new ServiceCollection().AddHttpClient().BuildServiceProvider().GetRequiredService<IHttpClientFactory>();
        var proxyProvider42 = new DynamicProxyConfigProvider();
        var portalCfg42 = new PortalProxyConfigurator(store, proxyProvider42, new ConfigurationBuilder().Build(),
            loggerFactory.CreateLogger<PortalProxyConfigurator>(), dockerFactory);
        var kube42 = new KubeClusterService(store, vault, loggerFactory.CreateLogger<KubeClusterService>());
        var notifier42 = new WebhookNotifier(store, httpFactory42, vault, loggerFactory.CreateLogger<WebhookNotifier>());
        var wol42 = new WakeOnLanService(loggerFactory.CreateLogger<WakeOnLanService>());
        var mcp42 = new McpServer(compose, parser, new ComposeSchemaValidator(), dockerFactory,
            kube42, store, portalCfg42, null!, certs, vault, notifier42, wol42, loggerFactory.CreateLogger<McpServer>());
        var rbac42 = new RbacService(store);
        var hostMetrics42 = new HostMetricsCollector(dockerFactory, store, notifier42, loggerFactory.CreateLogger<HostMetricsCollector>());
        var selfUpdate42 = new SelfUpdateService(dockerFactory, store, loggerFactory.CreateLogger<SelfUpdateService>());
        var rec42 = new RecommendationsEngine(store, compose, dockerFactory, hostMetrics42, selfUpdate42, certs);
        var aiSvc = new LlmAssistantService(store, vault, httpFactory42, mcp42, rbac42, rec42, compose, hostMetrics42, selfUpdate42,
            loggerFactory.CreateLogger<LlmAssistantService>());

        var saved = await aiSvc.SaveGuardrailsAsync(new AiGuardrailsConfig
        {
            Enabled = false,
            AllowNonAdminUsers = false,
            ReadOnlyMode = true,
            BlockDestructiveTools = true,
            MaxToolStepsCap = 99,
            MaxPromptChars = 10,
            MaxMessagesPerConversation = 1,
            BlockedTools = new List<string> { "pull_image", "PULL_IMAGE", "  " }
        });
        Assert(!saved.Enabled && saved.MaxToolStepsCap == 10 && saved.MaxPromptChars == 500 && saved.MaxMessagesPerConversation == 4,
            "AiGuardrailsConfig.Normalize must clamp bounds cleanly");
        Assert(saved.BlockedTools.Count == 1 && saved.BlockedTools[0] == "pull_image",
            "AiGuardrailsConfig.Normalize must deduplicate BlockedTools");

        var adminUser = new User { Id = 1, Username = "admin", Role = UserRole.Admin, Approved = true };
        var viewerUser = new User { Id = 99, Username = "viewer", Role = UserRole.Viewer, Approved = true };

        var disabledResp = await aiSvc.ChatAsync(adminUser, null, new List<AiInputMessage> { new("user", "hi") }, new AiPageContext("dashboard"), CancellationToken.None);
        Assert(!disabledResp.Ok && (disabledResp.Error?.Contains("disabled", StringComparison.OrdinalIgnoreCase) ?? false),
            "ChatAsync must reject requests when guardrails.Enabled is false");

        await aiSvc.SaveGuardrailsAsync(new AiGuardrailsConfig
        {
            Enabled = true,
            AllowNonAdminUsers = false,
            MaxPromptChars = 500
        });
        var viewerBlocked = await aiSvc.ChatAsync(viewerUser, null, new List<AiInputMessage> { new("user", "hi") }, new AiPageContext("dashboard"), CancellationToken.None);
        Assert(!viewerBlocked.Ok && (viewerBlocked.Error?.Contains("Administrators", StringComparison.OrdinalIgnoreCase) ?? false),
            "ChatAsync must block non-admin users when AllowNonAdminUsers is false");

        var oversizedPrompt = new string('x', 600);
        var promptTooLong = await aiSvc.ChatAsync(adminUser, null, new List<AiInputMessage> { new("user", oversizedPrompt) }, new AiPageContext("dashboard"), CancellationToken.None);
        Assert(!promptTooLong.Ok && (promptTooLong.Error?.Contains("limit", StringComparison.OrdinalIgnoreCase) ?? false),
            "ChatAsync must enforce MaxPromptChars guardrail");

        var scrubbed = LlmAssistantService.RedactSecrets(
            "token=ehdm_SecretToken123456 key=sk-proj-abcdef123456789012 aws=AKIAIOSFODNN7EXAMPLE hdr='Bearer SuperSecretBearer1234' -----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----");
        Assert(!scrubbed.Contains("ehdm_SecretToken") && !scrubbed.Contains("sk-proj-") && !scrubbed.Contains("AKIAIOSFODNN7EXAMPLE")
               && !scrubbed.Contains("SuperSecretBearer") && !scrubbed.Contains("BEGIN PRIVATE KEY"),
            $"RedactSecrets must scrub all secret classes, got: {scrubbed}");

        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"] = "postgres:16"
        };
        var resolvedTarget = AuditLogEnricher.FormatReadableTarget(
            "image.remove", "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", map);
        Assert(resolvedTarget == "postgres:16 (0123456789ab)",
            $"Expected resolved human target 'postgres:16 (0123456789ab)', got '{resolvedTarget}'");

        var shortenedUnknown = AuditLogEnricher.FormatReadableTarget(
            "image.remove", "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210");
        Assert(shortenedUnknown == "image fedcba987654",
            $"Expected unknown hash fallback 'image fedcba987654', got '{shortenedUnknown}'");

        await aiSvc.SaveGuardrailsAsync(new AiGuardrailsConfig());
    });

    // 43. AI token usage extraction (all providers), SQLite usage report aggregation & token budget enforcement
    await TestAsync("43. AI token usage extraction (all providers), SQLite usage report aggregation & token budget enforcement", async () =>
    {
        using var openAiDoc = JsonDocument.Parse("""{"usage":{"prompt_tokens":120,"completion_tokens":45,"total_tokens":165,"prompt_tokens_details":{"cached_tokens":30}}}""");
        var oa = LlmAssistantService.ExtractTokenUsage(LlmProviderKind.OpenAI, openAiDoc.RootElement, "hi", "ok");
        Assert(!oa.IsEstimated && oa.PromptTokens == 120 && oa.CompletionTokens == 45 && oa.CachedTokens == 30 && oa.TotalTokens == 165,
            $"OpenAI usage mismatch: {oa}");

        using var antDoc = JsonDocument.Parse("""{"usage":{"input_tokens":80,"cache_read_input_tokens":20,"cache_creation_input_tokens":10,"output_tokens":50}}""");
        var ant = LlmAssistantService.ExtractTokenUsage(LlmProviderKind.Anthropic, antDoc.RootElement, "hi", "ok");
        Assert(!ant.IsEstimated && ant.PromptTokens == 110 && ant.CachedTokens == 20 && ant.CompletionTokens == 50 && ant.TotalTokens == 160,
            $"Anthropic usage mismatch: {ant}");

        using var gemDoc = JsonDocument.Parse("""{"usageMetadata":{"promptTokenCount":70,"candidatesTokenCount":35,"thoughtsTokenCount":5,"cachedContentTokenCount":12,"totalTokenCount":110}}""");
        var gem = LlmAssistantService.ExtractTokenUsage(LlmProviderKind.Gemini, gemDoc.RootElement, "hi", "ok");
        Assert(!gem.IsEstimated && gem.PromptTokens == 70 && gem.CompletionTokens == 40 && gem.CachedTokens == 12 && gem.TotalTokens == 110,
            $"Gemini usage mismatch: {gem}");

        using var bedDoc = JsonDocument.Parse("""{"usage":{"inputTokens":90,"outputTokens":25,"cacheReadInputTokens":15,"totalTokens":115}}""");
        var bed = LlmAssistantService.ExtractTokenUsage(LlmProviderKind.Bedrock, bedDoc.RootElement, "hi", "ok");
        Assert(!bed.IsEstimated && bed.PromptTokens == 90 && bed.CompletionTokens == 25 && bed.CachedTokens == 15 && bed.TotalTokens == 115,
            $"Bedrock usage mismatch: {bed}");

        using var ollDoc = JsonDocument.Parse("""{"prompt_eval_count":60,"eval_count":18}""");
        var oll = LlmAssistantService.ExtractTokenUsage(LlmProviderKind.Ollama, ollDoc.RootElement, "hi", "ok");
        Assert(!oll.IsEstimated && oll.PromptTokens == 60 && oll.CompletionTokens == 18 && oll.TotalTokens == 78,
            $"Ollama usage mismatch: {oll}");

        using var emptyDoc = JsonDocument.Parse("""{"choices":[{"message":{"content":"hello world"}}]}""");
        var est = LlmAssistantService.ExtractTokenUsage(LlmProviderKind.LiteLLM, emptyDoc.RootElement, "System prompt text", "Assistant reply text");
        Assert(est.IsEstimated && est.PromptTokens > 0 && est.CompletionTokens > 0 && est.TotalTokens == est.PromptTokens + est.CompletionTokens,
            $"Fallback estimation mismatch: {est}");

        var now = DateTimeOffset.UtcNow;
        await store.AddAiUsageAsync(new AiTokenUsageRecord
        {
            UserId = 1, Username = "admin", ProviderId = 1, ProviderName = "PrimaryOpenAI",
            ProviderKind = LlmProviderKind.OpenAI, Model = "gpt-4o-mini", Operation = "chat",
            View = "stacks", PromptTokens = 300, CompletionTokens = 100, CachedTokens = 50,
            TotalTokens = 400, IsEstimated = false, LlmCalls = 1, ToolCalls = 2, LatencyMs = 420,
            Success = true, Timestamp = now.AddMinutes(-10)
        });
        await store.AddAiUsageAsync(new AiTokenUsageRecord
        {
            UserId = 1, Username = "admin", ProviderId = 1, ProviderName = "PrimaryOpenAI",
            ProviderKind = LlmProviderKind.OpenAI, Model = "gpt-4o-mini", Operation = "confirm",
            View = "monitor", PromptTokens = 150, CompletionTokens = 75, CachedTokens = 0,
            TotalTokens = 225, IsEstimated = false, LlmCalls = 1, ToolCalls = 1, LatencyMs = 310,
            Success = true, Timestamp = now.AddMinutes(-5)
        });
        await store.AddAiUsageAsync(new AiTokenUsageRecord
        {
            UserId = 2, Username = "alice", ProviderId = 2, ProviderName = "LocalOllama",
            ProviderKind = LlmProviderKind.Ollama, Model = "llama3.1", Operation = "chat",
            View = "dashboard", PromptTokens = 200, CompletionTokens = 50, CachedTokens = 0,
            TotalTokens = 250, IsEstimated = true, LlmCalls = 1, ToolCalls = 0, LatencyMs = 950,
            Success = false, Error = "timeout", Timestamp = now.AddDays(-2)
        });

        var budgetCfg = new AiGuardrailsConfig
        {
            Enabled = true,
            AllowNonAdminUsers = true,
            MaxOutputTokensPerCall = 1024,
            DailyTokenBudgetOrg = 5000,
            DailyTokenBudgetPerUser = 500,
            MonthlyTokenBudgetOrg = 25000
        }.Normalize();

        var report = await store.GetAiUsageReportAsync(
            now.AddDays(-7), now.AddMinutes(1), 7, budgetCfg, currentUserId: 1,
            recentLimit: 2, recentOffset: 0);

        Assert(report.Summary.TotalRequests == 3 && report.Summary.TotalTokens == 875 && report.Summary.SuccessfulRequests == 2 && report.Summary.FailedRequests == 1,
            $"Unexpected report summary: {JsonSerializer.Serialize(report.Summary)}");
        Assert(report.Summary.EstimatedRequests == 1 && report.Summary.TotalToolCalls == 3,
            "Report must count estimated requests and tool calls");
        Assert(report.Budgets.TodayUserTokens == 625 && report.Budgets.TodayOrgTokens == 625 && report.Budgets.MonthOrgTokens == 875,
            $"Unexpected UTC budget counters: {JsonSerializer.Serialize(report.Budgets)}");
        Assert(report.TimeSeries.Count >= 7, $"Expected >= 7 continuous daily buckets, got {report.TimeSeries.Count}");
        Assert(report.ByProvider.Count == 2 && report.ByModel.Count == 2 && report.ByUser.Count == 2 && report.ByView.Count == 3,
            "Breakdowns must reflect all distinct providers, models, users, and views");
        Assert(report.Facets.Users.Contains("admin") && report.Facets.Users.Contains("alice"),
            "Facets must contain distinct usernames");
        Assert(report.Recent.Total == 3 && report.Recent.Items.Count == 2,
            $"Pagination expected Total=3, Items=2, got Total={report.Recent.Total}, Items={report.Recent.Items.Count}");

        var httpFactory43 = new ServiceCollection().AddHttpClient().BuildServiceProvider().GetRequiredService<IHttpClientFactory>();
        var proxyProvider43 = new DynamicProxyConfigProvider();
        var portalCfg43 = new PortalProxyConfigurator(store, proxyProvider43, new ConfigurationBuilder().Build(),
            loggerFactory.CreateLogger<PortalProxyConfigurator>(), dockerFactory);
        var kube43 = new KubeClusterService(store, vault, loggerFactory.CreateLogger<KubeClusterService>());
        var notifier43 = new WebhookNotifier(store, httpFactory43, vault, loggerFactory.CreateLogger<WebhookNotifier>());
        var wol43 = new WakeOnLanService(loggerFactory.CreateLogger<WakeOnLanService>());
        var mcp43 = new McpServer(compose, parser, new ComposeSchemaValidator(), dockerFactory,
            kube43, store, portalCfg43, null!, certs, vault, notifier43, wol43, loggerFactory.CreateLogger<McpServer>());
        var rbac43 = new RbacService(store);
        var hostMetrics43 = new HostMetricsCollector(dockerFactory, store, notifier43, loggerFactory.CreateLogger<HostMetricsCollector>());
        var selfUpdate43 = new SelfUpdateService(dockerFactory, store, loggerFactory.CreateLogger<SelfUpdateService>());
        var rec43 = new RecommendationsEngine(store, compose, dockerFactory, hostMetrics43, selfUpdate43, certs);
        var aiSvc43 = new LlmAssistantService(store, vault, httpFactory43, mcp43, rbac43, rec43, compose, hostMetrics43, selfUpdate43,
            loggerFactory.CreateLogger<LlmAssistantService>());

        await aiSvc43.SaveGuardrailsAsync(budgetCfg);
        var adminUser = new User { Id = 1, Username = "admin", Role = UserRole.Admin, Approved = true };
        var budgetResp = await aiSvc43.ChatAsync(adminUser, null, new List<AiInputMessage> { new("user", "hello") }, new AiPageContext("dashboard"), CancellationToken.None);
        Assert(!budgetResp.Ok && (budgetResp.Error?.Contains("budget exceeded", StringComparison.OrdinalIgnoreCase) ?? false),
            $"Expected per-user daily budget rejection, got ok={budgetResp.Ok}, err={budgetResp.Error}");

        await aiSvc43.SaveGuardrailsAsync(new AiGuardrailsConfig());
    });

    // 44. AI live model parsing (all 7 providers), URL normalization, GET SigV4 signing & vault scope intersection
    await TestAsync("44. AI model parsing (all 7 providers), URL normalization, GET SigV4 signing & vault scope intersection", async () =>
    {
        using var getReq = new HttpRequestMessage(HttpMethod.Get, "https://bedrock.us-east-1.amazonaws.com/foundation-models?byOutputModality=TEXT");
        AwsSigV4Signer.SignRequest(
            getReq,
            Array.Empty<byte>(),
            "us-east-1",
            "bedrock",
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            utcNowOverride: new DateTimeOffset(2026, 12, 4, 15, 0, 0, TimeSpan.Zero));
        var getAuth = getReq.Headers.TryGetValues("Authorization", out var getVals) ? string.Join(", ", getVals) : "";
        Assert(getAuth.Contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date", StringComparison.Ordinal)
               && !getAuth.Contains("content-type", StringComparison.OrdinalIgnoreCase),
            $"GET SigV4 request without content must omit content-type from SignedHeaders, got: {getAuth}");

        Assert(LlmAssistantService.NormalizeAnthropicRootUrl("https://api.anthropic.com/v1/") == "https://api.anthropic.com",
            "NormalizeAnthropicRootUrl must strip trailing /v1 so /v1/messages never duplicates");
        Assert(LlmAssistantService.NormalizeGeminiRootUrl("https://generativelanguage.googleapis.com/v1beta/") == "https://generativelanguage.googleapis.com",
            "NormalizeGeminiRootUrl must strip trailing /v1beta so /v1beta/models never duplicates");
        Assert(LlmAssistantService.NormalizeOpenAiBaseUrl(LlmProviderKind.Ollama, "http://10.10.1.5:11434") == "http://10.10.1.5:11434/v1",
            "NormalizeOpenAiBaseUrl for Ollama must append /v1 for chat completions");
        Assert(LlmAssistantService.NormalizeOllamaRootUrl("http://10.10.1.5:11434/v1/") == "http://10.10.1.5:11434",
            "NormalizeOllamaRootUrl must strip /v1 for native /api/tags");
        Assert(LlmAssistantService.NormalizeBedrockControlBaseUrl("eu-west-1", "https://bedrock-runtime.eu-west-1.amazonaws.com") == "https://bedrock.eu-west-1.amazonaws.com",
            "NormalizeBedrockControlBaseUrl must map bedrock-runtime.* to bedrock.*");

        var openAiModels = LlmAssistantService.ParseModelList(LlmProviderKind.OpenAI,
            """{"data":[{"id":"gpt-6.2-sol","owned_by":"openai"},{"id":"gpt-6.2-astra","owned_by":"openai"},{"id":"GPT-6.2-SOL","owned_by":"openai"}]}""");
        Assert(openAiModels.Count == 2 && openAiModels.Any(m => m.Id == "gpt-6.2-sol" && m.OwnedBy == "openai"),
            $"Expected deduplicated OpenAI models, got {openAiModels.Count}");

        var anthropicModels = LlmAssistantService.ParseModelList(LlmProviderKind.Anthropic,
            """{"data":[{"id":"claude-sonnet-5-5","display_name":"Claude Sonnet 5.5","created_at":"2026-09-10T00:00:00Z"}]}""");
        Assert(anthropicModels.Count == 1 && anthropicModels[0].DisplayName == "Claude Sonnet 5.5" && anthropicModels[0].Details == "2026-09-10",
            $"Unexpected Anthropic model parse: {JsonSerializer.Serialize(anthropicModels)}");

        var geminiModels = LlmAssistantService.ParseModelList(LlmProviderKind.Gemini,
            """{"models":[{"name":"models/gemini-3.8-flash","displayName":"Gemini 3.8 Flash","inputTokenLimit":1048576,"outputTokenLimit":65536,"supportedGenerationMethods":["generateContent"]},{"name":"models/embedding-001","supportedGenerationMethods":["embedContent"]}]}""");
        Assert(geminiModels.Count == 1 && geminiModels[0].Id == "gemini-3.8-flash" && geminiModels[0].ContextLength == 1048576,
            $"Gemini parse must strip models/ prefix and filter non-generateContent models: {JsonSerializer.Serialize(geminiModels)}");

        var openRouterModels = LlmAssistantService.ParseModelList(LlmProviderKind.OpenRouter,
            """{"data":[{"id":"anthropic/claude-sonnet-5-5","name":"Anthropic: Claude Sonnet 5.5","context_length":1000000}]}""");
        Assert(openRouterModels.Count == 1 && openRouterModels[0].ContextLength == 1000000 && openRouterModels[0].OwnedBy == "anthropic",
            $"Unexpected OpenRouter model parse: {JsonSerializer.Serialize(openRouterModels)}");

        var ollamaModels = LlmAssistantService.ParseModelList(LlmProviderKind.Ollama,
            """{"models":[{"name":"llama3.2:latest","details":{"family":"llama","parameter_size":"3B","quantization_level":"Q4_K_M"}}]}""");
        Assert(ollamaModels.Count == 1 && ollamaModels[0].Id == "llama3.2:latest" && (ollamaModels[0].Details?.Contains("3B") ?? false),
            $"Unexpected Ollama model parse: {JsonSerializer.Serialize(ollamaModels)}");

        var bedrockProfiles = LlmAssistantService.ParseModelList(LlmProviderKind.Bedrock,
            """{"inferenceProfileSummaries":[{"inferenceProfileId":"global.anthropic.claude-sonnet-5-5","inferenceProfileName":"Global Claude Sonnet 5.5","type":"SYSTEM_DEFINED","status":"ACTIVE"},{"inferenceProfileId":"old.profile","status":"INACTIVE"}]}""",
            isBedrockInferenceProfiles: true);
        Assert(bedrockProfiles.Count == 1 && bedrockProfiles[0].Id == "global.anthropic.claude-sonnet-5-5",
            $"Unexpected Bedrock inference profiles parse: {JsonSerializer.Serialize(bedrockProfiles)}");

        var bedrockFm = LlmAssistantService.ParseModelList(LlmProviderKind.Bedrock,
            """{"modelSummaries":[{"modelId":"anthropic.claude-sonnet-5-5","modelName":"Claude Sonnet 5.5","providerName":"Anthropic","inferenceTypesSupported":["ON_DEMAND"],"modelLifecycle":{"status":"ACTIVE"}},{"modelId":"anthropic.legacy","modelLifecycle":{"status":"LEGACY"}}]}""");
        Assert(bedrockFm.Count == 1 && bedrockFm[0].Id == "anthropic.claude-sonnet-5-5" && bedrockFm[0].OwnedBy == "Anthropic",
            $"Unexpected Bedrock foundation model parse: {JsonSerializer.Serialize(bedrockFm)}");

        var httpFactory44 = new ServiceCollection().AddHttpClient().BuildServiceProvider().GetRequiredService<IHttpClientFactory>();
        var proxyProvider44 = new DynamicProxyConfigProvider();
        var portalCfg44 = new PortalProxyConfigurator(store, proxyProvider44, new ConfigurationBuilder().Build(),
            loggerFactory.CreateLogger<PortalProxyConfigurator>(), dockerFactory);
        var kube44 = new KubeClusterService(store, vault, loggerFactory.CreateLogger<KubeClusterService>());
        var notifier44 = new WebhookNotifier(store, httpFactory44, vault, loggerFactory.CreateLogger<WebhookNotifier>());
        var wol44 = new WakeOnLanService(loggerFactory.CreateLogger<WakeOnLanService>());
        var mcp44 = new McpServer(compose, parser, new ComposeSchemaValidator(), dockerFactory,
            kube44, store, portalCfg44, null!, certs, vault, notifier44, wol44, loggerFactory.CreateLogger<McpServer>());
        var rbac44 = new RbacService(store);
        var hostMetrics44 = new HostMetricsCollector(dockerFactory, store, notifier44, loggerFactory.CreateLogger<HostMetricsCollector>());
        var selfUpdate44 = new SelfUpdateService(dockerFactory, store, loggerFactory.CreateLogger<SelfUpdateService>());
        var rec44 = new RecommendationsEngine(store, compose, dockerFactory, hostMetrics44, selfUpdate44, certs);
        var aiSvc44 = new LlmAssistantService(store, vault, httpFactory44, mcp44, rbac44, rec44, compose, hostMetrics44, selfUpdate44,
            loggerFactory.CreateLogger<LlmAssistantService>());

        var ssrfBlocked = await aiSvc44.ListModelsAsync(new AiProviderDraftSpec(
            null, LlmProviderKind.LiteLLM, "http://169.254.169.254/latest", null, null, null, "key", null, null),
            CancellationToken.None);
        Assert(!ssrfBlocked.Ok && (ssrfBlocked.Error?.Contains("blocked", StringComparison.OrdinalIgnoreCase) ?? false),
            $"ListModelsAsync must enforce SSRF guard, got: {ssrfBlocked.Error}");

        var missingAntKey = await aiSvc44.ListModelsAsync(new AiProviderDraftSpec(
            null, LlmProviderKind.Anthropic, null, null, null, null, null, null, null),
            CancellationToken.None);
        Assert(!missingAntKey.Ok && (missingAntKey.Error?.Contains("API Key", StringComparison.OrdinalIgnoreCase) ?? false),
            $"Anthropic ListModelsAsync without API key must return actionable hint, got: {missingAntKey.Error}");

        var missingBedrockCreds = await aiSvc44.ListModelsAsync(new AiProviderDraftSpec(
            null, LlmProviderKind.Bedrock, null, null, "us-east-1", null, null, null, null),
            CancellationToken.None);
        Assert(!missingBedrockCreds.Ok && (missingBedrockCreds.Error?.Contains("Access Key", StringComparison.OrdinalIgnoreCase) ?? false),
            $"Bedrock ListModelsAsync without creds must return actionable hint, got: {missingBedrockCreds.Error}");

        var toolsCatalog = await aiSvc44.ListAvailableToolsAsync(CancellationToken.None);
        Assert(toolsCatalog.Count >= 140 && toolsCatalog.Any(t => t.Name == "list_stacks" && !t.IsDestructive)
               && toolsCatalog.Any(t => t.Name == "exec_command" && t.IsDestructive),
            $"ListAvailableToolsAsync must expose full tool catalog with destructive flag, got {toolsCatalog.Count}");

        var intersected = McpScopes.IntersectScopes(
            McpScopes.Parse("vault:list+read+reveal+write;stack:write"),
            McpScopes.Parse("vault:list+read+reveal;stack:read"));
        Assert(intersected.Contains("vault:list+read+reveal", StringComparison.Ordinal)
               && intersected.Contains("stack:list+read", StringComparison.Ordinal),
            $"McpScopes.IntersectScopes must preserve vault reveal/backup actions, got: {intersected}");
    });

    // 45. Vault envelope crypto: DEK/KEK, KEK rotation, seal/unseal, passphrase blobs
    await TestAsync("45. Vault envelope crypto, KEK rotation, seal/unseal and passphrase blob", async () =>
    {
        var v45 = new CryptoVault(Path.Combine(tempRoot, "v45.key"));
        var vc = new VaultCryptoService(v45);
        var (env, created) = vc.Initialize(null);
        Assert(created && !vc.IsSealed && env.Algorithm == "AES-256-GCM", "Vault must initialize unsealed with AES-256-GCM");
        var (wd, ev, sha, len) = vc.EncryptSecret("s3cr3t-value");
        Assert(!ev.Contains("s3cr3t") && len == 12, "Ciphertext must not contain plaintext");
        Assert(vc.DecryptSecret(wd, ev) == "s3cr3t-value", "Round trip decrypt failed");

        var versions = new List<VaultSecretVersion> { new() { Id = 1, SecretId = 1, Version = 1, WrappedDek = wd, EncryptedValue = ev, ValueSha256 = sha } };
        var (newEnv, newKek, updates) = vc.PrepareKekRotation(versions);
        Assert(newEnv.KekId != env.KekId && updates.Count == 1, "Rotation must mint a new KEK id and re-wrap DEKs");
        vc.CommitKekRotation(newEnv, newKek);
        Assert(vc.DecryptSecret(updates[0].NewWrappedDek, ev) == "s3cr3t-value", "Secret must decrypt after KEK rotation without re-encryption");

        vc.Seal();
        Assert(vc.IsSealed, "Seal must clear KEK");
        AssertThrows<VaultSealedException>(() => vc.DecryptSecret(wd, ev), "Sealed vault must refuse decrypt");
        Assert(vc.Unseal(null) && !vc.IsSealed, "AutoUnseal mode must unseal without passphrase");

        var blob = VaultCryptoService.EncryptWithPassphrase(Encoding.UTF8.GetBytes("payload"), "correct horse battery");
        Assert(blob.Iterations >= 600_000, "PBKDF2 iterations must be >= 600k");
        Assert(Encoding.UTF8.GetString(VaultCryptoService.DecryptWithPassphrase(blob, "correct horse battery")) == "payload", "Passphrase round trip failed");
        AssertThrows<CryptographicException>(() => VaultCryptoService.DecryptWithPassphrase(blob, "wrong passphrase"), "Wrong passphrase must fail");

        // Cross-host: a different master key cannot unwrap the original envelope.
        var other = new VaultCryptoService(new CryptoVault(Path.Combine(tempRoot, "v45b.key")));
        AssertThrows<CryptographicException>(() => other.Initialize(env), "Foreign master key must not unwrap envelope");
        await Task.CompletedTask;
    });

    // 46. Vault RBAC: read/write never imply reveal/delete/backup; MCP hard-block; built-in roles
    await TestAsync("46. vault:read/write never imply reveal/delete/backup, MCP hard-block and AI scope strip", async () =>
    {
        var s = McpScopes.Parse("vault:list+read+write");
        Assert(s.AllowsResourceAction("vault", "write") && s.AllowsResourceAction("vault", "read"), "write/read must be granted");
        Assert(!s.AllowsResourceAction("vault", "reveal") && !s.AllowsResourceAction("vault", "delete") && !s.AllowsResourceAction("vault", "backup"),
            "reveal/delete/backup must never be implied");
        var star = McpScopes.Parse("*:read");
        Assert(!star.AllowsResourceAction("vault", "reveal"), "*:read must not grant reveal");
        Assert(McpServer.IsVaultActionBlockedForMcp("vault", "reveal") && McpServer.IsVaultActionBlockedForMcp("vault", "backup")
               && !McpServer.IsVaultActionBlockedForMcp("vault", "list"), "MCP block predicate wrong");
        var stripped = LlmAssistantService.StripVaultPrivilegedActions("vault:list+read+reveal+backup;stack:read");
        Assert(stripped == "vault:list+read;stack:read", $"AI strip wrong: {stripped}");
        Assert(LlmAssistantService.RedactSecrets("tok ehv_wrap_abcdefghijklmnop1234").Contains("[REDACTED]"), "ehv_wrap_ token must be redacted");

        var roleStore = new SqliteWalStore(Path.Combine(tempRoot, "v46.db"));
        await roleStore.InitializeAsync();
        var roles = await roleStore.GetCustomRolesAsync();
        foreach (var n in new[] { "Vault Auditor", "Vault Viewer", "Vault Editor", "Vault Administrator" })
            Assert(roles.Any(r => r.Name == n && r.IsBuiltIn), $"Missing built-in role {n}");
        Assert(AuditLogEnricher.CategorizeAction("vault.secret.reveal") == "Vault & Secrets"
               && AuditLogEnricher.CategorizeAction("stack.secret.save") == "Vault & Secrets", "Audit category wrong");
    });

    // 47. Tier-1 tmpfs materializer, compose secrets hash, K8s parity
    await TestAsync("47. Tmpfs materializer atomic swap, traversal guard, compose secrets and K8s Secret parity", async () =>
    {
        var mat = new VaultTmpfsMaterializer(loggerFactory.CreateLogger<VaultTmpfsMaterializer>());
        var stack = "t47" + Guid.NewGuid().ToString("N")[..6];
        var r1 = mat.MaterializeService(stack, "app", new[] { new MaterializedSecretFile("db_pw", "v1-value") });
        Assert(File.ReadAllText(Path.Combine(r1.ServiceDir, "db_pw")) == "v1-value", "Secret file must be readable via ..data symlink");
        var r2 = mat.MaterializeService(stack, "app", new[] { new MaterializedSecretFile("db_pw", "v2-value") });
        Assert(File.ReadAllText(Path.Combine(r2.ServiceDir, "db_pw")) == "v2-value", "Rotation must swap atomically");
        AssertThrows<ArgumentException>(() => mat.MaterializeService(stack, "app", new[] { new MaterializedSecretFile("../escape", "x") }), "Traversal must be rejected");
        mat.WipeStack(stack);
        Assert(!Directory.Exists(Path.Combine(mat.SecretsRoot, stack)), "Wipe must remove the stack tree");

        var p47 = new ComposeParser();
        var yaml = "services:\n  app:\n    image: nginx\n    secrets:\n      - db_pw\nsecrets:\n  db_pw:\n    x-vault: db_password\n";
        var doc = p47.Parse(yaml, "s47");
        Assert(doc.Services["app"].Secrets.Count == 1 && doc.Secrets.ContainsKey("db_pw"), "Compose secrets must parse");
        var yaml2 = yaml.Replace("x-vault: db_password", "x-vault: other");
        Assert(doc.ComputeHash() != p47.Parse(yaml2, "s47").ComputeHash(), "Secret ref must affect config hash");
        var val = new ComposeSchemaValidator().Validate(yaml.Replace("- db_pw", "- source: db_pw\n        target: ../x"));
        Assert(val.Issues.Any(i => i.Severity == "error" && i.Message.Contains("traversal")), "Validator must reject traversal target");
        var k8s = new K8sConverter().ToYaml(doc);
        Assert(k8s.Contains("kind: Secret") && k8s.Contains("<VAULT:db_pw>") && k8s.Contains("defaultMode: 256") && k8s.Contains("/run/secrets"), "K8s secret parity missing");
        await Task.CompletedTask;
    });

    // 48. Stack secret analyzer helpers and migrator rewrite
    await TestAsync("48. Env-to-Vault analyzer heuristics and YAML/.env rewrite", async () =>
    {
        Assert(StackSecretAnalyzer.DetectFileEnvKey("postgres:16", "POSTGRES_PASSWORD") == "POSTGRES_PASSWORD_FILE", "postgres *_FILE mapping");
        Assert(StackSecretAnalyzer.DetectFileEnvKey("grafana/grafana", "GF_SECURITY_ADMIN_PASSWORD") == "GF_SECURITY_ADMIN_PASSWORD__FILE", "grafana __FILE mapping");
        Assert(StackSecretAnalyzer.DetectFileEnvKey("nginx", "FOO") is null, "unknown image has no mapping");
        var env = StackSecretAnalyzer.ParseEnvContent("# c\nA=1\nexport B=\"two\"\n");
        Assert(env["A"] == "1" && env["B"] == "two", "env parse");
        var yaml = "# keep me\nservices:\n  db:\n    image: postgres:16\n    environment:\n      POSTGRES_PASSWORD: hunter2\n      TZ: UTC\n";
        var warns = new List<string>();
        var rewritten = StackSecretMigrator.RewriteComposeYaml(yaml, new List<StackMigrateItemRequest>
        {
            new() { ServiceName = "db", Key = "POSTGRES_PASSWORD", Mode = "file_env", SecretName = "pg_pw", FileEnvKey = "POSTGRES_PASSWORD_FILE" }
        }, warns);
        Assert(!rewritten.Contains("hunter2") && rewritten.Contains("# keep me") && rewritten.Contains("POSTGRES_PASSWORD_FILE: /run/secrets/pg_pw")
               && rewritten.Contains("TZ: UTC") && rewritten.Contains("secrets:"), $"Rewrite wrong:\n{rewritten}");
        var stripped = StackSecretMigrator.StripEnvKeys("A=1\nB=2\n", new HashSet<string> { "A" });
        Assert(!stripped.Contains("A=1") && stripped.Contains("B=2"), ".env strip wrong");
        await Task.CompletedTask;
    });

    // 49. Portal cert regeneration never touches the isolated Vault TLS cert; Dual-CA rotation
    await TestAsync("49. Vault TLS isolation from portal cert and Dual-CA grace rotation", async () =>
    {
        var cm = new CertificateManager(loggerFactory.CreateLogger<CertificateManager>(), Path.Combine(tempRoot, "v49-certs"), null, new CryptoVault(Path.Combine(tempRoot, "v49.key")));
        var before = cm.VaultServerCertificate!.Thumbprint;
        cm.RegenerateServerCertificate(null, null);
        Assert(cm.VaultServerCertificate!.Thumbprint == before, "Portal regeneration must not alter Vault TLS cert");
        var (cert, _, _, _, _) = cm.IssueVaultServiceClientCertificate("s", "svc", 1);
        Assert(cm.ValidateClientCertificate(cert), "Service client cert must validate under current CA");
        var st = cm.RotateRootCa(7);
        Assert(st.DualCaActive && cm.CaBundlePem.Split("BEGIN CERTIFICATE").Length - 1 == 2, "Dual-CA bundle must hold both CAs");
        Assert(cm.ValidateClientCertificate(cert), "Old-CA client cert must still validate during grace");
        var st2 = cm.RetirePreviousCa();
        Assert(!st2.DualCaActive && !cm.ValidateClientCertificate(cert), "Retiring old CA must reject old-CA certs");
        await Task.CompletedTask;
    });

    // 50. Full system backup embeds passphrase-wrapped master key; validation detects it
    await TestAsync("50. System backup 'All' mode embeds wrapped master key and validates", async () =>
    {
        var bStore = new SqliteWalStore(Path.Combine(tempRoot, "v50.db"));
        await bStore.InitializeAsync();
        var bVault = new CryptoVault(Path.Combine(tempRoot, "v50.key"));
        var zip = Path.Combine(tempRoot, "v50.zip");
        await SystemBackupService.CreateBackupZipAsync(bStore, zip, CancellationToken.None, bVault, null, "backup-passphrase-1");
        var val = await SystemBackupService.ValidateBackupZipAsync(zip, CancellationToken.None);
        Assert(val.Valid && val.HasMasterKeyEnvelope, "Backup must contain vault/master-key.enc");
        var plainZip = Path.Combine(tempRoot, "v50-plain.zip");
        await SystemBackupService.CreateBackupZipAsync(bStore, plainZip, CancellationToken.None);
        var val2 = await SystemBackupService.ValidateBackupZipAsync(plainZip, CancellationToken.None);
        Assert(val2.Valid && !val2.HasMasterKeyEnvelope, "Unprotected backup must not embed key material");
        using var arc = ZipFile.OpenRead(zip);
        Assert(!arc.Entries.Any(e => e.FullName.EndsWith(".master.key")), "Raw master key must never be in the archive");
    });

    // 51. End-to-end Vault flows: legacy migration, Tier 2 unwrap + replay burn, zero-plaintext audit, cross-host .ehvault & system restore
    await TestAsync("51. Vault legacy migration, Tier 2 unwrap/fetch, zero-plaintext audit and cross-host restores", async () =>
    {
        var dir51 = Path.Combine(tempRoot, "v51");
        Directory.CreateDirectory(dir51);
        var store51 = new SqliteWalStore(Path.Combine(dir51, "src.db"));
        await store51.InitializeAsync();
        var cryptoVault51 = new CryptoVault(Path.Combine(dir51, "src.key"));
        var vaultCrypto51 = new VaultCryptoService(cryptoVault51);
        var certs51 = new CertificateManager(loggerFactory.CreateLogger<CertificateManager>(), Path.Combine(dir51, "certs"), null, cryptoVault51);
        var mat51 = new VaultTmpfsMaterializer(loggerFactory.CreateLogger<VaultTmpfsMaterializer>());
        var docker51 = new DockerClientFactory(store51, cryptoVault51, certs51, loggerFactory, loggerFactory.CreateLogger<DockerClientFactory>());
        var notifier51 = new WebhookNotifier(store51, null!, cryptoVault51, NullLogger<WebhookNotifier>.Instance);
        var vaultSvc51 = new VaultService(store51, vaultCrypto51, certs51, mat51, docker51, notifier51, loggerFactory.CreateLogger<VaultService>());
        var vaultBackup51 = new VaultBackupService(store51, vaultCrypto51, vaultSvc51, notifier51, loggerFactory.CreateLogger<VaultBackupService>());

        // 1. Legacy Config secret:* migration
        await store51.SetConfigAsync("secret:LEGACY_GLOBAL", cryptoVault51.EncryptString("legacy-global-val"));
        await store51.SetConfigAsync("secret:demo:LEGACY_STACK", cryptoVault51.EncryptString("legacy-stack-val"));
        await vaultSvc51.InitializeAsync();
        var list51 = await vaultSvc51.ListSecretsAsync();
        var legGlobal = list51.FirstOrDefault(s => s.Scope == "global" && s.Name == "LEGACY_GLOBAL");
        var legStack = list51.FirstOrDefault(s => s.Scope == "stack" && s.StackName == "demo" && s.Name == "LEGACY_STACK");
        Assert(legGlobal is not null && legStack is not null, "Legacy secret:* keys must auto-migrate on InitializeAsync");
        Assert((await vaultSvc51.RevealSecretAsync(legGlobal!.Id, null, "tester", "127.0.0.1", "cookie")).Value == "legacy-global-val",
            "Migrated global legacy secret plaintext mismatch");
        Assert((await vaultSvc51.RevealSecretAsync(legStack!.Id, null, "tester", "127.0.0.1", "cookie")).Value == "legacy-stack-val",
            "Migrated stack legacy secret plaintext mismatch");

        // 2. Tier 2 wrapped token unwrap + replay burn + container fetch + zero-plaintext audit check
        const string sentinel = "vault-sentinel-9f8e7d6c5b";
        var created = await vaultSvc51.CreateSecretAsync(
            "stack", "demo", "API_TOKEN", VaultSecretKind.Text, sentinel,
            description: "API token", actor: ActorKind.WebUi, actorDetail: "alice");
        var (_, wrappedToken) = await vaultSvc51.IssueWrappedTokenAsync("demo", "api", "cid123", new[] { created.Id }, ttlSeconds: 30);
        var unwrap1 = await vaultSvc51.UnwrapTokenAsync(wrappedToken, "127.0.0.1");
        Assert(unwrap1 is not null && unwrap1.Value.LeaseToken.StartsWith("ehv_lease_", StringComparison.Ordinal),
            "First wrapped token unwrap must succeed with ehv_lease_ token");
        var unwrap2 = await vaultSvc51.UnwrapTokenAsync(wrappedToken, "127.0.0.1");
        Assert(unwrap2 is null, "Replaying wrapped token must return null and emit fetch_denied");
        var lease = await vaultSvc51.AuthenticateContainerPullAsync(null, unwrap1!.Value.LeaseToken, "127.0.0.1");
        Assert(lease is not null, "Valid ehv_lease_ token must authenticate");
        var fetched = await vaultSvc51.FetchSecretForLeaseAsync(lease!, "API_TOKEN", "127.0.0.1");
        Assert(fetched is not null && fetched.Value == sentinel, "Container fetch must return secret plaintext");
        var revealed = await vaultSvc51.RevealSecretAsync(created.Id, null, "alice", "127.0.0.1", "cookie");
        Assert(revealed.Value == sentinel, "RevealSecretAsync must return exact secret plaintext");

        var auditRows = await store51.GetAuditLogsAsync(500);
        Assert(!auditRows.Any(a =>
            (a.Action?.Contains(sentinel, StringComparison.Ordinal) ?? false)
            || (a.Target?.Contains(sentinel, StringComparison.Ordinal) ?? false)
            || (a.Detail?.Contains(sentinel, StringComparison.Ordinal) ?? false)
            || (a.ActorDetail?.Contains(sentinel, StringComparison.Ordinal) ?? false)),
            "AuditLogs must never contain plaintext secret values");
        Assert(auditRows.Any(a => a.Action == "vault.secret.reveal" && a.Success), "Audit must contain vault.secret.reveal");
        Assert(auditRows.Any(a => a.Action == "vault.lease.unwrap" && a.Success), "Audit must contain vault.lease.unwrap");
        Assert(auditRows.Any(a => a.Action == "vault.container.fetch" && a.Success), "Audit must contain vault.container.fetch");
        Assert(auditRows.Any(a => a.Action == "vault.container.fetch_denied" && !a.Success), "Audit must contain failed vault.container.fetch_denied");

        // 3. Cross-host .ehvault export -> preview -> restore onto a brand-new master key
        var exported = await vaultBackup51.ExportAsync("cross-host-passphrase-1", includeHistory: true, includeBindings: true, actorDetail: "alice");
        var store51T = new SqliteWalStore(Path.Combine(dir51, "v51-target.db"));
        await store51T.InitializeAsync();
        var cryptoVault51T = new CryptoVault(Path.Combine(dir51, "v51-target.key"));
        var vaultCrypto51T = new VaultCryptoService(cryptoVault51T);
        var certs51T = new CertificateManager(loggerFactory.CreateLogger<CertificateManager>(), Path.Combine(dir51, "certs-t"), null, cryptoVault51T);
        var docker51T = new DockerClientFactory(store51T, cryptoVault51T, certs51T, loggerFactory, loggerFactory.CreateLogger<DockerClientFactory>());
        var notifier51T = new WebhookNotifier(store51T, null!, cryptoVault51T, NullLogger<WebhookNotifier>.Instance);
        var vaultSvc51T = new VaultService(store51T, vaultCrypto51T, certs51T, mat51, docker51T, notifier51T, loggerFactory.CreateLogger<VaultService>());
        await vaultSvc51T.InitializeAsync();
        var vaultBackup51T = new VaultBackupService(store51T, vaultCrypto51T, vaultSvc51T, notifier51T, loggerFactory.CreateLogger<VaultBackupService>());

        var preview = await vaultBackup51T.PreviewRestoreAsync(exported.ArchiveBytes, "cross-host-passphrase-1", VaultBackupConflictMode.OverwriteAsNewVersion);
        Assert(preview.Valid && preview.SecretCount >= 3, $"Preview must report valid bundle with >= 3 secrets, got valid={preview.Valid}, count={preview.SecretCount}");
        var restoreRes = await vaultBackup51T.RestoreAsync(exported.ArchiveBytes, "cross-host-passphrase-1", VaultBackupConflictMode.OverwriteAsNewVersion, syncStacks: false, actorDetail: "alice");
        Assert(restoreRes.CreatedCount >= 3, $"Cross-host restore must create >= 3 secrets, got {restoreRes.CreatedCount}");
        var restoredList = await vaultSvc51T.ListSecretsAsync();
        var restoredApi = restoredList.FirstOrDefault(s => s.Scope == "stack" && s.StackName == "demo" && s.Name == "API_TOKEN");
        Assert(restoredApi is not null, "Restored API_TOKEN missing on target host");
        Assert((await vaultSvc51T.RevealSecretAsync(restoredApi!.Id, null, "alice", "127.0.0.1", "cookie")).Value == sentinel,
            "Cross-host .ehvault restore must re-wrap DEKs cleanly under target host key");

        // 4. Cross-host Full System .zip backup & restore ("all" mode) onto a fresh host
        var sysZip = Path.Combine(dir51, "v51-sys.zip");
        await SystemBackupService.CreateBackupZipAsync(store51, sysZip, CancellationToken.None, cryptoVault51, vaultBackup51, "sys-backup-passphrase-1");
        var sysTargetStore = new SqliteWalStore(Path.Combine(dir51, "v51-sys-target.db"));
        await sysTargetStore.InitializeAsync();
        var sysTargetCrypto = new CryptoVault(Path.Combine(dir51, "v51-sys-target.key"));
        var sysTargetVaultCrypto = new VaultCryptoService(sysTargetCrypto);
        var sysTargetCerts = new CertificateManager(loggerFactory.CreateLogger<CertificateManager>(), Path.Combine(dir51, "certs-sys-t"), null, sysTargetCrypto);
        var sysTargetDocker = new DockerClientFactory(sysTargetStore, sysTargetCrypto, sysTargetCerts, loggerFactory, loggerFactory.CreateLogger<DockerClientFactory>());
        var sysTargetNotifier = new WebhookNotifier(sysTargetStore, null!, sysTargetCrypto, NullLogger<WebhookNotifier>.Instance);
        var sysTargetVaultSvc = new VaultService(sysTargetStore, sysTargetVaultCrypto, sysTargetCerts, mat51, sysTargetDocker, sysTargetNotifier, loggerFactory.CreateLogger<VaultService>());
        await sysTargetVaultSvc.InitializeAsync();
        var sysTargetVaultBackup = new VaultBackupService(sysTargetStore, sysTargetVaultCrypto, sysTargetVaultSvc, sysTargetNotifier, loggerFactory.CreateLogger<VaultBackupService>());

        var sysRestore = await SystemBackupService.RestoreBackupZipAsync(
            sysTargetStore, sysZip, CancellationToken.None,
            sysTargetCrypto, sysTargetVaultBackup, sysTargetVaultSvc,
            "sys-backup-passphrase-1", "all", "admin");
        Assert(sysRestore.VaultRestored, "Full system restore with passphrase must restore Vault");
        var sysSecrets = await sysTargetVaultSvc.ListSecretsAsync();
        var sysApi = sysSecrets.FirstOrDefault(s => s.Scope == "stack" && s.StackName == "demo" && s.Name == "API_TOKEN");
        Assert(sysApi is not null, "System restore must preserve VaultSecrets");
        Assert((await sysTargetVaultSvc.RevealSecretAsync(sysApi!.Id, null, "admin", "127.0.0.1", "cookie")).Value == sentinel,
            "Restored system backup secrets must decrypt cleanly on fresh host");
    });

    // 52. AI inline XML tool-call recovery, sanitization, step-cap finalization & vault tool prioritization
    await TestAsync("52. AI inline XML tool-call recovery, sanitization, step-cap finalization & vault tool prioritization", async () =>
    {
        // Unit checks: ParseInlineToolCalls & SanitizeAssistantReply
        var schemaTools = new JsonArray
        {
            new JsonObject
            {
                ["name"] = "list_vault_secrets",
                ["inputSchema"] = new JsonObject
                {
                    ["properties"] = new JsonObject
                    {
                        ["stack"] = new JsonObject { ["type"] = "string" }
                    }
                }
            },
            new JsonObject
            {
                ["name"] = "list_container_files",
                ["inputSchema"] = new JsonObject
                {
                    ["properties"] = new JsonObject
                    {
                        ["id"] = new JsonObject { ["type"] = "string" },
                        ["path"] = new JsonObject { ["type"] = "string" },
                        ["hostId"] = new JsonObject { ["type"] = "number" },
                        ["confirm"] = new JsonObject { ["type"] = "boolean" },
                        ["tags"] = new JsonObject { ["type"] = "array" }
                    }
                }
            },
            new JsonObject
            {
                ["name"] = "list_stacks",
                ["inputSchema"] = new JsonObject { ["properties"] = new JsonObject { ["filter"] = new JsonObject { ["type"] = "string" } } }
            }
        };

        var glmSingle = LlmAssistantService.ParseInlineToolCalls(
            "Let me check:<tool_call>list_vault_secrets<arg_key>stack</arg_key><arg_value>eufy</arg_value></tool_call>",
            schemaTools);
        Assert(glmSingle.Count == 1 && glmSingle[0].Name == "list_vault_secrets"
               && glmSingle[0].Arguments["stack"]?.GetValue<string>() == "eufy",
            "Must parse GLM single-arg <tool_call>");

        var glmMulti = LlmAssistantService.ParseInlineToolCalls(
            "<tool_call>list_container_files<arg_key>id</arg_key><arg_value>007</arg_value><arg_key>hostId</arg_key><arg_value>2</arg_value><arg_key>confirm</arg_key><arg_value>true</arg_value><arg_key>tags</arg_key><arg_value>[\"a\",\"b\"]</arg_value></tool_call>",
            schemaTools);
        Assert(glmMulti.Count == 1
               && glmMulti[0].Arguments["id"]?.GetValue<string>() == "007"
               && glmMulti[0].Arguments["hostId"]?.GetValue<long>() == 2
               && glmMulti[0].Arguments["confirm"]?.GetValue<bool>() == true
               && (glmMulti[0].Arguments["tags"] as JsonArray)?.Count == 2,
            "Must coerce XML arg types strictly per schema (preserving string '007' and coercing number/bool/array)");

        var qwenJson = LlmAssistantService.ParseInlineToolCalls(
            "<tool_call>{\"name\":\"list_stacks\",\"arguments\":{\"filter\":\"eufy\"}}</tool_call>",
            schemaTools);
        Assert(qwenJson.Count == 1 && qwenJson[0].Name == "list_stacks"
               && qwenJson[0].Arguments["filter"]?.GetValue<string>() == "eufy",
            "Must parse Qwen/Hermes JSON inside <tool_call>");

        var invokeCalls = LlmAssistantService.ParseInlineToolCalls(
            "<function_calls><invoke name=\"list_stacks\"><parameter name=\"filter\">eufy</parameter></invoke></function_calls>",
            schemaTools);
        Assert(invokeCalls.Count == 1 && invokeCalls[0].Name == "list_stacks"
               && invokeCalls[0].Arguments["filter"]?.GetValue<string>() == "eufy",
            "Must parse <invoke>/<parameter> calls");

        var thinkIgnoredAndUnpermitted = LlmAssistantService.ParseInlineToolCalls(
            "<think><tool_call>list_stacks</tool_call></think>" +
            "<tool_call>exec_command<arg_key>id</arg_key><arg_value>eufy</arg_value></tool_call>" +
            "<tool_call>list_vault_secrets<arg_key>stack</arg_key><arg_value>eufy</arg_value></tool_call>",
            schemaTools);
        Assert(thinkIgnoredAndUnpermitted.Count == 1 && thinkIgnoredAndUnpermitted[0].Name == "list_vault_secrets",
            "Must ignore calls inside <think> and reject unpermitted tools");

        var sanitized = LlmAssistantService.SanitizeAssistantReply(
            "<think>internal</think>Use <VAULT:DB_PW> on <host>.\n" +
            "<tool_call>list_vault_secrets<arg_key>stack</arg_key><arg_value>eufy</arg_value></tool_call>\n" +
            "<invoke name=\"list_stacks\"></invoke>\n" +
            "<tool_call>unclosed<arg_key>a</arg_key>");
        Assert(sanitized == "Use <VAULT:DB_PW> on <host>.",
            $"SanitizeAssistantReply must strip protocol tags while keeping <VAULT:DB_PW> and <host>, got: {sanitized}");

        // End-to-end setup with stubbed OpenRouter HTTP handler
        var dir52 = Path.Combine(tempRoot, "t52");
        Directory.CreateDirectory(dir52);
        var store52 = new SqliteWalStore(Path.Combine(dir52, "v52.db"));
        await store52.InitializeAsync();
        var vault52 = new CryptoVault(Path.Combine(dir52, "v52.key"));
        var vaultCrypto52 = new VaultCryptoService(vault52);
        var certs52 = new CertificateManager(loggerFactory.CreateLogger<CertificateManager>(), Path.Combine(dir52, "certs"), null, vault52);
        var mat52 = new VaultTmpfsMaterializer(loggerFactory.CreateLogger<VaultTmpfsMaterializer>());
        var docker52 = new DockerClientFactory(store52, vault52, certs52, loggerFactory, loggerFactory.CreateLogger<DockerClientFactory>());
        var compose52 = new ComposeStackService(store52, docker52, vault52, parser, loggerFactory.CreateLogger<ComposeStackService>());
        var stubHandler = new StubLlmHttpHandler();
        var stubFactory = new StubLlmHttpClientFactory(stubHandler);
        var notifier52 = new WebhookNotifier(store52, stubFactory, vault52, loggerFactory.CreateLogger<WebhookNotifier>());
        var vaultSvc52 = new VaultService(store52, vaultCrypto52, certs52, mat52, docker52, notifier52, loggerFactory.CreateLogger<VaultService>());
        await vaultSvc52.InitializeAsync();
        await vaultSvc52.CreateSecretAsync("stack", "eufy", "EUFY_PW", VaultSecretKind.Text, "secret123", actor: ActorKind.WebUi, actorDetail: "admin");

        var sp52 = new ServiceCollection().AddSingleton(vaultSvc52).BuildServiceProvider();
        var proxy52 = new DynamicProxyConfigProvider();
        var portalCfg52 = new PortalProxyConfigurator(store52, proxy52, new ConfigurationBuilder().Build(),
            loggerFactory.CreateLogger<PortalProxyConfigurator>(), docker52);
        var kube52 = new KubeClusterService(store52, vault52, loggerFactory.CreateLogger<KubeClusterService>());
        var wol52 = new WakeOnLanService(loggerFactory.CreateLogger<WakeOnLanService>());
        var mcp52 = new McpServer(compose52, parser, new ComposeSchemaValidator(), docker52,
            kube52, store52, portalCfg52, null!, certs52, vault52, notifier52, wol52,
            loggerFactory.CreateLogger<McpServer>(), sp52);
        var rbac52 = new RbacService(store52);
        var hostMetrics52 = new HostMetricsCollector(docker52, store52, notifier52, loggerFactory.CreateLogger<HostMetricsCollector>());
        var selfUpdate52 = new SelfUpdateService(docker52, store52, loggerFactory.CreateLogger<SelfUpdateService>());
        var rec52 = new RecommendationsEngine(store52, compose52, docker52, hostMetrics52, selfUpdate52, certs52);
        var aiSvc52 = new LlmAssistantService(store52, vault52, stubFactory, mcp52, rbac52, rec52, compose52,
            hostMetrics52, selfUpdate52, loggerFactory.CreateLogger<LlmAssistantService>());

        await aiSvc52.SaveGuardrailsAsync(new AiGuardrailsConfig
        {
            Enabled = true,
            RequireApprovalForWrites = true,
            MaxToolStepsCap = 5
        });
        var provId52 = await store52.UpsertLlmProviderAsync(new LlmProviderConfig
        {
            Name = "stub-openrouter",
            Kind = LlmProviderKind.OpenRouter,
            BaseUrl = "http://127.0.0.1:19999/v1",
            Model = "z-ai/glm-5.3-flash",
            EncryptedApiKey = vault52.ProtectSecret("sk-or-test-1234567890"),
            AllowToolExecution = true,
            McpScopeCap = "*:*",
            MaxToolSteps = 2,
            IsDefault = true,
            Enabled = true
        });
        var adminUser52 = new User { Id = 1, Username = "admin", Role = UserRole.Admin, Approved = true };

        static string MakeOpenAiReply(string? content, string? toolCallsJson = null)
        {
            var msg = new JsonObject { ["role"] = "assistant" };
            if (content is not null) msg["content"] = content;
            if (toolCallsJson is not null) msg["tool_calls"] = JsonNode.Parse(toolCallsJson);
            return new JsonObject
            {
                ["choices"] = new JsonArray { new JsonObject { ["message"] = msg } },
                ["usage"] = new JsonObject { ["prompt_tokens"] = 10, ["completion_tokens"] = 5, ["total_tokens"] = 15 }
            }.ToJsonString();
        }

        // 1 & 2. Stacks view exposes vault tools AND mid-loop GLM inline <tool_call> is recovered and executed
        stubHandler.Reset();
        stubHandler.EnqueueJson(MakeOpenAiReply(
            "Checking vault:<tool_call>list_vault_secrets<arg_key>stack</arg_key><arg_value>eufy</arg_value></tool_call>"));
        stubHandler.EnqueueJson(MakeOpenAiReply("### Root Cause\nFound `EUFY_PW` for stack `eufy`."));

        var resp1 = await aiSvc52.ChatAsync(
            adminUser52, provId52,
            new List<AiInputMessage> { new("user", "Why won't eufy start?") },
            new AiPageContext("stacks", SelectedStack: "eufy"),
            CancellationToken.None);

        Assert(stubHandler.RequestBodies.Count == 2, $"Expected 2 LLM calls, got {stubHandler.RequestBodies.Count}");
        using (var req1Doc = JsonDocument.Parse(stubHandler.RequestBodies[0]))
        {
            var toolNames = req1Doc.RootElement.GetProperty("tools").EnumerateArray()
                .Select(t => t.GetProperty("function").GetProperty("name").GetString())
                .ToHashSet(StringComparer.Ordinal);
            Assert(toolNames.Contains("list_vault_secrets") && toolNames.Contains("sync_stack_secrets"),
                "Stacks view context must include list_vault_secrets and sync_stack_secrets");
        }
        Assert(resp1.Ok && !resp1.StepLimitReached && resp1.ToolTrace.Count == 1
               && resp1.ToolTrace[0].Name == "list_vault_secrets" && !resp1.ToolTrace[0].IsError
               && (resp1.Reply?.Contains("EUFY_PW") ?? false) && !LlmAssistantService.ContainsToolMarkup(resp1.Reply),
            $"Inline GLM tool recovery failed: ok={resp1.Ok}, reply={resp1.Reply}");

        // 3. Step-cap finalization receives NO tools, NO tool/tool_calls history, includes FINALIZATION MODE & StepLimitReached=true
        stubHandler.Reset();
        stubHandler.EnqueueJson(MakeOpenAiReply(null, """[{"id":"call_s1","type":"function","function":{"name":"list_stacks","arguments":"{}"}}]"""));
        stubHandler.EnqueueJson(MakeOpenAiReply(null, """[{"id":"call_s2","type":"function","function":{"name":"list_vault_secrets","arguments":"{\"stack\":\"eufy\"}"}}]"""));
        stubHandler.EnqueueJson(MakeOpenAiReply("### Summary\nChecked `list_stacks` and `list_vault_secrets`."));

        var resp2 = await aiSvc52.ChatAsync(
            adminUser52, provId52,
            new List<AiInputMessage> { new("user", "Inspect eufy stack") },
            new AiPageContext("stacks", SelectedStack: "eufy"),
            CancellationToken.None);

        Assert(stubHandler.RequestBodies.Count == 3, $"Expected 3 LLM calls (2 steps + finalization), got {stubHandler.RequestBodies.Count}");
        using (var req3Doc = JsonDocument.Parse(stubHandler.RequestBodies[2]))
        {
            var root3 = req3Doc.RootElement;
            Assert(!root3.TryGetProperty("tools", out _), "Finalization request must omit tools");
            var msgs3 = root3.GetProperty("messages").EnumerateArray().ToList();
            Assert(msgs3[0].GetProperty("content").GetString()!.Contains("FINALIZATION MODE", StringComparison.Ordinal),
                "Finalization system prompt must include FINALIZATION MODE");
            Assert(msgs3.All(m => m.GetProperty("role").GetString() != "tool" && !m.TryGetProperty("tool_calls", out _)),
                "Finalization conversation must omit role=tool and tool_calls");
            Assert(msgs3.Count >= 2 && msgs3[1].GetProperty("role").GetString() == "user",
                "Finalization conversation must begin with user after system");
        }
        Assert(resp2.Ok && resp2.StepLimitReached && resp2.ToolTrace.Count == 2 && !LlmAssistantService.ContainsToolMarkup(resp2.Reply),
            $"Expected clean step-limit finalization, got ok={resp2.Ok}, limit={resp2.StepLimitReached}, reply={resp2.Reply}");

        // 4. Stubborn model emitting only <tool_call> on finalization falls back to deterministic trace summary
        stubHandler.Reset();
        stubHandler.EnqueueJson(MakeOpenAiReply(null, """[{"id":"call_f1","type":"function","function":{"name":"list_stacks","arguments":"{}"}}]"""));
        stubHandler.EnqueueJson(MakeOpenAiReply(null, """[{"id":"call_f2","type":"function","function":{"name":"list_vault_secrets","arguments":"{\"stack\":\"eufy\"}"}}]"""));
        stubHandler.EnqueueJson(MakeOpenAiReply("Let me check:<tool_call>list_container_files<arg_key>id</arg_key><arg_value>eufy-security-ws</arg_value></tool_call>"));

        var resp3 = await aiSvc52.ChatAsync(
            adminUser52, provId52,
            new List<AiInputMessage> { new("user", "Can u fix it?") },
            new AiPageContext("stacks", SelectedStack: "eufy"),
            CancellationToken.None);

        Assert(resp3.Ok && resp3.StepLimitReached && !string.IsNullOrWhiteSpace(resp3.Reply)
               && !LlmAssistantService.ContainsToolMarkup(resp3.Reply)
               && resp3.Reply!.Contains("list_stacks", StringComparison.Ordinal)
               && resp3.Reply.Contains("list_vault_secrets", StringComparison.Ordinal),
            $"Deterministic trace fallback failed: {resp3.Reply}");

        // 5. Multi-tool confirmation preserves exact PendingExecution.ToolCallId
        stubHandler.Reset();
        stubHandler.EnqueueJson(MakeOpenAiReply(null,
            """[{"id":"call_read_1","type":"function","function":{"name":"list_stacks","arguments":"{}"}},{"id":"call_write_2","type":"function","function":{"name":"deploy_stack","arguments":"{\"name\":\"eufy\"}"}}]"""));
        stubHandler.EnqueueJson(MakeOpenAiReply("Understood, skipped deployment."));

        var resp4 = await aiSvc52.ChatAsync(
            adminUser52, provId52,
            new List<AiInputMessage> { new("user", "Check and deploy eufy") },
            new AiPageContext("stacks", SelectedStack: "eufy"),
            CancellationToken.None);
        Assert(resp4.PendingToolCall is not null && resp4.PendingToolCall.ToolName == "deploy_stack",
            "Expected pending tool confirmation for deploy_stack");

        var confirmResp = await aiSvc52.ConfirmToolCallAsync(adminUser52, resp4.PendingToolCall!.Token, approved: false, CancellationToken.None);
        Assert(confirmResp.Ok && confirmResp.Reply == "Understood, skipped deployment.",
            $"Unexpected confirm reply: {confirmResp.Reply}");
        using (var confReqDoc = JsonDocument.Parse(stubHandler.RequestBodies[1]))
        {
            var toolMsgs = confReqDoc.RootElement.GetProperty("messages").EnumerateArray()
                .Where(m => m.GetProperty("role").GetString() == "tool")
                .ToList();
            Assert(toolMsgs.Any(m => m.GetProperty("tool_call_id").GetString() == "call_write_2"),
                "ConfirmToolCallAsync must match exact PendingExecution.ToolCallId ('call_write_2') rather than first call in batch");
        }
    });

    // 53. Stack YAML change history: baseline capture, dedup, restore, cross-stack isolation & delete/clear
    await TestAsync("53. Stack YAML change history: baseline capture, dedup, restore, cross-stack isolation & delete/clear", async () =>
    {
        var stackName = "hist-" + Guid.NewGuid().ToString("N")[..6];
        var otherStack = "other-" + Guid.NewGuid().ToString("N")[..6];
        var v1Yaml = "services:\n  web:\n    image: nginx:1.25\n    ports:\n      - \"8080:80\"\n";
        var v2Yaml = "services:\n  web:\n    image: nginx:1.26\n    ports:\n      - \"8080:80\"\n";
        var sshYaml = "services:\n  web:\n    image: nginx:1.26-alpine\n    ports:\n      - \"8080:80\"\n";
        var v3Yaml = "services:\n  web:\n    image: nginx:1.27\n    ports:\n      - \"8080:80\"\n";

        // 1. Pre-existing compose.yaml on disk before any tracked save captures baseline + new save
        var stackDir = compose.StackDirectory(stackName);
        Directory.CreateDirectory(stackDir);
        await File.WriteAllTextAsync(compose.ComposePath(stackName), v1Yaml);

        await compose.SaveAsync(stackName, v2Yaml, CancellationToken.None, ActorKind.WebUi, "alice", "save", "Bump nginx");
        var hist1 = await compose.ListYamlHistoryAsync(stackName);
        Assert(hist1.Count == 2, $"Expected baseline + save (2 revisions), got {hist1.Count}");
        var revBaseline = hist1.First(r => r.Version == 1);
        var revSave1 = hist1.First(r => r.Version == 2);
        Assert(revBaseline.Source == "baseline" && revBaseline.YamlContent == v1Yaml,
            $"Expected v1 baseline matching disk YAML, got source={revBaseline.Source}");
        Assert(revSave1.Source == "save" && revSave1.ActorDetail == "alice" && revSave1.ChangeNote == "Bump nginx",
            "Expected v2 save metadata");

        // 2. Identical consecutive save deduplicates via ContentHash
        await compose.SaveAsync(stackName, v2Yaml, CancellationToken.None, ActorKind.WebUi, "alice", "save");
        var histAfterDup = await compose.ListYamlHistoryAsync(stackName);
        Assert(histAfterDup.Count == 2, $"Identical YAML save must not add duplicate revision, got {histAfterDup.Count}");

        // 3. External on-disk modification before SaveAsync captures external snapshot
        await File.WriteAllTextAsync(compose.ComposePath(stackName), sshYaml);
        await compose.SaveAsync(stackName, v3Yaml, CancellationToken.None, ActorKind.Mcp, "bot-key", "save");
        var histAfterExt = await compose.ListYamlHistoryAsync(stackName);
        Assert(histAfterExt.Count == 4, $"Expected external + save (4 revisions total), got {histAfterExt.Count}");
        var revExternal = histAfterExt.First(r => r.Version == 3);
        Assert(revExternal.Source == "external" && revExternal.Actor == ActorKind.Cli && revExternal.YamlContent == sshYaml,
            $"Expected v3 external capture, got source={revExternal.Source}, actor={revExternal.Actor}");

        // 4. Restore back to v1 writes disk, records 'restore' revision, and preserves history
        var (_, restoredFrom, currentRev) = await compose.RestoreYamlRevisionAsync(
            stackName, revBaseline.Id, ActorKind.WebUi, "alice", CancellationToken.None);
        Assert(restoredFrom.Id == revBaseline.Id, "RestoredFrom must match target v1");
        Assert(await File.ReadAllTextAsync(compose.ComposePath(stackName)) == v1Yaml,
            "On-disk compose.yaml must match restored v1");
        Assert(currentRev is not null && currentRev.Source == "restore" && currentRev.ChangeNote == "Restored from v1",
            $"Expected restore revision metadata, got source={currentRev?.Source}, note={currentRev?.ChangeNote}");
        Assert((await compose.ListYamlHistoryAsync(stackName)).Count == 5, "Restore must append v5 without dropping history");

        // 5. Cross-stack isolation & path traversal guards
        await compose.SaveAsync(otherStack, v1Yaml, CancellationToken.None, ActorKind.WebUi, "bob");
        Assert(await compose.GetYamlRevisionAsync(otherStack, revBaseline.Id) is null,
            "Cross-stack GetYamlRevisionAsync must return null");
        Assert(!await compose.DeleteYamlRevisionAsync(otherStack, revBaseline.Id),
            "Cross-stack DeleteYamlRevisionAsync must return false");
        await AssertThrowsAsync<ArgumentException>(
            () => compose.ListYamlHistoryAsync("../escape"),
            "Path-traversal stack name must throw ArgumentException");

        // 6. Delete single history item
        var deletedOne = await compose.DeleteYamlRevisionAsync(stackName, revExternal.Id);
        Assert(deletedOne, "DeleteYamlRevisionAsync must return true for owned revision");
        var afterSingleDelete = await compose.ListYamlHistoryAsync(stackName);
        Assert(afterSingleDelete.Count == 4 && afterSingleDelete.All(r => r.Id != revExternal.Id),
            "Single deleted item must be removed while other revisions remain");

        // 7. Clear remaining history items
        var cleared = await compose.ClearYamlHistoryAsync(stackName);
        Assert(cleared == 4 && (await compose.ListYamlHistoryAsync(stackName)).Count == 0,
            $"ClearYamlHistoryAsync must remove remaining 4 revisions, cleared={cleared}");

        // 8. AuditLogEnricher category, titles & warning severity
        Assert(AuditLogEnricher.CategorizeAction("stack.yaml.restore") == "Stacks", "stack.yaml.restore must categorize as Stacks");
        var eRestore = AuditLogEnricher.Enrich(new AuditLog { Action = "stack.yaml.restore", Target = stackName, Success = true });
        var eDel = AuditLogEnricher.Enrich(new AuditLog { Action = "stack.yaml.history.delete", Target = stackName, Success = true });
        var eClear = AuditLogEnricher.Enrich(new AuditLog { Action = "stack.yaml.history.clear", Target = stackName, Success = true });
        Assert(eRestore.Title == "Stack YAML restored" && eRestore.Severity == "warning",
            $"Unexpected restore audit enrichment: {eRestore.Title}/{eRestore.Severity}");
        Assert(eDel.Title == "Stack YAML history item deleted" && eDel.Severity == "warning",
            $"Unexpected delete audit enrichment: {eDel.Title}/{eDel.Severity}");
        Assert(eClear.Title == "Stack YAML history cleared" && eClear.Severity == "warning",
            $"Unexpected clear audit enrichment: {eClear.Title}/{eClear.Severity}");
    });

    // 54. Vault self-container mount translation, non-root POSIX perms, stale mount detection & agent URL routing
    await TestAsync("54. Vault mount translation, non-root permissions, stale mount detection and agent URL routing", async () =>
    {
        const string hostDataPath = "/srv/dockmanager/data";
        var mat54 = new VaultTmpfsMaterializer(loggerFactory.CreateLogger<VaultTmpfsMaterializer>());
        mat54.SetHostMounts(new[]
        {
            new ContainerHostMount("bind", hostDataPath, EhConstants.DataDir, true),
            new ContainerHostMount("bind", "/", "/host", false)
        }, inContainerOverride: true);

        Assert(mat54.IsRunningInContainer && mat54.HasHostMountInfo && mat54.IsHostMapped,
            "VaultTmpfsMaterializer must report container mode, mount table, and host-mapped fallback");

        var expectedHostRoot = Path.Combine(hostDataPath, ".run-secrets");
        Assert(mat54.HostSecretsRoot == expectedHostRoot,
            $"Expected HostSecretsRoot '{expectedHostRoot}', got '{mat54.HostSecretsRoot}'");

        var stack54 = "v54-" + Guid.NewGuid().ToString("N")[..6];
        try
        {
            var res54 = mat54.MaterializeService(
                stack54,
                "ws",
                new[]
                {
                    new MaterializedSecretFile("api_key", "secret-val"),
                    new MaterializedSecretFile("priv_key", "priv-val", FileMode: "0400")
                },
                new[] { new EnvBridgeMapping("API_KEY", "api_key") });

            var expectedHostSvc = Path.Combine(expectedHostRoot, stack54, "ws");
            Assert(res54.HostServiceDir == expectedHostSvc,
                $"Expected HostServiceDir '{expectedHostSvc}', got '{res54.HostServiceDir}'");
            Assert(res54.BindSpecs.Count >= 1 && res54.BindSpecs[0] == $"{expectedHostSvc}:/run/secrets:ro",
                $"Expected bind spec '{expectedHostSvc}:/run/secrets:ro', got '{string.Join(", ", res54.BindSpecs)}'");
            Assert(File.Exists(Path.Combine(res54.ServiceDir, ".vault-exec.sh")), ".vault-exec.sh missing");
            Assert(File.ReadAllText(Path.Combine(res54.ServiceDir, ".vault-exec.sh")).Contains("if [ -r \"$MAP\" ]; then"),
                ".vault-exec.sh must check map readability");
            Assert(File.ReadAllText(Path.Combine(res54.ServiceDir, ".bridge-map.env")).Contains("API_KEY=api_key\n"),
                ".bridge-map.env mapping missing");
            Assert(File.Exists(Path.Combine(res54.ServiceDir, ".bridge-map.json")), ".bridge-map.json missing");
            Assert(File.ReadAllText(Path.Combine(res54.ServiceDir, "api_key")) == "secret-val",
                "Secret symlink content mismatch");

            if (!OperatingSystem.IsWindows())
            {
                const UnixFileMode dir755 = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
                    | UnixFileMode.GroupRead | UnixFileMode.GroupExecute
                    | UnixFileMode.OtherRead | UnixFileMode.OtherExecute;
                const UnixFileMode file444 = UnixFileMode.UserRead | UnixFileMode.GroupRead | UnixFileMode.OtherRead;
                const UnixFileMode script555 = UnixFileMode.UserRead | UnixFileMode.UserExecute
                    | UnixFileMode.GroupRead | UnixFileMode.GroupExecute
                    | UnixFileMode.OtherRead | UnixFileMode.OtherExecute;

                var stackDir54 = Path.Combine(mat54.SecretsRoot, stack54);
                var versionDir54 = Directory.EnumerateDirectories(res54.ServiceDir, "..v*").Single();
                Assert(File.GetUnixFileMode(stackDir54) == (UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute),
                    $"Stack dir should be 0700, got {File.GetUnixFileMode(stackDir54)}");
                Assert(File.GetUnixFileMode(res54.ServiceDir) == dir755,
                    $"Service dir should be 0755 for non-root containers, got {File.GetUnixFileMode(res54.ServiceDir)}");
                Assert(File.GetUnixFileMode(versionDir54) == dir755,
                    $"Version dir should be 0755 for non-root containers, got {File.GetUnixFileMode(versionDir54)}");
                Assert(File.GetUnixFileMode(Path.Combine(versionDir54, ".vault-exec.sh")) == script555,
                    $"Bridge script should be 0555, got {File.GetUnixFileMode(Path.Combine(versionDir54, ".vault-exec.sh"))}");
                Assert(File.GetUnixFileMode(Path.Combine(versionDir54, ".bridge-map.env")) == file444,
                    $"Bridge env map should be 0444, got {File.GetUnixFileMode(Path.Combine(versionDir54, ".bridge-map.env"))}");
                Assert(File.GetUnixFileMode(Path.Combine(versionDir54, ".bridge-map.json")) == file444,
                    $"Bridge json map should be 0444, got {File.GetUnixFileMode(Path.Combine(versionDir54, ".bridge-map.json"))}");
                Assert(File.GetUnixFileMode(Path.Combine(versionDir54, "api_key")) == file444,
                    $"Default secret file should be 0444, got {File.GetUnixFileMode(Path.Combine(versionDir54, "api_key"))}");
                Assert(File.GetUnixFileMode(Path.Combine(versionDir54, "priv_key")) == UnixFileMode.UserRead,
                    $"Explicit 0400 secret mode must be honored, got {File.GetUnixFileMode(Path.Combine(versionDir54, "priv_key"))}");
            }

            var matUnmapped = new VaultTmpfsMaterializer(loggerFactory.CreateLogger<VaultTmpfsMaterializer>());
            matUnmapped.SetHostMounts(Array.Empty<ContainerHostMount>(), inContainerOverride: true);
            Assert(!matUnmapped.IsHostMapped, "Unmapped container must report IsHostMapped == false");
            AssertThrows<InvalidOperationException>(
                () => matUnmapped.MaterializeService(stack54, "ws", new[] { new MaterializedSecretFile("k", "v") }),
                "MaterializeService must fail clearly when container storage has no host bind mount");

            var svc54 = new ComposeService
            {
                Name = "ws",
                ExtraSecretBinds = new List<string> { $"{res54.HostServiceDir}:/run/secrets:ro" },
                OverrideEntrypoint = new List<string> { "/bin/sh", "/run/secrets/.vault-exec.sh" }
            };

            using var okDoc = JsonDocument.Parse(JsonSerializer.Serialize(new
            {
                HostConfig = new { Binds = new[] { $"{res54.HostServiceDir}:/run/secrets:ro" } },
                Mounts = new[] { new { Source = res54.HostServiceDir, Destination = "/run/secrets" } },
                Config = new { Entrypoint = new[] { "/bin/sh", "/run/secrets/.vault-exec.sh" } }
            }));
            Assert(ComposeStackService.ExistingContainerMatchesVaultRuntime(okDoc.RootElement, svc54),
                "Matching Vault mounts and entrypoint must validate cleanly");

            using var staleMountDoc = JsonDocument.Parse(JsonSerializer.Serialize(new
            {
                HostConfig = new { Binds = new[] { $"/data/.run-secrets/{stack54}/ws:/run/secrets:ro" } },
                Mounts = new[] { new { Source = $"/data/.run-secrets/{stack54}/ws", Destination = "/run/secrets" } },
                Config = new { Entrypoint = new[] { "/bin/sh", "/run/secrets/.vault-exec.sh" } }
            }));
            Assert(!ComposeStackService.ExistingContainerMatchesVaultRuntime(staleMountDoc.RootElement, svc54),
                "Stale unmapped /data/.run-secrets bind mount must force recreation");

            using var missingMountDoc = JsonDocument.Parse(JsonSerializer.Serialize(new
            {
                HostConfig = new { Binds = Array.Empty<string>() },
                Mounts = Array.Empty<object>(),
                Config = new { Entrypoint = new[] { "/bin/sh", "/run/secrets/.vault-exec.sh" } }
            }));
            Assert(!ComposeStackService.ExistingContainerMatchesVaultRuntime(missingMountDoc.RootElement, svc54),
                "Missing /run/secrets bind mount must force recreation");

            using var badEntryDoc = JsonDocument.Parse(JsonSerializer.Serialize(new
            {
                HostConfig = new { Binds = new[] { $"{res54.HostServiceDir}:/run/secrets:ro" } },
                Mounts = new[] { new { Source = res54.HostServiceDir, Destination = "/run/secrets" } },
                Config = new { Entrypoint = new[] { "node", "server.js" } }
            }));
            Assert(!ComposeStackService.ExistingContainerMatchesVaultRuntime(badEntryDoc.RootElement, svc54),
                "Mismatched container Entrypoint must force recreation");

            Assert(DockerSocketClient.FormatApiUrl("v1.45", "/agent/secrets/sync") == "/agent/secrets/sync",
                "/agent/secrets/sync must not be prefixed with Docker API version");
            Assert(DockerSocketClient.FormatApiUrl("v1.45", "/agent/secrets/eufy") == "/agent/secrets/eufy",
                "/agent/secrets/{stack} must not be prefixed with Docker API version");
            Assert(DockerSocketClient.FormatApiUrl("v1.45", "/containers/json") == "/v1.45/containers/json",
                "Regular Docker Engine paths must retain API version prefix");
        }
        finally
        {
            mat54.WipeStack(stack54);
        }
        await Task.CompletedTask;
    });

    await TestAsync("55. Self-updater portal exclusion & portal app CreatedAt/UpdatedAt persistence", async () =>
    {
        // 1. BuildUpdaterConfig stamps eh.portal.enable=false and eh.dockmanager.internal=self-updater.
        using var selfInspect = JsonDocument.Parse("""
        {
          "Id": "abc123def456",
          "Name": "/eh-dockmanager",
          "HostConfig": { "Binds": ["/host/data:/data"] }
        }
        """);
        var updaterJson = SelfUpdateService.BuildUpdaterConfig(
            selfInspect.RootElement, "ehudhazan/dockmanager:latest", "abc123def456", "eh-dockmanager", "{}", true, "sha256:old");
        using var updaterDoc = JsonDocument.Parse(updaterJson);
        var updaterLabels = updaterDoc.RootElement.GetProperty("Labels");
        Assert(updaterLabels.GetProperty("eh.portal.enable").GetString() == "false",
            "Updater container config must set eh.portal.enable=false");
        Assert(updaterLabels.GetProperty("eh.dockmanager.internal").GetString() == "self-updater",
            "Updater container config must set eh.dockmanager.internal=self-updater");

        // 2. PortalSelf.IsInternalEphemeralContainer matches updater & __old_ containers, not normal ones.
        Assert(PortalSelf.IsInternalEphemeralContainer("eh-dockmanager-updater-41f8cb9a"),
            "Updater container name must be classified as internal ephemeral");
        Assert(PortalSelf.IsInternalEphemeralContainer("/eh-dockmanager__old_a1b2c3"),
            "Backup __old_ container name must be classified as internal ephemeral");
        Assert(PortalSelf.IsInternalEphemeralContainer("custom", new Dictionary<string, string> { ["eh.dockmanager.internal"] = "self-updater" }),
            "eh.dockmanager.internal label must classify container as internal ephemeral");
        Assert(!PortalSelf.IsInternalEphemeralContainer("eh-dockmanager"),
            "DockManager main container must not be classified as internal ephemeral");
        Assert(!PortalSelf.IsInternalEphemeralContainer("grafana"),
            "Regular app container must not be classified as internal ephemeral");

        // 3. PortalDiscoveryService.ShouldExpose rejects updater containers even with ports 80/443 exposed.
        using var exposedContainer = JsonDocument.Parse("""{"Ports":[{"PrivatePort":80},{"PrivatePort":443}]}""");
        Assert(!PortalDiscoveryService.ShouldExpose(new Dictionary<string, string>(), exposedContainer.RootElement, "eh-dockmanager-updater-41f8cb9a"),
            "ShouldExpose must return false for eh-dockmanager-updater-* even with ports 80/443");
        Assert(PortalDiscoveryService.ShouldExpose(new Dictionary<string, string>(), exposedContainer.RootElement, "grafana"),
            "ShouldExpose must still return true for normal containers exposing port 80/443");

        // 4. UpsertPortalAppAsync preserves CreatedAt on update & subdomain rename, and updates UpdatedAt.
        var initialCreated = new DateTimeOffset(2026, 1, 15, 10, 0, 0, TimeSpan.Zero);
        var app55 = new PortalApp
        {
            Subdomain = "test55-orig",
            Name = "Test 55 App",
            Category = "Apps",
            ExternalUrl = "https://example.local",
            Manual = true,
            CreatedAt = initialCreated
        };
        var id55 = await store.UpsertPortalAppAsync(app55);
        var fetched1 = await store.GetPortalAppBySubdomainAsync("test55-orig");
        Assert(fetched1 is not null, "Inserted portal app must be readable");
        Assert(fetched1!.CreatedAt == initialCreated, $"Expected CreatedAt={initialCreated:O}, got {fetched1.CreatedAt:O}");
        Assert(fetched1.UpdatedAt is not null, "UpdatedAt must be populated on upsert");

        var renamed = new PortalApp
        {
            Id = id55,
            Subdomain = "test55-renamed",
            Name = "Test 55 Renamed",
            Category = "Apps",
            ExternalUrl = "https://example.local",
            Manual = true
        };
        await store.UpsertPortalAppAsync(renamed);
        var fetched2 = await store.GetPortalAppBySubdomainAsync("test55-renamed");
        Assert(fetched2 is not null, "Renamed portal app must exist");
        Assert(fetched2!.CreatedAt == initialCreated, $"Subdomain rename must preserve CreatedAt ({initialCreated:O}), got {fetched2.CreatedAt:O}");
        Assert(fetched2.UpdatedAt is not null && fetched2.UpdatedAt >= fetched1.UpdatedAt, "UpdatedAt must be updated on rename");
        await store.DeletePortalAppAsync("test55-renamed");
    });

    // 56. Auto stack update & deploy behavior when Vault is sealed
    await TestAsync("56. Sealed Vault stack auto-update: materialized Tier 1/3 reuse, non-destructive deferral & AuditLogEnricher", async () =>
    {
        var dir56 = Path.Combine(tempRoot, "t56");
        Directory.CreateDirectory(dir56);
        var stacksDir56 = Path.Combine(dir56, "stacks");
        Directory.CreateDirectory(stacksDir56);
        var secretsDir56 = Path.Combine(dir56, "secrets");
        Directory.CreateDirectory(secretsDir56);

        var prevStacksDir = Environment.GetEnvironmentVariable("EHDM_STACKS_DIR");
        var prevSecretsDir = Environment.GetEnvironmentVariable("EHDM_SECRETS_DIR");
        var prevHostSecretsDir = Environment.GetEnvironmentVariable("EHDM_HOST_SECRETS_DIR");
        Environment.SetEnvironmentVariable("EHDM_STACKS_DIR", stacksDir56);
        Environment.SetEnvironmentVariable("EHDM_SECRETS_DIR", secretsDir56);
        Environment.SetEnvironmentVariable("EHDM_HOST_SECRETS_DIR", secretsDir56);

        // Start a minimal in-process fake Docker HTTP server on loopback
        using var dockerListener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        dockerListener.Start();
        var dockerPort = ((System.Net.IPEndPoint)dockerListener.LocalEndpoint).Port;
        var dockerCalls = new System.Collections.Concurrent.ConcurrentQueue<string>();
        var createdPayloads = new System.Collections.Concurrent.ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        using var serverCts = new CancellationTokenSource();

        var serverTask = Task.Run(async () =>
        {
            while (!serverCts.IsCancellationRequested)
            {
                System.Net.Sockets.TcpClient? tcp = null;
                try { tcp = await dockerListener.AcceptTcpClientAsync(serverCts.Token).ConfigureAwait(false); }
                catch { break; }

                _ = Task.Run(async () =>
                {
                    using (tcp)
                    await using (var ns = tcp.GetStream())
                    {
                        using var reader = new StreamReader(ns, Encoding.ASCII, leaveOpen: true);
                        var reqLine = await reader.ReadLineAsync().ConfigureAwait(false);
                        if (string.IsNullOrEmpty(reqLine)) return;
                        var parts = reqLine.Split(' ');
                        var method = parts.Length > 0 ? parts[0] : "GET";
                        var rawTarget = parts.Length > 1 ? parts[1] : "/";
                        var contentLen = 0;
                        string? hdr;
                        while (!string.IsNullOrEmpty(hdr = await reader.ReadLineAsync().ConfigureAwait(false)))
                        {
                            if (hdr.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase)
                                && int.TryParse(hdr["Content-Length:".Length..].Trim(), out var cl))
                                contentLen = cl;
                        }
                        var body = string.Empty;
                        if (contentLen > 0)
                        {
                            var buf = new char[contentLen];
                            var read = 0;
                            while (read < contentLen)
                            {
                                var n = await reader.ReadAsync(buf, read, contentLen - read).ConfigureAwait(false);
                                if (n <= 0) break;
                                read += n;
                            }
                            body = new string(buf, 0, read);
                        }

                        var pathOnly = rawTarget.Split('?')[0];
                        dockerCalls.Enqueue($"{method} {pathOnly}");

                        string respJson;
                        int statusCode = 200;
                        if (method == "GET" && pathOnly.EndsWith("/containers/json", StringComparison.Ordinal))
                        {
                            respJson = """
                            [
                              {"Id":"cid-legacy-1","Names":["/sealed-legacy-app"],"Image":"alpine:latest","ImageID":"sha256:old111111111","State":"running","Labels":{"com.docker.compose.project":"sealed-legacy","com.docker.compose.service":"app"}},
                              {"Id":"cid-tier1-1","Names":["/sealed-tier1-app"],"Image":"alpine:latest","ImageID":"sha256:old111111111","State":"running","Labels":{"com.docker.compose.project":"sealed-tier1","com.docker.compose.service":"app"}}
                            ]
                            """;
                        }
                        else if (method == "POST" && pathOnly.EndsWith("/images/create", StringComparison.Ordinal))
                        {
                            respJson = "{\"status\":\"Pull complete\"}\n";
                        }
                        else if (method == "GET" && pathOnly.Contains("/images/", StringComparison.Ordinal) && pathOnly.EndsWith("/json", StringComparison.Ordinal))
                        {
                            respJson = """{"Id":"sha256:new222222222","Config":{"Entrypoint":null,"Cmd":["/bin/sh","-c","sleep 60"]}}""";
                        }
                        else if (method == "GET" && pathOnly.Contains("/containers/", StringComparison.Ordinal) && pathOnly.EndsWith("/json", StringComparison.Ordinal))
                        {
                            respJson = """{"Id":"cid-1","Image":"sha256:old111111111","State":{"Running":true,"Status":"running"},"Config":{"Labels":{"eh.dockmanager.config_hash":"oldhash"}},"HostConfig":{"Binds":[]},"Mounts":[]}""";
                        }
                        else if (method == "POST" && pathOnly.EndsWith("/containers/create", StringComparison.Ordinal))
                        {
                            var qIdx = rawTarget.IndexOf("name=", StringComparison.Ordinal);
                            var cname = qIdx >= 0 ? Uri.UnescapeDataString(rawTarget[(qIdx + 5)..].Split('&')[0]) : "unknown";
                            createdPayloads[cname] = body;
                            statusCode = 201;
                            respJson = """{"Id":"cid-new-1"}""";
                        }
                        else if (method == "POST" && pathOnly.EndsWith("/start", StringComparison.Ordinal))
                        {
                            statusCode = 204;
                            respJson = string.Empty;
                        }
                        else if (method == "POST" && pathOnly.EndsWith("/stop", StringComparison.Ordinal))
                        {
                            statusCode = 204;
                            respJson = string.Empty;
                        }
                        else if (method == "DELETE" && pathOnly.Contains("/containers/", StringComparison.Ordinal))
                        {
                            statusCode = 204;
                            respJson = string.Empty;
                        }
                        else
                        {
                            respJson = "{}";
                        }

                        var respBytes = Encoding.UTF8.GetBytes(respJson);
                        var statusText = statusCode switch { 201 => "Created", 204 => "No Content", _ => "OK" };
                        var headerText = $"HTTP/1.1 {statusCode} {statusText}\r\nContent-Type: application/json\r\nContent-Length: {respBytes.Length}\r\nConnection: close\r\n\r\n";
                        var headerBytes = Encoding.ASCII.GetBytes(headerText);
                        await ns.WriteAsync(headerBytes).ConfigureAwait(false);
                        if (respBytes.Length > 0)
                            await ns.WriteAsync(respBytes).ConfigureAwait(false);
                    }
                });
            }
        });

        try
        {
            var store56 = new SqliteWalStore(Path.Combine(dir56, "t56.db"));
            await store56.InitializeAsync();
            var crypto56 = new CryptoVault(Path.Combine(dir56, "t56.key"));
            var vaultCrypto56 = new VaultCryptoService(crypto56);
            var certs56 = new CertificateManager(loggerFactory.CreateLogger<CertificateManager>(), Path.Combine(dir56, "certs"), null, crypto56);
            var mat56 = new VaultTmpfsMaterializer(loggerFactory.CreateLogger<VaultTmpfsMaterializer>());
            mat56.SetHostMounts(Array.Empty<ContainerHostMount>(), inContainerOverride: false);
            var docker56 = new DockerClientFactory(store56, crypto56, certs56, loggerFactory, loggerFactory.CreateLogger<DockerClientFactory>());
            var notifier56 = new WebhookNotifier(store56, null!, crypto56, NullLogger<WebhookNotifier>.Instance);
            var vaultSvc56 = new VaultService(store56, vaultCrypto56, certs56, mat56, docker56, notifier56, loggerFactory.CreateLogger<VaultService>());
            await vaultSvc56.InitializeAsync();

            var parser56 = new ComposeParser();
            var compose56 = new ComposeStackService(store56, docker56, crypto56, parser56, loggerFactory.CreateLogger<ComposeStackService>(), vaultSvc56);

            var fakeHostId = await store56.UpsertDockerHostAsync(new DockerHost
            {
                Name = "fake-local",
                Kind = DockerHostKind.HttpsMutualTls,
                Endpoint = $"http://127.0.0.1:{dockerPort}"
            });

            // 1) Materialize Tier-1 + Tier-3 + custom path secrets while unsealed (matching MaterializeServiceForDeployAsync naming)
            mat56.MaterializeService("sealed-tier1", "app",
                new List<MaterializedSecretFile>
                {
                    new("db_pass", "s3cr3t-value", "0444"),
                    new("key.pem", "key-data", "0444", CustomContainerPath: "/etc/app/key.pem")
                },
                new List<EnvBridgeMapping> { new("DB_PASS", "db_pass") });

            // 2) Seal the Vault
            vaultCrypto56.Seal();
            Assert(vaultSvc56.IsSealed, "Vault must be sealed");

            // 2a) TryReuseExistingServiceMaterialization succeeds for matching files & bridge
            var reused = mat56.TryReuseExistingServiceMaterialization("sealed-tier1", "app",
                new List<(string, string?)> { ("db_pass", null), ("key.pem", "/etc/app/key.pem") },
                new List<EnvBridgeMapping> { new("DB_PASS", "db_pass") });
            Assert(reused is not null, "Materialized Tier 1/3 files must be reusable while Vault is sealed");
            Assert(reused!.BindSpecs.Any(b => b.EndsWith(":/run/secrets:ro", StringComparison.Ordinal)), "Must include /run/secrets:ro bind");
            Assert(reused.BindSpecs.Any(b => b.EndsWith(":/etc/app/key.pem:ro", StringComparison.Ordinal)), "Must include custom path bind");

            // 2b) Missing secret or mismatched bridge mapping returns null
            var missingSecret = mat56.TryReuseExistingServiceMaterialization("sealed-tier1", "app",
                new List<(string, string?)> { ("db_pass", null), ("nonexistent", null) },
                new List<EnvBridgeMapping> { new("DB_PASS", "db_pass") });
            Assert(missingSecret is null, "Missing secret file must prevent sealed reuse");

            var mismatchedBridge = mat56.TryReuseExistingServiceMaterialization("sealed-tier1", "app",
                new List<(string, string?)> { ("db_pass", null) },
                new List<EnvBridgeMapping> { new("OTHER_VAR", "db_pass") });
            Assert(mismatchedBridge is null, "Mismatched bridge mapping must prevent sealed reuse");

            // 3) Save stacks for unit + end-to-end sealed checks
            var legacyYaml = """
                services:
                  app:
                    image: alpine:latest
                    environment:
                      API_KEY: "${VAULT:API_KEY}"
                """;
            await compose56.SaveAsync("sealed-legacy", legacyYaml, CancellationToken.None, ActorKind.WebUi, "admin");
            var legacyMeta = await store56.GetStackAsync("sealed-legacy") ?? new StackMeta { Name = "sealed-legacy" };
            legacyMeta.State = StackState.Running;
            await store56.UpsertStackAsync(legacyMeta);

            var tier1Yaml = """
                services:
                  app:
                    image: alpine:latest
                    x-vault-env-bridge: "DB_PASS=db_pass"
                    secrets:
                      - db_pass
                      - source: tls_key
                        target: /etc/app/key.pem
                secrets:
                  db_pass:
                    x-vault: db_pass
                  tls_key:
                    x-vault: tls_key
                """;
            await compose56.SaveAsync("sealed-tier1", tier1Yaml, CancellationToken.None, ActorKind.WebUi, "admin");

            var tier2Doc = parser56.Parse("""
                services:
                  app:
                    image: alpine:latest
                    x-vault-pull: mtls
                    secrets:
                      - db_pass
                secrets:
                  db_pass:
                    x-vault: db_pass
                """, "sealed-tier2");
            var fileOnlyDoc = parser56.Parse("""
                services:
                  app:
                    image: alpine:latest
                    secrets:
                      - local_cfg
                secrets:
                  local_cfg:
                    file: ./local.cfg
                """, "sealed-fileonly");

            var legacyDoc = await compose56.LoadAsync("sealed-legacy");
            var tier1Doc = await compose56.LoadAsync("sealed-tier1");
            Assert(compose56.ServiceUsesLegacyVaultEnv(legacyDoc.Services["app"], "sealed-legacy"), "Must detect ${VAULT:...} env var");
            Assert(!compose56.CanServiceRecreateWhileSealed(legacyDoc, legacyDoc.Services["app"], isRemoteAgent: false), "Legacy ${VAULT:...} cannot recreate while sealed");
            Assert(!compose56.CanServiceRecreateWhileSealed(tier2Doc, tier2Doc.Services["app"], isRemoteAgent: false), "Tier-2 pull auth cannot recreate while sealed");
            Assert(compose56.CanServiceRecreateWhileSealed(fileOnlyDoc, fileOnlyDoc.Services["app"], isRemoteAgent: false), "Plain file: compose secret must work while sealed");
            Assert(compose56.CanServiceRecreateWhileSealed(tier1Doc, tier1Doc.Services["app"], isRemoteAgent: false), "Materialized local Tier 1/3 must be recreatable while sealed");
            Assert(!compose56.CanServiceRecreateWhileSealed(tier1Doc, tier1Doc.Services["app"], isRemoteAgent: true), "Remote agent Tier 1/3 cannot be verified locally while sealed");

            // 4) Scheduled auto-update on blocked stack defers cleanly WITHOUT stopping/removing running container
            var autoRes = await compose56.AutoUpdateAsync("sealed-legacy", CancellationToken.None, fakeHostId, ActorKind.Updater, "auto-update");
            Assert(autoRes.Success, $"Scheduled auto-update deferral should succeed cleanly, got error: {autoRes.Error}");
            Assert(autoRes.Deferred, "Scheduled auto-update must mark Deferred=true");
            Assert(autoRes.UpdateAvailable == true, "UpdateAvailable must stay true when deferred");
            Assert(autoRes.Recreated.Count == 0, "Deferred update must not recreate containers");
            Assert(!dockerCalls.Any(c => c.StartsWith("DELETE /", StringComparison.Ordinal) || c.EndsWith("/stop", StringComparison.Ordinal)),
                $"Deferred update must NEVER stop or delete containers; calls: [{string.Join(", ", dockerCalls)}]");

            var legacyMetaAfter = await store56.GetStackAsync("sealed-legacy");
            Assert(legacyMetaAfter is not null && legacyMetaAfter.State == StackState.Running,
                $"Stack state must remain Running after sealed deferral, got {legacyMetaAfter?.State}");
            Assert(legacyMetaAfter!.LastUpdateFound == true, "LastUpdateFound must remain true");

            var hist56 = await store56.QueryUpdateHistoryAsync("stack", "sealed-legacy", null, 10);
            Assert(hist56.Any(h => h.Outcome == "deferred" && h.Success), "UpdateHistory must record deferred outcome");

            // 5) Manual WebUI update & DeployAsync on blocked stack fail cleanly WITHOUT destroying running container
            var manualRes = await compose56.AutoUpdateAsync("sealed-legacy", CancellationToken.None, fakeHostId, ActorKind.WebUi, "admin");
            Assert(!manualRes.Success && manualRes.Deferred, "Manual update on sealed-blocked stack must return Success=false, Deferred=true");
            var deployBlocked = await compose56.DeployAsync("sealed-legacy", ActorKind.WebUi, "admin", forceRecreate: true, hostId: fakeHostId);
            Assert(!deployBlocked.Success, "DeployAsync on sealed-blocked stack must fail");
            Assert(!dockerCalls.Any(c => c.StartsWith("DELETE /", StringComparison.Ordinal) || c.EndsWith("/stop", StringComparison.Ordinal)),
                $"Blocked DeployAsync/manual update must NEVER stop or delete running containers; calls: [{string.Join(", ", dockerCalls)}]");
            var legacyMetaAfterDeploy = await store56.GetStackAsync("sealed-legacy");
            Assert(legacyMetaAfterDeploy!.State == StackState.Running,
                $"Blocked DeployAsync with 0 recreated containers must not flip stack to Degraded, got {legacyMetaAfterDeploy.State}");

            // 6) DeployAsync on materialized Tier 1/3 stack SUCCEEDS while Vault is sealed!
            var tier1Deploy = await compose56.DeployAsync("sealed-tier1", ActorKind.Updater, "auto-update", forceRecreate: false, hostId: fakeHostId);
            Assert(tier1Deploy.Success, $"Materialized Tier 1/3 deploy while sealed must succeed, got error: {tier1Deploy.Error}");
            Assert(tier1Deploy.Recreated.Contains("sealed-tier1-app"), "Materialized Tier 1/3 container must be recreated");
            Assert(createdPayloads.TryGetValue("sealed-tier1-app", out var tier1Body)
                && tier1Body.Contains(":/run/secrets:ro", StringComparison.Ordinal)
                && tier1Body.Contains("/run/secrets/.vault-exec.sh", StringComparison.Ordinal),
                "Recreated Tier 1/3 container must preserve /run/secrets bind and .vault-exec.sh entrypoint");

            // 7) AuditLogEnricher handles stack.update.deferred
            var enrichedDeferred = AuditLogEnricher.Enrich(new AuditLog
            {
                Actor = ActorKind.Updater,
                ActorDetail = "auto-update",
                Action = "stack.update.deferred",
                Target = "sealed-legacy",
                Detail = "Update deferred while Vault is sealed",
                Success = true,
                Timestamp = DateTimeOffset.UtcNow
            });
            Assert(enrichedDeferred.Category == "Updates & Rollbacks", $"Expected Updates & Rollbacks category, got {enrichedDeferred.Category}");
            Assert(enrichedDeferred.Title == "Stack update deferred (Vault sealed)", $"Unexpected title: {enrichedDeferred.Title}");

            // 8) After wiping tmpfs (simulating reboot), Tier 1/3 can no longer recreate while sealed
            mat56.WipeService("sealed-tier1", "app");
            Assert(!compose56.CanServiceRecreateWhileSealed(tier1Doc, tier1Doc.Services["app"], isRemoteAgent: false),
                "Wiped/post-reboot Tier 1/3 service must not recreate while sealed");
        }
        finally
        {
            serverCts.Cancel();
            dockerListener.Stop();
            try { await serverTask.ConfigureAwait(false); } catch { }
            Environment.SetEnvironmentVariable("EHDM_STACKS_DIR", prevStacksDir);
            Environment.SetEnvironmentVariable("EHDM_SECRETS_DIR", prevSecretsDir);
            Environment.SetEnvironmentVariable("EHDM_HOST_SECRETS_DIR", prevHostSecretsDir);
        }
    });

    // 57. DockerHostMountHelper timeout cleanup by name, internal labels, and orphan sweep
    await TestAsync("DockerHostMountHelper cleans up timed-out create by name, labels container, and sweeps orphans", async () =>
    {
        Assert(PortalSelf.IsInternalEphemeralContainer("eh-dockmanager-mstat-6c33695f"),
            "eh-dockmanager-mstat-* must be classified as internal ephemeral");

        var testDir57 = Path.Combine(tempRoot, "mstat-cleanup-test");
        Directory.CreateDirectory(testDir57);
        var store57 = new SqliteWalStore(Path.Combine(testDir57, "dockmanager.db"));
        await store57.InitializeAsync();

        var deletedTargets = new System.Collections.Concurrent.ConcurrentQueue<string>();
        string? createdHelperName = null;
        string? createdPayload = null;
        var nowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var serverCts = new CancellationTokenSource();
        var serverTask = Task.Run(async () =>
        {
            while (!serverCts.IsCancellationRequested)
            {
                System.Net.Sockets.TcpClient? tcp = null;
                try { tcp = await listener.AcceptTcpClientAsync(serverCts.Token).ConfigureAwait(false); }
                catch { break; }

                _ = Task.Run(async () =>
                {
                    using (tcp)
                    await using (var ns = tcp.GetStream())
                    {
                        using var reader = new StreamReader(ns, Encoding.ASCII, leaveOpen: true);
                        var reqLine = await reader.ReadLineAsync().ConfigureAwait(false);
                        if (string.IsNullOrEmpty(reqLine)) return;
                        var parts = reqLine.Split(' ');
                        var method = parts.Length > 0 ? parts[0] : "GET";
                        var rawTarget = parts.Length > 1 ? parts[1] : "/";
                        var contentLen = 0;
                        string? hdr;
                        while (!string.IsNullOrEmpty(hdr = await reader.ReadLineAsync().ConfigureAwait(false)))
                        {
                            if (hdr.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase)
                                && int.TryParse(hdr["Content-Length:".Length..].Trim(), out var cl))
                                contentLen = cl;
                        }
                        var body = string.Empty;
                        if (contentLen > 0)
                        {
                            var buf = new char[contentLen];
                            var read = 0;
                            while (read < contentLen)
                            {
                                var n = await reader.ReadAsync(buf, read, contentLen - read).ConfigureAwait(false);
                                if (n <= 0) break;
                                read += n;
                            }
                            body = new string(buf, 0, read);
                        }

                        var pathOnly = rawTarget.Split('?')[0];
                        int statusCode = 200;
                        string respJson = "{}";

                        if (method == "GET" && pathOnly.EndsWith("/containers/json", StringComparison.Ordinal))
                        {
                            respJson = $$"""
                            [
                              {"Id":"mstat-old-created","Names":["/eh-dockmanager-mstat-11111111"],"State":"created","Created":{{nowUnix - 300}}},
                              {"Id":"mstat-old-exited","Names":["/eh-dockmanager-mstat-22222222"],"State":"exited","Created":{{nowUnix - 120}}},
                              {"Id":"mstat-fresh-created","Names":["/eh-dockmanager-mstat-33333333"],"State":"created","Created":{{nowUnix - 5}}},
                              {"Id":"mstat-excluded","Names":["/eh-dockmanager-mstat-44444444"],"State":"created","Created":{{nowUnix - 300}}},
                              {"Id":"normal-app","Names":["/eh-dockmanager"],"State":"running","Created":{{nowUnix - 3600}}}
                            ]
                            """;
                        }
                        else if (method == "GET" && pathOnly.Contains("/containers/", StringComparison.Ordinal) && pathOnly.EndsWith("/json", StringComparison.Ordinal))
                        {
                            respJson = """{"Id":"self-cid","Image":"sha256:selfimage123"}""";
                        }
                        else if (method == "POST" && pathOnly.EndsWith("/containers/create", StringComparison.Ordinal))
                        {
                            var qIdx = rawTarget.IndexOf("name=", StringComparison.Ordinal);
                            createdHelperName = qIdx >= 0 ? Uri.UnescapeDataString(rawTarget[(qIdx + 5)..].Split('&')[0]) : null;
                            createdPayload = body;
                            // Delay longer than probeTimeout so CreateContainerAsync times out after daemon receives request
                            try { await Task.Delay(1200, serverCts.Token).ConfigureAwait(false); } catch { }
                            statusCode = 201;
                            respJson = """{"Id":"mstat-timedout-id"}""";
                        }
                        else if (method == "DELETE" && pathOnly.Contains("/containers/", StringComparison.Ordinal))
                        {
                            var idx = pathOnly.IndexOf("/containers/", StringComparison.Ordinal) + "/containers/".Length;
                            deletedTargets.Enqueue(Uri.UnescapeDataString(pathOnly[idx..]));
                            statusCode = 204;
                            respJson = "";
                        }

                        var respBytes = Encoding.UTF8.GetBytes(respJson);
                        var statusText = statusCode switch { 201 => "Created", 204 => "No Content", _ => "OK" };
                        var header = $"HTTP/1.1 {statusCode} {statusText}\r\nContent-Type: application/json\r\nContent-Length: {respBytes.Length}\r\nConnection: close\r\n\r\n";
                        var headerBytes = Encoding.ASCII.GetBytes(header);
                        try
                        {
                            await ns.WriteAsync(headerBytes).ConfigureAwait(false);
                            if (respBytes.Length > 0)
                                await ns.WriteAsync(respBytes).ConfigureAwait(false);
                        }
                        catch { /* client already timed out */ }
                    }
                });
            }
        });

        try
        {
            foreach (var h in await store57.GetDockerHostsAsync())
                await store57.DeleteDockerHostAsync(h.Id);

            await store57.UpsertDockerHostAsync(new DockerHost
            {
                Name = "fake-mstat-host",
                Kind = DockerHostKind.HttpsMutualTls,
                Endpoint = $"http://127.0.0.1:{port}",
                Enabled = true
            });

            var factory57 = new DockerClientFactory(store57, vault, certs, loggerFactory,
                loggerFactory.CreateLogger<DockerClientFactory>());
            var helper57 = new DockerHostMountHelper(factory57, loggerFactory.CreateLogger("mstat-test"),
                probeTimeout: TimeSpan.FromMilliseconds(350));

            helper57.Probe(new[] { "/boot" });

            // Wait briefly for the background finally cleanup to finish DELETE by helperName
            var deadline = DateTimeOffset.UtcNow.AddSeconds(5);
            while (DateTimeOffset.UtcNow < deadline && (createdHelperName is null || !deletedTargets.Contains(createdHelperName)))
                await Task.Delay(50).ConfigureAwait(false);

            Assert(!string.IsNullOrWhiteSpace(createdHelperName) && createdHelperName.StartsWith("eh-dockmanager-mstat-", StringComparison.Ordinal),
                $"Expected eh-dockmanager-mstat-* creation, got '{createdHelperName}'");
            Assert(createdPayload is not null
                && createdPayload.Contains("\"eh.portal.enable\":\"false\"", StringComparison.Ordinal)
                && createdPayload.Contains("\"eh.dockmanager.internal\":\"host-mount-helper\"", StringComparison.Ordinal),
                $"Helper container payload must include internal labels; got: {createdPayload}");
            Assert(deletedTargets.Contains(createdHelperName!),
                $"Timed-out CreateContainerAsync must still DELETE by helperName '{createdHelperName}'; deleted: [{string.Join(", ", deletedTargets)}]");

            // Verify orphan sweep removes stale created/exited mstat containers while sparing fresh, excluded, and normal containers
            while (deletedTargets.TryDequeue(out _)) { }
            var client57 = await factory57.GetDefaultAsync();
            var swept = await DockerHostMountHelper.SweepOrphansAsync(
                client57,
                excludeName: "eh-dockmanager-mstat-44444444",
                minAge: TimeSpan.FromSeconds(60),
                log: loggerFactory.CreateLogger("mstat-sweep"));

            Assert(swept == 2, $"Expected 2 swept orphan containers, got {swept}");
            Assert(deletedTargets.Contains("mstat-old-created") && deletedTargets.Contains("mstat-old-exited"),
                $"Sweep must delete stale created/exited mstat containers; deleted: [{string.Join(", ", deletedTargets)}]");
            Assert(!deletedTargets.Contains("mstat-fresh-created"), "Sweep must not delete fresh created mstat container");
            Assert(!deletedTargets.Contains("mstat-excluded"), "Sweep must respect excludeName");
            Assert(!deletedTargets.Contains("normal-app"), "Sweep must never touch non-mstat containers");
        }
        finally
        {
            serverCts.Cancel();
            listener.Stop();
            try { await serverTask.ConfigureAwait(false); } catch { }
        }
    });

    // 58. Sealed Vault stack/container start reuse, Vault secret UsedBy resolution, PerCore history/stats & UpdateHistory fromUtc
    await TestAsync("58. Sealed Vault start reuse, secret UsedBy container names, PerCore history/stats & UpdateHistory date filter", async () =>
    {
        var dir58 = Path.Combine(tempRoot, "t58");
        Directory.CreateDirectory(dir58);
        var secretsDir58 = Path.Combine(dir58, "secrets");
        Directory.CreateDirectory(secretsDir58);
        var prevSecretsDir = Environment.GetEnvironmentVariable("EHDM_SECRETS_DIR");
        var prevHostSecretsDir = Environment.GetEnvironmentVariable("EHDM_HOST_SECRETS_DIR");
        Environment.SetEnvironmentVariable("EHDM_SECRETS_DIR", secretsDir58);
        Environment.SetEnvironmentVariable("EHDM_HOST_SECRETS_DIR", secretsDir58);

        using var dockerListener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        dockerListener.Start();
        var dockerPort = ((System.Net.IPEndPoint)dockerListener.LocalEndpoint).Port;
        using var serverCts = new CancellationTokenSource();

        var serverTask = Task.Run(async () =>
        {
            while (!serverCts.IsCancellationRequested)
            {
                System.Net.Sockets.TcpClient? tcp = null;
                try { tcp = await dockerListener.AcceptTcpClientAsync(serverCts.Token).ConfigureAwait(false); }
                catch { break; }
                _ = Task.Run(async () =>
                {
                    using (tcp)
                    await using (var ns = tcp.GetStream())
                    {
                        using var reader = new StreamReader(ns, Encoding.ASCII, leaveOpen: true);
                        var reqLine = await reader.ReadLineAsync().ConfigureAwait(false);
                        if (string.IsNullOrEmpty(reqLine)) return;
                        var pathOnly = (reqLine.Split(' ').ElementAtOrDefault(1) ?? "/").Split('?')[0];
                        string? hdr;
                        while (!string.IsNullOrEmpty(hdr = await reader.ReadLineAsync().ConfigureAwait(false))) { }

                        string respJson = "{}";
                        if (pathOnly.EndsWith("/containers/json", StringComparison.Ordinal))
                        {
                            respJson = """
                                [
                                  {
                                    "Id": "cid-app-58",
                                    "Names": ["/custom-t58-app"],
                                    "Labels": { "com.docker.compose.project": "t58-stack", "com.docker.compose.service": "app" }
                                  },
                                  {
                                    "Id": "cid-worker-58",
                                    "Names": ["/t58-stack-worker"],
                                    "Labels": { "com.docker.compose.project": "t58-stack", "com.docker.compose.service": "worker" }
                                  }
                                ]
                                """;
                        }
                        else if (pathOnly.Contains("/containers/custom-t58-app/json", StringComparison.Ordinal))
                        {
                            respJson = """
                                {
                                  "Id": "cid-app-58",
                                  "Config": { "Labels": { "com.docker.compose.project": "t58-stack", "com.docker.compose.service": "app" } },
                                  "Mounts": []
                                }
                                """;
                        }
                        else if (pathOnly.Contains("/containers/t58-stack-worker/json", StringComparison.Ordinal))
                        {
                            respJson = """
                                {
                                  "Id": "cid-worker-58",
                                  "Config": { "Labels": { "com.docker.compose.project": "t58-stack", "com.docker.compose.service": "worker" } },
                                  "Mounts": []
                                }
                                """;
                        }
                        var bodyBytes = Encoding.UTF8.GetBytes(respJson);
                        var header = Encoding.ASCII.GetBytes(
                            $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {bodyBytes.Length}\r\nConnection: close\r\n\r\n");
                        await ns.WriteAsync(header).ConfigureAwait(false);
                        await ns.WriteAsync(bodyBytes).ConfigureAwait(false);
                    }
                });
            }
        });

        try
        {
            var store58 = new SqliteWalStore(Path.Combine(dir58, "t58.db"));
            await store58.InitializeAsync();
            var crypto58 = new CryptoVault(Path.Combine(dir58, "t58.key"));
            var vaultCrypto58 = new VaultCryptoService(crypto58);
            var certs58 = new CertificateManager(loggerFactory.CreateLogger<CertificateManager>(), Path.Combine(dir58, "certs"), null, crypto58);
            var mat58 = new VaultTmpfsMaterializer(loggerFactory.CreateLogger<VaultTmpfsMaterializer>());
            mat58.SetHostMounts(Array.Empty<ContainerHostMount>(), inContainerOverride: false);
            var docker58 = new DockerClientFactory(store58, crypto58, certs58, loggerFactory, loggerFactory.CreateLogger<DockerClientFactory>());
            var notifier58 = new WebhookNotifier(store58, null!, crypto58, NullLogger<WebhookNotifier>.Instance);
            var vaultSvc58 = new VaultService(store58, vaultCrypto58, certs58, mat58, docker58, notifier58, loggerFactory.CreateLogger<VaultService>());
            await vaultSvc58.InitializeAsync();

            foreach (var h in await store58.GetDockerHostsAsync())
                await store58.DeleteDockerHostAsync(h.Id);
            await store58.UpsertDockerHostAsync(new DockerHost
            {
                Name = "fake-docker-58",
                Kind = DockerHostKind.HttpsMutualTls,
                Endpoint = $"http://127.0.0.1:{dockerPort}",
                Enabled = true
            });

            var sec58 = await vaultSvc58.CreateSecretAsync("stack", "t58-stack", "db_pass", VaultSecretKind.Text, "super-secret-58", actorDetail: "admin");
            await vaultSvc58.UpsertBindingAsync(new VaultBinding
            {
                SecretId = sec58.Id,
                StackName = "t58-stack",
                ServiceName = "app",
                DeliveryTier = VaultDeliveryTier.EnvBridge,
                TargetPath = "/run/secrets/db_pass",
                EnvVarName = "DB_PASS",
                SyncedVersion = 1
            });

            var pullSec58 = await vaultSvc58.CreateSecretAsync("stack", "t58-pull", "api_tok", VaultSecretKind.Text, "tok-58", actorDetail: "admin");
            await vaultSvc58.UpsertBindingAsync(new VaultBinding
            {
                SecretId = pullSec58.Id,
                StackName = "t58-pull",
                ServiceName = "api",
                DeliveryTier = VaultDeliveryTier.PullApi,
                TargetPath = "/run/secrets/api_tok",
                SyncedVersion = 1
            });

            // Materialize local Tier 1 + Tier 3 files on disk before sealing
            mat58.MaterializeService("t58-stack", "app",
                new List<MaterializedSecretFile> { new("db_pass", "super-secret-58", "0444") },
                new List<EnvBridgeMapping> { new("DB_PASS", "db_pass") });

            // Check UsedBy container name resolution & search filter
            var listed58 = await vaultSvc58.ListSecretsAsync();
            var dto58 = listed58.FirstOrDefault(x => x.Id == sec58.Id);
            Assert(dto58 is not null && dto58.UsedBy is { Count: 1 }, "Expected UsedBy list on VaultSecretSummaryDto");
            Assert(dto58!.UsedBy![0].StackName == "t58-stack" && dto58.UsedBy[0].ContainerName == "custom-t58-app",
                $"Expected custom-t58-app container name, got {dto58.UsedBy[0].ContainerName}");

            var filtered58 = await vaultSvc58.ListSecretsAsync(query: "custom-t58-app");
            Assert(filtered58.Any(x => x.Id == sec58.Id), "ListSecretsAsync query must match containerName");

            // Seal Vault in RAM and verify start reuse behavior
            vaultCrypto58.Seal();
            var client58 = await docker58.GetDefaultAsync();

            // Local materialized Tier 1/3 stack & bound container can start while sealed
            await vaultSvc58.EnsureStackMaterializedAsync("t58-stack", null, ActorKind.WebUi, "admin");
            await vaultSvc58.EnsureContainerMaterializedAsync(client58, "custom-t58-app", null, ActorKind.WebUi, "admin");

            // Tier-2 PullApi stack stays blocked while sealed
            var pullThrew = false;
            try { await vaultSvc58.EnsureStackMaterializedAsync("t58-pull", null, ActorKind.WebUi, "admin"); }
            catch (VaultSealedException) { pullThrew = true; }
            Assert(pullThrew, "Tier-2 PullApi stack must throw VaultSealedException when Vault is sealed");

            // Wiping tmpfs (simulating reboot) blocks t58-stack & custom-t58-app, while unbound sibling worker still starts
            mat58.WipeService("t58-stack", "app");
            var wipedThrew = false;
            try { await vaultSvc58.EnsureStackMaterializedAsync("t58-stack", null, ActorKind.WebUi, "admin"); }
            catch (VaultSealedException) { wipedThrew = true; }
            Assert(wipedThrew, "Missing tmpfs materialization while sealed must throw VaultSealedException");

            await vaultSvc58.EnsureContainerMaterializedAsync(client58, "t58-stack-worker", null, ActorKind.WebUi, "admin");

            // Check PerCoreAvg in HostMetricsCollector.Downsample
            var caps58 = new HostCapabilities("HostRoot",
                CapabilityField.Create(true, null), CapabilityField.Create(true, null), CapabilityField.Create(false, "n/a"),
                CapabilityField.Create(true, null), CapabilityField.Create(false, "n/a"), CapabilityField.Create(false, "n/a"),
                CapabilityField.Create(false, "n/a"), CapabilityField.Create(false, "n/a"), CapabilityField.Create(false, "n/a"),
                CapabilityField.Create(false, "n/a"));
            var s1 = new HostMetricsSample(0, DateTimeOffset.UtcNow.AddSeconds(-20), caps58,
                new HostCpuSample(20, 15, 5, 0, 0, 0, 0, 0, 0,
                    new[] { new HostCpuCoreSample(0, 10, 8, 2, 0, 0), new HostCpuCoreSample(1, 30, 22, 8, 0, 0) }, 2, 2, "test", 2000),
                null, null, null, null, null, null, null, null, null);
            var s2 = new HostMetricsSample(0, DateTimeOffset.UtcNow.AddSeconds(-10), caps58,
                new HostCpuSample(40, 30, 10, 0, 0, 0, 0, 0, 0,
                    new[] { new HostCpuCoreSample(0, 30, 20, 10, 0, 0), new HostCpuCoreSample(1, 50, 40, 10, 0, 0) }, 2, 2, "test", 2000),
                null, null, null, null, null, null, null, null, null);
            var ds = HostMetricsCollector.Downsample(new[] { s1, s2 }, maxPoints: 1);
            Assert(ds.Count == 1 && ds[0].PerCoreAvg is { Count: 2 } && Math.Abs(ds[0].PerCoreAvg![0] - 20.0) < 0.1 && Math.Abs(ds[0].PerCoreAvg![1] - 40.0) < 0.1,
                "HostMetricsCollector.Downsample must aggregate PerCoreAvg");

            // Check PerCorePercent in NetworkMetricsTracker.ParseExtendedMetric
            var statsPayload = """
                {
                  "cpu_stats": {
                    "cpu_usage": { "total_usage": 300000000, "percpu_usage": [200000000, 100000000] },
                    "system_cpu_usage": 2000000000,
                    "online_cpus": 2
                  },
                  "precpu_stats": {
                    "cpu_usage": { "total_usage": 100000000, "percpu_usage": [100000000, 0] },
                    "system_cpu_usage": 1000000000
                  },
                  "memory_stats": { "usage": 10485760, "limit": 104857600 }
                }
                """;
            var parsedMetric = NetworkMetricsTracker.ParseExtendedMetric("cid-1", statsPayload);
            Assert(parsedMetric?.PerCorePercent is { Count: 2 }
                && Math.Abs(parsedMetric.PerCorePercent![0] - 20.0) < 0.1
                && Math.Abs(parsedMetric.PerCorePercent![1] - 20.0) < 0.1,
                "ParseExtendedMetric must compute PerCorePercent when percpu_usage is present");

            // Check SqliteWalStore.QueryUpdateHistoryAsync fromUtc filter
            await store58.AddUpdateHistoryAsync(new UpdateHistoryEntry
            {
                TargetKind = "stack",
                TargetName = "old-stack",
                EventKind = "check",
                Success = true,
                Outcome = "no_update",
                Actor = ActorKind.Updater,
                CreatedAt = DateTimeOffset.UtcNow.AddHours(-48)
            });
            await store58.AddUpdateHistoryAsync(new UpdateHistoryEntry
            {
                TargetKind = "stack",
                TargetName = "recent-stack",
                EventKind = "check",
                Success = true,
                Outcome = "no_update",
                Actor = ActorKind.Updater,
                CreatedAt = DateTimeOffset.UtcNow.AddHours(-1)
            });
            var last24 = await store58.QueryUpdateHistoryAsync(limit: 50, fromUtc: DateTimeOffset.UtcNow.AddHours(-24));
            Assert(last24.Count == 1 && last24[0].TargetName == "recent-stack",
                $"Expected only recent-stack in 24h update history query, got {last24.Count}");
        }
        finally
        {
            Environment.SetEnvironmentVariable("EHDM_SECRETS_DIR", prevSecretsDir);
            Environment.SetEnvironmentVariable("EHDM_HOST_SECRETS_DIR", prevHostSecretsDir);
            serverCts.Cancel();
            dockerListener.Stop();
            try { await serverTask.ConfigureAwait(false); } catch { }
        }
    });

    await TestAsync("59. OCI image reference parsing (multi-segment/port/digest) & NetworkMetricsTracker container metric cache", async () =>
    {
        var cases = new (string Input, string ExpectedRepo, string ExpectedTag)[]
        {
            ("lscr.io/linuxserver/duckdns:latest", "lscr.io/linuxserver/duckdns", "latest"),
            ("lscr.io/linuxserver/duckdns", "lscr.io/linuxserver/duckdns", "latest"),
            ("ghcr.io/org/sub/app:1.2.3", "ghcr.io/org/sub/app", "1.2.3"),
            ("localhost:5000/org/app", "localhost:5000/org/app", "latest"),
            ("localhost:5000/org/app:v2", "localhost:5000/org/app", "v2"),
            ("nginx", "nginx", "latest"),
            ("nginx:alpine", "nginx", "alpine"),
            ("ghcr.io/org/app@sha256:abcdef0123456789", "ghcr.io/org/app@sha256:abcdef0123456789", "")
        };
        foreach (var (input, expRepo, expTag) in cases)
        {
            var (repo, tag) = ComposeStackService.ParseImageReference(input);
            Assert(repo == expRepo && tag == expTag,
                $"ParseImageReference('{input}') expected ({expRepo}, {expTag}), got ({repo}, {tag})");
        }

        // Verify NetworkMetricsTracker caches container metrics by ID, prefix, and container name alias
        var tracker59 = new NetworkMetricsTracker(null!, null!, NullLogger<NetworkMetricsTracker>.Instance);
        var fullId = "abcdef1234567890abcdef1234567890";
        tracker59.RegisterContainerAlias("/duckdns", fullId);
        var sampleMetric = new ExtendedContainerMetric(
            fullId, 4.2, 4, 0, 0, 128.5, 4096, 150.0, 0, 12, 1024, 1000, 2000, 3000, 4000, 10, 20, 0, 0, 0, 0,
            Array.Empty<NetworkInterfaceMetric>());
        tracker59.RecordContainerMetric(fullId, sampleMetric);

        var byId = tracker59.GetRecentContainerMetrics(fullId);
        var byShort = tracker59.GetRecentContainerMetrics("abcdef123456");
        var byName = tracker59.GetRecentContainerMetrics("duckdns");
        Assert(byId.Count == 1 && byShort.Count == 1 && byName.Count == 1,
            $"Expected 1 cached metric by id/short/name, got {byId.Count}/{byShort.Count}/{byName.Count}");
        Assert(tracker59.TryGetLatestContainerMetric("duckdns", TimeSpan.FromSeconds(10), out var latest) && Math.Abs(latest.CpuPercent - 4.2) < 0.01,
            "Expected TryGetLatestContainerMetric to return cached sample by container name");
        await Task.CompletedTask;
    });

    await TestAsync("60. ACME DNS-01 helpers, S3 backup URI/SigV4 & scheduled backup retention", async () =>
    {
        // RFC 8555 DNS-01 digest & wildcard FQDN stripping
        var fqdn1 = AcmeClient.BuildAcmeChallengeFqdn("*.home.example.com");
        var fqdn2 = AcmeClient.BuildAcmeChallengeFqdn("home.example.com.");
        Assert(fqdn1 == "_acme-challenge.home.example.com" && fqdn2 == "_acme-challenge.home.example.com",
            $"Unexpected DNS-01 FQDN: {fqdn1} / {fqdn2}");
        var digest = AcmeClient.ComputeDns01Digest("evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA.nP1L4xRgvHCWWrajika64d1X22_9V-4L0x0b0f-K2xM");
        Assert(!string.IsNullOrWhiteSpace(digest) && !digest.Contains('=') && !digest.Contains('+') && !digest.Contains('/'),
            "DNS-01 digest must be valid base64url");
        Assert(AcmeDns01Solver.ExtractRootDomain("*.sub.example.com") == "example.com",
            "ExtractRootDomain must strip wildcard and subdomain");

        // S3 URI builder (AWS default & custom path-style endpoint)
        var awsUri = S3BackupUploader.BuildObjectUri(new ScheduledBackupConfig
        {
            S3Bucket = "my-bucket",
            S3Region = "eu-west-1"
        }, "dockmanager-backups/test.zip");
        Assert(awsUri.ToString() == "https://my-bucket.s3.eu-west-1.amazonaws.com/dockmanager-backups/test.zip",
            $"Unexpected AWS S3 URI: {awsUri}");

        var r2Uri = S3BackupUploader.BuildObjectUri(new ScheduledBackupConfig
        {
            S3Endpoint = "https://minio.local:9000",
            S3Bucket = "homelab",
            S3ForcePathStyle = true
        }, "backups/a.zip");
        Assert(r2Uri.ToString() == "https://minio.local:9000/homelab/backups/a.zip",
            $"Unexpected path-style S3 URI: {r2Uri}");

        // Scheduled retention enforcement
        var retDir = Path.Combine(tempRoot, "sched-ret");
        Directory.CreateDirectory(retDir);
        for (var i = 0; i < 5; i++)
        {
            var f = Path.Combine(retDir, $"dockmanager-sched-2026120{i}-000000.zip");
            await File.WriteAllTextAsync(f, "zip");
            File.SetLastWriteTimeUtc(f, DateTime.UtcNow.AddDays(-5 + i));
        }
        var deleted = SystemBackupService.EnforceScheduledRetention(retDir, 2);
        var remaining = SystemBackupService.ListScheduledFiles(retDir);
        Assert(deleted == 3 && remaining.Count == 2,
            $"Expected 3 deleted and 2 retained, got deleted={deleted}, remaining={remaining.Count}");
    });

    await TestAsync("61. Portal route IP allowlist, per-route rate limit, custom headers & GitOps URL/HMAC", async () =>
    {
        // IP allowlist & LAN shortcut
        Assert(PortalRouteSecurity.IsIpAllowed(IPAddress.Parse("192.168.1.50"), "lan"), "LAN IP should be allowed by 'lan'");
        Assert(PortalRouteSecurity.IsIpAllowed(IPAddress.Parse("10.10.1.5"), "10.0.0.0/8"), "CIDR match should pass");
        Assert(!PortalRouteSecurity.IsIpAllowed(IPAddress.Parse("8.8.8.8"), "lan, 10.0.0.0/8"), "Public IP should be blocked");

        // Per-route rate limiter
        var testIp = IPAddress.Parse("192.0.2.99");
        Assert(PortalRouteSecurity.TryConsumeRateLimit("rate-test", testIp, 2), "1st request should pass");
        Assert(PortalRouteSecurity.TryConsumeRateLimit("rate-test", testIp, 2), "2nd request should pass");
        Assert(!PortalRouteSecurity.TryConsumeRateLimit("rate-test", testIp, 2), "3rd request should be rate-limited");

        // Custom headers parser
        var hdrs = PortalProxyConfigurator.ParseHeaderLines("X-Foo: bar\nX-Frame-Options: SAMEORIGIN\ninvalid-line");
        Assert(hdrs.Count == 2 && hdrs[0] == ("X-Foo", "bar") && hdrs[1] == ("X-Frame-Options", "SAMEORIGIN"),
            $"Unexpected parsed headers count={hdrs.Count}");

        // GitOps raw URL resolver + webhook HMAC verification
        var ghUri = StackGitOpsService.ResolveRawFileUri("https://github.com/acme/homelab", "main", "stacks/app/compose.yaml");
        Assert(ghUri.ToString() == "https://raw.githubusercontent.com/acme/homelab/main/stacks/app/compose.yaml",
            $"Unexpected GitHub raw URI: {ghUri}");
        var payloadBytes = Encoding.UTF8.GetBytes("{\"ref\":\"refs/heads/main\"}");
        var sig = "sha256=" + Convert.ToHexString(HMACSHA256.HashData(Encoding.UTF8.GetBytes("topsecret"), payloadBytes)).ToLowerInvariant();
        Assert(StackGitOpsService.VerifyWebhookSignature("topsecret", sig, null, payloadBytes), "Valid GitHub HMAC must verify");
        Assert(!StackGitOpsService.VerifyWebhookSignature("topsecret", "sha256=deadbeef", null, payloadBytes), "Invalid HMAC must fail");
        await Task.CompletedTask;
    });

    await TestAsync("62. Curated AppTemplateCatalog rendering & secret auto-generation", async () =>
    {
        Assert(AppTemplateCatalog.BuiltIn.Count >= 6, "Built-in template catalog must ship curated templates");
        var vw = AppTemplateCatalog.BuiltIn.First(t => t.Id == "vaultwarden");
        var rendered = AppTemplateCatalog.Render(vw, new Dictionary<string, string> { ["PORT"] = "8999", ["SUBDOMAIN"] = "pw" });
        Assert(rendered.Contains("8999:80", StringComparison.Ordinal) && rendered.Contains("eh.portal.subdomain: \"pw\"", StringComparison.Ordinal),
            "Rendered template must substitute provided variables");
        Assert(!rendered.Contains("${ADMIN_TOKEN}", StringComparison.Ordinal),
            "Blank secret variable must auto-generate a random secret");
        var validator = new ComposeSchemaValidator();
        var check = validator.Validate(rendered);
        Assert(check.Valid, $"Rendered template must pass ComposeSchemaValidator: {string.Join("; ", check.Issues.Select(i => i.Message))}");
        await Task.CompletedTask;
    });

    Console.WriteLine($"\nSummary: {passed} passed, {failed} failed.");
    Environment.ExitCode = failed == 0 ? 0 : 1;
}
finally
{
    try { Directory.Delete(tempRoot, recursive: true); } catch { /* best effort cleanup */ }
}

sealed class StubLlmHttpHandler : HttpMessageHandler
{
    private readonly Queue<Func<string, string>> _responders = new();
    public List<string> RequestBodies { get; } = new();

    public void EnqueueJson(string responseJson) => _responders.Enqueue(_ => responseJson);

    public void Reset()
    {
        _responders.Clear();
        RequestBodies.Clear();
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var body = request.Content is not null
            ? await request.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false)
            : string.Empty;
        RequestBodies.Add(body);
        var json = _responders.Count > 0
            ? _responders.Dequeue()(body)
            : """{"choices":[{"message":{"role":"assistant","content":"OK"}}]}""";
        return new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json")
        };
    }
}

sealed class StubLlmHttpClientFactory : IHttpClientFactory
{
    private readonly HttpMessageHandler _handler;
    public StubLlmHttpClientFactory(HttpMessageHandler handler) => _handler = handler;
    public HttpClient CreateClient(string name) => new HttpClient(_handler, disposeHandler: false);
}
