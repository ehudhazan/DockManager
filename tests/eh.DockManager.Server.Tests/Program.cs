// File: tests/eh.DockManager.Server.Tests/Program.cs
// Zero-dependency .NET 11 security regression test suite for eh.DockManager.Server.
using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;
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

    Console.WriteLine($"\nSummary: {passed} passed, {failed} failed.");
    Environment.ExitCode = failed == 0 ? 0 : 1;
}
finally
{
    try { Directory.Delete(tempRoot, recursive: true); } catch { /* best effort cleanup */ }
}
