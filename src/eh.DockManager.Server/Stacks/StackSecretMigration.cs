// File: src/eh.DockManager.Server/Stacks/StackSecretMigration.cs
using System.Text;
using System.Text.RegularExpressions;
using eh.DockManager.Server.Data;
using eh.DockManager.Server.Models;
using eh.DockManager.Server.Security;

namespace eh.DockManager.Server.Stacks;

public sealed class StackAnalyzeRequest
{
    public string? StackName { get; set; }
    public string Yaml { get; set; } = string.Empty;
    public string? EnvContent { get; set; }
}

public sealed record AnalyzedEnvVarDto(
    string ServiceName,
    string? Image,
    string Key,
    string SourceLocation,
    string MaskedPreview,
    int ByteLength,
    bool IsLegacyVaultRef,
    string? LegacyVaultName,
    bool IsLikelySecret,
    string ClassificationReason,
    string SuggestedSecretName,
    string SuggestedScope,
    string SuggestedMode,
    string? FileEnvKey,
    string SuggestedTargetPath,
    bool AlreadyInVault,
    long? ExistingSecretId,
    string? ExistingSecretScope);

public sealed record StackAnalyzeResult(
    string StackName,
    bool StackExists,
    bool VaultSealed,
    List<AnalyzedEnvVarDto> Items,
    List<VaultSecretSummaryDto> ExistingVaultSecrets);

public sealed class StackMigrateItemRequest
{
    public string ServiceName { get; set; } = string.Empty;
    public string Key { get; set; } = string.Empty;
    public string SourceLocation { get; set; } = "compose";
    public string Mode { get; set; } = "mount";
    public string VaultAction { get; set; } = "create";
    public string SecretName { get; set; } = string.Empty;
    public string Scope { get; set; } = "stack";
    public long? ExistingSecretId { get; set; }
    public string? FileEnvKey { get; set; }
    public string? TargetPath { get; set; }
    public string? EnvVarName { get; set; }
}

public sealed class StackMigrateRequest
{
    public string? StackName { get; set; }
    public bool IsExistingStack { get; set; }
    public string Yaml { get; set; } = string.Empty;
    public string? EnvContent { get; set; }
    public bool PreviewOnly { get; set; }
    public bool DeployNow { get; set; }
    public List<StackMigrateItemRequest> Items { get; set; } = new();
}

public sealed record StackMigrateResult(
    bool PreviewOnly,
    string BeforeYaml,
    string AfterYaml,
    string BeforeEnv,
    string AfterEnv,
    List<ValidationIssue> ValidationIssues,
    int SecretsCreated,
    int SecretsLinked,
    int BindingsWritten,
    bool StackSaved,
    bool Deployed,
    string? DeployError,
    List<string> Warnings);

/// <summary>
/// Scans compose YAML and <c>.env</c> files (both saved stacks and unsaved drafts) to identify plaintext
/// secrets and legacy <c>${VAULT:...}</c> env vars and recommend safe secret mounts or <c>*_FILE</c> rewrites.
/// </summary>
public sealed class StackSecretAnalyzer
{
    internal static readonly Regex SecretKeyRegex = new(
        @"(PASSWORD|PASSWD|PASS|PWD|SECRET|TOKEN|KEY|PRIVATE|CREDENTIAL|AUTH|DSN|CONNECTION_?STRING|DATABASE_URL|REDIS_URL|JWT_|AWS_|STRIPE_|SMTP_|OAUTH_|SAML_)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex LegacyVaultRefRegex = new(
        @"^\$\{VAULT:([A-Za-z0-9_\-.]+)\}$",
        RegexOptions.Compiled);

    private static readonly Regex EnvInterpolationRegex = new(
        @"^\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}$",
        RegexOptions.Compiled);

    private static readonly Regex CredentialUrlRegex = new(
        @"^[a-z][a-z0-9+\-.]*://[^:\s/@]+:[^@\s]+@[^\s/]+",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex TokenPrefixRegex = new(
        @"^(ghp_|gho_|ghu_|ghs_|github_pat_|sk-[A-Za-z0-9]|xox[baprs]-|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{20,}|eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.|-----BEGIN\s+[A-Z0-9\s]+-----)",
        RegexOptions.Compiled);

    private static readonly Dictionary<string, (string[] Keys, string Suffix)> ImageFileConventions = new(StringComparer.OrdinalIgnoreCase)
    {
        ["postgres"] = (new[] { "POSTGRES_PASSWORD", "POSTGRES_USER", "POSTGRES_DB", "POSTGRES_INITDB_ARGS" }, "_FILE"),
        ["timescaledb"] = (new[] { "POSTGRES_PASSWORD", "POSTGRES_USER", "POSTGRES_DB" }, "_FILE"),
        ["mysql"] = (new[] { "MYSQL_ROOT_PASSWORD", "MYSQL_PASSWORD", "MYSQL_USER", "MYSQL_DATABASE" }, "_FILE"),
        ["mariadb"] = (new[] { "MARIADB_ROOT_PASSWORD", "MARIADB_PASSWORD", "MARIADB_USER", "MARIADB_DATABASE", "MYSQL_ROOT_PASSWORD", "MYSQL_PASSWORD" }, "_FILE"),
        ["wordpress"] = (new[] { "WORDPRESS_DB_PASSWORD", "WORDPRESS_AUTH_KEY", "WORDPRESS_SECURE_AUTH_KEY", "WORDPRESS_LOGGED_IN_KEY", "WORDPRESS_NONCE_KEY", "WORDPRESS_AUTH_SALT" }, "_FILE"),
        ["grafana"] = (new[] { "GF_SECURITY_ADMIN_PASSWORD", "GF_SECURITY_ADMIN_USER", "GF_SECURITY_SECRET_KEY", "GF_DATABASE_PASSWORD" }, "__FILE"),
        ["authelia"] = (new[] { "AUTHELIA_JWT_SECRET", "AUTHELIA_SESSION_SECRET", "AUTHELIA_STORAGE_ENCRYPTION_KEY", "AUTHELIA_IDENTITY_VALIDATION_RESET_PASSWORD_JWT_SECRET" }, "_FILE"),
        ["minio"] = (new[] { "MINIO_ROOT_PASSWORD", "MINIO_ROOT_USER" }, "_FILE"),
        ["nextcloud"] = (new[] { "NEXTCLOUD_ADMIN_PASSWORD", "NEXTCLOUD_ADMIN_USER", "MYSQL_PASSWORD", "POSTGRES_PASSWORD" }, "_FILE"),
        ["rabbitmq"] = (new[] { "RABBITMQ_DEFAULT_PASS", "RABBITMQ_DEFAULT_USER", "RABBITMQ_ERLANG_COOKIE" }, "_FILE"),
        ["vaultwarden"] = (new[] { "ADMIN_TOKEN", "DATABASE_URL", "SMTP_PASSWORD", "PUSH_INSTALLATION_KEY" }, "_FILE"),
        ["gitea"] = (new[] { "GITEA__database__PASSWD", "GITEA__security__SECRET_KEY" }, "_FILE"),
        ["forgejo"] = (new[] { "FORGEJO__database__PASSWD", "FORGEJO__security__SECRET_KEY" }, "_FILE"),
        ["ghost"] = (new[] { "database__connection__password", "mail__options__auth__pass" }, "_FILE"),
        ["n8n"] = (new[] { "N8N_ENCRYPTION_KEY", "DB_POSTGRESDB_PASSWORD" }, "_FILE"),
        ["keycloak"] = (new[] { "KC_DB_PASSWORD", "KEYCLOAK_ADMIN_PASSWORD" }, "_FILE"),
        ["immich"] = (new[] { "DB_PASSWORD" }, "_FILE")
    };

    private readonly ComposeParser _parser;
    private readonly ComposeStackService _compose;
    private readonly VaultService _vault;

    public StackSecretAnalyzer(ComposeParser parser, ComposeStackService compose, VaultService vault)
    {
        _parser = parser;
        _compose = compose;
        _vault = vault;
    }

    public async Task<StackAnalyzeResult> AnalyzeAsync(StackAnalyzeRequest req, CancellationToken ct = default)
    {
        var yaml = req.Yaml ?? string.Empty;
        var parsedDoc = !string.IsNullOrWhiteSpace(yaml)
            ? _parser.Parse(yaml, req.StackName ?? "stack")
            : new ComposeDocument { Name = req.StackName ?? "stack" };

        var stackName = !string.IsNullOrWhiteSpace(req.StackName) ? req.StackName.Trim() : parsedDoc.Name;
        var existingStacks = _compose.ListStackNames();
        var stackExists = existingStacks.Contains(stackName, StringComparer.OrdinalIgnoreCase);

        var envContent = req.EnvContent;
        if (envContent is null && stackExists)
            envContent = await _compose.ReadEnvAsync(stackName, ct).ConfigureAwait(false);
        var envMap = ParseEnvContent(envContent);

        var allVaultSecrets = await _vault.ListSecretsAsync(ct: ct).ConfigureAwait(false);
        var relevantSecrets = allVaultSecrets
            .Where(s => string.Equals(s.Scope, "global", StringComparison.OrdinalIgnoreCase)
                || (string.Equals(s.Scope, "stack", StringComparison.OrdinalIgnoreCase)
                    && string.Equals(s.StackName, stackName, StringComparison.OrdinalIgnoreCase)))
            .ToList();

        var items = new List<AnalyzedEnvVarDto>();
        var consumedEnvKeys = new HashSet<string>(StringComparer.Ordinal);

        foreach (var svc in parsedDoc.Services.Values)
        {
            foreach (var kv in svc.Environment)
            {
                if (kv.Key.EndsWith("_FILE", StringComparison.OrdinalIgnoreCase)
                    || kv.Key.EndsWith("__FILE", StringComparison.OrdinalIgnoreCase))
                {
                    // Skip keys that already point to a secret file.
                    if ((kv.Value ?? "").TrimStart().StartsWith("/run/secrets/", StringComparison.Ordinal))
                        continue;
                }

                var rawVal = kv.Value ?? string.Empty;
                var effectiveVal = rawVal;
                var sourceLoc = "compose";

                var interp = EnvInterpolationRegex.Match(rawVal.Trim());
                if (interp.Success)
                {
                    var varName = interp.Groups[1].Value;
                    consumedEnvKeys.Add(varName);
                    if (envMap.TryGetValue(varName, out var envVal))
                    {
                        effectiveVal = envVal;
                        sourceLoc = "compose+.env";
                    }
                    else if (interp.Groups[2].Success)
                    {
                        effectiveVal = interp.Groups[2].Value;
                    }
                }
                else if (string.IsNullOrEmpty(rawVal) && envMap.TryGetValue(kv.Key, out var directEnvVal))
                {
                    effectiveVal = directEnvVal;
                    consumedEnvKeys.Add(kv.Key);
                    sourceLoc = "env_file";
                }

                items.Add(BuildAnalyzedItem(svc.Name, svc.Image, kv.Key, effectiveVal, rawVal, sourceLoc, relevantSecrets));
            }
        }

        // Also surface unreferenced .env keys (e.g., standalone stack env secrets).
        foreach (var kv in envMap)
        {
            if (consumedEnvKeys.Contains(kv.Key)) continue;
            if (parsedDoc.Services.Values.Any(s => s.Environment.ContainsKey(kv.Key))) continue;
            items.Add(BuildAnalyzedItem("*", null, kv.Key, kv.Value, kv.Value, "env_file", relevantSecrets));
        }

        var ordered = items
            .OrderByDescending(i => i.IsLikelySecret)
            .ThenByDescending(i => i.IsLegacyVaultRef)
            .ThenBy(i => i.ServiceName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(i => i.Key, StringComparer.OrdinalIgnoreCase)
            .ToList();

        return new StackAnalyzeResult(stackName, stackExists, _vault.IsSealed, ordered, relevantSecrets);
    }

    private static AnalyzedEnvVarDto BuildAnalyzedItem(
        string serviceName,
        string? image,
        string key,
        string effectiveVal,
        string rawVal,
        string sourceLocation,
        List<VaultSecretSummaryDto> relevantSecrets)
    {
        var legacyMatch = LegacyVaultRefRegex.Match((rawVal ?? "").Trim());
        var isLegacy = legacyMatch.Success;
        string? legacyName = isLegacy ? legacyMatch.Groups[1].Value : null;

        var (isSecret, reason) = ClassifyVariable(key, effectiveVal, isLegacy);
        var suggestedSecretName = SanitizeSecretName(isLegacy && legacyName is not null ? legacyName : key);

        var existingMatch = relevantSecrets.FirstOrDefault(s =>
            string.Equals(s.Name, suggestedSecretName, StringComparison.OrdinalIgnoreCase))
            ?? (legacyName is not null
                ? relevantSecrets.FirstOrDefault(s => string.Equals(s.Name, legacyName, StringComparison.OrdinalIgnoreCase))
                : null);

        var fileEnvKey = DetectFileEnvKey(image, key);
        var suggestedMode = fileEnvKey is not null ? "file_env"
            : isLegacy ? "mount"
            : "env_bridge";

        var targetName = suggestedSecretName.ToLowerInvariant();
        var suggestedTargetPath = "/run/secrets/" + targetName;

        return new AnalyzedEnvVarDto(
            ServiceName: serviceName,
            Image: image,
            Key: key,
            SourceLocation: sourceLocation,
            MaskedPreview: isLegacy ? (rawVal ?? string.Empty) : MaskValue(effectiveVal),
            ByteLength: Encoding.UTF8.GetByteCount(effectiveVal ?? string.Empty),
            IsLegacyVaultRef: isLegacy,
            LegacyVaultName: legacyName,
            IsLikelySecret: isSecret,
            ClassificationReason: reason,
            SuggestedSecretName: suggestedSecretName,
            SuggestedScope: existingMatch?.Scope ?? "stack",
            SuggestedMode: suggestedMode,
            FileEnvKey: fileEnvKey,
            SuggestedTargetPath: suggestedTargetPath,
            AlreadyInVault: existingMatch is not null,
            ExistingSecretId: existingMatch?.Id,
            ExistingSecretScope: existingMatch?.Scope);
    }

    internal static (bool IsSecret, string Reason) ClassifyVariable(string key, string value, bool isLegacy)
    {
        if (isLegacy)
            return (true, "Legacy ${VAULT:...} env injection (upgrade to /run/secrets)");

        if (TokenPrefixRegex.IsMatch(value ?? ""))
            return (true, "Value matches known secret/token/PEM format");

        if (CredentialUrlRegex.IsMatch(value ?? ""))
            return (true, "URL contains embedded credentials");

        if (SecretKeyRegex.IsMatch(key))
        {
            if (IsObviousNonSecretKey(key))
                return (false, "Path/boolean/non-secret setting matching key suffix");
            return (true, "Variable name matches secret/password/token pattern");
        }

        if (!string.IsNullOrWhiteSpace(value) && value.Length >= 20 && !value.Contains(' ')
            && !value.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
            && !value.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
            && !value.StartsWith('/'))
        {
            var entropy = ShannonEntropy(value);
            if (entropy >= 3.85)
                return (true, $"High random entropy value ({entropy:F1} bits/char)");
        }

        return (false, "Non-secret configuration variable");
    }

    private static bool IsObviousNonSecretKey(string key)
    {
        return key.EndsWith("_FILE", StringComparison.OrdinalIgnoreCase)
            || key.EndsWith("__FILE", StringComparison.OrdinalIgnoreCase)
            || key.EndsWith("_PORT", StringComparison.OrdinalIgnoreCase)
            || key.EndsWith("_HOST", StringComparison.OrdinalIgnoreCase)
            || key.EndsWith("_ENABLED", StringComparison.OrdinalIgnoreCase)
            || key.EndsWith("_TYPE", StringComparison.OrdinalIgnoreCase);
    }

    public static string? DetectFileEnvKey(string? image, string envKey)
    {
        if (string.IsNullOrWhiteSpace(envKey)) return null;
        if (!string.IsNullOrWhiteSpace(image))
        {
            var repo = image.Split('@')[0].Split(':')[0].Split('/')[^1].ToLowerInvariant();
            foreach (var (prefix, spec) in ImageFileConventions)
            {
                if (!repo.Contains(prefix, StringComparison.OrdinalIgnoreCase)) continue;
                if (spec.Keys.Contains(envKey, StringComparer.OrdinalIgnoreCase))
                    return envKey + spec.Suffix;
                if (prefix == "grafana" && envKey.StartsWith("GF_", StringComparison.OrdinalIgnoreCase) && SecretKeyRegex.IsMatch(envKey))
                    return envKey + "__FILE";
            }
        }
        return null;
    }

    internal static Dictionary<string, string> ParseEnvContent(string? envContent)
    {
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(envContent)) return map;

        foreach (var rawLine in envContent.Replace("\r\n", "\n").Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;
            if (line.StartsWith("export ", StringComparison.Ordinal)) line = line[7..].TrimStart();
            var eq = line.IndexOf('=');
            if (eq <= 0) continue;
            var k = line[..eq].Trim();
            var v = line[(eq + 1)..].Trim();
            if ((v.StartsWith('"') && v.EndsWith('"') && v.Length >= 2)
                || (v.StartsWith('\'') && v.EndsWith('\'') && v.Length >= 2))
            {
                v = v[1..^1];
            }
            map[k] = v;
        }
        return map;
    }

    private static string MaskValue(string? value)
    {
        if (string.IsNullOrEmpty(value)) return "(empty)";
        if (value.Length <= 6) return new string('*', value.Length);
        return $"{value[..3]}{new string('*', Math.Min(12, value.Length - 5))}{value[^2..]}";
    }

    private static string SanitizeSecretName(string key)
    {
        var clean = Regex.Replace(key.Trim(), "[^A-Za-z0-9_.-]+", "_").Trim('_');
        return string.IsNullOrEmpty(clean) ? "secret_value" : clean.ToLowerInvariant();
    }

    private static double ShannonEntropy(string input)
    {
        if (string.IsNullOrEmpty(input)) return 0;
        var counts = new Dictionary<char, int>();
        foreach (var c in input) counts[c] = counts.GetValueOrDefault(c) + 1;
        double entropy = 0;
        double len = input.Length;
        foreach (var c in counts.Values)
        {
            var p = c / len;
            entropy -= p * Math.Log2(p);
        }
        return entropy;
    }
}

/// <summary>
/// Atomically migrates selected environment variables into encrypted Vault secrets, rewrites
/// <c>compose.yaml</c> (preserving comments where possible) and <c>.env</c>, and optionally redeploys.
/// </summary>
public sealed class StackSecretMigrator
{
    private static readonly Regex EnvInterpRegex = new(@"^\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}$", RegexOptions.Compiled);
    private static readonly Regex LegacyVaultRefRegex = new(@"^\$\{VAULT:([A-Za-z0-9_\-.]+)\}$", RegexOptions.Compiled);

    private readonly ComposeParser _parser;
    private readonly ComposeSchemaValidator _validator;
    private readonly ComposeStackService _compose;
    private readonly VaultService _vault;
    private readonly SqliteWalStore _store;

    public StackSecretMigrator(
        ComposeParser parser,
        ComposeSchemaValidator validator,
        ComposeStackService compose,
        VaultService vault,
        SqliteWalStore store)
    {
        _parser = parser;
        _validator = validator;
        _compose = compose;
        _vault = vault;
        _store = store;
    }

    public async Task<StackMigrateResult> MigrateAsync(
        StackMigrateRequest req,
        string? actorDetail,
        CancellationToken ct = default)
    {
        var beforeYaml = req.Yaml ?? string.Empty;
        var parsedDoc = !string.IsNullOrWhiteSpace(beforeYaml)
            ? _parser.Parse(beforeYaml, req.StackName ?? "stack")
            : new ComposeDocument { Name = req.StackName ?? "stack" };
        var stackName = !string.IsNullOrWhiteSpace(req.StackName) ? req.StackName.Trim() : parsedDoc.Name;
        var beforeEnv = req.EnvContent ?? (req.IsExistingStack ? await _compose.ReadEnvAsync(stackName, ct).ConfigureAwait(false) : "");
        var envMap = StackSecretAnalyzer.ParseEnvContent(beforeEnv);
        var warnings = new List<string>();

        var activeItems = req.Items
            .Where(i => !string.Equals(i.Mode, "skip", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(i.Key))
            .ToList();

        var afterYaml = RewriteComposeYaml(beforeYaml, activeItems, warnings);
        var removedEnvKeys = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in activeItems)
        {
            if (item.SourceLocation is "env_file" or "compose+.env")
                removedEnvKeys.Add(item.Key);
            if (parsedDoc.Services.TryGetValue(item.ServiceName, out var svc)
                && svc.Environment.TryGetValue(item.Key, out var rawVal))
            {
                var interp = EnvInterpRegex.Match(rawVal.Trim());
                if (interp.Success) removedEnvKeys.Add(interp.Groups[1].Value);
            }
        }
        var afterEnv = StripEnvKeys(beforeEnv, removedEnvKeys);
        var validation = !string.IsNullOrWhiteSpace(afterYaml)
            ? _validator.Validate(afterYaml)
            : new ComposeValidationResult(true, stackName, 0, new List<ValidationIssue>());

        if (req.PreviewOnly)
        {
            await _store.AddAuditAsync(new AuditLog
            {
                Actor = ActorKind.WebUi,
                ActorDetail = actorDetail,
                Action = "vault.stack.analyze",
                Target = stackName,
                Detail = $"previewItems={activeItems.Count}",
                Success = true,
                Timestamp = DateTimeOffset.UtcNow
            }, ct).ConfigureAwait(false);

            return new StackMigrateResult(
                PreviewOnly: true,
                BeforeYaml: beforeYaml,
                AfterYaml: afterYaml,
                BeforeEnv: beforeEnv,
                AfterEnv: afterEnv,
                ValidationIssues: validation.Issues,
                SecretsCreated: 0,
                SecretsLinked: 0,
                BindingsWritten: 0,
                StackSaved: false,
                Deployed: false,
                DeployError: null,
                Warnings: warnings);
        }

        if (_vault.IsSealed)
            throw new VaultSealedException("Vault is sealed. Unseal the Vault before migrating secrets.");
        if (!validation.Valid)
            throw new InvalidOperationException("Migrated compose YAML failed validation: " +
                string.Join("; ", validation.Issues.Where(i => i.Severity == "error").Select(i => i.Message)));

        int secretsCreated = 0, secretsLinked = 0, bindingsWritten = 0;
        var resolvedBatch = new Dictionary<string, VaultSecretSummaryDto>(StringComparer.OrdinalIgnoreCase);

        foreach (var item in activeItems)
        {
            var cleanSecretName = VaultService.ValidateSecretName(string.IsNullOrWhiteSpace(item.SecretName) ? item.Key.ToLowerInvariant() : item.SecretName);
            var scope = string.Equals(item.Scope, "global", StringComparison.OrdinalIgnoreCase) ? "global" : "stack";
            var ownerStack = scope == "stack" ? stackName : null;
            var batchKey = $"{scope}:{ownerStack ?? ""}:{cleanSecretName}";

            VaultSecretSummaryDto secretSummary;
            if (resolvedBatch.TryGetValue(batchKey, out var cached))
            {
                secretSummary = cached;
            }
            else if (string.Equals(item.VaultAction, "link_existing", StringComparison.OrdinalIgnoreCase))
            {
                VaultSecretDetailDto? detail = null;
                if (item.ExistingSecretId.HasValue)
                    detail = await _vault.GetSecretDetailAsync(item.ExistingSecretId.Value, ct).ConfigureAwait(false);
                if (detail is null)
                {
                    var found = await _store.GetVaultSecretByNameAsync(scope, ownerStack, cleanSecretName, ct).ConfigureAwait(false);
                    if (found is not null) detail = await _vault.GetSecretDetailAsync(found.Id, ct).ConfigureAwait(false);
                }
                if (detail is null)
                    throw new KeyNotFoundException($"Existing Vault secret '{cleanSecretName}' was not found to link.");

                secretSummary = detail.Summary;
                resolvedBatch[batchKey] = secretSummary;
                secretsLinked++;
            }
            else
            {
                var existing = await _store.GetVaultSecretByNameAsync(scope, ownerStack, cleanSecretName, ct).ConfigureAwait(false);
                if (existing is not null)
                {
                    var detail = await _vault.GetSecretDetailAsync(existing.Id, ct).ConfigureAwait(false);
                    secretSummary = detail!.Summary;
                    resolvedBatch[batchKey] = secretSummary;
                    secretsLinked++;
                }
                else
                {
                    var plainValue = ResolvePlaintextValue(parsedDoc, envMap, item);
                    if (LegacyVaultRefRegex.IsMatch(plainValue.Trim()))
                    {
                        var legacyName = LegacyVaultRefRegex.Match(plainValue.Trim()).Groups[1].Value;
                        var resolved = await _vault.ResolveSecretWithMetaAsync(legacyName, stackName, ct).ConfigureAwait(false);
                        if (resolved is not null)
                        {
                            var detail = await _vault.GetSecretDetailAsync(resolved.Value.Secret.Id, ct).ConfigureAwait(false);
                            secretSummary = detail!.Summary;
                            resolvedBatch[batchKey] = secretSummary;
                            secretsLinked++;
                            goto CreateBinding;
                        }
                    }

                    secretSummary = await _vault.CreateSecretAsync(
                        scope, ownerStack, cleanSecretName, VaultSecretKind.Text, plainValue,
                        description: $"Migrated from stack '{stackName}' ({item.Key})",
                        tags: new List<string> { "migrated" },
                        expiresAt: null, rotationIntervalDays: null, defaultHook: VaultRotationHook.None,
                        actor: ActorKind.WebUi, actorDetail: actorDetail,
                        changeNote: $"Migrated from {item.ServiceName}.{item.Key}", ct: ct).ConfigureAwait(false);
                    resolvedBatch[batchKey] = secretSummary;
                    secretsCreated++;
                }
            }

            CreateBinding:
            var serviceTargets = item.ServiceName == "*"
                ? parsedDoc.Services.Keys.ToList()
                : new List<string> { item.ServiceName };
            foreach (var svcName in serviceTargets)
            {
                if (string.IsNullOrWhiteSpace(svcName)) continue;
                var tier = item.Mode == "env_bridge" ? VaultDeliveryTier.EnvBridge : VaultDeliveryTier.Mount;
                var targetPath = !string.IsNullOrWhiteSpace(item.TargetPath)
                    ? (item.TargetPath!.StartsWith('/') ? item.TargetPath! : "/run/secrets/" + item.TargetPath!)
                    : "/run/secrets/" + cleanSecretName.ToLowerInvariant();
                var envVar = item.Mode == "env_bridge"
                    ? (string.IsNullOrWhiteSpace(item.EnvVarName) ? item.Key : item.EnvVarName!)
                    : item.Mode == "file_env"
                    ? (string.IsNullOrWhiteSpace(item.FileEnvKey) ? item.Key + "_FILE" : item.FileEnvKey!)
                    : null;
                await _vault.UpsertBindingAsync(new VaultBinding
                {
                    SecretId = secretSummary.Id,
                    StackName = stackName,
                    ServiceName = svcName,
                    DeliveryTier = tier,
                    TargetPath = targetPath,
                    EnvVarName = envVar,
                    FileMode = "0444",
                    RotationHook = VaultRotationHook.None
                }, ct).ConfigureAwait(false);
                bindingsWritten++;
            }
        }

        var stackSaved = false;
        if (req.IsExistingStack)
        {
            await _compose.SaveAsync(stackName, afterYaml, ct, ActorKind.WebUi, actorDetail,
                source: "vault-migrate", changeNote: $"Migrated {activeItems.Count} env var(s) to Vault").ConfigureAwait(false);
            await _compose.SaveEnvAsync(stackName, afterEnv, ct).ConfigureAwait(false);
            stackSaved = true;
        }

        await _store.AddAuditAsync(new AuditLog
        {
            Actor = ActorKind.WebUi,
            ActorDetail = actorDetail,
            Action = "vault.stack.migrate",
            Target = stackName,
            Detail = $"migrated={activeItems.Count}, created={secretsCreated}, linked={secretsLinked}, bindings={bindingsWritten}, saved={stackSaved}",
            Success = true,
            Timestamp = DateTimeOffset.UtcNow
        }, ct).ConfigureAwait(false);

        var deployed = false;
        string? deployError = null;
        if (req.DeployNow && stackSaved)
        {
            var deployRes = await _compose.DeployAsync(stackName, ActorKind.WebUi, actorDetail, forceRecreate: true, hostId: null, ct: ct)
                .ConfigureAwait(false);
            deployed = deployRes.Success;
            deployError = deployRes.Error;
        }

        return new StackMigrateResult(
            PreviewOnly: false,
            BeforeYaml: beforeYaml,
            AfterYaml: afterYaml,
            BeforeEnv: beforeEnv,
            AfterEnv: afterEnv,
            ValidationIssues: validation.Issues,
            SecretsCreated: secretsCreated,
            SecretsLinked: secretsLinked,
            BindingsWritten: bindingsWritten,
            StackSaved: stackSaved,
            Deployed: deployed,
            DeployError: deployError,
            Warnings: warnings);
    }

    private static string ResolvePlaintextValue(ComposeDocument doc, Dictionary<string, string> envMap, StackMigrateItemRequest item)
    {
        if (item.ServiceName != "*" && doc.Services.TryGetValue(item.ServiceName, out var svc)
            && svc.Environment.TryGetValue(item.Key, out var rawVal))
        {
            var interp = EnvInterpRegex.Match(rawVal.Trim());
            if (interp.Success)
            {
                if (envMap.TryGetValue(interp.Groups[1].Value, out var ev)) return ev;
                if (interp.Groups[2].Success) return interp.Groups[2].Value;
            }
            if (!string.IsNullOrEmpty(rawVal)) return rawVal;
        }
        return envMap.TryGetValue(item.Key, out var direct) ? direct : string.Empty;
    }

    internal static string StripEnvKeys(string envContent, HashSet<string> keys)
    {
        if (string.IsNullOrEmpty(envContent) || keys.Count == 0) return envContent;
        var nl = envContent.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n";
        var lines = envContent.Replace("\r\n", "\n").Split('\n');
        var kept = new List<string>(lines.Length);

        foreach (var raw in lines)
        {
            var trimmed = raw.Trim();
            if (trimmed.Length == 0 || trimmed.StartsWith('#'))
            {
                kept.Add(raw);
                continue;
            }
            var check = trimmed.StartsWith("export ", StringComparison.Ordinal) ? trimmed[7..].TrimStart() : trimmed;
            var eq = check.IndexOf('=');
            if (eq > 0 && keys.Contains(check[..eq].Trim()))
                continue;
            kept.Add(raw);
        }
        return string.Join(nl, kept);
    }

    internal static string RewriteComposeYaml(string yaml, List<StackMigrateItemRequest> items, List<string> warnings)
    {
        if (string.IsNullOrWhiteSpace(yaml) || items.Count == 0) return yaml;

        var nl = yaml.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n";
        var lines = yaml.Replace("\r\n", "\n").Split('\n').ToList();
        var topSecretsToAdd = new Dictionary<string, (string Scope, string SecretName)>(StringComparer.Ordinal);

        // Locate top-level `services:` line.
        var servicesIdx = FindRootSectionLine(lines, "services");
        if (servicesIdx >= 0)
        {
            var servicesIndent = LeadingSpaces(lines[servicesIdx]);
            var itemsByService = items.Where(i => i.ServiceName != "*").GroupBy(i => i.ServiceName, StringComparer.Ordinal).ToList();

            foreach (var grp in itemsByService)
            {
                var (svcStart, svcEnd, svcPropIndent) = FindServiceBlock(lines, servicesIdx, servicesIndent, grp.Key);
                if (svcStart < 0)
                {
                    warnings.Add($"Could not locate YAML block for service '{grp.Key}'.");
                    continue;
                }

                // Rewrite/remove items in `environment:` block
                var itemMap = grp.ToDictionary(i => i.Key, i => i, StringComparer.Ordinal);
                RewriteServiceEnvironment(lines, svcStart, ref svcEnd, svcPropIndent, itemMap);

                // Ensure service `secrets:` block contains every migrated secret reference
                var secretEntries = grp.Select(item =>
                {
                    var secName = VaultService.ValidateSecretName(string.IsNullOrWhiteSpace(item.SecretName) ? item.Key.ToLowerInvariant() : item.SecretName);
                    var refAlias = SanitizeComposeAlias(secName);
                    var targetFile = !string.IsNullOrWhiteSpace(item.TargetPath)
                        ? (item.TargetPath!.StartsWith("/run/secrets/", StringComparison.Ordinal)
                            ? item.TargetPath["/run/secrets/".Length..]
                            : item.TargetPath)
                        : secName.ToLowerInvariant();
                    var scope = string.Equals(item.Scope, "global", StringComparison.OrdinalIgnoreCase) ? "global" : "stack";
                    topSecretsToAdd[refAlias] = (scope, secName);
                    return (Alias: refAlias, Target: targetFile, EnvBridgeKey: item.Mode == "env_bridge" ? (string.IsNullOrWhiteSpace(item.EnvVarName) ? item.Key : item.EnvVarName) : null);
                }).DistinctBy(x => (x.Alias, x.Target, x.EnvBridgeKey)).ToList();

                InsertServiceSecrets(lines, svcStart, svcEnd, svcPropIndent, secretEntries);
            }

            // Handle standalone env_file (`*`) items at top-level secrets registry
            foreach (var item in items.Where(i => i.ServiceName == "*"))
            {
                var secName = VaultService.ValidateSecretName(string.IsNullOrWhiteSpace(item.SecretName) ? item.Key.ToLowerInvariant() : item.SecretName);
                var refAlias = SanitizeComposeAlias(secName);
                var scope = string.Equals(item.Scope, "global", StringComparison.OrdinalIgnoreCase) ? "global" : "stack";
                topSecretsToAdd[refAlias] = (scope, secName);
            }
        }

        if (topSecretsToAdd.Count > 0)
            InsertTopLevelSecrets(lines, topSecretsToAdd);

        return string.Join(nl, lines);
    }

    private static int FindRootSectionLine(List<string> lines, string key)
    {
        for (int i = 0; i < lines.Count; i++)
        {
            var t = lines[i].Trim();
            if (t.StartsWith('#') || t.Length == 0) continue;
            if (LeadingSpaces(lines[i]) == 0 && Regex.IsMatch(t, $"^{Regex.Escape(key)}\\s*:"))
                return i;
        }
        return -1;
    }

    private static (int Start, int End, int ChildIndent) FindServiceBlock(
        List<string> lines, int servicesIdx, int servicesIndent, string serviceName)
    {
        var svcIndent = -1;
        for (int i = servicesIdx + 1; i < lines.Count; i++)
        {
            var raw = lines[i];
            var trim = raw.Trim();
            if (trim.Length == 0 || trim.StartsWith('#')) continue;
            var indent = LeadingSpaces(raw);
            if (indent <= servicesIndent) break;
            if (svcIndent < 0) svcIndent = indent;
            if (indent == svcIndent && Regex.IsMatch(trim, $"^{Regex.Escape(serviceName)}\\s*:"))
            {
                var end = i + 1;
                var childIndent = -1;
                while (end < lines.Count)
                {
                    var nextTrim = lines[end].Trim();
                    if (nextTrim.Length > 0 && !nextTrim.StartsWith('#'))
                    {
                        var ni = LeadingSpaces(lines[end]);
                        if (ni <= svcIndent) break;
                        if (childIndent < 0) childIndent = ni;
                    }
                    end++;
                }
                return (i, end, childIndent > 0 ? childIndent : svcIndent + 2);
            }
        }
        return (-1, -1, 4);
    }

    private static void RewriteServiceEnvironment(
        List<string> lines, int svcStart, ref int svcEnd, int svcPropIndent,
        Dictionary<string, StackMigrateItemRequest> itemMap)
    {
        var envIdx = -1;
        for (int i = svcStart + 1; i < svcEnd; i++)
        {
            var t = lines[i].Trim();
            if (t.Length == 0 || t.StartsWith('#')) continue;
            if (LeadingSpaces(lines[i]) == svcPropIndent && Regex.IsMatch(t, @"^environment\s*:"))
            {
                envIdx = i;
                break;
            }
        }
        if (envIdx < 0) return;

        var envEnd = envIdx + 1;
        while (envEnd < svcEnd)
        {
            var t = lines[envEnd].Trim();
            if (t.Length > 0 && !t.StartsWith('#') && LeadingSpaces(lines[envEnd]) <= svcPropIndent)
                break;
            envEnd++;
        }

        int remainingChildren = 0;
        for (int i = envEnd - 1; i > envIdx; i--)
        {
            var raw = lines[i];
            var trim = raw.Trim();
            if (trim.Length == 0 || trim.StartsWith('#')) continue;
            var indentStr = new string(' ', LeadingSpaces(raw));

            // List syntax: `- KEY=VALUE` or `- "KEY=VALUE"` or `- KEY`
            if (trim.StartsWith("- ", StringComparison.Ordinal))
            {
                var body = trim[2..].Trim();
                var unquoted = body.Length >= 2 && ((body[0] == '"' && body[^1] == '"') || (body[0] == '\'' && body[^1] == '\''))
                    ? body[1..^1]
                    : body;
                var eq = unquoted.IndexOf('=');
                var k = (eq > 0 ? unquoted[..eq] : unquoted).Trim();
                if (itemMap.TryGetValue(k, out var item))
                {
                    if (item.Mode == "file_env")
                    {
                        var fileKey = string.IsNullOrWhiteSpace(item.FileEnvKey) ? k + "_FILE" : item.FileEnvKey!;
                        var targetFile = ResolveSecretTargetPath(item);
                        lines[i] = $"{indentStr}- {fileKey}={targetFile}";
                        remainingChildren++;
                    }
                    else
                    {
                        lines.RemoveAt(i);
                        svcEnd--;
                    }
                }
                else
                {
                    remainingChildren++;
                }
                continue;
            }

            // Mapping syntax: `KEY: value`
            var colon = trim.IndexOf(':');
            if (colon > 0)
            {
                var k = trim[..colon].Trim();
                if (itemMap.TryGetValue(k, out var item))
                {
                    if (item.Mode == "file_env")
                    {
                        var fileKey = string.IsNullOrWhiteSpace(item.FileEnvKey) ? k + "_FILE" : item.FileEnvKey!;
                        var targetFile = ResolveSecretTargetPath(item);
                        lines[i] = $"{indentStr}{fileKey}: {targetFile}";
                        remainingChildren++;
                    }
                    else
                    {
                        lines.RemoveAt(i);
                        svcEnd--;
                    }
                }
                else
                {
                    remainingChildren++;
                }
            }
        }

        if (remainingChildren == 0)
        {
            lines.RemoveAt(envIdx);
            svcEnd--;
        }
    }

    private static string ResolveSecretTargetPath(StackMigrateItemRequest item)
    {
        if (!string.IsNullOrWhiteSpace(item.TargetPath))
            return item.TargetPath!.StartsWith('/') ? item.TargetPath! : "/run/secrets/" + item.TargetPath!;
        var secName = VaultService.ValidateSecretName(string.IsNullOrWhiteSpace(item.SecretName) ? item.Key.ToLowerInvariant() : item.SecretName);
        return "/run/secrets/" + secName.ToLowerInvariant();
    }

    private static void InsertServiceSecrets(
        List<string> lines, int svcStart, int svcEnd, int svcPropIndent,
        List<(string Alias, string Target, string? EnvBridgeKey)> entries)
    {
        if (entries.Count == 0) return;

        var secIdx = -1;
        for (int i = svcStart + 1; i < svcEnd; i++)
        {
            var t = lines[i].Trim();
            if (t.Length == 0 || t.StartsWith('#')) continue;
            if (LeadingSpaces(lines[i]) == svcPropIndent && Regex.IsMatch(t, @"^secrets\s*:"))
            {
                secIdx = i;
                break;
            }
        }

        var propPad = new string(' ', svcPropIndent);
        var itemPad = new string(' ', svcPropIndent + 2);
        var subPad = new string(' ', svcPropIndent + 4);

        var formattedLines = new List<string>();
        foreach (var entry in entries)
        {
            if (string.IsNullOrWhiteSpace(entry.EnvBridgeKey)
                && string.Equals(entry.Alias, entry.Target, StringComparison.Ordinal))
            {
                formattedLines.Add($"{itemPad}- {entry.Alias}");
            }
            else
            {
                formattedLines.Add($"{itemPad}- source: {entry.Alias}");
                formattedLines.Add($"{subPad}target: {entry.Target}");
                if (!string.IsNullOrWhiteSpace(entry.EnvBridgeKey))
                    formattedLines.Add($"{subPad}x-vault-env: {entry.EnvBridgeKey}");
            }
        }

        if (secIdx >= 0)
        {
            var insertAt = secIdx + 1;
            var existingText = new HashSet<string>(StringComparer.Ordinal);
            while (insertAt < svcEnd)
            {
                var t = lines[insertAt].Trim();
                if (t.Length > 0 && !t.StartsWith('#') && LeadingSpaces(lines[insertAt]) <= svcPropIndent)
                    break;
                existingText.Add(t);
                insertAt++;
            }

            foreach (var entry in entries)
            {
                if (existingText.Contains($"- {entry.Alias}") || existingText.Contains($"- source: {entry.Alias}"))
                    continue;
                if (string.IsNullOrWhiteSpace(entry.EnvBridgeKey)
                    && string.Equals(entry.Alias, entry.Target, StringComparison.Ordinal))
                {
                    lines.Insert(insertAt++, $"{itemPad}- {entry.Alias}");
                }
                else
                {
                    lines.Insert(insertAt++, $"{itemPad}- source: {entry.Alias}");
                    lines.Insert(insertAt++, $"{subPad}target: {entry.Target}");
                    if (!string.IsNullOrWhiteSpace(entry.EnvBridgeKey))
                        lines.Insert(insertAt++, $"{subPad}x-vault-env: {entry.EnvBridgeKey}");
                }
            }
        }
        else
        {
            var insertAt = svcEnd;
            while (insertAt > svcStart + 1 && string.IsNullOrWhiteSpace(lines[insertAt - 1]))
                insertAt--;
            lines.Insert(insertAt++, $"{propPad}secrets:");
            foreach (var fl in formattedLines)
                lines.Insert(insertAt++, fl);
        }
    }

    private static void InsertTopLevelSecrets(
        List<string> lines,
        Dictionary<string, (string Scope, string SecretName)> topSecrets)
    {
        var secRoot = FindRootSectionLine(lines, "secrets");
        if (secRoot >= 0)
        {
            var insertAt = secRoot + 1;
            var existingKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            while (insertAt < lines.Count)
            {
                var raw = lines[insertAt];
                var t = raw.Trim();
                if (t.Length > 0 && !t.StartsWith('#') && LeadingSpaces(raw) == 0)
                    break;
                var colon = t.IndexOf(':');
                if (colon > 0 && LeadingSpaces(raw) == 2)
                    existingKeys.Add(t[..colon].Trim());
                insertAt++;
            }
            foreach (var (alias, info) in topSecrets)
            {
                if (existingKeys.Contains(alias)) continue;
                var xVault = info.Scope == "global" ? $"global:{info.SecretName}" : info.SecretName;
                lines.Insert(insertAt++, $"  {alias}:");
                lines.Insert(insertAt++, $"    x-vault: {xVault}");
            }
        }
        else
        {
            if (lines.Count > 0 && !string.IsNullOrWhiteSpace(lines[^1]))
                lines.Add(string.Empty);
            lines.Add("secrets:");
            foreach (var (alias, info) in topSecrets)
            {
                var xVault = info.Scope == "global" ? $"global:{info.SecretName}" : info.SecretName;
                lines.Add($"  {alias}:");
                lines.Add($"    x-vault: {xVault}");
            }
        }
    }

    private static string SanitizeComposeAlias(string secretName)
    {
        var clean = Regex.Replace(secretName.Trim().ToLowerInvariant(), "[^a-z0-9_.-]+", "_").Trim('_');
        return string.IsNullOrEmpty(clean) ? "secret" : clean;
    }

    private static int LeadingSpaces(string s)
    {
        int c = 0;
        while (c < s.Length && s[c] == ' ') c++;
        return c;
    }
}
