// File: src/eh.DockManager.Server/Models/DomainModels.cs
using System.Text.Json.Serialization;

namespace eh.DockManager.Server.Models;

/// <summary>
/// Global constants shared across the control plane.
/// </summary>
public static class EhConstants
{
    /// <summary>Root data directory. Override with the <c>EHDM_DATA_DIR</c> environment variable.</summary>
    public static readonly string DataDir =
        Environment.GetEnvironmentVariable("EHDM_DATA_DIR") is { Length: > 0 } dir ? dir : "/data";

    public static readonly string DbPath = Path.Combine(DataDir, "dockmanager.db");
    public static readonly string StacksDir = Path.Combine(DataDir, "stacks");
    public static readonly string CertsDir = Path.Combine(DataDir, "certs");
    public static readonly string MasterKeyPath = Path.Combine(DataDir, ".master.key");
    public static readonly string KeysDir = Path.Combine(DataDir, "keys");
    public static readonly string SecretsDir =
        Environment.GetEnvironmentVariable("EHDM_SECRETS_DIR") is { Length: > 0 } sdir ? sdir : "/run/ehdm-secrets";
    public static readonly string HostSecretsDir =
        Environment.GetEnvironmentVariable("EHDM_HOST_SECRETS_DIR") is { Length: > 0 } hsdir ? hsdir : SecretsDir;
    public const string ActorLabel = "eh.dockmanager.actor";
    public const string ActorDetailLabel = "eh.dockmanager.actor_detail";
    public const string ConfigHashLabel = "eh.dockmanager.config_hash";
    public const string ComposeProjectLabel = "com.docker.compose.project";
    public const string ComposeServiceLabel = "com.docker.compose.service";
    public const string DefaultPortalDomain = "dock.lan";
    public const string SamlReplayCacheKey = "__Host-eh_saml_req";
    public const string AdminSessionCookie = "__Host-eh_session";
    public const string MtlsHeader = "X-EHDM-Client-Cert";

    /// <summary>Ports probed by the auto-discovery engine.</summary>
    public static readonly int[] DiscoverablePorts =
    {
        80, 443, 3000, 5000, 8000, 8080, 8096, 8123, 9000, 32400
    };
}

/// <summary>Role hierarchy for access control.</summary>
public enum UserRole
{
    Pending = 0,
    Viewer = 1,
    Admin = 2
}

/// <summary>How a user account was created.</summary>
public enum IdentityProvider
{
    Local = 0,
    Google = 1,
    Microsoft = 2,
    Saml = 3
}

/// <summary>Authentication mode enforced on a portal application route.</summary>
public enum PortalAuthMode
{
    Public = 0,
    Sso = 1,
    Admin = 2
}

/// <summary>Scale-to-zero autoscale behaviour for a portal app.</summary>
public enum AutoscaleMode
{
    None = 0,
    Idle15m = 1,
    Idle1h = 2
}

/// <summary>Transport used to reach a Docker host.</summary>
public enum DockerHostKind
{
    UnixSocket = 0,
    HttpsMutualTls = 1,
    AgentMtls = 2
}

/// <summary>Provenance actor that performed an operation.</summary>
public enum ActorKind
{
    WebUi = 0,
    Mcp = 1,
    Updater = 2,
    Cli = 3,
    System = 4,
    Container = 5
}

/// <summary>Webhook destination flavour.</summary>
public enum WebhookKind
{
    Discord = 0,
    Telegram = 1,
    Slack = 2,
    Ntfy = 3,
    Gotify = 4,
    GenericHmac = 5
}

/// <summary>Lifecycle state of a compose stack.</summary>
public enum StackState
{
    Unknown = 0,
    Running = 1,
    Partial = 2,
    Stopped = 3,
    Degraded = 4
}

public sealed class User
{
    public long Id { get; set; }
    public string Username { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;
    public UserRole Role { get; set; } = UserRole.Pending;
    public IdentityProvider Provider { get; set; } = IdentityProvider.Local;

    [JsonIgnore]
    public string? PasswordHash { get; set; }

    [JsonIgnore]
    public string? PasswordSalt { get; set; }

    [JsonIgnore]
    public string? TotpSecret { get; set; }

    public bool TotpEnabled { get; set; }
    public bool Disabled { get; set; }
    public bool Approved { get; set; }
    public long? CustomRoleId { get; set; }
    public string? DisplayName { get; set; }
    public string? AvatarUrl { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? LastLoginAt { get; set; }
}

public sealed class Passkey
{
    public long Id { get; set; }
    public long UserId { get; set; }
    public string Name { get; set; } = "Passkey";
    public byte[] CredentialId { get; set; } = Array.Empty<byte>();
    public byte[] PublicKey { get; set; } = Array.Empty<byte>();
    public long SignCount { get; set; }
    public Guid AaGuid { get; set; }
    public uint[] Transports { get; set; } = Array.Empty<uint>();
    public bool UserVerified { get; set; }
    public bool BackupEligible { get; set; }
    public bool BackupState { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? LastUsedAt { get; set; }
}

public sealed class SamlSeenAssertion
{
    public string Id { get; set; } = string.Empty;
    public string? ResponseId { get; set; }
    public string Issuer { get; set; } = string.Empty;
    public DateTimeOffset NotOnOrAfter { get; set; }
    public DateTimeOffset SeenAt { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class Registry
{
    public long Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public string Url { get; set; } = "https://index.docker.io/v1/";
    public string? Username { get; set; }

    [JsonIgnore]
    public string? EncryptedPassword { get; set; }

    public bool IgnoreSslErrors { get; set; }
    public bool IsDefault { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class DockerHost
{
    public long Id { get; set; }
    public string Name { get; set; } = "local";
    public DockerHostKind Kind { get; set; } = DockerHostKind.UnixSocket;
    public string Endpoint { get; set; } = "unix:///var/run/docker.sock";
    public bool Enabled { get; set; } = true;

    [JsonIgnore]
    public string? ClientCertPem { get; set; }

    [JsonIgnore]
    public string? ClientKeyPem { get; set; }

    public string? CaCertPem { get; set; }
    public string? WakeOnLanMac { get; set; }
    public string? WakeOnLanBroadcast { get; set; } = "255.255.255.255";
    public int WakeOnLanPort { get; set; } = 9;
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? LastSeenAt { get; set; }
    public string? LastError { get; set; }
}

public sealed class KubeCluster
{
    public long Id { get; set; }
    public string Name { get; set; } = "default";
    public bool Enabled { get; set; } = true;

    [JsonIgnore]
    public string? KubeConfigYaml { get; set; }

    [JsonIgnore]
    public string? Token { get; set; }

    [JsonIgnore]
    public string? ClientCertPem { get; set; }

    [JsonIgnore]
    public string? ClientKeyPem { get; set; }

    public string? CaCertPem { get; set; }
    public string ServerUrl { get; set; } = string.Empty;
    public string? Context { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? LastSeenAt { get; set; }
    public string? LastError { get; set; }
}

public sealed class WeeklyScheduleSlot
{
    public int Day { get; set; } // 0 = Sunday .. 5 = Friday .. 6 = Saturday
    public string Time { get; set; } = "04:00"; // HH:mm (24h local time)
}

public sealed class SelfUpdateConfig
{
    public bool Enabled { get; set; }
    public int IntervalMinutes { get; set; } = 1440; // 1440 = daily, 10080 = weekly
    public string DailyTime { get; set; } = "04:00";
    public List<WeeklyScheduleSlot>? Schedule { get; set; }
    public bool PruneOldImages { get; set; } = true;
    public int KeepRollbackImages { get; set; } = 2;
    public DateTimeOffset? LastCheckedAt { get; set; }
    public bool? LastUpdateFound { get; set; }
    public DateTimeOffset? LastUpdatedAt { get; set; }
    public DateTimeOffset? LastRollbackAt { get; set; }
    public bool? LastPreviousImageDeleted { get; set; }
    public DateTimeOffset? LastPreviousImageDeletedAt { get; set; }
    public string? LastPreviousImageId { get; set; }
    public DateTimeOffset? ScheduleBaselineAt { get; set; }
    public string? LastError { get; set; }
    public bool UpdateAvailable { get; set; }
    public string? CurrentImageId { get; set; }
    public string? LatestImageId { get; set; }
    public string? LatestVersion { get; set; }
    public string? ImageName { get; set; }
}

public sealed class StackMeta
{
    public string Name { get; set; } = string.Empty;
    public StackState State { get; set; } = StackState.Unknown;
    public bool AutoUpdateEnabled { get; set; }
    public int AutoUpdateIntervalMinutes { get; set; } = 1440;
    public List<WeeklyScheduleSlot>? AutoUpdateSchedule { get; set; }
    public bool PruneOldImages { get; set; } = true;
    public int KeepRollbackImages { get; set; } = 2;
    public bool RollbackOnFailure { get; set; } = true;
    public int StartDelayAfterRebootSeconds { get; set; }
    public string? ConfigHash { get; set; }
    public string? LastError { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? LastDeployedAt { get; set; }
    public DateTimeOffset? LastUpdateCheckAt { get; set; }
    public bool? LastUpdateFound { get; set; }
    public DateTimeOffset? LastUpdatedAt { get; set; }
    public DateTimeOffset? LastRollbackAt { get; set; }
    public bool? LastPreviousImageDeleted { get; set; }
    public DateTimeOffset? LastPreviousImageDeletedAt { get; set; }
    public string? LastPreviousImageId { get; set; }
    public DateTimeOffset? ScheduleBaselineAt { get; set; }
    public int UpdateCount { get; set; }
    public int RollbackCount { get; set; }
}

public sealed class PortalApp
{
    public long Id { get; set; }
    public string Subdomain { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string? Icon { get; set; }
    public string Category { get; set; } = "Apps";
    public PortalAuthMode Auth { get; set; } = PortalAuthMode.Sso;
    public AutoscaleMode Autoscale { get; set; } = AutoscaleMode.None;
    public bool Hidden { get; set; }
    public bool DisableOpen { get; set; }
    public bool Manual { get; set; }
    public bool AutoDiscovered { get; set; }
    public int? TargetPort { get; set; }
    public string TargetScheme { get; set; } = "http";
    public bool IgnoreSslErrors { get; set; }
    public string? ExpectedHost { get; set; }
    public string? ContainerId { get; set; }
    public string? ContainerName { get; set; }
    public string? StackName { get; set; }
    public long? HostId { get; set; }
    public string? ExternalUrl { get; set; }
    public int SortOrder { get; set; }
    public string? Notes { get; set; }
    /// <summary>Optional comma-separated IP/CIDR allowlist or <c>lan</c> shortcut. Empty = allow all.</summary>
    public string? IpAllowlist { get; set; }
    /// <summary>Optional newline-separated <c>Header: Value</c> request headers added by YARP.</summary>
    public string? CustomRequestHeaders { get; set; }
    /// <summary>Optional newline-separated <c>Header: Value</c> response headers added by YARP.</summary>
    public string? CustomResponseHeaders { get; set; }
    /// <summary>Optional extra path prefix stripped before forwarding.</summary>
    public string? StripPrefix { get; set; }
    /// <summary>Optional per-IP per-minute rate limit (0 = disabled).</summary>
    public int RateLimitPerMinute { get; set; }
    /// <summary>Optional synthetic uptime probing opt-in for this portal app (default false).</summary>
    public bool UptimeCheckEnabled { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? UpdatedAt { get; set; }
}

/// <summary>Global optional synthetic uptime probe settings for Portal apps (off by default).</summary>
public sealed class PortalUptimeConfig
{
    public bool Enabled { get; set; }
    public int IntervalSeconds { get; set; } = 60;
    public int TimeoutSeconds { get; set; } = 5;
    public bool NotifyOnDown { get; set; } = true;
    public bool NotifyOnRecover { get; set; } = true;
}

public sealed record PortalUptimeSample(DateTimeOffset Timestamp, bool Up, int StatusCode, int LatencyMs);

public sealed record PortalAppUptimeSummary(
    string Subdomain,
    bool Up,
    double UptimePercent,
    int? LastStatusCode,
    int? LastLatencyMs,
    DateTimeOffset? LastCheckedAt,
    List<PortalUptimeSample> Samples);

/// <summary>Optional per-stack GitOps sync configuration (off by default).</summary>
public sealed class StackGitOpsConfig
{
    public bool Enabled { get; set; }
    public string RepoUrl { get; set; } = string.Empty;
    public string Branch { get; set; } = "main";
    public string FilePath { get; set; } = "docker-compose.yml";
    public int PollIntervalMinutes { get; set; } = 15;
    /// <summary>When false, drift is detected and shown for manual review; when true, remote changes auto-deploy.</summary>
    public bool AutoDeploy { get; set; }

    [JsonIgnore]
    public string? AuthTokenEncrypted { get; set; }
    [JsonIgnore]
    public string? WebhookSecretEncrypted { get; set; }

    // Write-only fields accepted on PUT; cleared before persisting.
    public string? AuthToken { get; set; }
    public string? WebhookSecret { get; set; }

    public bool HasAuthToken => !string.IsNullOrWhiteSpace(AuthTokenEncrypted);
    public bool HasWebhookSecret => !string.IsNullOrWhiteSpace(WebhookSecretEncrypted);

    public DateTimeOffset? LastCheckedAt { get; set; }
    public DateTimeOffset? LastSyncedAt { get; set; }
    public string? LastRemoteHash { get; set; }
    public bool HasDrift { get; set; }
    public string? LastError { get; set; }
}

public sealed class Webhook
{
    public long Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public WebhookKind Kind { get; set; }
    public string Url { get; set; } = string.Empty;
    public string? ChatId { get; set; }

    [JsonIgnore]
    public string? Secret { get; set; }

    public bool Enabled { get; set; } = true;
    public string Events { get; set; } = "stack.deploy,stack.update,stack.rollback,cve.alert,user.pending";
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? LastFiredAt { get; set; }
    public string? LastStatus { get; set; }
}

public sealed class McpApiKey
{
    public long Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public string Prefix { get; set; } = string.Empty;

    [JsonIgnore]
    public string TokenHash { get; set; } = string.Empty;

    public string Scopes { get; set; } = "read,write";
    public bool Enabled { get; set; } = true;
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? LastUsedAt { get; set; }
}

public sealed class AuditLog
{
    public long Id { get; set; }
    public ActorKind Actor { get; set; } = ActorKind.System;
    public string? ActorDetail { get; set; }
    public string Action { get; set; } = string.Empty;
    public string? Target { get; set; }
    public string? Detail { get; set; }
    public bool Success { get; set; } = true;
    public DateTimeOffset Timestamp { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class OidcProviderConfig
{
    public string Provider { get; set; } = "google"; // google | microsoft
    public bool Enabled { get; set; }
    public string ClientId { get; set; } = string.Empty;
    public string? ClientSecret { get; set; }
    public string? Authority { get; set; }
    public string? TenantId { get; set; }
    public string? DisplayName { get; set; }
}

public sealed class SamlSpConfig
{
    public bool Enabled { get; set; }
    public string EntityId { get; set; } = "https://dock.lan/saml2";
    public string IdpMetadataUrl { get; set; } = string.Empty;
    public string? IdpMetadataXml { get; set; }
    public string? IdpEntityId { get; set; }
    public string? IdpSsoUrl { get; set; }
    public bool WantAssertionsSigned { get; set; } = true;
    public string? SpSigningCertPfxBase64 { get; set; }
    public string? SpSigningCertPassword { get; set; }
    public string AttributeEmail { get; set; } = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress";
    public string AttributeName { get; set; } = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name";
    public string AttributeGroups { get; set; } = "http://schemas.xmlsoap.org/claims/Group";
    public string AdminGroup { get; set; } = "dockmanager-admins";
    public string ViewerGroup { get; set; } = "dockmanager-viewers";
}

public sealed class SamlAllowedSp
{
    public string EntityId { get; set; } = string.Empty;
    public string AcsUrl { get; set; } = string.Empty;
}

public sealed class SamlIdpConfig
{
    public bool Enabled { get; set; }
    public string EntityId { get; set; } = "https://dock.lan/saml/idp";
    public string SsoUrl { get; set; } = "https://dock.lan/api/saml/idp/sso";
    public int AssertionLifetimeMinutes { get; set; } = 5;
    public List<SamlAllowedSp> AllowedSps { get; set; } = new();
}

public sealed class AcmeConfig
{
    public bool Enabled { get; set; }
    public string Email { get; set; } = string.Empty;
    public string DirectoryUrl { get; set; } = "https://acme-v02.api.letsencrypt.org/directory";
    /// <summary>Comma-separated domains; the first is the CN and the rest are SANs (supports *.wildcard with dns-01).</summary>
    public string Domain { get; set; } = string.Empty;
    public bool UseStaging { get; set; }

    /// <summary>Challenge mechanism: <c>http-01</c> (default, backward compatible) or <c>dns-01</c>.</summary>
    public string ChallengeType { get; set; } = "http-01";
    /// <summary>DNS-01 provider: cloudflare | route53 | duckdns | digitalocean | porkbun | webhook.</summary>
    public string DnsProvider { get; set; } = "cloudflare";
    /// <summary>Seconds to wait for DNS TXT propagation before notifying the ACME CA (5–300, default 30).</summary>
    public int DnsPropagationSeconds { get; set; } = 30;
    public string? DnsZoneId { get; set; }
    public string? DnsRegion { get; set; }
    public string? DnsWebhookUrl { get; set; }

    [JsonIgnore]
    public string? DnsApiKeyEncrypted { get; set; }
    [JsonIgnore]
    public string? DnsApiSecretEncrypted { get; set; }

    // Write-only fields accepted on PUT; never serialized back in GET responses.
    public string? DnsApiKey { get; set; }
    public string? DnsApiSecret { get; set; }

    public bool HasDnsApiKey => !string.IsNullOrWhiteSpace(DnsApiKeyEncrypted);
    public bool HasDnsApiSecret => !string.IsNullOrWhiteSpace(DnsApiSecretEncrypted);

    /// <summary>Last issuance failure, surfaced in the UI (not a credential).</summary>
    public string? LastError { get; set; }
    public DateTimeOffset? LastIssuedAt { get; set; }
}

/// <summary>Optional scheduled &amp; off-site (S3-compatible) backup configuration. Off by default.</summary>
public sealed class ScheduledBackupConfig
{
    public bool Enabled { get; set; }
    /// <summary>Interval in minutes when not using weekly slots (default 1440 = daily).</summary>
    public int IntervalMinutes { get; set; } = 1440;
    public List<WeeklyScheduleSlot>? Schedule { get; set; }
    /// <summary>Maximum number of local scheduled backup archives to retain (1–90, default 7).</summary>
    public int RetentionCount { get; set; } = 7;
    public string? LocalDirectory { get; set; }
    public bool IncludeVault { get; set; }
    public bool IncludePki { get; set; }

    [JsonIgnore]
    public string? BackupPassphraseEncrypted { get; set; }

    public bool S3Enabled { get; set; }
    public string? S3Endpoint { get; set; }
    public string? S3Bucket { get; set; }
    public string S3Region { get; set; } = "us-east-1";
    public string S3Prefix { get; set; } = "dockmanager-backups/";
    public bool S3ForcePathStyle { get; set; } = true;

    [JsonIgnore]
    public string? S3AccessKeyEncrypted { get; set; }
    [JsonIgnore]
    public string? S3SecretKeyEncrypted { get; set; }

    public bool NotifyOnFailure { get; set; } = true;
    public bool NotifyOnSuccess { get; set; }

    // Write-only fields accepted on PUT; cleared before persisting.
    public string? BackupPassphrase { get; set; }
    public string? S3AccessKey { get; set; }
    public string? S3SecretKey { get; set; }

    public bool HasBackupPassphrase => !string.IsNullOrWhiteSpace(BackupPassphraseEncrypted);
    public bool HasS3Credentials => !string.IsNullOrWhiteSpace(S3AccessKeyEncrypted) && !string.IsNullOrWhiteSpace(S3SecretKeyEncrypted);

    public DateTimeOffset? LastRunAt { get; set; }
    public string? LastStatus { get; set; }
    public string? LastError { get; set; }
    public string? LastFile { get; set; }
    public long? LastBytes { get; set; }
    public string? LastS3Key { get; set; }
}

public sealed class StoredConfig
{
    public string Key { get; set; } = string.Empty;
    public string? Value { get; set; }
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>Persisted auto-update snapshot for per-container rollback.</summary>
public sealed class ContainerImageSnapshot
{
    public long Id { get; set; }
    public string StackName { get; set; } = string.Empty;
    public string ContainerName { get; set; } = string.Empty;
    public string Image { get; set; } = string.Empty;
    public string ImageId { get; set; } = string.Empty;
    public string? PreviousImageId { get; set; }
    public string? ImageTag { get; set; }
    public string? Version { get; set; }
    public DateTimeOffset CapturedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? DeletedAt { get; set; }
}

/// <summary>Durable structured audit entry for update checks, applies, rollbacks, and old-image prunes.</summary>
public sealed class UpdateHistoryEntry
{
    public long Id { get; set; }
    public string TargetKind { get; set; } = "stack"; // "stack" | "self" | "container"
    public string TargetName { get; set; } = string.Empty;
    public long? HostId { get; set; }
    public string EventKind { get; set; } = "check"; // "check" | "update" | "rollback" | "prune"
    public DateTimeOffset CheckedAt { get; set; } = DateTimeOffset.UtcNow;
    public bool UpdateAvailable { get; set; }
    public DateTimeOffset? AppliedAt { get; set; }
    public DateTimeOffset? RolledBackAt { get; set; }
    public string? PreviousImageRef { get; set; }
    public string? PreviousImageId { get; set; }
    public string? NewImageRef { get; set; }
    public string? NewImageId { get; set; }
    public bool PreviousImageDeleted { get; set; }
    public DateTimeOffset? PreviousImageDeletedAt { get; set; }
    public string? DeletedImagesJson { get; set; }
    public string? KeptRollbackImagesJson { get; set; }
    public bool Success { get; set; } = true;
    public string Outcome { get; set; } = "no_update"; // "no_update" | "update_available" | "updated" | "rolled_back" | "pruned" | "failed"
    public string? Detail { get; set; }
    public ActorKind Actor { get; set; } = ActorKind.System;
    public string? ActorDetail { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>Tracked interactive user session stored in SQLite so sessions can be inspected and revoked.</summary>
public sealed class UserSession
{
    public string SessionId { get; set; } = string.Empty;
    public long UserId { get; set; }
    public string Username { get; set; } = string.Empty;
    public string? IpAddress { get; set; }
    public string? UserAgent { get; set; }
    public string AuthMethod { get; set; } = "pwd";
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset LastSeenAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset ExpiresAt { get; set; } = DateTimeOffset.UtcNow.AddHours(12);
    public DateTimeOffset? RevokedAt { get; set; }
}

/// <summary>Enterprise custom role bundling reusable resource:action[:target] scopes.</summary>
public sealed class CustomRole
{
    public long Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public string Scopes { get; set; } = string.Empty;
    public bool IsBuiltIn { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>Enterprise team granting scoped permissions and optionally mapping an external SSO group.</summary>
public sealed class Team
{
    public long Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public long? RoleId { get; set; }
    public string Scopes { get; set; } = string.Empty;
    public string? ExternalGroup { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class TeamMember
{
    public long TeamId { get; set; }
    public long UserId { get; set; }
}

public enum LlmProviderKind
{
    OpenAI = 0,
    Anthropic = 1,
    Gemini = 2,
    OpenRouter = 3,
    LiteLLM = 4,
    Ollama = 5,
    Bedrock = 6
}

/// <summary>Configured LLM provider connection for contextual AI assistance.</summary>
public sealed class LlmProviderConfig
{
    public long Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public LlmProviderKind Kind { get; set; } = LlmProviderKind.OpenAI;
    public string? BaseUrl { get; set; }
    public string Model { get; set; } = string.Empty;
    public string? Region { get; set; }
    public string? AccessKeyId { get; set; }

    [JsonIgnore]
    public string? EncryptedApiKey { get; set; }

    [JsonIgnore]
    public string? EncryptedSecretKey { get; set; }

    [JsonIgnore]
    public string? EncryptedSessionToken { get; set; }

    public bool IsDefault { get; set; }
    public bool Enabled { get; set; } = true;
    public bool AllowToolExecution { get; set; } = true;
    public string McpScopeCap { get; set; } = "*:read";
    public int MaxToolSteps { get; set; } = 5;
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? UpdatedAt { get; set; }
}

/// <summary>Organization-wide AI safety, guardrail, and limitation policy stored in SQLite settings.</summary>
public sealed class AiGuardrailsConfig
{
    public bool Enabled { get; set; } = true;
    public bool AllowNonAdminUsers { get; set; }
    public bool ReadOnlyMode { get; set; }
    public bool BlockDestructiveTools { get; set; }
    public bool RequireApprovalForWrites { get; set; } = true;
    public bool RequireTotpForDestructive { get; set; } = true;
    public bool RedactSecretsInPrompts { get; set; } = true;
    public int MaxToolStepsCap { get; set; } = 5;
    public int MaxMessagesPerConversation { get; set; } = 16;
    public int MaxPromptChars { get; set; } = 8000;
    public int MaxOutputTokensPerCall { get; set; } = 2048;
    public long DailyTokenBudgetOrg { get; set; }
    public long DailyTokenBudgetPerUser { get; set; }
    public long MonthlyTokenBudgetOrg { get; set; }
    public List<string> BlockedTools { get; set; } = new();
    public string? CustomSystemInstructions { get; set; }

    /// <summary>Cloud metadata / link-local SSRF guard is always enforced on server-side URL validation.</summary>
    public bool BlockCloudMetadataSsrf => true;

    public AiGuardrailsConfig Normalize() => new()
    {
        Enabled = Enabled,
        AllowNonAdminUsers = AllowNonAdminUsers,
        ReadOnlyMode = ReadOnlyMode,
        BlockDestructiveTools = BlockDestructiveTools,
        RequireApprovalForWrites = RequireApprovalForWrites,
        RequireTotpForDestructive = RequireTotpForDestructive,
        RedactSecretsInPrompts = RedactSecretsInPrompts,
        MaxToolStepsCap = Math.Clamp(MaxToolStepsCap, 1, 10),
        MaxMessagesPerConversation = Math.Clamp(MaxMessagesPerConversation, 4, 40),
        MaxPromptChars = Math.Clamp(MaxPromptChars, 500, 32000),
        MaxOutputTokensPerCall = MaxOutputTokensPerCall <= 0 ? 2048 : Math.Clamp(MaxOutputTokensPerCall, 256, 16384),
        DailyTokenBudgetOrg = Math.Clamp(DailyTokenBudgetOrg, 0, 500_000_000),
        DailyTokenBudgetPerUser = Math.Clamp(DailyTokenBudgetPerUser, 0, 100_000_000),
        MonthlyTokenBudgetOrg = Math.Clamp(MonthlyTokenBudgetOrg, 0, 5_000_000_000),
        BlockedTools = (BlockedTools ?? new List<string>())
            .Select(t => (t ?? string.Empty).Trim())
            .Where(t => !string.IsNullOrEmpty(t))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(t => t, StringComparer.OrdinalIgnoreCase)
            .ToList(),
        CustomSystemInstructions = string.IsNullOrWhiteSpace(CustomSystemInstructions)
            ? null
            : (CustomSystemInstructions.Trim().Length > 2000
                ? CustomSystemInstructions.Trim()[..2000]
                : CustomSystemInstructions.Trim())
    };
}

/// <summary>Persisted per-request AI token accounting record stored in SQLite.</summary>
public sealed class AiTokenUsageRecord
{
    public long Id { get; set; }
    public long UserId { get; set; }
    public string Username { get; set; } = string.Empty;
    public long? ProviderId { get; set; }
    public string ProviderName { get; set; } = string.Empty;
    public LlmProviderKind ProviderKind { get; set; }
    public string Model { get; set; } = string.Empty;
    public string Operation { get; set; } = "chat";
    public string View { get; set; } = "dashboard";
    public int PromptTokens { get; set; }
    public int CompletionTokens { get; set; }
    public int CachedTokens { get; set; }
    public int TotalTokens { get; set; }
    public bool IsEstimated { get; set; }
    public int LlmCalls { get; set; } = 1;
    public int ToolCalls { get; set; }
    public long LatencyMs { get; set; }
    public bool Success { get; set; } = true;
    public string? Error { get; set; }
    public DateTimeOffset Timestamp { get; set; } = DateTimeOffset.UtcNow;
}

public sealed record AiUsageSummaryDto(
    long TotalRequests,
    long SuccessfulRequests,
    long FailedRequests,
    long TotalTokens,
    long PromptTokens,
    long CompletionTokens,
    long CachedTokens,
    long EstimatedRequests,
    long TotalToolCalls,
    long AvgLatencyMs,
    double AvgTokensPerRequest);

public sealed record AiUsageBudgetsDto(
    long TodayOrgTokens,
    long DailyTokenBudgetOrg,
    long MonthOrgTokens,
    long MonthlyTokenBudgetOrg,
    long TodayUserTokens,
    long DailyTokenBudgetPerUser);

public sealed record AiUsageBucketDto(
    string BucketStart,
    long Requests,
    long FailedRequests,
    long PromptTokens,
    long CompletionTokens,
    long CachedTokens,
    long TotalTokens);

public sealed record AiUsageProviderBreakdownDto(
    string ProviderName,
    LlmProviderKind ProviderKind,
    long Requests,
    long FailedRequests,
    long PromptTokens,
    long CompletionTokens,
    long CachedTokens,
    long TotalTokens,
    long AvgLatencyMs);

public sealed record AiUsageModelBreakdownDto(
    string Model,
    string ProviderName,
    long Requests,
    long PromptTokens,
    long CompletionTokens,
    long CachedTokens,
    long TotalTokens,
    long AvgLatencyMs);

public sealed record AiUsageUserBreakdownDto(
    string Username,
    long Requests,
    long FailedRequests,
    long TotalTokens,
    long ToolCalls,
    DateTimeOffset LastUsedAt);

public sealed record AiUsageViewBreakdownDto(
    string View,
    long Requests,
    long TotalTokens);

public sealed record AiUsageFacetsDto(
    List<string> Users,
    List<string> Providers,
    List<string> Models);

public sealed record AiUsageRecentPageDto(
    int Total,
    int Limit,
    int Offset,
    List<AiTokenUsageRecord> Items);

public sealed record AiUsageReportDto(
    int Days,
    DateTimeOffset FromUtc,
    DateTimeOffset ToUtc,
    string Granularity,
    AiUsageSummaryDto Summary,
    AiUsageBudgetsDto Budgets,
    List<AiUsageBucketDto> TimeSeries,
    List<AiUsageProviderBreakdownDto> ByProvider,
    List<AiUsageModelBreakdownDto> ByModel,
    List<AiUsageUserBreakdownDto> ByUser,
    List<AiUsageViewBreakdownDto> ByView,
    AiUsageFacetsDto Facets,
    AiUsageRecentPageDto Recent);

/// <summary>Contextual smart recommendation surfaced per page or resource.</summary>
public sealed record RecommendationItem(
    string Id,
    string View,
    string? Target,
    string Severity,
    string Category,
    string Title,
    string Detail,
    string? ActionLabel,
    string? ActionView,
    string? AiPrompt);

/// <summary>Result of a container/image API mutation.</summary>
public sealed record OperationResult(bool Success, string? Message = null, string? Actor = null)
{
    public static OperationResult Ok(string? message = null) => new(true, message);
    public static OperationResult Fail(string message) => new(false, message);
}

/// <summary>A live container metric sample.</summary>
public sealed record ContainerMetric(
    string ContainerId,
    double CpuPercent,
    double MemoryMb,
    double MemoryLimitMb,
    long NetworkRxBytes,
    long NetworkTxBytes,
    DateTimeOffset Timestamp);

/// <summary>SSE-friendly event envelope used by the provenance feed.</summary>
public sealed record ProvenanceEvent(
    string Type,
    string Actor,
    string? ActorDetail,
    string? Target,
    string Message,
    DateTimeOffset Timestamp);

/// <summary>Directory entry for the Tar file browser.</summary>
public sealed record TarEntryInfo(string Name, bool IsDirectory, long Size, DateTimeOffset Modified, string Mode);

/// <summary>Notifier abstraction so workers can emit events without depending on a concrete transport.</summary>
public interface IEventNotifier
{
    Task NotifyAsync(string eventType, string title, string message, CancellationToken ct = default);
    Task NotifyAsync(string eventType, string title, string message, object? payload, CancellationToken ct = default);
}

// ──────────────────────────────────────────────────────────────────────────────
// Built-in Secret Vault models & DTOs
// ──────────────────────────────────────────────────────────────────────────────

public enum VaultSecretKind
{
    Text = 0,
    File = 1,
    KeyValue = 2,
    Template = 3
}

public enum VaultDeliveryTier
{
    Mount = 0,
    PullApi = 1,
    EnvBridge = 2
}

public enum VaultRotationHook
{
    None = 0,
    Sighup = 1,
    Sigusr1 = 2,
    Restart = 3,
    Recreate = 4
}

public enum VaultLeaseAuthType
{
    MtlsCert = 0,
    WrappedToken = 1,
    LeaseToken = 2
}

public enum VaultBackupConflictMode
{
    SkipExisting = 0,
    OverwriteAsNewVersion = 1,
    ReplaceAll = 2
}

public sealed class VaultKeyEnvelope
{
    public long Id { get; set; }
    public string KekId { get; set; } = string.Empty;
    public string Algorithm { get; set; } = "AES-256-GCM";
    public bool SealedMode { get; set; }
    [JsonIgnore] public string WrappedKek { get; set; } = string.Empty;
    [JsonIgnore] public string? PassphraseSalt { get; set; }
    [JsonIgnore] public string? PassphraseVerifier { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? RotatedAt { get; set; }
}

public sealed class VaultSecret
{
    public long Id { get; set; }
    public string Scope { get; set; } = "global"; // "global" | "stack"
    public string? StackName { get; set; }
    public string Name { get; set; } = string.Empty;
    public VaultSecretKind Kind { get; set; } = VaultSecretKind.Text;
    public string? Description { get; set; }
    public string TagsJson { get; set; } = "[]";
    public int CurrentVersion { get; set; } = 1;
    public DateTimeOffset? ExpiresAt { get; set; }
    public int? RotationIntervalDays { get; set; }
    public DateTimeOffset? LastRotatedAt { get; set; }
    public VaultRotationHook DefaultHook { get; set; } = VaultRotationHook.None;
    public string? CreatedBy { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class VaultSecretVersion
{
    public long Id { get; set; }
    public long SecretId { get; set; }
    public int Version { get; set; }
    [JsonIgnore] public string WrappedDek { get; set; } = string.Empty;
    [JsonIgnore] public string EncryptedValue { get; set; } = string.Empty;
    public string ValueSha256 { get; set; } = string.Empty;
    public int ByteLength { get; set; }
    public string? ChangeNote { get; set; }
    public string? CreatedBy { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class VaultBinding
{
    public long Id { get; set; }
    public long SecretId { get; set; }
    public string StackName { get; set; } = string.Empty;
    public string ServiceName { get; set; } = string.Empty;
    public VaultDeliveryTier DeliveryTier { get; set; } = VaultDeliveryTier.Mount;
    public string TargetPath { get; set; } = string.Empty;
    public string? EnvVarName { get; set; }
    public string FileMode { get; set; } = "0444";
    public string? Uid { get; set; }
    public string? Gid { get; set; }
    public VaultRotationHook RotationHook { get; set; } = VaultRotationHook.None;
    public int SyncedVersion { get; set; }
    public DateTimeOffset? LastSyncedAt { get; set; }
    public long? LastHostId { get; set; }
}

public sealed class VaultLease
{
    public string Id { get; set; } = string.Empty;
    public string StackName { get; set; } = string.Empty;
    public string ServiceName { get; set; } = string.Empty;
    public string? ContainerId { get; set; }
    public VaultLeaseAuthType AuthType { get; set; } = VaultLeaseAuthType.MtlsCert;
    [JsonIgnore] public string? TokenHash { get; set; }
    public string? CertSerial { get; set; }
    public bool WrapConsumed { get; set; }
    public string AllowedSecretIdsJson { get; set; } = "[]";
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? LastAccessedAt { get; set; }
    public long AccessCount { get; set; }
}

public sealed record VaultBindingSummaryDto(
    long Id,
    long SecretId,
    string StackName,
    string ServiceName,
    VaultDeliveryTier DeliveryTier,
    string TargetPath,
    string? EnvVarName,
    string FileMode,
    string? Uid,
    string? Gid,
    VaultRotationHook RotationHook,
    int SyncedVersion,
    int CurrentVersion,
    bool Drifted,
    DateTimeOffset? LastSyncedAt,
    long? LastHostId);

public sealed record VaultSecretUsageDto(
    string StackName,
    string ServiceName,
    string ContainerName,
    VaultDeliveryTier DeliveryTier,
    bool Drifted);

public sealed record VaultSecretSummaryDto(
    long Id,
    string Scope,
    string? StackName,
    string Name,
    VaultSecretKind Kind,
    string? Description,
    List<string> Tags,
    int CurrentVersion,
    string ValueSha256Prefix,
    int ByteLength,
    DateTimeOffset? ExpiresAt,
    int? RotationIntervalDays,
    DateTimeOffset? LastRotatedAt,
    VaultRotationHook DefaultHook,
    string? CreatedBy,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt,
    int BindingCount,
    int DriftedBindingCount,
    bool IsExpired,
    bool IsExpiringSoon,
    bool IsRotationDue,
    List<VaultSecretUsageDto>? UsedBy = null);

public sealed record VaultSecretVersionDto(
    long Id,
    int Version,
    string ValueSha256Prefix,
    int ByteLength,
    string? ChangeNote,
    string? CreatedBy,
    DateTimeOffset CreatedAt,
    bool IsCurrent);

public sealed record VaultSecretDetailDto(
    VaultSecretSummaryDto Summary,
    List<VaultSecretVersionDto> Versions,
    List<VaultBindingSummaryDto> Bindings);

public sealed record VaultCertInspectionDto(
    bool IsCertificate,
    string? Subject,
    string? Issuer,
    DateTimeOffset? NotBefore,
    DateTimeOffset? NotAfter,
    List<string> Sans,
    string? Thumbprint);

public sealed record VaultContentValidationDto(
    bool Valid,
    List<string> Errors,
    List<string> Warnings,
    List<string> TemplateReferences,
    VaultCertInspectionDto? Certificate);

public sealed record VaultGenerateRequest(
    string Kind,
    int? Length = null,
    bool IncludeSymbols = true);

public sealed record VaultGenerateResult(
    string Kind,
    string Value,
    string? PublicKey);

public sealed record VaultRevealResult(
    long SecretId,
    string Name,
    string Scope,
    string? StackName,
    int Version,
    VaultSecretKind Kind,
    string Value,
    VaultCertInspectionDto? Certificate);

public sealed record VaultLeaseDto(
    string Id,
    string StackName,
    string ServiceName,
    string? ContainerId,
    VaultLeaseAuthType AuthType,
    string? CertSerial,
    bool WrapConsumed,
    List<long> AllowedSecretIds,
    DateTimeOffset ExpiresAt,
    DateTimeOffset? RevokedAt,
    DateTimeOffset CreatedAt,
    DateTimeOffset? LastAccessedAt,
    long AccessCount,
    bool IsActive);

public sealed record VaultCaRotationStatusDto(
    string CurrentCaSubject,
    string CurrentCaThumbprint,
    string CurrentCaSerial,
    DateTimeOffset CurrentCaNotAfter,
    bool DualCaActive,
    string? PreviousCaThumbprint,
    string? PreviousCaSerial,
    DateTimeOffset? GraceExpiresAt);

public sealed record VaultSettingsDto(
    bool Kv2CompatEnabled,
    int FetchAuditCoalesceSeconds,
    bool RequireTotpForReveal,
    bool WebhookOnReveal,
    bool WebhookOnFetchDenied,
    bool WebhookOnBackupExport,
    bool WebhookOnDelete,
    bool WebhookOnExpiring);

public sealed record VaultStatusDto(
    bool Sealed,
    bool SealedMode,
    string KekId,
    string Algorithm,
    DateTimeOffset? KekCreatedAt,
    DateTimeOffset? KekRotatedAt,
    int TotalSecrets,
    int GlobalSecrets,
    int StackSecrets,
    int ActiveBindings,
    int DriftedBindings,
    int ExpiredSecrets,
    int ExpiringSoonSecrets,
    int ActiveLeases,
    string SecretsDir,
    string HostSecretsDir,
    bool SecretsDirWritable,
    bool SecretsDirIsRamBacked,
    int VaultPort,
    eh.DockManager.Server.Security.ServerCertificateInfo VaultTlsCertificate,
    VaultCaRotationStatusDto CaStatus,
    VaultSettingsDto Settings,
    bool SecretsDirHostMapped = true);

public sealed record VaultSyncResult(
    bool Success,
    string StackName,
    int MaterializedServices,
    int SyncedBindings,
    List<string> HooksExecuted,
    List<string> Warnings);

/// <summary>Stored Compose YAML revision snapshot for stack change history and restore.</summary>
public sealed class StackYamlRevision
{
    public long Id { get; set; }
    public string StackName { get; set; } = string.Empty;
    public int Version { get; set; }
    public string YamlContent { get; set; } = string.Empty;
    public string ContentHash { get; set; } = string.Empty;
    public int ServiceCount { get; set; }
    public int ByteLength { get; set; }
    public ActorKind Actor { get; set; } = ActorKind.WebUi;
    public string? ActorDetail { get; set; }
    public string Source { get; set; } = "save"; // save | import | vault-migrate | restore | baseline | external
    public string? ChangeNote { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}
