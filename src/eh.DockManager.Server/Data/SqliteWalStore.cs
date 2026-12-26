// File: src/eh.DockManager.Server/Data/SqliteWalStore.cs
using System.Data;
using System.Text.Json;
using eh.DockManager.Server.Models;
using eh.DockManager.Server.Security;
using Microsoft.Data.Sqlite;

namespace eh.DockManager.Server.Data;

/// <summary>
/// ACID persistence layer backed by a single SQLite database running in WAL mode.
/// A connection is opened per operation (connection pooling inside SQLite handles reuse)
/// which keeps the store thread-safe without a global lock.
/// </summary>
public sealed class SqliteWalStore
{
    private readonly string _connectionString;
    private readonly string _dbPath;
    private readonly SemaphoreSlim _writeGate = new(1, 1);

    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);

    public SqliteWalStore(string? dbPath = null)
    {
        _dbPath = dbPath ?? EhConstants.DbPath;
        Directory.CreateDirectory(Path.GetDirectoryName(_dbPath)!);
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = _dbPath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Default,
            DefaultTimeout = 10,
            ForeignKeys = true,
            Pooling = true
        }.ToString();
    }

    public string DatabasePath => _dbPath;

    private async Task<SqliteConnection> OpenAsync(CancellationToken ct)
    {
        var conn = new SqliteConnection(_connectionString);
        await conn.OpenAsync(ct).ConfigureAwait(false);
        await using var pragma = conn.CreateCommand();
        pragma.CommandText = "PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 10000; PRAGMA temp_store = MEMORY;";
        await pragma.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        return conn;
    }

    private static Task<SqliteCommand> CmdAsync(SqliteConnection conn, string sql,
        CancellationToken ct, params (string Name, object? Value)[] args)
    {
        var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        foreach (var (name, value) in args)
            cmd.Parameters.AddWithValue(name, value ?? DBNull.Value);
        return Task.FromResult(cmd);
    }

    /// <summary>Creates the schema, enables WAL, and applies durability pragmas.</summary>
    public async Task InitializeAsync(CancellationToken ct = default)
    {
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        var pragma = conn.CreateCommand();
        pragma.CommandText =
            "PRAGMA journal_mode = WAL;" +
            "PRAGMA synchronous = NORMAL;" +
            "PRAGMA foreign_keys = ON;" +
            "PRAGMA busy_timeout = 10000;" +
            "PRAGMA journal_size_limit = 67108864;";
        await pragma.ExecuteNonQueryAsync(ct).ConfigureAwait(false);

        var ddl = conn.CreateCommand();
        ddl.CommandText = Schema;
        await ddl.ExecuteNonQueryAsync(ct).ConfigureAwait(false);

        await EnsureColumnAsync(conn, "Users", "CustomRoleId", "INTEGER", ct).ConfigureAwait(false);
        await EnsureColumnAsync(conn, "StacksMeta", "AutoUpdateSchedule", "TEXT", ct).ConfigureAwait(false);
        await EnsureColumnAsync(conn, "StacksMeta", "StartDelayAfterRebootSeconds", "INTEGER NOT NULL DEFAULT 0", ct).ConfigureAwait(false);
        await EnsureColumnAsync(conn, "StacksMeta", "KeepRollbackImages", "INTEGER NOT NULL DEFAULT 2", ct).ConfigureAwait(false);
        await EnsureColumnAsync(conn, "StacksMeta", "LastUpdateFound", "INTEGER", ct).ConfigureAwait(false);
        await EnsureColumnAsync(conn, "StacksMeta", "LastRollbackAt", "TEXT", ct).ConfigureAwait(false);
        await EnsureColumnAsync(conn, "StacksMeta", "LastPreviousImageDeleted", "INTEGER", ct).ConfigureAwait(false);
        await EnsureColumnAsync(conn, "StacksMeta", "LastPreviousImageDeletedAt", "TEXT", ct).ConfigureAwait(false);
        await EnsureColumnAsync(conn, "StacksMeta", "LastPreviousImageId", "TEXT", ct).ConfigureAwait(false);
        await EnsureColumnAsync(conn, "StacksMeta", "ScheduleBaselineAt", "TEXT", ct).ConfigureAwait(false);
        await EnsureColumnAsync(conn, "ContainerImageSnapshots", "ImageTag", "TEXT", ct).ConfigureAwait(false);
        await EnsureColumnAsync(conn, "ContainerImageSnapshots", "Version", "TEXT", ct).ConfigureAwait(false);
        await EnsureColumnAsync(conn, "ContainerImageSnapshots", "DeletedAt", "TEXT", ct).ConfigureAwait(false);
        await EnsureColumnAsync(conn, "PortalApps", "TargetScheme", "TEXT NOT NULL DEFAULT 'http'", ct).ConfigureAwait(false);
        await EnsureColumnAsync(conn, "PortalApps", "IgnoreSslErrors", "INTEGER NOT NULL DEFAULT 0", ct).ConfigureAwait(false);
        await EnsureColumnAsync(conn, "PortalApps", "ExpectedHost", "TEXT", ct).ConfigureAwait(false);
        await EnsureColumnAsync(conn, "PortalApps", "DisableOpen", "INTEGER NOT NULL DEFAULT 0", ct).ConfigureAwait(false);
        await EnsureColumnAsync(conn, "PortalApps", "IpAllowlist", "TEXT", ct).ConfigureAwait(false);
        await EnsureColumnAsync(conn, "PortalApps", "CustomRequestHeaders", "TEXT", ct).ConfigureAwait(false);
        await EnsureColumnAsync(conn, "PortalApps", "CustomResponseHeaders", "TEXT", ct).ConfigureAwait(false);
        await EnsureColumnAsync(conn, "PortalApps", "StripPrefix", "TEXT", ct).ConfigureAwait(false);
        await EnsureColumnAsync(conn, "PortalApps", "RateLimitPerMinute", "INTEGER NOT NULL DEFAULT 0", ct).ConfigureAwait(false);
        await EnsureColumnAsync(conn, "PortalApps", "UptimeCheckEnabled", "INTEGER NOT NULL DEFAULT 0", ct).ConfigureAwait(false);
        await SeedDefaultRolesAsync(conn, ct).ConfigureAwait(false);
        await PruneEventsOlderThanAsync(DateTimeOffset.UtcNow.AddDays(-7), ct).ConfigureAwait(false);
        await PruneExpiredSessionsAsync(ct).ConfigureAwait(false);
        await PruneHostSamplesAsync(ct).ConfigureAwait(false);
    }

    private static async Task EnsureColumnAsync(SqliteConnection conn, string table, string column, string type, CancellationToken ct)
    {
        await using var check = conn.CreateCommand();
        check.CommandText = $"PRAGMA table_info({table});";
        await using var reader = await check.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            if (string.Equals(reader.GetString(1), column, StringComparison.OrdinalIgnoreCase))
                return;
        }
        await reader.CloseAsync().ConfigureAwait(false);
        await using var alter = conn.CreateCommand();
        alter.CommandText = $"ALTER TABLE {table} ADD COLUMN {column} {type};";
        await alter.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private const string Schema = """
        CREATE TABLE IF NOT EXISTS Config (
            Key         TEXT PRIMARY KEY,
            Value       TEXT,
            UpdatedAt   TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS Events (
            Id          INTEGER PRIMARY KEY AUTOINCREMENT,
            Level       TEXT NOT NULL DEFAULT 'info',
            Kind        TEXT NOT NULL DEFAULT 'system',
            Actor       INTEGER NOT NULL,
            ActorDetail TEXT,
            Action      TEXT NOT NULL,
            Target      TEXT,
            Detail      TEXT,
            Success     INTEGER NOT NULL DEFAULT 1,
            Timestamp   TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS IX_Events_Timestamp ON Events(Timestamp);

        CREATE TABLE IF NOT EXISTS host_samples_10s (
            HostId      INTEGER NOT NULL,
            Timestamp   TEXT NOT NULL,
            Payload     TEXT NOT NULL,
            PRIMARY KEY (HostId, Timestamp)
        );
        CREATE INDEX IF NOT EXISTS IX_HostSamples10s_Ts ON host_samples_10s(Timestamp);

        CREATE TABLE IF NOT EXISTS host_samples_1m (
            HostId      INTEGER NOT NULL,
            Timestamp   TEXT NOT NULL,
            Payload     TEXT NOT NULL,
            PRIMARY KEY (HostId, Timestamp)
        );
        CREATE INDEX IF NOT EXISTS IX_HostSamples1m_Ts ON host_samples_1m(Timestamp);

        CREATE TABLE IF NOT EXISTS Users (
            Id            INTEGER PRIMARY KEY AUTOINCREMENT,
            Username      TEXT NOT NULL UNIQUE,
            Email         TEXT NOT NULL DEFAULT '',
            Role          INTEGER NOT NULL DEFAULT 0,
            Provider      INTEGER NOT NULL DEFAULT 0,
            PasswordHash  TEXT,
            PasswordSalt  TEXT,
            TotpSecret    TEXT,
            TotpEnabled   INTEGER NOT NULL DEFAULT 0,
            Disabled      INTEGER NOT NULL DEFAULT 0,
            Approved      INTEGER NOT NULL DEFAULT 0,
            CustomRoleId  INTEGER,
            DisplayName   TEXT,
            AvatarUrl     TEXT,
            CreatedAt     TEXT NOT NULL,
            LastLoginAt   TEXT
        );
        CREATE INDEX IF NOT EXISTS IX_Users_Email ON Users(Email);

        CREATE TABLE IF NOT EXISTS Passkeys (
            Id            INTEGER PRIMARY KEY AUTOINCREMENT,
            UserId        INTEGER NOT NULL,
            Name          TEXT NOT NULL,
            CredentialId  BLOB NOT NULL UNIQUE,
            PublicKey     BLOB NOT NULL,
            SignCount     INTEGER NOT NULL DEFAULT 0,
            AaGuid        TEXT NOT NULL,
            Transports    TEXT,
            UserVerified  INTEGER NOT NULL DEFAULT 0,
            BackupEligible INTEGER NOT NULL DEFAULT 0,
            BackupState   INTEGER NOT NULL DEFAULT 0,
            CreatedAt     TEXT NOT NULL,
            LastUsedAt    TEXT,
            FOREIGN KEY (UserId) REFERENCES Users(Id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS IX_Passkeys_User ON Passkeys(UserId);

        CREATE TABLE IF NOT EXISTS SamlSeenAssertions (
            Id          TEXT PRIMARY KEY,
            ResponseId  TEXT,
            Issuer      TEXT NOT NULL,
            NotOnOrAfter TEXT NOT NULL,
            SeenAt      TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS IX_SamlSeen_Expiry ON SamlSeenAssertions(NotOnOrAfter);

        CREATE TABLE IF NOT EXISTS Registries (
            Id                INTEGER PRIMARY KEY AUTOINCREMENT,
            Name              TEXT NOT NULL,
            Url               TEXT NOT NULL,
            Username          TEXT,
            EncryptedPassword TEXT,
            IgnoreSslErrors   INTEGER NOT NULL DEFAULT 0,
            IsDefault         INTEGER NOT NULL DEFAULT 0,
            CreatedAt         TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS DockerHosts (
            Id                 INTEGER PRIMARY KEY AUTOINCREMENT,
            Name               TEXT NOT NULL UNIQUE,
            Kind               INTEGER NOT NULL DEFAULT 0,
            Endpoint           TEXT NOT NULL,
            Enabled            INTEGER NOT NULL DEFAULT 1,
            ClientCertPem      TEXT,
            ClientKeyPem       TEXT,
            CaCertPem          TEXT,
            WakeOnLanMac       TEXT,
            WakeOnLanBroadcast TEXT,
            WakeOnLanPort      INTEGER NOT NULL DEFAULT 9,
            CreatedAt          TEXT NOT NULL,
            LastSeenAt         TEXT,
            LastError          TEXT
        );

        CREATE TABLE IF NOT EXISTS KubeClusters (
            Id            INTEGER PRIMARY KEY AUTOINCREMENT,
            Name          TEXT NOT NULL UNIQUE,
            Enabled       INTEGER NOT NULL DEFAULT 1,
            KubeConfigYaml TEXT,
            Token         TEXT,
            ClientCertPem TEXT,
            ClientKeyPem  TEXT,
            CaCertPem     TEXT,
            ServerUrl     TEXT NOT NULL DEFAULT '',
            Context       TEXT,
            CreatedAt     TEXT NOT NULL,
            LastSeenAt    TEXT,
            LastError     TEXT
        );

        CREATE TABLE IF NOT EXISTS StacksMeta (
            Name                    TEXT PRIMARY KEY,
            State                   INTEGER NOT NULL DEFAULT 0,
            AutoUpdateEnabled       INTEGER NOT NULL DEFAULT 0,
            AutoUpdateIntervalMinutes INTEGER NOT NULL DEFAULT 1440,
            AutoUpdateSchedule      TEXT,
            PruneOldImages          INTEGER NOT NULL DEFAULT 1,
            KeepRollbackImages      INTEGER NOT NULL DEFAULT 2,
            RollbackOnFailure       INTEGER NOT NULL DEFAULT 1,
            StartDelayAfterRebootSeconds INTEGER NOT NULL DEFAULT 0,
            ConfigHash              TEXT,
            LastError               TEXT,
            CreatedAt               TEXT NOT NULL,
            LastDeployedAt          TEXT,
            LastUpdateCheckAt       TEXT,
            LastUpdateFound         INTEGER,
            LastUpdatedAt           TEXT,
            LastRollbackAt          TEXT,
            LastPreviousImageDeleted INTEGER,
            LastPreviousImageDeletedAt TEXT,
            LastPreviousImageId     TEXT,
            ScheduleBaselineAt      TEXT,
            UpdateCount             INTEGER NOT NULL DEFAULT 0,
            RollbackCount           INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS PortalApps (
            Id             INTEGER PRIMARY KEY AUTOINCREMENT,
            Subdomain      TEXT NOT NULL UNIQUE,
            Name           TEXT NOT NULL,
            Icon           TEXT,
            Category       TEXT NOT NULL DEFAULT 'Apps',
            Auth           INTEGER NOT NULL DEFAULT 1,
            Autoscale      INTEGER NOT NULL DEFAULT 0,
            Hidden         INTEGER NOT NULL DEFAULT 0,
            DisableOpen    INTEGER NOT NULL DEFAULT 0,
            Manual         INTEGER NOT NULL DEFAULT 0,
            AutoDiscovered INTEGER NOT NULL DEFAULT 0,
            TargetPort      INTEGER,
            TargetScheme    TEXT NOT NULL DEFAULT 'http',
            IgnoreSslErrors INTEGER NOT NULL DEFAULT 0,
            ExpectedHost    TEXT,
            ContainerId     TEXT,
            ContainerName  TEXT,
            StackName      TEXT,
            HostId         INTEGER,
            ExternalUrl    TEXT,
            SortOrder      INTEGER NOT NULL DEFAULT 0,
            Notes          TEXT,
            CreatedAt      TEXT NOT NULL,
            UpdatedAt      TEXT
        );

        CREATE TABLE IF NOT EXISTS Webhooks (
            Id           INTEGER PRIMARY KEY AUTOINCREMENT,
            Name         TEXT NOT NULL,
            Kind         INTEGER NOT NULL DEFAULT 0,
            Url          TEXT NOT NULL,
            ChatId       TEXT,
            Secret       TEXT,
            Enabled      INTEGER NOT NULL DEFAULT 1,
            Events       TEXT NOT NULL DEFAULT '',
            CreatedAt    TEXT NOT NULL,
            LastFiredAt  TEXT,
            LastStatus   TEXT
        );

        CREATE TABLE IF NOT EXISTS McpApiKeys (
            Id         INTEGER PRIMARY KEY AUTOINCREMENT,
            Name       TEXT NOT NULL,
            Prefix     TEXT NOT NULL,
            TokenHash  TEXT NOT NULL UNIQUE,
            Scopes     TEXT NOT NULL DEFAULT 'read,write',
            Enabled    INTEGER NOT NULL DEFAULT 1,
            CreatedAt  TEXT NOT NULL,
            LastUsedAt TEXT
        );

        CREATE TABLE IF NOT EXISTS AuditLogs (
            Id          INTEGER PRIMARY KEY AUTOINCREMENT,
            Actor       INTEGER NOT NULL DEFAULT 4,
            ActorDetail TEXT,
            Action      TEXT NOT NULL,
            Target      TEXT,
            Detail      TEXT,
            Success     INTEGER NOT NULL DEFAULT 1,
            Timestamp   TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS IX_Audit_Timestamp ON AuditLogs(Timestamp DESC);

        CREATE TABLE IF NOT EXISTS ContainerImageSnapshots (
            Id              INTEGER PRIMARY KEY AUTOINCREMENT,
            StackName       TEXT NOT NULL,
            ContainerName   TEXT NOT NULL,
            Image           TEXT NOT NULL,
            ImageId         TEXT NOT NULL,
            PreviousImageId TEXT,
            ImageTag        TEXT,
            Version         TEXT,
            CapturedAt      TEXT NOT NULL,
            DeletedAt       TEXT
        );
        CREATE INDEX IF NOT EXISTS IX_Snapshot_Stack ON ContainerImageSnapshots(StackName, ContainerName);

        CREATE TABLE IF NOT EXISTS UpdateHistory (
            Id                      INTEGER PRIMARY KEY AUTOINCREMENT,
            TargetKind              TEXT NOT NULL,
            TargetName              TEXT NOT NULL,
            HostId                  INTEGER,
            EventKind               TEXT NOT NULL,
            CheckedAt               TEXT NOT NULL,
            UpdateAvailable         INTEGER NOT NULL DEFAULT 0,
            AppliedAt               TEXT,
            RolledBackAt            TEXT,
            PreviousImageRef        TEXT,
            PreviousImageId         TEXT,
            NewImageRef             TEXT,
            NewImageId              TEXT,
            PreviousImageDeleted    INTEGER NOT NULL DEFAULT 0,
            PreviousImageDeletedAt  TEXT,
            DeletedImagesJson       TEXT,
            KeptRollbackImagesJson  TEXT,
            Success                 INTEGER NOT NULL DEFAULT 1,
            Outcome                 TEXT NOT NULL,
            Detail                  TEXT,
            Actor                   INTEGER NOT NULL DEFAULT 4,
            ActorDetail             TEXT,
            CreatedAt               TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS IX_UpdateHistory_Target ON UpdateHistory(TargetKind, TargetName, CreatedAt DESC);
        CREATE INDEX IF NOT EXISTS IX_UpdateHistory_CreatedAt ON UpdateHistory(CreatedAt DESC);

        CREATE TABLE IF NOT EXISTS UserSessions (
            SessionId   TEXT PRIMARY KEY,
            UserId      INTEGER NOT NULL,
            Username    TEXT NOT NULL,
            IpAddress   TEXT,
            UserAgent   TEXT,
            AuthMethod  TEXT NOT NULL,
            CreatedAt   TEXT NOT NULL,
            LastSeenAt  TEXT NOT NULL,
            ExpiresAt   TEXT NOT NULL,
            RevokedAt   TEXT,
            FOREIGN KEY (UserId) REFERENCES Users(Id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS IX_UserSessions_User ON UserSessions(UserId, CreatedAt DESC);

        CREATE TABLE IF NOT EXISTS CustomRoles (
            Id          INTEGER PRIMARY KEY AUTOINCREMENT,
            Name        TEXT NOT NULL UNIQUE,
            Description TEXT NOT NULL DEFAULT '',
            Scopes      TEXT NOT NULL DEFAULT '',
            IsBuiltIn   INTEGER NOT NULL DEFAULT 0,
            CreatedAt   TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS Teams (
            Id            INTEGER PRIMARY KEY AUTOINCREMENT,
            Name          TEXT NOT NULL UNIQUE,
            Description   TEXT NOT NULL DEFAULT '',
            RoleId        INTEGER,
            Scopes        TEXT NOT NULL DEFAULT '',
            ExternalGroup TEXT,
            CreatedAt     TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS UserTeams (
            TeamId INTEGER NOT NULL,
            UserId INTEGER NOT NULL,
            PRIMARY KEY (TeamId, UserId),
            FOREIGN KEY (TeamId) REFERENCES Teams(Id) ON DELETE CASCADE,
            FOREIGN KEY (UserId) REFERENCES Users(Id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS LlmProviders (
            Id                    INTEGER PRIMARY KEY AUTOINCREMENT,
            Name                  TEXT NOT NULL UNIQUE,
            Kind                  INTEGER NOT NULL DEFAULT 0,
            BaseUrl               TEXT,
            Model                 TEXT NOT NULL DEFAULT '',
            Region                TEXT,
            AccessKeyId           TEXT,
            EncryptedApiKey       TEXT,
            EncryptedSecretKey    TEXT,
            EncryptedSessionToken TEXT,
            IsDefault             INTEGER NOT NULL DEFAULT 0,
            Enabled               INTEGER NOT NULL DEFAULT 1,
            AllowToolExecution    INTEGER NOT NULL DEFAULT 1,
            McpScopeCap           TEXT NOT NULL DEFAULT '*:read',
            MaxToolSteps          INTEGER NOT NULL DEFAULT 5,
            CreatedAt             TEXT NOT NULL,
            UpdatedAt             TEXT
        );

        CREATE TABLE IF NOT EXISTS AiUsageLogs (
            Id                INTEGER PRIMARY KEY AUTOINCREMENT,
            UserId            INTEGER NOT NULL DEFAULT 0,
            Username          TEXT NOT NULL DEFAULT '',
            ProviderId        INTEGER,
            ProviderName      TEXT NOT NULL DEFAULT '',
            ProviderKind      INTEGER NOT NULL DEFAULT 0,
            Model             TEXT NOT NULL DEFAULT '',
            Operation         TEXT NOT NULL DEFAULT 'chat',
            View              TEXT NOT NULL DEFAULT 'dashboard',
            PromptTokens      INTEGER NOT NULL DEFAULT 0,
            CompletionTokens  INTEGER NOT NULL DEFAULT 0,
            CachedTokens      INTEGER NOT NULL DEFAULT 0,
            TotalTokens       INTEGER NOT NULL DEFAULT 0,
            IsEstimated       INTEGER NOT NULL DEFAULT 0,
            LlmCalls          INTEGER NOT NULL DEFAULT 1,
            ToolCalls         INTEGER NOT NULL DEFAULT 0,
            LatencyMs         INTEGER NOT NULL DEFAULT 0,
            Success           INTEGER NOT NULL DEFAULT 1,
            Error             TEXT,
            Timestamp         TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS IX_AiUsage_Timestamp ON AiUsageLogs(Timestamp DESC);
        CREATE INDEX IF NOT EXISTS IX_AiUsage_User_Timestamp ON AiUsageLogs(UserId, Timestamp DESC);
        CREATE INDEX IF NOT EXISTS IX_AiUsage_Provider_Model ON AiUsageLogs(ProviderName, Model, Timestamp DESC);

        CREATE TABLE IF NOT EXISTS VaultKeyEnvelope (
            Id                 INTEGER PRIMARY KEY CHECK (Id = 1),
            KekId              TEXT NOT NULL,
            Algorithm          TEXT NOT NULL DEFAULT 'AES-256-GCM',
            SealedMode         INTEGER NOT NULL DEFAULT 0,
            WrappedKek         TEXT NOT NULL,
            PassphraseSalt     TEXT,
            PassphraseVerifier TEXT,
            CreatedAt          TEXT NOT NULL,
            RotatedAt          TEXT
        );

        CREATE TABLE IF NOT EXISTS VaultSecrets (
            Id                   INTEGER PRIMARY KEY AUTOINCREMENT,
            Scope                TEXT NOT NULL DEFAULT 'global',
            StackName            TEXT NOT NULL DEFAULT '',
            Name                 TEXT NOT NULL,
            Kind                 INTEGER NOT NULL DEFAULT 0,
            Description          TEXT,
            TagsJson             TEXT NOT NULL DEFAULT '[]',
            CurrentVersion       INTEGER NOT NULL DEFAULT 1,
            ExpiresAt            TEXT,
            RotationIntervalDays INTEGER,
            LastRotatedAt        TEXT,
            DefaultHook          INTEGER NOT NULL DEFAULT 0,
            CreatedBy            TEXT,
            CreatedAt            TEXT NOT NULL,
            UpdatedAt            TEXT NOT NULL,
            UNIQUE(Scope, StackName, Name)
        );
        CREATE INDEX IF NOT EXISTS IX_VaultSecrets_Stack ON VaultSecrets(Scope, StackName, Name);

        CREATE TABLE IF NOT EXISTS VaultSecretVersions (
            Id             INTEGER PRIMARY KEY AUTOINCREMENT,
            SecretId       INTEGER NOT NULL,
            Version        INTEGER NOT NULL,
            WrappedDek     TEXT NOT NULL,
            EncryptedValue TEXT NOT NULL,
            ValueSha256    TEXT NOT NULL,
            ByteLength     INTEGER NOT NULL DEFAULT 0,
            ChangeNote     TEXT,
            CreatedBy      TEXT,
            CreatedAt      TEXT NOT NULL,
            UNIQUE(SecretId, Version),
            FOREIGN KEY (SecretId) REFERENCES VaultSecrets(Id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS IX_VaultVersions_Secret ON VaultSecretVersions(SecretId, Version DESC);

        CREATE TABLE IF NOT EXISTS VaultBindings (
            Id            INTEGER PRIMARY KEY AUTOINCREMENT,
            SecretId      INTEGER NOT NULL,
            StackName     TEXT NOT NULL,
            ServiceName   TEXT NOT NULL,
            DeliveryTier  INTEGER NOT NULL DEFAULT 0,
            TargetPath    TEXT NOT NULL,
            EnvVarName    TEXT,
            FileMode      TEXT NOT NULL DEFAULT '0444',
            Uid           TEXT,
            Gid           TEXT,
            RotationHook  INTEGER NOT NULL DEFAULT 0,
            SyncedVersion INTEGER NOT NULL DEFAULT 0,
            LastSyncedAt  TEXT,
            LastHostId    INTEGER,
            UNIQUE(SecretId, StackName, ServiceName, TargetPath),
            FOREIGN KEY (SecretId) REFERENCES VaultSecrets(Id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS IX_VaultBindings_StackSvc ON VaultBindings(StackName, ServiceName);
        CREATE INDEX IF NOT EXISTS IX_VaultBindings_Secret ON VaultBindings(SecretId);

        CREATE TABLE IF NOT EXISTS VaultLeases (
            Id                   TEXT PRIMARY KEY,
            StackName            TEXT NOT NULL,
            ServiceName          TEXT NOT NULL,
            ContainerId          TEXT,
            AuthType             INTEGER NOT NULL DEFAULT 0,
            TokenHash            TEXT,
            CertSerial           TEXT,
            WrapConsumed         INTEGER NOT NULL DEFAULT 0,
            AllowedSecretIdsJson TEXT NOT NULL DEFAULT '[]',
            ExpiresAt            TEXT NOT NULL,
            RevokedAt            TEXT,
            CreatedAt            TEXT NOT NULL,
            LastAccessedAt       TEXT,
            AccessCount          INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS IX_VaultLeases_TokenHash ON VaultLeases(TokenHash);
        CREATE INDEX IF NOT EXISTS IX_VaultLeases_CertSerial ON VaultLeases(CertSerial);
        CREATE INDEX IF NOT EXISTS IX_VaultLeases_StackSvc ON VaultLeases(StackName, ServiceName);

        CREATE TABLE IF NOT EXISTS StackYamlRevisions (
            Id           INTEGER PRIMARY KEY AUTOINCREMENT,
            StackName    TEXT NOT NULL,
            Version      INTEGER NOT NULL,
            YamlContent  TEXT NOT NULL,
            ContentHash  TEXT NOT NULL,
            ServiceCount INTEGER NOT NULL DEFAULT 0,
            ByteLength   INTEGER NOT NULL DEFAULT 0,
            Actor        INTEGER NOT NULL DEFAULT 0,
            ActorDetail  TEXT,
            Source       TEXT NOT NULL DEFAULT 'save',
            ChangeNote   TEXT,
            CreatedAt    TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS IX_StackYamlRev_Stack_Version
            ON StackYamlRevisions(StackName, Version DESC, Id DESC);
        """;

    private static string Iso(DateTimeOffset v) => v.ToUniversalTime().ToString("O");
    private static DateTimeOffset ParseIso(string? s) =>
        string.IsNullOrWhiteSpace(s) ? DateTimeOffset.UtcNow : DateTimeOffset.Parse(s, null,
            System.Globalization.DateTimeStyles.RoundtripKind);
    private static DateTimeOffset? ParseIsoNull(string? s) =>
        string.IsNullOrWhiteSpace(s) ? null : DateTimeOffset.Parse(s, null,
            System.Globalization.DateTimeStyles.RoundtripKind);

    private static string? S(SqliteDataReader r, string name)
    {
        var i = r.GetOrdinal(name);
        return r.IsDBNull(i) ? null : r.GetString(i);
    }

    private static long I64(SqliteDataReader r, string name) => r.GetInt64(r.GetOrdinal(name));
    private static long? I64Null(SqliteDataReader r, string name)
    {
        var i = r.GetOrdinal(name);
        return r.IsDBNull(i) ? null : r.GetInt64(i);
    }
    private static int I32(SqliteDataReader r, string name) => r.GetInt32(r.GetOrdinal(name));
    private static int I32Or(SqliteDataReader r, string name, int fallback)
    {
        var i = r.GetOrdinal(name);
        return r.IsDBNull(i) ? fallback : r.GetInt32(i);
    }
    private static bool B(SqliteDataReader r, string name) => r.GetInt64(r.GetOrdinal(name)) != 0;
    private static bool? BNull(SqliteDataReader r, string name)
    {
        var i = r.GetOrdinal(name);
        return r.IsDBNull(i) ? null : r.GetInt64(i) != 0;
    }

    private async Task<int> ExecAsync(string sql, CancellationToken ct, params (string, object?)[] args)
    {
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = await CmdAsync(conn, sql, ct, args).ConfigureAwait(false);
        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private async Task<T?> QuerySingleAsync<T>(string sql, Func<SqliteDataReader, T> map,
        CancellationToken ct, params (string, object?)[] args)
    {
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = await CmdAsync(conn, sql, ct, args).ConfigureAwait(false);
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        return await reader.ReadAsync(ct).ConfigureAwait(false) ? map(reader) : default;
    }

    private async Task<List<T>> QueryAsync<T>(string sql, Func<SqliteDataReader, T> map,
        CancellationToken ct, params (string, object?)[] args)
    {
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = await CmdAsync(conn, sql, ct, args).ConfigureAwait(false);
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        var list = new List<T>();
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
            list.Add(map(reader));
        return list;
    }

    // ──────────────────────────────────────────────────────────────────────
    // Config
    // ──────────────────────────────────────────────────────────────────────

    public async Task<string?> GetConfigAsync(string key, CancellationToken ct = default)
        => await QuerySingleAsync("SELECT Value FROM Config WHERE Key = $k", r => S(r, "Value"), ct, ("$k", key))
            .ConfigureAwait(false);

    public async Task SetConfigAsync(string key, string? value, CancellationToken ct = default)
        => await ExecAsync(
            "INSERT INTO Config(Key, Value, UpdatedAt) VALUES($k, $v, $t) " +
            "ON CONFLICT(Key) DO UPDATE SET Value = excluded.Value, UpdatedAt = excluded.UpdatedAt",
            ct, ("$k", key), ("$v", value), ("$t", Iso(DateTimeOffset.UtcNow))).ConfigureAwait(false);

    /// <summary>Lists config keys matching an exact prefix without returning values.</summary>
    public async Task<List<string>> ListConfigKeysByPrefixAsync(string prefix, CancellationToken ct = default)
        => await QueryAsync(
            "SELECT Key FROM Config WHERE substr(Key, 1, length($p)) = $p ORDER BY Key",
            r => S(r, "Key") ?? "", ct, ("$p", prefix)).ConfigureAwait(false);

    /// <summary>Removes a single config entry by exact key.</summary>
    public Task<int> DeleteConfigAsync(string key, CancellationToken ct = default)
        => ExecAsync("DELETE FROM Config WHERE Key = $k", ct, ("$k", key));

    public async Task<T> GetConfigObjectAsync<T>(string key, T fallback, CancellationToken ct = default)
    {
        var raw = await GetConfigAsync(key, ct).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(raw)) return fallback;
        try { return JsonSerializer.Deserialize<T>(raw, JsonOpts) ?? fallback; }
        catch { return fallback; }
    }

    public Task SetConfigObjectAsync<T>(string key, T value, CancellationToken ct = default)
        => SetConfigAsync(key, JsonSerializer.Serialize(value, JsonOpts), ct);

    public async Task<List<StoredConfig>> GetAllConfigAsync(CancellationToken ct = default)
        => await QueryAsync("SELECT Key, Value, UpdatedAt FROM Config ORDER BY Key",
            r => new StoredConfig { Key = S(r, "Key")!, Value = S(r, "Value"), UpdatedAt = ParseIso(S(r, "UpdatedAt")) },
            ct).ConfigureAwait(false);

    // ──────────────────────────────────────────────────────────────────────
    // Users
    // ──────────────────────────────────────────────────────────────────────

    private static User MapUser(SqliteDataReader r) => new()
    {
        Id = I64(r, "Id"),
        Username = S(r, "Username") ?? "",
        Email = S(r, "Email") ?? "",
        Role = (UserRole)I32(r, "Role"),
        Provider = (IdentityProvider)I32(r, "Provider"),
        PasswordHash = S(r, "PasswordHash"),
        PasswordSalt = S(r, "PasswordSalt"),
        TotpSecret = S(r, "TotpSecret"),
        TotpEnabled = B(r, "TotpEnabled"),
        Disabled = B(r, "Disabled"),
        Approved = B(r, "Approved"),
        CustomRoleId = I64Null(r, "CustomRoleId"),
        DisplayName = S(r, "DisplayName"),
        AvatarUrl = S(r, "AvatarUrl"),
        CreatedAt = ParseIso(S(r, "CreatedAt")),
        LastLoginAt = ParseIsoNull(S(r, "LastLoginAt"))
    };

    public async Task<List<User>> GetUsersAsync(CancellationToken ct = default)
        => await QueryAsync("SELECT * FROM Users ORDER BY Id", MapUser, ct).ConfigureAwait(false);

    public async Task<User?> GetUserByIdAsync(long id, CancellationToken ct = default)
        => await QuerySingleAsync("SELECT * FROM Users WHERE Id = $id", MapUser, ct, ("$id", id)).ConfigureAwait(false);

    public async Task<User?> GetUserByUsernameAsync(string username, CancellationToken ct = default)
        => await QuerySingleAsync("SELECT * FROM Users WHERE Username = $u COLLATE NOCASE", MapUser, ct,
            ("$u", username)).ConfigureAwait(false);

    public async Task<User?> GetUserByEmailAsync(string email, CancellationToken ct = default)
        => await QuerySingleAsync("SELECT * FROM Users WHERE Email = $e COLLATE NOCASE", MapUser, ct,
            ("$e", email)).ConfigureAwait(false);

    public async Task<long> UpsertUserAsync(User u, CancellationToken ct = default)
    {
        await _writeGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await using var conn = await OpenAsync(ct).ConfigureAwait(false);
            if (u.Id == 0)
            {
                await using var cmd = await CmdAsync(conn,
                    "INSERT INTO Users(Username, Email, Role, Provider, PasswordHash, PasswordSalt, TotpSecret, " +
                    "TotpEnabled, Disabled, Approved, CustomRoleId, DisplayName, AvatarUrl, CreatedAt, LastLoginAt) " +
                    "VALUES($un,$em,$ro,$pr,$ph,$ps,$ts,$te,$di,$ap,$crid,$dn,$av,$ca,$la); SELECT last_insert_rowid();",
                    ct,
                    ("$un", u.Username), ("$em", u.Email), ("$ro", (int)u.Role), ("$pr", (int)u.Provider),
                    ("$ph", u.PasswordHash), ("$ps", u.PasswordSalt), ("$ts", u.TotpSecret),
                    ("$te", u.TotpEnabled ? 1 : 0), ("$di", u.Disabled ? 1 : 0), ("$ap", u.Approved ? 1 : 0),
                    ("$crid", u.CustomRoleId),
                    ("$dn", u.DisplayName), ("$av", u.AvatarUrl), ("$ca", Iso(u.CreatedAt)),
                    ("$la", u.LastLoginAt.HasValue ? Iso(u.LastLoginAt.Value) : null)).ConfigureAwait(false);
                var scalar = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
                u.Id = Convert.ToInt64(scalar);
                return u.Id;
            }

            await using var upd = await CmdAsync(conn,
                "UPDATE Users SET Username=$un, Email=$em, Role=$ro, Provider=$pr, PasswordHash=$ph, " +
                "PasswordSalt=$ps, TotpSecret=$ts, TotpEnabled=$te, Disabled=$di, Approved=$ap, " +
                "CustomRoleId=$crid, DisplayName=$dn, AvatarUrl=$av, LastLoginAt=$la WHERE Id=$id", ct,
                ("$un", u.Username), ("$em", u.Email), ("$ro", (int)u.Role), ("$pr", (int)u.Provider),
                ("$ph", u.PasswordHash), ("$ps", u.PasswordSalt), ("$ts", u.TotpSecret),
                ("$te", u.TotpEnabled ? 1 : 0), ("$di", u.Disabled ? 1 : 0), ("$ap", u.Approved ? 1 : 0),
                ("$crid", u.CustomRoleId),
                ("$dn", u.DisplayName), ("$av", u.AvatarUrl),
                ("$la", u.LastLoginAt.HasValue ? Iso(u.LastLoginAt.Value) : null), ("$id", u.Id)).ConfigureAwait(false);
            await upd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            return u.Id;
        }
        finally { _writeGate.Release(); }
    }

    public Task DeleteUserAsync(long id, CancellationToken ct = default)
        => ExecAsync("DELETE FROM Users WHERE Id = $id", ct, ("$id", id));

    public async Task<int> CountUsersAsync(CancellationToken ct = default)
        => await QuerySingleAsync("SELECT COUNT(*) AS C FROM Users", r => I32(r, "C"), ct).ConfigureAwait(false);

    // ──────────────────────────────────────────────────────────────────────
    // Passkeys
    // ──────────────────────────────────────────────────────────────────────

    private static Passkey MapPasskey(SqliteDataReader r) => new()
    {
        Id = I64(r, "Id"),
        UserId = I64(r, "UserId"),
        Name = S(r, "Name") ?? "Passkey",
        CredentialId = (byte[])r["CredentialId"],
        PublicKey = (byte[])r["PublicKey"],
        SignCount = I64(r, "SignCount"),
        AaGuid = Guid.TryParse(S(r, "AaGuid"), out var g) ? g : Guid.Empty,
        Transports = ParseTransports(S(r, "Transports")),
        UserVerified = B(r, "UserVerified"),
        BackupEligible = B(r, "BackupEligible"),
        BackupState = B(r, "BackupState"),
        CreatedAt = ParseIso(S(r, "CreatedAt")),
        LastUsedAt = ParseIsoNull(S(r, "LastUsedAt"))
    };

    private static uint[] ParseTransports(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return Array.Empty<uint>();
        try { return JsonSerializer.Deserialize<uint[]>(raw, JsonOpts) ?? Array.Empty<uint>(); }
        catch { return Array.Empty<uint>(); }
    }

    public async Task<List<Passkey>> GetPasskeysAsync(long userId, CancellationToken ct = default)
        => await QueryAsync("SELECT * FROM Passkeys WHERE UserId = $u ORDER BY Id", MapPasskey, ct,
            ("$u", userId)).ConfigureAwait(false);

    public async Task<Passkey?> GetPasskeyByCredentialIdAsync(byte[] credentialId, CancellationToken ct = default)
        => await QuerySingleAsync("SELECT * FROM Passkeys WHERE CredentialId = $c", MapPasskey, ct,
            ("$c", credentialId)).ConfigureAwait(false);

    public async Task<long> AddPasskeyAsync(Passkey p, CancellationToken ct = default)
    {
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = await CmdAsync(conn,
            "INSERT INTO Passkeys(UserId, Name, CredentialId, PublicKey, SignCount, AaGuid, Transports, " +
            "UserVerified, BackupEligible, BackupState, CreatedAt, LastUsedAt) " +
            "VALUES($u,$n,$c,$p,$s,$a,$t,$uv,$be,$bs,$ca,$la); SELECT last_insert_rowid();", ct,
            ("$u", p.UserId), ("$n", p.Name), ("$c", p.CredentialId), ("$p", p.PublicKey),
            ("$s", p.SignCount), ("$a", p.AaGuid.ToString()), ("$t", JsonSerializer.Serialize(p.Transports, JsonOpts)),
            ("$uv", p.UserVerified ? 1 : 0), ("$be", p.BackupEligible ? 1 : 0), ("$bs", p.BackupState ? 1 : 0),
            ("$ca", Iso(p.CreatedAt)), ("$la", p.LastUsedAt.HasValue ? Iso(p.LastUsedAt.Value) : null)).ConfigureAwait(false);
        p.Id = Convert.ToInt64(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false));
        return p.Id;
    }

    public Task UpdatePasskeyCounterAsync(long id, long signCount, bool backupState, CancellationToken ct = default)
        => ExecAsync("UPDATE Passkeys SET SignCount=$s, BackupState=$b, LastUsedAt=$l WHERE Id=$id", ct,
            ("$s", signCount), ("$b", backupState ? 1 : 0), ("$l", Iso(DateTimeOffset.UtcNow)), ("$id", id));

    public Task DeletePasskeyAsync(long id, CancellationToken ct = default)
        => ExecAsync("DELETE FROM Passkeys WHERE Id = $id", ct, ("$id", id));

    // ──────────────────────────────────────────────────────────────────────
    // SAML replay cache
    // ──────────────────────────────────────────────────────────────────────

    /// <summary>Atomically records a seen SAML assertion id. Returns true when newly inserted.</summary>
    public async Task<bool> TryInsertSamlAssertionAsync(SamlSeenAssertion a, CancellationToken ct = default)
    {
        var rows = await ExecAsync(
            "INSERT OR IGNORE INTO SamlSeenAssertions(Id, ResponseId, Issuer, NotOnOrAfter, SeenAt) " +
            "VALUES($i,$r,$s,$n,$t)", ct,
            ("$i", a.Id), ("$r", a.ResponseId), ("$s", a.Issuer), ("$n", Iso(a.NotOnOrAfter)),
            ("$t", Iso(a.SeenAt))).ConfigureAwait(false);
        return rows > 0;
    }

    /// <summary>Returns true when the assertion/response id is already recorded and unexpired in SQLite.</summary>
    public async Task<bool> HasSamlAssertionAsync(string id, CancellationToken ct = default)
    {
        var found = await QuerySingleAsync(
            "SELECT 1 AS Found FROM SamlSeenAssertions WHERE Id = $i AND NotOnOrAfter > $n LIMIT 1",
            r => I32(r, "Found"), ct, ("$i", id), ("$n", Iso(DateTimeOffset.UtcNow))).ConfigureAwait(false);
        return found == 1;
    }

    public Task PruneSamlAssertionsAsync(CancellationToken ct = default)
        => ExecAsync("DELETE FROM SamlSeenAssertions WHERE NotOnOrAfter < $n", ct, ("$n", Iso(DateTimeOffset.UtcNow)));

    // ──────────────────────────────────────────────────────────────────────
    // Registries
    // ──────────────────────────────────────────────────────────────────────

    private static Registry MapRegistry(SqliteDataReader r) => new()
    {
        Id = I64(r, "Id"),
        Name = S(r, "Name") ?? "",
        Url = S(r, "Url") ?? "",
        Username = S(r, "Username"),
        EncryptedPassword = S(r, "EncryptedPassword"),
        IgnoreSslErrors = B(r, "IgnoreSslErrors"),
        IsDefault = B(r, "IsDefault"),
        CreatedAt = ParseIso(S(r, "CreatedAt"))
    };

    public async Task<List<Registry>> GetRegistriesAsync(CancellationToken ct = default)
        => await QueryAsync("SELECT * FROM Registries ORDER BY IsDefault DESC, Name", MapRegistry, ct).ConfigureAwait(false);

    public async Task<Registry?> GetRegistryByIdAsync(long id, CancellationToken ct = default)
        => await QuerySingleAsync("SELECT * FROM Registries WHERE Id=$id", MapRegistry, ct, ("$id", id)).ConfigureAwait(false);

    public async Task<Registry?> GetRegistryForHostAsync(string host, CancellationToken ct = default)
    {
        var target = NormalizeRegistryHost(host);
        if (string.IsNullOrEmpty(target)) return null;
        var all = await GetRegistriesAsync(ct).ConfigureAwait(false);
        var exact = all.FirstOrDefault(r => string.Equals(NormalizeRegistryHost(r.Url), target, StringComparison.OrdinalIgnoreCase));
        if (exact is not null) return exact;
        // Only fall back to the default registry for Docker Hub pulls so private credentials are
        // never sent to an unrelated third-party registry.
        if (target == "docker.io")
            return all.FirstOrDefault(r => r.IsDefault && NormalizeRegistryHost(r.Url) == "docker.io");
        return null;
    }

    private static string NormalizeRegistryHost(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return string.Empty;
        var raw = value.Trim();
        var candidate = raw.Contains("://", StringComparison.Ordinal) ? raw : "https://" + raw;
        if (!Uri.TryCreate(candidate, UriKind.Absolute, out var uri) || string.IsNullOrWhiteSpace(uri.Host))
            return string.Empty;
        var host = uri.Port > 0 && !uri.IsDefaultPort ? $"{uri.Host}:{uri.Port}" : uri.Host;
        host = host.ToLowerInvariant();
        return host is "index.docker.io" or "registry-1.docker.io" or "registry.hub.docker.com"
            ? "docker.io"
            : host;
    }

    public async Task<long> UpsertRegistryAsync(Registry r, CancellationToken ct = default)
    {
        if (r.Id == 0)
        {
            await using var conn = await OpenAsync(ct).ConfigureAwait(false);
            await using var cmd = await CmdAsync(conn,
                "INSERT INTO Registries(Name, Url, Username, EncryptedPassword, IgnoreSslErrors, IsDefault, CreatedAt) " +
                "VALUES($n,$u,$un,$pw,$ig,$df,$c); SELECT last_insert_rowid();", ct,
                ("$n", r.Name), ("$u", r.Url), ("$un", r.Username), ("$pw", r.EncryptedPassword),
                ("$ig", r.IgnoreSslErrors ? 1 : 0), ("$df", r.IsDefault ? 1 : 0), ("$c", Iso(r.CreatedAt)))
                .ConfigureAwait(false);
            r.Id = Convert.ToInt64(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false));
        }
        else
        {
            await ExecAsync("UPDATE Registries SET Name=$n, Url=$u, Username=$un, EncryptedPassword=$pw, " +
                "IgnoreSslErrors=$ig, IsDefault=$df WHERE Id=$id", ct,
                ("$n", r.Name), ("$u", r.Url), ("$un", r.Username), ("$pw", r.EncryptedPassword),
                ("$ig", r.IgnoreSslErrors ? 1 : 0), ("$df", r.IsDefault ? 1 : 0), ("$id", r.Id)).ConfigureAwait(false);
        }

        if (r.IsDefault)
            await ExecAsync("UPDATE Registries SET IsDefault=0 WHERE Id<>$id", ct, ("$id", r.Id)).ConfigureAwait(false);
        return r.Id;
    }

    public Task DeleteRegistryAsync(long id, CancellationToken ct = default)
        => ExecAsync("DELETE FROM Registries WHERE Id=$id", ct, ("$id", id));

    // ──────────────────────────────────────────────────────────────────────
    // DockerHosts
    // ──────────────────────────────────────────────────────────────────────

    private static DockerHost MapHost(SqliteDataReader r) => new()
    {
        Id = I64(r, "Id"),
        Name = S(r, "Name") ?? "",
        Kind = (DockerHostKind)I32(r, "Kind"),
        Endpoint = S(r, "Endpoint") ?? "",
        Enabled = B(r, "Enabled"),
        ClientCertPem = S(r, "ClientCertPem"),
        ClientKeyPem = S(r, "ClientKeyPem"),
        CaCertPem = S(r, "CaCertPem"),
        WakeOnLanMac = S(r, "WakeOnLanMac"),
        WakeOnLanBroadcast = S(r, "WakeOnLanBroadcast"),
        WakeOnLanPort = I32(r, "WakeOnLanPort"),
        CreatedAt = ParseIso(S(r, "CreatedAt")),
        LastSeenAt = ParseIsoNull(S(r, "LastSeenAt")),
        LastError = S(r, "LastError")
    };

    public async Task<List<DockerHost>> GetDockerHostsAsync(CancellationToken ct = default)
        => await QueryAsync("SELECT * FROM DockerHosts ORDER BY Id", MapHost, ct).ConfigureAwait(false);

    public async Task<DockerHost?> GetDockerHostByIdAsync(long id, CancellationToken ct = default)
        => await QuerySingleAsync("SELECT * FROM DockerHosts WHERE Id=$id", MapHost, ct, ("$id", id)).ConfigureAwait(false);

    public async Task<long> UpsertDockerHostAsync(DockerHost h, CancellationToken ct = default)
    {
        if (h.Id == 0)
        {
            await using var conn = await OpenAsync(ct).ConfigureAwait(false);
            await using var cmd = await CmdAsync(conn,
                "INSERT INTO DockerHosts(Name, Kind, Endpoint, Enabled, ClientCertPem, ClientKeyPem, CaCertPem, " +
                "WakeOnLanMac, WakeOnLanBroadcast, WakeOnLanPort, CreatedAt, LastSeenAt, LastError) " +
                "VALUES($n,$k,$e,$en,$cc,$ck,$ca,$wm,$wb,$wp,$cr,$ls,$le); SELECT last_insert_rowid();", ct,
                ("$n", h.Name), ("$k", (int)h.Kind), ("$e", h.Endpoint), ("$en", h.Enabled ? 1 : 0),
                ("$cc", h.ClientCertPem), ("$ck", h.ClientKeyPem), ("$ca", h.CaCertPem),
                ("$wm", h.WakeOnLanMac), ("$wb", h.WakeOnLanBroadcast), ("$wp", h.WakeOnLanPort),
                ("$cr", Iso(h.CreatedAt)), ("$ls", h.LastSeenAt.HasValue ? Iso(h.LastSeenAt.Value) : null),
                ("$le", h.LastError)).ConfigureAwait(false);
            h.Id = Convert.ToInt64(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false));
        }
        else
        {
            await ExecAsync("UPDATE DockerHosts SET Name=$n, Kind=$k, Endpoint=$e, Enabled=$en, ClientCertPem=$cc, " +
                "ClientKeyPem=$ck, CaCertPem=$ca, WakeOnLanMac=$wm, WakeOnLanBroadcast=$wb, " +
                "WakeOnLanPort=$wp, LastSeenAt=$ls, LastError=$le WHERE Id=$id", ct,
                ("$n", h.Name), ("$k", (int)h.Kind), ("$e", h.Endpoint), ("$en", h.Enabled ? 1 : 0),
                ("$cc", h.ClientCertPem), ("$ck", h.ClientKeyPem), ("$ca", h.CaCertPem),
                ("$wm", h.WakeOnLanMac), ("$wb", h.WakeOnLanBroadcast), ("$wp", h.WakeOnLanPort),
                ("$ls", h.LastSeenAt.HasValue ? Iso(h.LastSeenAt.Value) : null), ("$le", h.LastError),
                ("$id", h.Id)).ConfigureAwait(false);
        }
        return h.Id;
    }

    public Task DeleteDockerHostAsync(long id, CancellationToken ct = default)
        => ExecAsync("DELETE FROM DockerHosts WHERE Id=$id", ct, ("$id", id));

    // ──────────────────────────────────────────────────────────────────────
    // KubeClusters
    // ──────────────────────────────────────────────────────────────────────

    private static KubeCluster MapCluster(SqliteDataReader r) => new()
    {
        Id = I64(r, "Id"),
        Name = S(r, "Name") ?? "",
        Enabled = B(r, "Enabled"),
        KubeConfigYaml = S(r, "KubeConfigYaml"),
        Token = S(r, "Token"),
        ClientCertPem = S(r, "ClientCertPem"),
        ClientKeyPem = S(r, "ClientKeyPem"),
        CaCertPem = S(r, "CaCertPem"),
        ServerUrl = S(r, "ServerUrl") ?? "",
        Context = S(r, "Context"),
        CreatedAt = ParseIso(S(r, "CreatedAt")),
        LastSeenAt = ParseIsoNull(S(r, "LastSeenAt")),
        LastError = S(r, "LastError")
    };

    public async Task<List<KubeCluster>> GetKubeClustersAsync(CancellationToken ct = default)
        => await QueryAsync("SELECT * FROM KubeClusters ORDER BY Id", MapCluster, ct).ConfigureAwait(false);

    public async Task<KubeCluster?> GetKubeClusterByIdAsync(long id, CancellationToken ct = default)
        => await QuerySingleAsync("SELECT * FROM KubeClusters WHERE Id=$id", MapCluster, ct, ("$id", id)).ConfigureAwait(false);

    public async Task<long> UpsertKubeClusterAsync(KubeCluster c, CancellationToken ct = default)
    {
        if (c.Id == 0)
        {
            await using var conn = await OpenAsync(ct).ConfigureAwait(false);
            await using var cmd = await CmdAsync(conn,
                "INSERT INTO KubeClusters(Name, Enabled, KubeConfigYaml, Token, ClientCertPem, ClientKeyPem, " +
                "CaCertPem, ServerUrl, Context, CreatedAt, LastSeenAt, LastError) " +
                "VALUES($n,$en,$kc,$tk,$cc,$ck,$ca,$su,$cx,$cr,$ls,$le); SELECT last_insert_rowid();", ct,
                ("$n", c.Name), ("$en", c.Enabled ? 1 : 0), ("$kc", c.KubeConfigYaml), ("$tk", c.Token),
                ("$cc", c.ClientCertPem), ("$ck", c.ClientKeyPem), ("$ca", c.CaCertPem), ("$su", c.ServerUrl),
                ("$cx", c.Context), ("$cr", Iso(c.CreatedAt)),
                ("$ls", c.LastSeenAt.HasValue ? Iso(c.LastSeenAt.Value) : null), ("$le", c.LastError)).ConfigureAwait(false);
            c.Id = Convert.ToInt64(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false));
        }
        else
        {
            await ExecAsync("UPDATE KubeClusters SET Name=$n, Enabled=$en, KubeConfigYaml=$kc, Token=$tk, " +
                "ClientCertPem=$cc, ClientKeyPem=$ck, CaCertPem=$ca, ServerUrl=$su, Context=$cx, " +
                "LastSeenAt=$ls, LastError=$le WHERE Id=$id", ct,
                ("$n", c.Name), ("$en", c.Enabled ? 1 : 0), ("$kc", c.KubeConfigYaml), ("$tk", c.Token),
                ("$cc", c.ClientCertPem), ("$ck", c.ClientKeyPem), ("$ca", c.CaCertPem), ("$su", c.ServerUrl),
                ("$cx", c.Context), ("$ls", c.LastSeenAt.HasValue ? Iso(c.LastSeenAt.Value) : null),
                ("$le", c.LastError), ("$id", c.Id)).ConfigureAwait(false);
        }
        return c.Id;
    }

    public Task DeleteKubeClusterAsync(long id, CancellationToken ct = default)
        => ExecAsync("DELETE FROM KubeClusters WHERE Id=$id", ct, ("$id", id));

    // ──────────────────────────────────────────────────────────────────────
    // StacksMeta
    // ──────────────────────────────────────────────────────────────────────

    private static StackMeta MapStack(SqliteDataReader r) => new()
    {
        Name = S(r, "Name") ?? "",
        State = (StackState)I32(r, "State"),
        AutoUpdateEnabled = B(r, "AutoUpdateEnabled"),
        AutoUpdateIntervalMinutes = I32(r, "AutoUpdateIntervalMinutes"),
        AutoUpdateSchedule = ParseSchedule(S(r, "AutoUpdateSchedule")),
        PruneOldImages = B(r, "PruneOldImages"),
        KeepRollbackImages = Math.Clamp(I32Or(r, "KeepRollbackImages", 2), 0, 10),
        RollbackOnFailure = B(r, "RollbackOnFailure"),
        StartDelayAfterRebootSeconds = I32(r, "StartDelayAfterRebootSeconds"),
        ConfigHash = S(r, "ConfigHash"),
        LastError = S(r, "LastError"),
        CreatedAt = ParseIso(S(r, "CreatedAt")),
        LastDeployedAt = ParseIsoNull(S(r, "LastDeployedAt")),
        LastUpdateCheckAt = ParseIsoNull(S(r, "LastUpdateCheckAt")),
        LastUpdateFound = BNull(r, "LastUpdateFound"),
        LastUpdatedAt = ParseIsoNull(S(r, "LastUpdatedAt")),
        LastRollbackAt = ParseIsoNull(S(r, "LastRollbackAt")),
        LastPreviousImageDeleted = BNull(r, "LastPreviousImageDeleted"),
        LastPreviousImageDeletedAt = ParseIsoNull(S(r, "LastPreviousImageDeletedAt")),
        LastPreviousImageId = S(r, "LastPreviousImageId"),
        ScheduleBaselineAt = ParseIsoNull(S(r, "ScheduleBaselineAt")),
        UpdateCount = I32(r, "UpdateCount"),
        RollbackCount = I32(r, "RollbackCount")
    };

    private static List<WeeklyScheduleSlot>? ParseSchedule(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try { return System.Text.Json.JsonSerializer.Deserialize<List<WeeklyScheduleSlot>>(json); }
        catch { return null; }
    }

    public async Task<List<StackMeta>> GetStacksAsync(CancellationToken ct = default)
        => await QueryAsync("SELECT * FROM StacksMeta ORDER BY Name", MapStack, ct).ConfigureAwait(false);

    public async Task<StackMeta?> GetStackAsync(string name, CancellationToken ct = default)
        => await QuerySingleAsync("SELECT * FROM StacksMeta WHERE Name=$n", MapStack, ct, ("$n", name)).ConfigureAwait(false);

    public async Task UpsertStackAsync(StackMeta s, CancellationToken ct = default)
        => await ExecAsync(
            "INSERT INTO StacksMeta(Name, State, AutoUpdateEnabled, AutoUpdateIntervalMinutes, AutoUpdateSchedule, PruneOldImages, " +
            "KeepRollbackImages, RollbackOnFailure, StartDelayAfterRebootSeconds, ConfigHash, LastError, CreatedAt, LastDeployedAt, " +
            "LastUpdateCheckAt, LastUpdateFound, LastUpdatedAt, LastRollbackAt, LastPreviousImageDeleted, LastPreviousImageDeletedAt, " +
            "LastPreviousImageId, ScheduleBaselineAt, UpdateCount, RollbackCount) " +
            "VALUES($n,$st,$ae,$ai,$as,$po,$kr,$rb,$sd,$ch,$le,$cr,$ld,$lu,$luf,$lup,$lrb,$lpd,$lpda,$lpid,$sb,$uc,$rc) " +
            "ON CONFLICT(Name) DO UPDATE SET State=$st, AutoUpdateEnabled=$ae, AutoUpdateIntervalMinutes=$ai, " +
            "AutoUpdateSchedule=$as, PruneOldImages=$po, KeepRollbackImages=$kr, RollbackOnFailure=$rb, StartDelayAfterRebootSeconds=$sd, " +
            "ConfigHash=$ch, LastError=$le, LastDeployedAt=$ld, LastUpdateCheckAt=$lu, LastUpdateFound=$luf, LastUpdatedAt=$lup, " +
            "LastRollbackAt=$lrb, LastPreviousImageDeleted=$lpd, LastPreviousImageDeletedAt=$lpda, LastPreviousImageId=$lpid, " +
            "ScheduleBaselineAt=$sb, UpdateCount=$uc, RollbackCount=$rc", ct,
            ("$n", s.Name), ("$st", (int)s.State), ("$ae", s.AutoUpdateEnabled ? 1 : 0),
            ("$ai", s.AutoUpdateIntervalMinutes),
            ("$as", s.AutoUpdateSchedule is { Count: > 0 } ? System.Text.Json.JsonSerializer.Serialize(s.AutoUpdateSchedule) : null),
            ("$po", s.PruneOldImages ? 1 : 0), ("$kr", Math.Clamp(s.KeepRollbackImages, 0, 10)),
            ("$rb", s.RollbackOnFailure ? 1 : 0), ("$sd", Math.Max(0, s.StartDelayAfterRebootSeconds)), ("$ch", s.ConfigHash), ("$le", s.LastError),
            ("$cr", Iso(s.CreatedAt)), ("$ld", s.LastDeployedAt.HasValue ? Iso(s.LastDeployedAt.Value) : null),
            ("$lu", s.LastUpdateCheckAt.HasValue ? Iso(s.LastUpdateCheckAt.Value) : null),
            ("$luf", s.LastUpdateFound.HasValue ? (s.LastUpdateFound.Value ? 1 : 0) : null),
            ("$lup", s.LastUpdatedAt.HasValue ? Iso(s.LastUpdatedAt.Value) : null),
            ("$lrb", s.LastRollbackAt.HasValue ? Iso(s.LastRollbackAt.Value) : null),
            ("$lpd", s.LastPreviousImageDeleted.HasValue ? (s.LastPreviousImageDeleted.Value ? 1 : 0) : null),
            ("$lpda", s.LastPreviousImageDeletedAt.HasValue ? Iso(s.LastPreviousImageDeletedAt.Value) : null),
            ("$lpid", s.LastPreviousImageId),
            ("$sb", s.ScheduleBaselineAt.HasValue ? Iso(s.ScheduleBaselineAt.Value) : null),
            ("$uc", s.UpdateCount), ("$rc", s.RollbackCount)).ConfigureAwait(false);

    public Task DeleteStackAsync(string name, CancellationToken ct = default)
        => ExecAsync("DELETE FROM StacksMeta WHERE Name=$n", ct, ("$n", name));

    // ──────────────────────────────────────────────────────────────────────
    // ContainerImageSnapshots
    // ──────────────────────────────────────────────────────────────────────

    private static ContainerImageSnapshot MapSnapshot(SqliteDataReader r) => new()
    {
        Id = I64(r, "Id"),
        StackName = S(r, "StackName") ?? "",
        ContainerName = S(r, "ContainerName") ?? "",
        Image = S(r, "Image") ?? "",
        ImageId = S(r, "ImageId") ?? "",
        PreviousImageId = S(r, "PreviousImageId"),
        ImageTag = S(r, "ImageTag"),
        Version = S(r, "Version"),
        CapturedAt = ParseIso(S(r, "CapturedAt")),
        DeletedAt = ParseIsoNull(S(r, "DeletedAt"))
    };

    public async Task SaveSnapshotAsync(ContainerImageSnapshot snap, CancellationToken ct = default)
        => await ExecAsync(
            "INSERT INTO ContainerImageSnapshots(StackName, ContainerName, Image, ImageId, PreviousImageId, ImageTag, Version, CapturedAt, DeletedAt) " +
            "VALUES($s,$c,$i,$ii,$pi,$it,$v,$t,$da)", ct,
            ("$s", snap.StackName), ("$c", snap.ContainerName), ("$i", snap.Image), ("$ii", snap.ImageId),
            ("$pi", snap.PreviousImageId), ("$it", snap.ImageTag), ("$v", snap.Version),
            ("$t", Iso(snap.CapturedAt)), ("$da", snap.DeletedAt.HasValue ? Iso(snap.DeletedAt.Value) : null)).ConfigureAwait(false);

    public async Task<List<ContainerImageSnapshot>> GetSnapshotsAsync(string stackName, CancellationToken ct = default)
        => await QueryAsync("SELECT * FROM ContainerImageSnapshots WHERE StackName=$s AND DeletedAt IS NULL ORDER BY Id DESC",
            MapSnapshot, ct, ("$s", stackName)).ConfigureAwait(false);

    public async Task<List<ContainerImageSnapshot>> GetRetainedSnapshotsAsync(string stackName, bool includeDeleted = false, CancellationToken ct = default)
        => await QueryAsync(
            includeDeleted
                ? "SELECT * FROM ContainerImageSnapshots WHERE StackName=$s ORDER BY Id DESC"
                : "SELECT * FROM ContainerImageSnapshots WHERE StackName=$s AND DeletedAt IS NULL ORDER BY Id DESC",
            MapSnapshot, ct, ("$s", stackName)).ConfigureAwait(false);

    public Task MarkSnapshotDeletedAsync(long snapshotId, DateTimeOffset deletedAt, CancellationToken ct = default)
        => ExecAsync("UPDATE ContainerImageSnapshots SET DeletedAt=$da WHERE Id=$id", ct,
            ("$da", Iso(deletedAt)), ("$id", snapshotId));

    public Task MarkSnapshotsDeletedByImageAsync(string stackName, string previousImageId, DateTimeOffset deletedAt, CancellationToken ct = default)
        => ExecAsync(
            "UPDATE ContainerImageSnapshots SET DeletedAt=$da WHERE StackName=$s AND PreviousImageId=$pi AND DeletedAt IS NULL",
            ct, ("$da", Iso(deletedAt)), ("$s", stackName), ("$pi", previousImageId));

    public Task ClearSnapshotsAsync(string stackName, CancellationToken ct = default)
        => ExecAsync("DELETE FROM ContainerImageSnapshots WHERE StackName=$s", ct, ("$s", stackName));

    // ──────────────────────────────────────────────────────────────────────
    // UpdateHistory
    // ──────────────────────────────────────────────────────────────────────

    private static UpdateHistoryEntry MapUpdateHistory(SqliteDataReader r) => new()
    {
        Id = I64(r, "Id"),
        TargetKind = S(r, "TargetKind") ?? "stack",
        TargetName = S(r, "TargetName") ?? "",
        HostId = I64Null(r, "HostId"),
        EventKind = S(r, "EventKind") ?? "check",
        CheckedAt = ParseIso(S(r, "CheckedAt")),
        UpdateAvailable = B(r, "UpdateAvailable"),
        AppliedAt = ParseIsoNull(S(r, "AppliedAt")),
        RolledBackAt = ParseIsoNull(S(r, "RolledBackAt")),
        PreviousImageRef = S(r, "PreviousImageRef"),
        PreviousImageId = S(r, "PreviousImageId"),
        NewImageRef = S(r, "NewImageRef"),
        NewImageId = S(r, "NewImageId"),
        PreviousImageDeleted = B(r, "PreviousImageDeleted"),
        PreviousImageDeletedAt = ParseIsoNull(S(r, "PreviousImageDeletedAt")),
        DeletedImagesJson = S(r, "DeletedImagesJson"),
        KeptRollbackImagesJson = S(r, "KeptRollbackImagesJson"),
        Success = B(r, "Success"),
        Outcome = S(r, "Outcome") ?? "no_update",
        Detail = S(r, "Detail"),
        Actor = (ActorKind)I32(r, "Actor"),
        ActorDetail = S(r, "ActorDetail"),
        CreatedAt = ParseIso(S(r, "CreatedAt"))
    };

    public async Task<long> AddUpdateHistoryAsync(UpdateHistoryEntry entry, CancellationToken ct = default)
    {
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = await CmdAsync(conn,
            "INSERT INTO UpdateHistory(TargetKind, TargetName, HostId, EventKind, CheckedAt, UpdateAvailable, AppliedAt, " +
            "RolledBackAt, PreviousImageRef, PreviousImageId, NewImageRef, NewImageId, PreviousImageDeleted, " +
            "PreviousImageDeletedAt, DeletedImagesJson, KeptRollbackImagesJson, Success, Outcome, Detail, Actor, ActorDetail, CreatedAt) " +
            "VALUES($tk,$tn,$hi,$ek,$ca,$ua,$aa,$ra,$pir,$pii,$nir,$nii,$pid,$pida,$dij,$krij,$su,$ou,$de,$ac,$ad,$cr); " +
            "SELECT last_insert_rowid();", ct,
            ("$tk", entry.TargetKind), ("$tn", entry.TargetName), ("$hi", entry.HostId),
            ("$ek", entry.EventKind), ("$ca", Iso(entry.CheckedAt)), ("$ua", entry.UpdateAvailable ? 1 : 0),
            ("$aa", entry.AppliedAt.HasValue ? Iso(entry.AppliedAt.Value) : null),
            ("$ra", entry.RolledBackAt.HasValue ? Iso(entry.RolledBackAt.Value) : null),
            ("$pir", entry.PreviousImageRef), ("$pii", entry.PreviousImageId),
            ("$nir", entry.NewImageRef), ("$nii", entry.NewImageId),
            ("$pid", entry.PreviousImageDeleted ? 1 : 0),
            ("$pida", entry.PreviousImageDeletedAt.HasValue ? Iso(entry.PreviousImageDeletedAt.Value) : null),
            ("$dij", entry.DeletedImagesJson), ("$krij", entry.KeptRollbackImagesJson),
            ("$su", entry.Success ? 1 : 0), ("$ou", entry.Outcome), ("$de", entry.Detail),
            ("$ac", (int)entry.Actor), ("$ad", entry.ActorDetail), ("$cr", Iso(entry.CreatedAt))).ConfigureAwait(false);
        entry.Id = Convert.ToInt64(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false));
        return entry.Id;
    }

    public async Task<List<UpdateHistoryEntry>> QueryUpdateHistoryAsync(
        string? targetKind = null, string? targetName = null, string? eventKind = null,
        int limit = 100, CancellationToken ct = default, string? filter = null, DateTimeOffset? fromUtc = null)
    {
        var clauses = new List<string>();
        var args = new List<(string, object?)>();
        if (!string.IsNullOrWhiteSpace(targetKind))
        {
            clauses.Add("LOWER(TargetKind) = $tk");
            args.Add(("$tk", targetKind.Trim().ToLowerInvariant()));
        }
        if (!string.IsNullOrWhiteSpace(targetName))
        {
            clauses.Add("LOWER(TargetName) = $tn");
            args.Add(("$tn", targetName.Trim().ToLowerInvariant()));
        }
        if (!string.IsNullOrWhiteSpace(eventKind))
        {
            clauses.Add("LOWER(EventKind) = $ek");
            args.Add(("$ek", eventKind.Trim().ToLowerInvariant()));
        }
        if (fromUtc.HasValue)
        {
            clauses.Add("CreatedAt >= $from");
            args.Add(("$from", Iso(fromUtc.Value)));
        }
        if (!string.IsNullOrWhiteSpace(filter))
        {
            clauses.Add("(LOWER(TargetName) LIKE $fl OR LOWER(EventKind) LIKE $fl OR LOWER(COALESCE(Detail,'')) LIKE $fl " +
                        "OR LOWER(COALESCE(ActorDetail,'')) LIKE $fl OR LOWER(COALESCE(PreviousImageId,'')) LIKE $fl " +
                        "OR LOWER(COALESCE(NewImageId,'')) LIKE $fl OR LOWER(COALESCE(PreviousImageRef,'')) LIKE $fl " +
                        "OR LOWER(COALESCE(NewImageRef,'')) LIKE $fl)");
            args.Add(("$fl", $"%{filter.Trim().ToLowerInvariant()}%"));
        }
        var where = clauses.Count > 0 ? " WHERE " + string.Join(" AND ", clauses) : string.Empty;
        args.Add(("$l", Math.Clamp(limit, 1, 500)));
        return await QueryAsync($"SELECT * FROM UpdateHistory{where} ORDER BY Id DESC LIMIT $l",
            MapUpdateHistory, ct, args.ToArray()).ConfigureAwait(false);
    }

    // ──────────────────────────────────────────────────────────────────────
    // PortalApps
    // ──────────────────────────────────────────────────────────────────────

    private static PortalApp MapPortalApp(SqliteDataReader r) => new()
    {
        Id = I64(r, "Id"),
        Subdomain = S(r, "Subdomain") ?? "",
        Name = S(r, "Name") ?? "",
        Icon = S(r, "Icon"),
        Category = S(r, "Category") ?? "Apps",
        Auth = (PortalAuthMode)I32(r, "Auth"),
        Autoscale = (AutoscaleMode)I32(r, "Autoscale"),
        Hidden = B(r, "Hidden"),
        DisableOpen = B(r, "DisableOpen"),
        Manual = B(r, "Manual"),
        AutoDiscovered = B(r, "AutoDiscovered"),
        TargetPort = (int?)I64Null(r, "TargetPort"),
        TargetScheme = string.Equals(S(r, "TargetScheme"), "https", StringComparison.OrdinalIgnoreCase) ? "https" : "http",
        IgnoreSslErrors = B(r, "IgnoreSslErrors"),
        ExpectedHost = S(r, "ExpectedHost"),
        ContainerId = S(r, "ContainerId"),
        ContainerName = S(r, "ContainerName"),
        StackName = S(r, "StackName"),
        HostId = I64Null(r, "HostId"),
        ExternalUrl = S(r, "ExternalUrl"),
        SortOrder = I32(r, "SortOrder"),
        Notes = S(r, "Notes"),
        IpAllowlist = S(r, "IpAllowlist"),
        CustomRequestHeaders = S(r, "CustomRequestHeaders"),
        CustomResponseHeaders = S(r, "CustomResponseHeaders"),
        StripPrefix = S(r, "StripPrefix"),
        RateLimitPerMinute = I32(r, "RateLimitPerMinute"),
        UptimeCheckEnabled = B(r, "UptimeCheckEnabled"),
        CreatedAt = ParseIso(S(r, "CreatedAt")),
        UpdatedAt = ParseIsoNull(S(r, "UpdatedAt"))
    };

    public async Task<List<PortalApp>> GetPortalAppsAsync(CancellationToken ct = default)
        => await QueryAsync("SELECT * FROM PortalApps ORDER BY SortOrder, Name", MapPortalApp, ct).ConfigureAwait(false);

    public async Task<PortalApp?> GetPortalAppBySubdomainAsync(string subdomain, CancellationToken ct = default)
        => await QuerySingleAsync("SELECT * FROM PortalApps WHERE Subdomain=$s COLLATE NOCASE", MapPortalApp, ct,
            ("$s", subdomain)).ConfigureAwait(false);

    public async Task<long> UpsertPortalAppAsync(PortalApp a, CancellationToken ct = default)
    {
        if (a.CreatedAt == default) a.CreatedAt = DateTimeOffset.UtcNow;
        a.UpdatedAt = DateTimeOffset.UtcNow;
        if (a.Id > 0)
        {
            var byId = await QuerySingleAsync("SELECT * FROM PortalApps WHERE Id=$id", MapPortalApp, ct,
                ("$id", a.Id)).ConfigureAwait(false);
            if (byId is not null)
            {
                a.CreatedAt = byId.CreatedAt;
                if (!string.Equals(byId.Subdomain, a.Subdomain, StringComparison.OrdinalIgnoreCase))
                {
                    var targetExists = await GetPortalAppBySubdomainAsync(a.Subdomain, ct).ConfigureAwait(false);
                    if (targetExists is null)
                        await ExecAsync("DELETE FROM PortalApps WHERE Id=$id", ct, ("$id", a.Id)).ConfigureAwait(false);
                }
            }
        }
        await ExecAsync(
            "INSERT INTO PortalApps(Subdomain, Name, Icon, Category, Auth, Autoscale, Hidden, DisableOpen, Manual, " +
            "AutoDiscovered, TargetPort, TargetScheme, IgnoreSslErrors, ExpectedHost, ContainerId, ContainerName, StackName, HostId, ExternalUrl, SortOrder, " +
            "Notes, IpAllowlist, CustomRequestHeaders, CustomResponseHeaders, StripPrefix, RateLimitPerMinute, UptimeCheckEnabled, CreatedAt, UpdatedAt) " +
            "VALUES($sd,$nm,$ic,$cat,$au,$as,$hi,$do,$ma,$ad,$tp,$ts,$is,$eh,$ci,$cn,$sn,$ho,$eu,$so,$no,$ipa,$crh,$crsh,$sp,$rlm,$uce,$cr,$up) " +
            "ON CONFLICT(Subdomain) DO UPDATE SET Name=$nm, Icon=$ic, Category=$cat, Auth=$au, Autoscale=$as, " +
            "Hidden=$hi, DisableOpen=$do, Manual=$ma, AutoDiscovered=$ad, TargetPort=$tp, TargetScheme=$ts, IgnoreSslErrors=$is, ExpectedHost=$eh, ContainerId=$ci, ContainerName=$cn, " +
            "StackName=$sn, HostId=$ho, ExternalUrl=$eu, SortOrder=$so, Notes=$no, IpAllowlist=$ipa, CustomRequestHeaders=$crh, CustomResponseHeaders=$crsh, StripPrefix=$sp, RateLimitPerMinute=$rlm, UptimeCheckEnabled=$uce, UpdatedAt=$up", ct,
            ("$sd", a.Subdomain), ("$nm", a.Name), ("$ic", a.Icon), ("$cat", a.Category), ("$au", (int)a.Auth),
            ("$as", (int)a.Autoscale), ("$hi", a.Hidden ? 1 : 0), ("$do", a.DisableOpen ? 1 : 0), ("$ma", a.Manual ? 1 : 0),
            ("$ad", a.AutoDiscovered ? 1 : 0), ("$tp", a.TargetPort.HasValue ? a.TargetPort.Value : null),
            ("$ts", string.Equals(a.TargetScheme, "https", StringComparison.OrdinalIgnoreCase) ? "https" : "http"),
            ("$is", a.IgnoreSslErrors ? 1 : 0),
            ("$eh", string.IsNullOrWhiteSpace(a.ExpectedHost) ? null : a.ExpectedHost.Trim()),
            ("$ci", a.ContainerId), ("$cn", a.ContainerName), ("$sn", a.StackName), ("$ho", a.HostId),
            ("$eu", a.ExternalUrl), ("$so", a.SortOrder), ("$no", a.Notes),
            ("$ipa", string.IsNullOrWhiteSpace(a.IpAllowlist) ? null : a.IpAllowlist.Trim()),
            ("$crh", string.IsNullOrWhiteSpace(a.CustomRequestHeaders) ? null : a.CustomRequestHeaders.Trim()),
            ("$crsh", string.IsNullOrWhiteSpace(a.CustomResponseHeaders) ? null : a.CustomResponseHeaders.Trim()),
            ("$sp", string.IsNullOrWhiteSpace(a.StripPrefix) ? null : a.StripPrefix.Trim()),
            ("$rlm", Math.Clamp(a.RateLimitPerMinute, 0, 100000)),
            ("$uce", a.UptimeCheckEnabled ? 1 : 0),
            ("$cr", Iso(a.CreatedAt)),
            ("$up", Iso(a.UpdatedAt.Value))).ConfigureAwait(false);

        var stored = await GetPortalAppBySubdomainAsync(a.Subdomain, ct).ConfigureAwait(false);
        a.Id = stored?.Id ?? 0;
        return a.Id;
    }

    public Task DeletePortalAppAsync(string subdomain, CancellationToken ct = default)
        => ExecAsync("DELETE FROM PortalApps WHERE Subdomain=$s", ct, ("$s", subdomain));

    public Task DeleteAutoDiscoveredPortalAppAsync(string containerId, CancellationToken ct = default)
        => ExecAsync("DELETE FROM PortalApps WHERE ContainerId=$c AND AutoDiscovered=1", ct, ("$c", containerId));

    // ──────────────────────────────────────────────────────────────────────
    // Webhooks
    // ──────────────────────────────────────────────────────────────────────

    private static Webhook MapWebhook(SqliteDataReader r) => new()
    {
        Id = I64(r, "Id"),
        Name = S(r, "Name") ?? "",
        Kind = (WebhookKind)I32(r, "Kind"),
        Url = S(r, "Url") ?? "",
        ChatId = S(r, "ChatId"),
        Secret = S(r, "Secret"),
        Enabled = B(r, "Enabled"),
        Events = S(r, "Events") ?? "",
        CreatedAt = ParseIso(S(r, "CreatedAt")),
        LastFiredAt = ParseIsoNull(S(r, "LastFiredAt")),
        LastStatus = S(r, "LastStatus")
    };

    public async Task<List<Webhook>> GetWebhooksAsync(CancellationToken ct = default)
        => await QueryAsync("SELECT * FROM Webhooks ORDER BY Id", MapWebhook, ct).ConfigureAwait(false);

    public async Task<long> UpsertWebhookAsync(Webhook w, CancellationToken ct = default)
    {
        if (w.Id == 0)
        {
            await using var conn = await OpenAsync(ct).ConfigureAwait(false);
            await using var cmd = await CmdAsync(conn,
                "INSERT INTO Webhooks(Name, Kind, Url, ChatId, Secret, Enabled, Events, CreatedAt, LastFiredAt, LastStatus) " +
                "VALUES($n,$k,$u,$c,$s,$e,$ev,$cr,$lf,$ls); SELECT last_insert_rowid();", ct,
                ("$n", w.Name), ("$k", (int)w.Kind), ("$u", w.Url), ("$c", w.ChatId), ("$s", w.Secret),
                ("$e", w.Enabled ? 1 : 0), ("$ev", w.Events), ("$cr", Iso(w.CreatedAt)),
                ("$lf", w.LastFiredAt.HasValue ? Iso(w.LastFiredAt.Value) : null), ("$ls", w.LastStatus))
                .ConfigureAwait(false);
            w.Id = Convert.ToInt64(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false));
        }
        else
        {
            await ExecAsync("UPDATE Webhooks SET Name=$n, Kind=$k, Url=$u, ChatId=$c, Secret=$s, Enabled=$e, " +
                "Events=$ev, LastFiredAt=$lf, LastStatus=$ls WHERE Id=$id", ct,
                ("$n", w.Name), ("$k", (int)w.Kind), ("$u", w.Url), ("$c", w.ChatId), ("$s", w.Secret),
                ("$e", w.Enabled ? 1 : 0), ("$ev", w.Events),
                ("$lf", w.LastFiredAt.HasValue ? Iso(w.LastFiredAt.Value) : null), ("$ls", w.LastStatus),
                ("$id", w.Id)).ConfigureAwait(false);
        }
        return w.Id;
    }

    public Task DeleteWebhookAsync(long id, CancellationToken ct = default)
        => ExecAsync("DELETE FROM Webhooks WHERE Id=$id", ct, ("$id", id));

    // ──────────────────────────────────────────────────────────────────────
    // MCP API keys
    // ──────────────────────────────────────────────────────────────────────

    private static McpApiKey MapKey(SqliteDataReader r) => new()
    {
        Id = I64(r, "Id"),
        Name = S(r, "Name") ?? "",
        Prefix = S(r, "Prefix") ?? "",
        TokenHash = S(r, "TokenHash") ?? "",
        Scopes = S(r, "Scopes") ?? "",
        Enabled = B(r, "Enabled"),
        CreatedAt = ParseIso(S(r, "CreatedAt")),
        LastUsedAt = ParseIsoNull(S(r, "LastUsedAt"))
    };

    public async Task<List<McpApiKey>> GetMcpApiKeysAsync(CancellationToken ct = default)
        => await QueryAsync("SELECT * FROM McpApiKeys ORDER BY Id", MapKey, ct).ConfigureAwait(false);

    public async Task<long> AddMcpApiKeyAsync(McpApiKey k, CancellationToken ct = default)
    {
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = await CmdAsync(conn,
            "INSERT INTO McpApiKeys(Name, Prefix, TokenHash, Scopes, Enabled, CreatedAt, LastUsedAt) " +
            "VALUES($n,$p,$h,$s,$e,$c,$l); SELECT last_insert_rowid();", ct,
            ("$n", k.Name), ("$p", k.Prefix), ("$h", k.TokenHash), ("$s", k.Scopes), ("$e", k.Enabled ? 1 : 0),
            ("$c", Iso(k.CreatedAt)), ("$l", k.LastUsedAt.HasValue ? Iso(k.LastUsedAt.Value) : null)).ConfigureAwait(false);
        k.Id = Convert.ToInt64(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false));
        return k.Id;
    }

    public async Task<McpApiKey?> FindMcpApiKeyByHashAsync(string tokenHash, CancellationToken ct = default)
        => await QuerySingleAsync("SELECT * FROM McpApiKeys WHERE TokenHash=$h AND Enabled=1", MapKey, ct,
            ("$h", tokenHash)).ConfigureAwait(false);

    public async Task<McpApiKey?> GetMcpApiKeyByIdAsync(long id, CancellationToken ct = default)
        => await QuerySingleAsync("SELECT * FROM McpApiKeys WHERE Id=$id", MapKey, ct, ("$id", id)).ConfigureAwait(false);

    public Task UpsertMcpApiKeyAsync(McpApiKey k, CancellationToken ct = default)
        => ExecAsync(
            "UPDATE McpApiKeys SET Name=$n, Prefix=$p, TokenHash=$h, Scopes=$s, Enabled=$e, LastUsedAt=$l WHERE Id=$id",
            ct, ("$n", k.Name), ("$p", k.Prefix), ("$h", k.TokenHash), ("$s", k.Scopes),
            ("$e", k.Enabled ? 1 : 0), ("$l", k.LastUsedAt.HasValue ? Iso(k.LastUsedAt.Value) : null),
            ("$id", k.Id));

    public Task TouchMcpApiKeyAsync(long id, CancellationToken ct = default)
        => ExecAsync("UPDATE McpApiKeys SET LastUsedAt=$t WHERE Id=$id", ct, ("$t", Iso(DateTimeOffset.UtcNow)), ("$id", id));

    public Task DeleteMcpApiKeyAsync(long id, CancellationToken ct = default)
        => ExecAsync("DELETE FROM McpApiKeys WHERE Id=$id", ct, ("$id", id));

    // ──────────────────────────────────────────────────────────────────────
    // Audit logs
    // ──────────────────────────────────────────────────────────────────────

    private static AuditLog MapAudit(SqliteDataReader r) => new()
    {
        Id = I64(r, "Id"),
        Actor = (ActorKind)I32(r, "Actor"),
        ActorDetail = S(r, "ActorDetail"),
        Action = S(r, "Action") ?? "",
        Target = S(r, "Target"),
        Detail = S(r, "Detail"),
        Success = B(r, "Success"),
        Timestamp = ParseIso(S(r, "Timestamp"))
    };

    public Action<AuditLog>? OnAuditAdded { get; set; }

    public async Task AddAuditAsync(AuditLog log, CancellationToken ct = default)
    {
        AuditContext.MarkAudited();
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = await CmdAsync(conn,
            "INSERT INTO AuditLogs(Actor, ActorDetail, Action, Target, Detail, Success, Timestamp) " +
            "VALUES($a,$ad,$ac,$t,$d,$s,$ts); SELECT last_insert_rowid();", ct,
            ("$a", (int)log.Actor), ("$ad", log.ActorDetail), ("$ac", log.Action), ("$t", log.Target),
            ("$d", log.Detail), ("$s", log.Success ? 1 : 0), ("$ts", Iso(log.Timestamp))).ConfigureAwait(false);
        log.Id = Convert.ToInt64(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false));
        OnAuditAdded?.Invoke(log);
    }

    public async Task<List<AuditLog>> GetAuditLogsAsync(int limit = 200, CancellationToken ct = default)
        => await QueryAsync("SELECT * FROM AuditLogs ORDER BY Id DESC LIMIT $l", MapAudit, ct, ("$l", limit))
            .ConfigureAwait(false);

    public async Task<List<AuditLog>> GetAuditLogsSinceAsync(long afterId, int limit = 100, CancellationToken ct = default)
        => await QueryAsync("SELECT * FROM AuditLogs WHERE Id > $id ORDER BY Id ASC LIMIT $l", MapAudit, ct, ("$id", afterId), ("$l", limit))
            .ConfigureAwait(false);

    public async Task<(List<AuditLog> Items, int Total)> QueryAuditLogsAsync(
        int limit = 50, int offset = 0, string? actor = null, string? action = null,
        DateTimeOffset? from = null, DateTimeOffset? to = null, string? filter = null,
        CancellationToken ct = default, string? target = null, bool? success = null,
        IReadOnlyList<string>? actionPrefixes = null)
    {
        var clauses = new List<string>();
        var args = new List<(string Name, object? Value)>();

        if (!string.IsNullOrWhiteSpace(actor))
        {
            var trimmed = actor.Trim();
            if (Enum.TryParse<ActorKind>(trimmed, ignoreCase: true, out var kind))
            {
                clauses.Add("(Actor = $actorKind OR LOWER(COALESCE(ActorDetail, '')) LIKE $actorLike)");
                args.Add(("$actorKind", (int)kind));
                args.Add(("$actorLike", $"%{trimmed.ToLowerInvariant()}%"));
            }
            else
            {
                clauses.Add("LOWER(COALESCE(ActorDetail, '')) LIKE $actorLike");
                args.Add(("$actorLike", $"%{trimmed.ToLowerInvariant()}%"));
            }
        }
        if (!string.IsNullOrWhiteSpace(action))
        {
            clauses.Add("LOWER(Action) LIKE $actionLike");
            args.Add(("$actionLike", $"%{action.Trim().ToLowerInvariant()}%"));
        }
        if (actionPrefixes is { Count: > 0 })
        {
            var orParts = new List<string>();
            for (var i = 0; i < actionPrefixes.Count; i++)
            {
                var pName = $"$ap{i}";
                orParts.Add($"LOWER(Action) LIKE {pName}");
                args.Add((pName, $"{actionPrefixes[i].Trim().ToLowerInvariant()}%"));
            }
            clauses.Add("(" + string.Join(" OR ", orParts) + ")");
        }
        if (!string.IsNullOrWhiteSpace(target))
        {
            clauses.Add("LOWER(COALESCE(Target, '')) LIKE $targetLike");
            args.Add(("$targetLike", $"%{target.Trim().ToLowerInvariant()}%"));
        }
        if (success.HasValue)
        {
            clauses.Add("Success = $successVal");
            args.Add(("$successVal", success.Value ? 1 : 0));
        }
        if (from.HasValue)
        {
            clauses.Add("Timestamp >= $fromTs");
            args.Add(("$fromTs", from.Value.UtcDateTime.ToString("O")));
        }
        if (to.HasValue)
        {
            clauses.Add("Timestamp <= $toTs");
            args.Add(("$toTs", to.Value.UtcDateTime.ToString("O")));
        }
        if (!string.IsNullOrWhiteSpace(filter))
        {
            clauses.Add("(LOWER(Action) LIKE $filterLike OR LOWER(COALESCE(Target, '')) LIKE $filterLike OR LOWER(COALESCE(Detail, '')) LIKE $filterLike OR LOWER(COALESCE(ActorDetail, '')) LIKE $filterLike)");
            args.Add(("$filterLike", $"%{filter.Trim().ToLowerInvariant()}%"));
        }

        var whereSql = clauses.Count > 0 ? " WHERE " + string.Join(" AND ", clauses) : string.Empty;
        var countSql = $"SELECT COUNT(*) FROM AuditLogs{whereSql}";
        var total = (int)await QuerySingleAsync(countSql, r => r.GetInt64(0), ct, args.ToArray()).ConfigureAwait(false);

        var clampedLimit = Math.Clamp(limit, 1, 1000);
        var clampedOffset = Math.Max(0, offset);
        var queryArgs = args.Concat(new (string, object?)[] { ("$limit", clampedLimit), ("$offset", clampedOffset) }).ToArray();
        var items = await QueryAsync(
            $"SELECT * FROM AuditLogs{whereSql} ORDER BY Id DESC LIMIT $limit OFFSET $offset",
            MapAudit, ct, queryArgs).ConfigureAwait(false);
        return (items, total);
    }

    public async Task<(Dictionary<string, int> ByActor, int Failures, int Total)> GetAuditFacetsAsync(CancellationToken ct = default)
    {
        var byActor = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var actorRows = await QueryAsync(
            "SELECT Actor, COUNT(*) AS Cnt FROM AuditLogs GROUP BY Actor",
            r => (Actor: ((ActorKind)r.GetInt32(0)).ToString(), Count: (int)r.GetInt64(1)),
            ct).ConfigureAwait(false);
        var total = 0;
        foreach (var (actor, count) in actorRows)
        {
            byActor[actor] = count;
            total += count;
        }
        var failures = (int)await QuerySingleAsync(
            "SELECT COUNT(*) FROM AuditLogs WHERE Success = 0",
            r => r.GetInt64(0), ct).ConfigureAwait(false);
        return (byActor, failures, total);
    }

    public Task PruneAuditLogsAsync(int keep, CancellationToken ct = default)
        => ExecAsync("DELETE FROM AuditLogs WHERE Id NOT IN (SELECT Id FROM AuditLogs ORDER BY Id DESC LIMIT $k)", ct,
            ("$k", keep));

    public Task<int> PruneOldAuditLogsAsync(DateTimeOffset olderThanUtc, CancellationToken ct = default)
        => ExecAsync("DELETE FROM AuditLogs WHERE Timestamp < $c", ct, ("$c", Iso(olderThanUtc)));

    // ──────────────────────────────────────────────────────────────────────
    // UserSessions
    // ──────────────────────────────────────────────────────────────────────

    private static UserSession MapSession(SqliteDataReader r) => new()
    {
        SessionId = S(r, "SessionId") ?? "",
        UserId = I64(r, "UserId"),
        Username = S(r, "Username") ?? "",
        IpAddress = S(r, "IpAddress"),
        UserAgent = S(r, "UserAgent"),
        AuthMethod = S(r, "AuthMethod") ?? "pwd",
        CreatedAt = ParseIso(S(r, "CreatedAt")),
        LastSeenAt = ParseIso(S(r, "LastSeenAt")),
        ExpiresAt = ParseIso(S(r, "ExpiresAt")),
        RevokedAt = ParseIsoNull(S(r, "RevokedAt"))
    };

    public Task AddUserSessionAsync(UserSession s, CancellationToken ct = default)
        => ExecAsync(
            "INSERT INTO UserSessions(SessionId, UserId, Username, IpAddress, UserAgent, AuthMethod, CreatedAt, LastSeenAt, ExpiresAt, RevokedAt) " +
            "VALUES($sid,$uid,$un,$ip,$ua,$am,$cr,$ls,$ex,$rv)", ct,
            ("$sid", s.SessionId), ("$uid", s.UserId), ("$un", s.Username), ("$ip", s.IpAddress),
            ("$ua", s.UserAgent), ("$am", s.AuthMethod), ("$cr", Iso(s.CreatedAt)),
            ("$ls", Iso(s.LastSeenAt)), ("$ex", Iso(s.ExpiresAt)),
            ("$rv", s.RevokedAt.HasValue ? Iso(s.RevokedAt.Value) : null));

    public Task<UserSession?> GetUserSessionAsync(string sessionId, CancellationToken ct = default)
        => QuerySingleAsync("SELECT * FROM UserSessions WHERE SessionId=$sid", MapSession, ct, ("$sid", sessionId));

    public Task<List<UserSession>> GetUserSessionsAsync(long userId, bool includeRevoked = false, CancellationToken ct = default)
        => QueryAsync(
            includeRevoked
                ? "SELECT * FROM UserSessions WHERE UserId=$uid ORDER BY LastSeenAt DESC LIMIT 50"
                : "SELECT * FROM UserSessions WHERE UserId=$uid AND RevokedAt IS NULL AND ExpiresAt > $now ORDER BY LastSeenAt DESC",
            MapSession, ct, ("$uid", userId), ("$now", Iso(DateTimeOffset.UtcNow)));

    public Task TouchUserSessionAsync(string sessionId, DateTimeOffset seenAt, DateTimeOffset expiresAt, CancellationToken ct = default)
        => ExecAsync("UPDATE UserSessions SET LastSeenAt=$ls, ExpiresAt=$ex WHERE SessionId=$sid AND RevokedAt IS NULL", ct,
            ("$ls", Iso(seenAt)), ("$ex", Iso(expiresAt)), ("$sid", sessionId));

    public Task<int> RevokeUserSessionAsync(string sessionId, CancellationToken ct = default)
        => ExecAsync("UPDATE UserSessions SET RevokedAt=$rv WHERE SessionId=$sid AND RevokedAt IS NULL", ct,
            ("$rv", Iso(DateTimeOffset.UtcNow)), ("$sid", sessionId));

    public Task<int> RevokeAllUserSessionsAsync(long userId, string? exceptSessionId = null, CancellationToken ct = default)
        => string.IsNullOrWhiteSpace(exceptSessionId)
            ? ExecAsync("UPDATE UserSessions SET RevokedAt=$rv WHERE UserId=$uid AND RevokedAt IS NULL", ct,
                ("$rv", Iso(DateTimeOffset.UtcNow)), ("$uid", userId))
            : ExecAsync("UPDATE UserSessions SET RevokedAt=$rv WHERE UserId=$uid AND SessionId<>$ex AND RevokedAt IS NULL", ct,
                ("$rv", Iso(DateTimeOffset.UtcNow)), ("$uid", userId), ("$ex", exceptSessionId));

    public Task PruneExpiredSessionsAsync(CancellationToken ct = default)
        => ExecAsync("DELETE FROM UserSessions WHERE ExpiresAt < $c", ct, ("$c", Iso(DateTimeOffset.UtcNow.AddDays(-7))));

    // ──────────────────────────────────────────────────────────────────────
    // CustomRoles & Teams (Enterprise RBAC)
    // ──────────────────────────────────────────────────────────────────────

    private async Task SeedDefaultRolesAsync(SqliteConnection conn, CancellationToken ct)
    {
        await using var check = conn.CreateCommand();
        check.CommandText = "SELECT COUNT(*) FROM CustomRoles";
        var count = Convert.ToInt64(await check.ExecuteScalarAsync(ct).ConfigureAwait(false));
        var now = Iso(DateTimeOffset.UtcNow);
        if (count == 0)
        {
            var initialBuiltIns = new (string Name, string Desc, string Scopes)[]
            {
                ("Operator", "Operate stacks, containers, images, volumes, networks, hosts and clusters without modifying security/users/settings.", "stack:write;container:write;exec:write;image:write;volume:write;network:write;host:read;cluster:write;portal:read;audit:read;convert:write"),
                ("Auditor", "Read-only visibility across dashboard, monitor, stacks, containers, audit logs, update history and recommendations.", "*:read;audit:read"),
                ("StackManager", "Deploy, validate, update and roll back Compose stacks and inspect their containers.", "stack:write;container:read;image:read;portal:read;audit:read;convert:write")
            };
            foreach (var (name, desc, scopes) in initialBuiltIns)
            {
                await using var cmd = await CmdAsync(conn,
                    "INSERT OR IGNORE INTO CustomRoles(Name, Description, Scopes, IsBuiltIn, CreatedAt) VALUES($n,$d,$s,1,$c)",
                    ct, ("$n", name), ("$d", desc), ("$s", scopes), ("$c", now)).ConfigureAwait(false);
                await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }
        }

        // Always idempotently seed the 4 built-in Vault RBAC roles so existing DBs receive them on upgrade.
        var vaultBuiltIns = new (string Name, string Desc, string Scopes)[]
        {
            ("Vault Auditor", "Inspect Secret Vault inventory, container bindings, drift, expiry, and per-secret audit logs without revealing plaintext.", "vault:list+read;audit:read"),
            ("Vault Viewer", "Inspect Secret Vault metadata and reveal authorized plaintext secrets without creating, editing, or deleting.", "vault:list+read+reveal"),
            ("Vault Editor", "Create, rotate, roll back, bind, and migrate stack secrets in Vault without deleting or exporting backups.", "vault:list+read+reveal+write;stack:read+write"),
            ("Vault Administrator", "Full Secret Vault administration including reveal, delete, KEK/CA rotation, and encrypted backup/restore.", "vault:list+read+reveal+write+delete+backup;stack:read+write;audit:read")
        };
        foreach (var (name, desc, scopes) in vaultBuiltIns)
        {
            await using var cmd = await CmdAsync(conn,
                "INSERT OR IGNORE INTO CustomRoles(Name, Description, Scopes, IsBuiltIn, CreatedAt) VALUES($n,$d,$s,1,$c)",
                ct, ("$n", name), ("$d", desc), ("$s", scopes), ("$c", now)).ConfigureAwait(false);
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
    }

    private static CustomRole MapCustomRole(SqliteDataReader r) => new()
    {
        Id = I64(r, "Id"),
        Name = S(r, "Name") ?? "",
        Description = S(r, "Description") ?? "",
        Scopes = S(r, "Scopes") ?? "",
        IsBuiltIn = B(r, "IsBuiltIn"),
        CreatedAt = ParseIso(S(r, "CreatedAt"))
    };

    public Task<List<CustomRole>> GetCustomRolesAsync(CancellationToken ct = default)
        => QueryAsync("SELECT * FROM CustomRoles ORDER BY IsBuiltIn DESC, Name", MapCustomRole, ct);

    public Task<CustomRole?> GetCustomRoleByIdAsync(long id, CancellationToken ct = default)
        => QuerySingleAsync("SELECT * FROM CustomRoles WHERE Id=$id", MapCustomRole, ct, ("$id", id));

    public async Task<long> UpsertCustomRoleAsync(CustomRole r, CancellationToken ct = default)
    {
        if (r.Id == 0)
        {
            await using var conn = await OpenAsync(ct).ConfigureAwait(false);
            await using var cmd = await CmdAsync(conn,
                "INSERT INTO CustomRoles(Name, Description, Scopes, IsBuiltIn, CreatedAt) VALUES($n,$d,$s,$bi,$c); SELECT last_insert_rowid();",
                ct, ("$n", r.Name), ("$d", r.Description), ("$s", r.Scopes), ("$bi", r.IsBuiltIn ? 1 : 0), ("$c", Iso(r.CreatedAt)))
                .ConfigureAwait(false);
            r.Id = Convert.ToInt64(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false));
        }
        else
        {
            await ExecAsync("UPDATE CustomRoles SET Name=$n, Description=$d, Scopes=$s WHERE Id=$id", ct,
                ("$n", r.Name), ("$d", r.Description), ("$s", r.Scopes), ("$id", r.Id)).ConfigureAwait(false);
        }
        return r.Id;
    }

    public Task DeleteCustomRoleAsync(long id, CancellationToken ct = default)
        => ExecAsync("DELETE FROM CustomRoles WHERE Id=$id AND IsBuiltIn=0", ct, ("$id", id));

    private static Team MapTeam(SqliteDataReader r) => new()
    {
        Id = I64(r, "Id"),
        Name = S(r, "Name") ?? "",
        Description = S(r, "Description") ?? "",
        RoleId = I64Null(r, "RoleId"),
        Scopes = S(r, "Scopes") ?? "",
        ExternalGroup = S(r, "ExternalGroup"),
        CreatedAt = ParseIso(S(r, "CreatedAt"))
    };

    public Task<List<Team>> GetTeamsAsync(CancellationToken ct = default)
        => QueryAsync("SELECT * FROM Teams ORDER BY Name", MapTeam, ct);

    public Task<Team?> GetTeamByIdAsync(long id, CancellationToken ct = default)
        => QuerySingleAsync("SELECT * FROM Teams WHERE Id=$id", MapTeam, ct, ("$id", id));

    public async Task<long> UpsertTeamAsync(Team t, CancellationToken ct = default)
    {
        if (t.Id == 0)
        {
            await using var conn = await OpenAsync(ct).ConfigureAwait(false);
            await using var cmd = await CmdAsync(conn,
                "INSERT INTO Teams(Name, Description, RoleId, Scopes, ExternalGroup, CreatedAt) VALUES($n,$d,$r,$s,$eg,$c); SELECT last_insert_rowid();",
                ct, ("$n", t.Name), ("$d", t.Description), ("$r", t.RoleId), ("$s", t.Scopes), ("$eg", t.ExternalGroup), ("$c", Iso(t.CreatedAt)))
                .ConfigureAwait(false);
            t.Id = Convert.ToInt64(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false));
        }
        else
        {
            await ExecAsync("UPDATE Teams SET Name=$n, Description=$d, RoleId=$r, Scopes=$s, ExternalGroup=$eg WHERE Id=$id", ct,
                ("$n", t.Name), ("$d", t.Description), ("$r", t.RoleId), ("$s", t.Scopes), ("$eg", t.ExternalGroup), ("$id", t.Id))
                .ConfigureAwait(false);
        }
        return t.Id;
    }

    public Task DeleteTeamAsync(long id, CancellationToken ct = default)
        => ExecAsync("DELETE FROM Teams WHERE Id=$id", ct, ("$id", id));

    public Task<List<Team>> GetTeamsForUserAsync(long userId, CancellationToken ct = default)
        => QueryAsync(
            "SELECT t.* FROM Teams t INNER JOIN UserTeams ut ON ut.TeamId = t.Id WHERE ut.UserId=$uid ORDER BY t.Name",
            MapTeam, ct, ("$uid", userId));

    public Task<List<long>> GetUserTeamIdsAsync(long userId, CancellationToken ct = default)
        => QueryAsync("SELECT TeamId FROM UserTeams WHERE UserId=$uid", r => I64(r, "TeamId"), ct, ("$uid", userId));

    public Task<List<long>> GetTeamMemberIdsAsync(long teamId, CancellationToken ct = default)
        => QueryAsync("SELECT UserId FROM UserTeams WHERE TeamId=$tid", r => I64(r, "UserId"), ct, ("$tid", teamId));

    public async Task SetUserTeamsAsync(long userId, IEnumerable<long> teamIds, CancellationToken ct = default)
    {
        await _writeGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await ExecAsync("DELETE FROM UserTeams WHERE UserId=$uid", ct, ("$uid", userId)).ConfigureAwait(false);
            foreach (var tid in teamIds.Distinct())
                await ExecAsync("INSERT OR IGNORE INTO UserTeams(TeamId, UserId) VALUES($tid, $uid)", ct, ("$tid", tid), ("$uid", userId)).ConfigureAwait(false);
        }
        finally { _writeGate.Release(); }
    }

    public async Task SetTeamMembersAsync(long teamId, IEnumerable<long> userIds, CancellationToken ct = default)
    {
        await _writeGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await ExecAsync("DELETE FROM UserTeams WHERE TeamId=$tid", ct, ("$tid", teamId)).ConfigureAwait(false);
            foreach (var uid in userIds.Distinct())
                await ExecAsync("INSERT OR IGNORE INTO UserTeams(TeamId, UserId) VALUES($tid, $uid)", ct, ("$tid", teamId), ("$uid", uid)).ConfigureAwait(false);
        }
        finally { _writeGate.Release(); }
    }

    // ──────────────────────────────────────────────────────────────────────
    // LlmProviders
    // ──────────────────────────────────────────────────────────────────────

    private static LlmProviderConfig MapLlmProvider(SqliteDataReader r) => new()
    {
        Id = I64(r, "Id"),
        Name = S(r, "Name") ?? "",
        Kind = (LlmProviderKind)I32(r, "Kind"),
        BaseUrl = S(r, "BaseUrl"),
        Model = S(r, "Model") ?? "",
        Region = S(r, "Region"),
        AccessKeyId = S(r, "AccessKeyId"),
        EncryptedApiKey = S(r, "EncryptedApiKey"),
        EncryptedSecretKey = S(r, "EncryptedSecretKey"),
        EncryptedSessionToken = S(r, "EncryptedSessionToken"),
        IsDefault = B(r, "IsDefault"),
        Enabled = B(r, "Enabled"),
        AllowToolExecution = B(r, "AllowToolExecution"),
        McpScopeCap = S(r, "McpScopeCap") ?? "*:read",
        MaxToolSteps = Math.Clamp(I32Or(r, "MaxToolSteps", 5), 1, 12),
        CreatedAt = ParseIso(S(r, "CreatedAt")),
        UpdatedAt = ParseIsoNull(S(r, "UpdatedAt"))
    };

    public Task<List<LlmProviderConfig>> GetLlmProvidersAsync(CancellationToken ct = default)
        => QueryAsync("SELECT * FROM LlmProviders ORDER BY IsDefault DESC, Name", MapLlmProvider, ct);

    public Task<LlmProviderConfig?> GetLlmProviderByIdAsync(long id, CancellationToken ct = default)
        => QuerySingleAsync("SELECT * FROM LlmProviders WHERE Id=$id", MapLlmProvider, ct, ("$id", id));

    public async Task<long> UpsertLlmProviderAsync(LlmProviderConfig p, CancellationToken ct = default)
    {
        p.UpdatedAt = DateTimeOffset.UtcNow;
        if (p.Id == 0)
        {
            await using var conn = await OpenAsync(ct).ConfigureAwait(false);
            await using var cmd = await CmdAsync(conn,
                "INSERT INTO LlmProviders(Name, Kind, BaseUrl, Model, Region, AccessKeyId, EncryptedApiKey, EncryptedSecretKey, " +
                "EncryptedSessionToken, IsDefault, Enabled, AllowToolExecution, McpScopeCap, MaxToolSteps, CreatedAt, UpdatedAt) " +
                "VALUES($n,$k,$bu,$m,$rg,$ak,$ek,$es,$et,$df,$en,$at,$mc,$ms,$cr,$up); SELECT last_insert_rowid();", ct,
                ("$n", p.Name), ("$k", (int)p.Kind), ("$bu", p.BaseUrl), ("$m", p.Model), ("$rg", p.Region), ("$ak", p.AccessKeyId),
                ("$ek", p.EncryptedApiKey), ("$es", p.EncryptedSecretKey), ("$et", p.EncryptedSessionToken),
                ("$df", p.IsDefault ? 1 : 0), ("$en", p.Enabled ? 1 : 0), ("$at", p.AllowToolExecution ? 1 : 0),
                ("$mc", p.McpScopeCap), ("$ms", Math.Clamp(p.MaxToolSteps, 1, 12)),
                ("$cr", Iso(p.CreatedAt)), ("$up", Iso(p.UpdatedAt.Value))).ConfigureAwait(false);
            p.Id = Convert.ToInt64(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false));
        }
        else
        {
            await ExecAsync(
                "UPDATE LlmProviders SET Name=$n, Kind=$k, BaseUrl=$bu, Model=$m, Region=$rg, AccessKeyId=$ak, " +
                "EncryptedApiKey=$ek, EncryptedSecretKey=$es, EncryptedSessionToken=$et, IsDefault=$df, Enabled=$en, " +
                "AllowToolExecution=$at, McpScopeCap=$mc, MaxToolSteps=$ms, UpdatedAt=$up WHERE Id=$id", ct,
                ("$n", p.Name), ("$k", (int)p.Kind), ("$bu", p.BaseUrl), ("$m", p.Model), ("$rg", p.Region), ("$ak", p.AccessKeyId),
                ("$ek", p.EncryptedApiKey), ("$es", p.EncryptedSecretKey), ("$et", p.EncryptedSessionToken),
                ("$df", p.IsDefault ? 1 : 0), ("$en", p.Enabled ? 1 : 0), ("$at", p.AllowToolExecution ? 1 : 0),
                ("$mc", p.McpScopeCap), ("$ms", Math.Clamp(p.MaxToolSteps, 1, 12)),
                ("$up", Iso(p.UpdatedAt.Value)), ("$id", p.Id)).ConfigureAwait(false);
        }
        if (p.IsDefault)
            await ExecAsync("UPDATE LlmProviders SET IsDefault=0 WHERE Id<>$id", ct, ("$id", p.Id)).ConfigureAwait(false);
        return p.Id;
    }

    public Task DeleteLlmProviderAsync(long id, CancellationToken ct = default)
        => ExecAsync("DELETE FROM LlmProviders WHERE Id=$id", ct, ("$id", id));

    // ──────────────────────────────────────────────────────────────────────
    // AiUsageLogs
    // ──────────────────────────────────────────────────────────────────────

    private static AiTokenUsageRecord MapAiUsage(SqliteDataReader r) => new()
    {
        Id = I64(r, "Id"),
        UserId = I64(r, "UserId"),
        Username = S(r, "Username") ?? "",
        ProviderId = I64Null(r, "ProviderId"),
        ProviderName = S(r, "ProviderName") ?? "",
        ProviderKind = (LlmProviderKind)I32(r, "ProviderKind"),
        Model = S(r, "Model") ?? "",
        Operation = S(r, "Operation") ?? "chat",
        View = S(r, "View") ?? "dashboard",
        PromptTokens = I32(r, "PromptTokens"),
        CompletionTokens = I32(r, "CompletionTokens"),
        CachedTokens = I32(r, "CachedTokens"),
        TotalTokens = I32(r, "TotalTokens"),
        IsEstimated = B(r, "IsEstimated"),
        LlmCalls = I32Or(r, "LlmCalls", 1),
        ToolCalls = I32(r, "ToolCalls"),
        LatencyMs = I64(r, "LatencyMs"),
        Success = B(r, "Success"),
        Error = S(r, "Error"),
        Timestamp = ParseIso(S(r, "Timestamp"))
    };

    public async Task<long> AddAiUsageAsync(AiTokenUsageRecord rec, CancellationToken ct = default)
    {
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = await CmdAsync(conn,
            "INSERT INTO AiUsageLogs(UserId, Username, ProviderId, ProviderName, ProviderKind, Model, Operation, View, " +
            "PromptTokens, CompletionTokens, CachedTokens, TotalTokens, IsEstimated, LlmCalls, ToolCalls, LatencyMs, Success, Error, Timestamp) " +
            "VALUES($uid,$un,$pid,$pn,$pk,$m,$op,$vw,$pt,$cpt,$cat,$tt,$est,$lc,$tc,$lat,$ok,$err,$ts); " +
            "SELECT last_insert_rowid();", ct,
            ("$uid", rec.UserId),
            ("$un", rec.Username ?? string.Empty),
            ("$pid", rec.ProviderId),
            ("$pn", rec.ProviderName ?? string.Empty),
            ("$pk", (int)rec.ProviderKind),
            ("$m", rec.Model ?? string.Empty),
            ("$op", rec.Operation ?? "chat"),
            ("$vw", rec.View ?? "dashboard"),
            ("$pt", Math.Max(0, rec.PromptTokens)),
            ("$cpt", Math.Max(0, rec.CompletionTokens)),
            ("$cat", Math.Max(0, rec.CachedTokens)),
            ("$tt", Math.Max(0, rec.TotalTokens)),
            ("$est", rec.IsEstimated ? 1 : 0),
            ("$lc", Math.Max(0, rec.LlmCalls)),
            ("$tc", Math.Max(0, rec.ToolCalls)),
            ("$lat", Math.Max(0, rec.LatencyMs)),
            ("$ok", rec.Success ? 1 : 0),
            ("$err", rec.Error),
            ("$ts", Iso(rec.Timestamp))).ConfigureAwait(false);
        rec.Id = Convert.ToInt64(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false));
        return rec.Id;
    }

    public async Task<long> GetAiTokenTotalsAsync(DateTimeOffset sinceUtc, long? userId = null, CancellationToken ct = default)
    {
        if (userId.HasValue)
        {
            return await QuerySingleAsync(
                "SELECT COALESCE(SUM(TotalTokens), 0) FROM AiUsageLogs WHERE Timestamp >= $since AND UserId = $uid",
                r => r.GetInt64(0), ct,
                ("$since", Iso(sinceUtc)), ("$uid", userId.Value)).ConfigureAwait(false);
        }
        return await QuerySingleAsync(
            "SELECT COALESCE(SUM(TotalTokens), 0) FROM AiUsageLogs WHERE Timestamp >= $since",
            r => r.GetInt64(0), ct,
            ("$since", Iso(sinceUtc))).ConfigureAwait(false);
    }

    private static (string WhereSql, List<(string Name, object? Value)> Args) BuildAiUsageWhere(
        DateTimeOffset fromUtc,
        DateTimeOffset toUtc,
        string? username = null,
        string? providerName = null,
        string? model = null,
        string? operation = null,
        bool? success = null)
    {
        var clauses = new List<string> { "Timestamp >= $fromTs", "Timestamp <= $toTs" };
        var args = new List<(string Name, object? Value)>
        {
            ("$fromTs", Iso(fromUtc)),
            ("$toTs", Iso(toUtc))
        };
        if (!string.IsNullOrWhiteSpace(username))
        {
            clauses.Add("LOWER(Username) = $un");
            args.Add(("$un", username.Trim().ToLowerInvariant()));
        }
        if (!string.IsNullOrWhiteSpace(providerName))
        {
            clauses.Add("LOWER(ProviderName) = $pn");
            args.Add(("$pn", providerName.Trim().ToLowerInvariant()));
        }
        if (!string.IsNullOrWhiteSpace(model))
        {
            clauses.Add("LOWER(Model) = $mod");
            args.Add(("$mod", model.Trim().ToLowerInvariant()));
        }
        if (!string.IsNullOrWhiteSpace(operation))
        {
            clauses.Add("LOWER(Operation) = $op");
            args.Add(("$op", operation.Trim().ToLowerInvariant()));
        }
        if (success.HasValue)
        {
            clauses.Add("Success = $ok");
            args.Add(("$ok", success.Value ? 1 : 0));
        }
        return (" WHERE " + string.Join(" AND ", clauses), args);
    }

    public async Task<(List<AiTokenUsageRecord> Items, int Total)> QueryAiUsageAsync(
        DateTimeOffset fromUtc,
        DateTimeOffset toUtc,
        string? username = null,
        string? providerName = null,
        string? model = null,
        string? operation = null,
        bool? success = null,
        int limit = 200,
        int offset = 0,
        CancellationToken ct = default)
    {
        var (whereSql, args) = BuildAiUsageWhere(fromUtc, toUtc, username, providerName, model, operation, success);
        var total = (int)await QuerySingleAsync(
            $"SELECT COUNT(*) FROM AiUsageLogs{whereSql}", r => r.GetInt64(0), ct, args.ToArray()).ConfigureAwait(false);
        var clampedLimit = Math.Clamp(limit, 1, 5000);
        var clampedOffset = Math.Max(0, offset);
        var queryArgs = args.Concat(new (string, object?)[] { ("$limit", clampedLimit), ("$offset", clampedOffset) }).ToArray();
        var items = await QueryAsync(
            $"SELECT * FROM AiUsageLogs{whereSql} ORDER BY Id DESC LIMIT $limit OFFSET $offset",
            MapAiUsage, ct, queryArgs).ConfigureAwait(false);
        return (items, total);
    }

    public async Task<AiUsageReportDto> GetAiUsageReportAsync(
        DateTimeOffset fromUtc,
        DateTimeOffset toUtc,
        int days,
        AiGuardrailsConfig guardrails,
        long? currentUserId = null,
        string? username = null,
        string? providerName = null,
        string? model = null,
        int recentLimit = 100,
        int recentOffset = 0,
        CancellationToken ct = default)
    {
        var clampedDays = Math.Clamp(days, 1, 365);
        var hourly = clampedDays <= 2;
        var granularity = hourly ? "hour" : "day";

        // Unfiltered window rows give stable dropdown facets; filtered rows power summary, charts, breakdowns & table.
        var (facetWhere, facetArgs) = BuildAiUsageWhere(fromUtc, toUtc);
        var facetUsers = await QueryAsync(
            $"SELECT DISTINCT Username FROM AiUsageLogs{facetWhere} AND Username <> '' ORDER BY Username",
            r => r.GetString(0), ct, facetArgs.ToArray()).ConfigureAwait(false);
        var facetProviders = await QueryAsync(
            $"SELECT DISTINCT ProviderName FROM AiUsageLogs{facetWhere} AND ProviderName <> '' ORDER BY ProviderName",
            r => r.GetString(0), ct, facetArgs.ToArray()).ConfigureAwait(false);
        var facetModels = await QueryAsync(
            $"SELECT DISTINCT Model FROM AiUsageLogs{facetWhere} AND Model <> '' ORDER BY Model",
            r => r.GetString(0), ct, facetArgs.ToArray()).ConfigureAwait(false);

        var (whereSql, args) = BuildAiUsageWhere(fromUtc, toUtc, username, providerName, model);
        var rows = await QueryAsync(
            $"SELECT Username, ProviderName, ProviderKind, Model, View, PromptTokens, CompletionTokens, CachedTokens, TotalTokens, IsEstimated, ToolCalls, LatencyMs, Success, Timestamp FROM AiUsageLogs{whereSql}",
            r => (
                Username: r.GetString(0),
                ProviderName: r.GetString(1),
                ProviderKind: (LlmProviderKind)r.GetInt32(2),
                Model: r.GetString(3),
                View: r.GetString(4),
                PromptTokens: r.GetInt32(5),
                CompletionTokens: r.GetInt32(6),
                CachedTokens: r.GetInt32(7),
                TotalTokens: r.GetInt32(8),
                IsEstimated: r.GetInt64(9) != 0,
                ToolCalls: r.GetInt32(10),
                LatencyMs: r.GetInt64(11),
                Success: r.GetInt64(12) != 0,
                Timestamp: ParseIso(r.GetString(13))
            ),
            ct, args.ToArray()).ConfigureAwait(false);

        long totalReqs = rows.Count;
        long okReqs = 0, errReqs = 0, sumTotal = 0, sumPrompt = 0, sumCompletion = 0, sumCached = 0, estReqs = 0, sumTools = 0, sumLatency = 0;
        foreach (var x in rows)
        {
            if (x.Success) okReqs++; else errReqs++;
            sumTotal += x.TotalTokens;
            sumPrompt += x.PromptTokens;
            sumCompletion += x.CompletionTokens;
            sumCached += x.CachedTokens;
            if (x.IsEstimated) estReqs++;
            sumTools += x.ToolCalls;
            sumLatency += x.LatencyMs;
        }
        var summary = new AiUsageSummaryDto(
            totalReqs, okReqs, errReqs, sumTotal, sumPrompt, sumCompletion, sumCached, estReqs, sumTools,
            totalReqs > 0 ? sumLatency / totalReqs : 0,
            totalReqs > 0 ? Math.Round((double)sumTotal / totalReqs, 1) : 0.0);

        // Continuous zero-filled time-series buckets so charts always have >= 2 continuous points.
        static DateTimeOffset TruncateBucket(DateTimeOffset dt, bool byHour)
        {
            var u = dt.UtcDateTime;
            return byHour
                ? new DateTimeOffset(u.Year, u.Month, u.Day, u.Hour, 0, 0, TimeSpan.Zero)
                : new DateTimeOffset(u.Year, u.Month, u.Day, 0, 0, 0, TimeSpan.Zero);
        }

        var bucketStart = TruncateBucket(fromUtc, hourly);
        var bucketEnd = TruncateBucket(toUtc, hourly);
        if (bucketEnd <= bucketStart)
            bucketStart = hourly ? bucketEnd.AddHours(-1) : bucketEnd.AddDays(-1);

        var step = hourly ? TimeSpan.FromHours(1) : TimeSpan.FromDays(1);
        var buckets = new SortedDictionary<DateTimeOffset, (long Reqs, long Err, long Prompt, long Comp, long Cached, long Total)>();
        for (var cur = bucketStart; cur <= bucketEnd; cur = cur.Add(step))
            buckets[cur] = default;

        foreach (var x in rows)
        {
            var key = TruncateBucket(x.Timestamp, hourly);
            if (!buckets.TryGetValue(key, out var b)) b = default;
            buckets[key] = (
                b.Reqs + 1,
                b.Err + (x.Success ? 0 : 1),
                b.Prompt + x.PromptTokens,
                b.Comp + x.CompletionTokens,
                b.Cached + x.CachedTokens,
                b.Total + x.TotalTokens);
        }

        var timeSeries = buckets.Select(kv => new AiUsageBucketDto(
            kv.Key.ToString("yyyy-MM-ddTHH:mm:ssZ", System.Globalization.CultureInfo.InvariantCulture),
            kv.Value.Reqs, kv.Value.Err, kv.Value.Prompt, kv.Value.Comp, kv.Value.Cached, kv.Value.Total)).ToList();

        var byProvider = rows
            .GroupBy(x => (Name: string.IsNullOrEmpty(x.ProviderName) ? "(none)" : x.ProviderName, Kind: x.ProviderKind))
            .Select(g => new AiUsageProviderBreakdownDto(
                g.Key.Name,
                g.Key.Kind,
                g.LongCount(),
                g.LongCount(x => !x.Success),
                g.Sum(x => (long)x.PromptTokens),
                g.Sum(x => (long)x.CompletionTokens),
                g.Sum(x => (long)x.CachedTokens),
                g.Sum(x => (long)x.TotalTokens),
                g.LongCount() > 0 ? g.Sum(x => x.LatencyMs) / g.LongCount() : 0))
            .OrderByDescending(p => p.TotalTokens)
            .ThenByDescending(p => p.Requests)
            .ToList();

        var byModel = rows
            .GroupBy(x => (Model: string.IsNullOrEmpty(x.Model) ? "(none)" : x.Model, ProviderName: string.IsNullOrEmpty(x.ProviderName) ? "(none)" : x.ProviderName))
            .Select(g => new AiUsageModelBreakdownDto(
                g.Key.Model,
                g.Key.ProviderName,
                g.LongCount(),
                g.Sum(x => (long)x.PromptTokens),
                g.Sum(x => (long)x.CompletionTokens),
                g.Sum(x => (long)x.CachedTokens),
                g.Sum(x => (long)x.TotalTokens),
                g.LongCount() > 0 ? g.Sum(x => x.LatencyMs) / g.LongCount() : 0))
            .OrderByDescending(m => m.TotalTokens)
            .ThenByDescending(m => m.Requests)
            .ToList();

        var byUser = rows
            .GroupBy(x => string.IsNullOrEmpty(x.Username) ? "(unknown)" : x.Username, StringComparer.OrdinalIgnoreCase)
            .Select(g => new AiUsageUserBreakdownDto(
                g.Key,
                g.LongCount(),
                g.LongCount(x => !x.Success),
                g.Sum(x => (long)x.TotalTokens),
                g.Sum(x => (long)x.ToolCalls),
                g.Max(x => x.Timestamp)))
            .OrderByDescending(u => u.TotalTokens)
            .ThenByDescending(u => u.Requests)
            .ToList();

        var byView = rows
            .GroupBy(x => string.IsNullOrEmpty(x.View) ? "dashboard" : x.View, StringComparer.OrdinalIgnoreCase)
            .Select(g => new AiUsageViewBreakdownDto(
                g.Key,
                g.LongCount(),
                g.Sum(x => (long)x.TotalTokens)))
            .OrderByDescending(v => v.TotalTokens)
            .ThenByDescending(v => v.Requests)
            .ToList();

        var nowUtc = DateTimeOffset.UtcNow;
        var utcDayStart = new DateTimeOffset(nowUtc.Year, nowUtc.Month, nowUtc.Day, 0, 0, 0, TimeSpan.Zero);
        var utcMonthStart = new DateTimeOffset(nowUtc.Year, nowUtc.Month, 1, 0, 0, 0, TimeSpan.Zero);
        var todayOrg = await GetAiTokenTotalsAsync(utcDayStart, null, ct).ConfigureAwait(false);
        var monthOrg = await GetAiTokenTotalsAsync(utcMonthStart, null, ct).ConfigureAwait(false);
        var todayUser = currentUserId.HasValue
            ? await GetAiTokenTotalsAsync(utcDayStart, currentUserId.Value, ct).ConfigureAwait(false)
            : 0;

        var budgets = new AiUsageBudgetsDto(
            todayOrg,
            guardrails.DailyTokenBudgetOrg,
            monthOrg,
            guardrails.MonthlyTokenBudgetOrg,
            todayUser,
            guardrails.DailyTokenBudgetPerUser);

        var clampedRecentLimit = Math.Clamp(recentLimit, 1, 500);
        var clampedRecentOffset = Math.Max(0, recentOffset);
        var (recentItems, recentTotal) = await QueryAiUsageAsync(
            fromUtc, toUtc, username, providerName, model, null, null,
            clampedRecentLimit, clampedRecentOffset, ct).ConfigureAwait(false);

        return new AiUsageReportDto(
            clampedDays,
            fromUtc,
            toUtc,
            granularity,
            summary,
            budgets,
            timeSeries,
            byProvider,
            byModel,
            byUser,
            byView,
            new AiUsageFacetsDto(facetUsers, facetProviders, facetModels),
            new AiUsageRecentPageDto(recentTotal, clampedRecentLimit, clampedRecentOffset, recentItems));
    }

    public Task<int> PruneOldAiUsageAsync(DateTimeOffset olderThanUtc, CancellationToken ct = default)
        => ExecAsync("DELETE FROM AiUsageLogs WHERE Timestamp < $c", ct, ("$c", Iso(olderThanUtc)));

    /// <summary>Runs a raw scalar query. Intended for diagnostics and health checks.</summary>
    public async Task<long> ScalarLongAsync(string sql, CancellationToken ct = default)
        => await QuerySingleAsync(sql, r => I64(r, r.GetName(0)), ct).ConfigureAwait(false);

    public async Task CreateBackupSnapshotAsync(string destPath, CancellationToken ct = default)
    {
        await using var src = await OpenAsync(ct).ConfigureAwait(false);
        var destCs = new SqliteConnectionStringBuilder { DataSource = destPath, Mode = SqliteOpenMode.ReadWriteCreate }.ToString();
        await using var dst = new SqliteConnection(destCs);
        await dst.OpenAsync(ct).ConfigureAwait(false);
        src.BackupDatabase(dst);
    }

    public async Task PersistEventAsync(AuditLog entry, string level, string kind, CancellationToken ct = default)
    {
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = await CmdAsync(conn,
            "INSERT INTO Events(Level, Kind, Actor, ActorDetail, Action, Target, Detail, Success, Timestamp) " +
            "VALUES($lv,$kd,$a,$ad,$ac,$t,$d,$s,$ts); SELECT last_insert_rowid();", ct,
            ("$lv", level), ("$kd", kind), ("$a", (int)entry.Actor), ("$ad", entry.ActorDetail),
            ("$ac", entry.Action), ("$t", entry.Target), ("$d", entry.Detail),
            ("$s", entry.Success ? 1 : 0), ("$ts", Iso(entry.Timestamp))).ConfigureAwait(false);
        _ = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
    }

    public async Task<List<(AuditLog Log, string Level, string Kind)>> GetPersistedEventsAsync(int limit = 500, CancellationToken ct = default)
        => await QueryAsync("SELECT * FROM Events ORDER BY Id DESC LIMIT $l",
            r => (
                new AuditLog
                {
                    Id = I64(r, "Id"),
                    Actor = (ActorKind)I32(r, "Actor"),
                    ActorDetail = S(r, "ActorDetail"),
                    Action = S(r, "Action") ?? "",
                    Target = S(r, "Target"),
                    Detail = S(r, "Detail"),
                    Success = B(r, "Success"),
                    Timestamp = ParseIso(S(r, "Timestamp"))
                },
                S(r, "Level") ?? "info",
                S(r, "Kind") ?? "system"
            ), ct, ("$l", limit)).ConfigureAwait(false);

    public Task PruneEventsOlderThanAsync(DateTimeOffset cutoff, CancellationToken ct = default)
        => ExecAsync("DELETE FROM Events WHERE Timestamp < $c", ct, ("$c", Iso(cutoff)));

    private static readonly Docker.HostCapabilities CompactHistoryCapabilities = new(
        "Persisted",
        new Docker.CapabilityField(true), new Docker.CapabilityField(true), new Docker.CapabilityField(true),
        new Docker.CapabilityField(true), new Docker.CapabilityField(true), new Docker.CapabilityField(false, "n/a"),
        new Docker.CapabilityField(true), new Docker.CapabilityField(true), new Docker.CapabilityField(false, "n/a"),
        new Docker.CapabilityField(false, "n/a"));

    private static string SerializeCompactHostSample(Docker.HostMetricsSample sample)
    {
        // Strip high-cardinality processes, mounts, identity, verbose capability paths, and Docker veth*
        // interfaces so persisted time-series rows stay ~80% smaller and avoid SQLite WAL checkpoint I/O spikes.
        IReadOnlyList<Docker.HostNetworkSample>? compactNet = null;
        if (sample.Network is { Count: > 0 } net)
        {
            var physical = net.Where(n => n.Role == "physical").ToList();
            compactNet = physical.Count > 0
                ? physical
                : net.Where(n => n.Role != "loopback" && n.Role != "veth").ToList();
        }
        var compact = sample with
        {
            Capabilities = CompactHistoryCapabilities,
            Processes = null,
            Mounts = null,
            Identity = null,
            Network = compactNet
        };
        return System.Text.Json.JsonSerializer.Serialize(compact);
    }

    public Task InsertHostSampleAsync(string table, long hostId, DateTimeOffset ts, Docker.HostMetricsSample sample, CancellationToken ct = default)
    {
        var safeTable = table == "host_samples_1m" ? "host_samples_1m" : "host_samples_10s";
        var json = SerializeCompactHostSample(sample);
        return ExecAsync(
            $"INSERT OR REPLACE INTO {safeTable}(HostId, Timestamp, Payload) VALUES($h, $ts, $p)",
            ct, ("$h", hostId), ("$ts", Iso(ts)), ("$p", json));
    }

    public async Task InsertHostSamplesBatchAsync(
        IReadOnlyList<(string Table, long HostId, DateTimeOffset Ts, Docker.HostMetricsSample Sample)> batch,
        CancellationToken ct = default)
    {
        if (batch.Count == 0) return;
        await _writeGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await using var conn = await OpenAsync(ct).ConfigureAwait(false);
            await using var tx = conn.BeginTransaction();
            foreach (var (table, hostId, ts, sample) in batch)
            {
                var safeTable = table == "host_samples_1m" ? "host_samples_1m" : "host_samples_10s";
                await using var cmd = conn.CreateCommand();
                cmd.Transaction = tx;
                cmd.CommandText = $"INSERT OR REPLACE INTO {safeTable}(HostId, Timestamp, Payload) VALUES($h, $ts, $p)";
                cmd.Parameters.AddWithValue("$h", hostId);
                cmd.Parameters.AddWithValue("$ts", Iso(ts));
                cmd.Parameters.AddWithValue("$p", SerializeCompactHostSample(sample));
                await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }
            await tx.CommitAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            _writeGate.Release();
        }
    }

    public async Task<List<Docker.HostMetricsSample>> QueryHostSamplesAsync(string table, long hostId, DateTimeOffset since, CancellationToken ct = default)
    {
        var safeTable = table == "host_samples_1m" ? "host_samples_1m" : "host_samples_10s";
        var rows = await QueryAsync(
            $"SELECT Payload FROM {safeTable} WHERE HostId = $h AND Timestamp >= $s ORDER BY Timestamp ASC",
            r => S(r, "Payload") ?? "", ct, ("$h", hostId), ("$s", Iso(since))).ConfigureAwait(false);
        var list = new List<Docker.HostMetricsSample>(rows.Count);
        foreach (var json in rows)
        {
            if (string.IsNullOrEmpty(json)) continue;
            try
            {
                if (System.Text.Json.JsonSerializer.Deserialize<Docker.HostMetricsSample>(json) is { } s)
                    list.Add(s);
            }
            catch { }
        }
        return list;
    }

    public async Task PruneHostSamplesAsync(CancellationToken ct = default)
    {
        await ExecAsync("DELETE FROM host_samples_10s WHERE Timestamp < $c", ct, ("$c", Iso(DateTimeOffset.UtcNow.AddHours(-24)))).ConfigureAwait(false);
        await ExecAsync("DELETE FROM host_samples_1m WHERE Timestamp < $c", ct, ("$c", Iso(DateTimeOffset.UtcNow.AddDays(-31)))).ConfigureAwait(false);
    }

    // ──────────────────────────────────────────────────────────────────────
    // Built-in Secret Vault
    // ──────────────────────────────────────────────────────────────────────

    private static VaultKeyEnvelope MapVaultKeyEnvelope(SqliteDataReader r) => new()
    {
        Id = I64(r, "Id"),
        KekId = S(r, "KekId") ?? string.Empty,
        Algorithm = S(r, "Algorithm") ?? "AES-256-GCM",
        SealedMode = B(r, "SealedMode"),
        WrappedKek = S(r, "WrappedKek") ?? string.Empty,
        PassphraseSalt = S(r, "PassphraseSalt"),
        PassphraseVerifier = S(r, "PassphraseVerifier"),
        CreatedAt = ParseIso(S(r, "CreatedAt")),
        RotatedAt = ParseIsoNull(S(r, "RotatedAt"))
    };

    public Task<VaultKeyEnvelope?> GetVaultKeyEnvelopeAsync(CancellationToken ct = default)
        => QuerySingleAsync("SELECT * FROM VaultKeyEnvelope WHERE Id = 1", MapVaultKeyEnvelope, ct);

    public Task UpsertVaultKeyEnvelopeAsync(VaultKeyEnvelope env, CancellationToken ct = default)
        => ExecAsync(
            "INSERT INTO VaultKeyEnvelope(Id, KekId, Algorithm, SealedMode, WrappedKek, PassphraseSalt, PassphraseVerifier, CreatedAt, RotatedAt) " +
            "VALUES(1, $kid, $alg, $sm, $wk, $ps, $pv, $ca, $ra) " +
            "ON CONFLICT(Id) DO UPDATE SET KekId=excluded.KekId, Algorithm=excluded.Algorithm, SealedMode=excluded.SealedMode, " +
            "WrappedKek=excluded.WrappedKek, PassphraseSalt=excluded.PassphraseSalt, PassphraseVerifier=excluded.PassphraseVerifier, " +
            "RotatedAt=excluded.RotatedAt",
            ct,
            ("$kid", env.KekId),
            ("$alg", env.Algorithm),
            ("$sm", env.SealedMode ? 1 : 0),
            ("$wk", env.WrappedKek),
            ("$ps", env.PassphraseSalt),
            ("$pv", env.PassphraseVerifier),
            ("$ca", Iso(env.CreatedAt)),
            ("$ra", env.RotatedAt.HasValue ? Iso(env.RotatedAt.Value) : null));

    private static VaultSecret MapVaultSecret(SqliteDataReader r)
    {
        var rawStack = S(r, "StackName");
        return new VaultSecret
        {
            Id = I64(r, "Id"),
            Scope = S(r, "Scope") ?? "global",
            StackName = string.IsNullOrEmpty(rawStack) ? null : rawStack,
            Name = S(r, "Name") ?? string.Empty,
            Kind = (VaultSecretKind)I32(r, "Kind"),
            Description = S(r, "Description"),
            TagsJson = S(r, "TagsJson") ?? "[]",
            CurrentVersion = I32Or(r, "CurrentVersion", 1),
            ExpiresAt = ParseIsoNull(S(r, "ExpiresAt")),
            RotationIntervalDays = I32Null(r, "RotationIntervalDays"),
            LastRotatedAt = ParseIsoNull(S(r, "LastRotatedAt")),
            DefaultHook = (VaultRotationHook)I32(r, "DefaultHook"),
            CreatedBy = S(r, "CreatedBy"),
            CreatedAt = ParseIso(S(r, "CreatedAt")),
            UpdatedAt = ParseIso(S(r, "UpdatedAt"))
        };
    }

    private static int? I32Null(SqliteDataReader r, string name)
    {
        var i = r.GetOrdinal(name);
        return r.IsDBNull(i) ? null : r.GetInt32(i);
    }

    public Task<List<VaultSecret>> GetVaultSecretsAsync(string? scope = null, string? stackName = null, CancellationToken ct = default)
    {
        if (!string.IsNullOrWhiteSpace(scope) && !string.IsNullOrWhiteSpace(stackName))
        {
            return QueryAsync(
                "SELECT * FROM VaultSecrets WHERE Scope=$sc AND LOWER(StackName)=LOWER($st) ORDER BY Scope, StackName, Name",
                MapVaultSecret, ct, ("$sc", scope), ("$st", stackName));
        }
        if (!string.IsNullOrWhiteSpace(scope))
        {
            return QueryAsync(
                "SELECT * FROM VaultSecrets WHERE Scope=$sc ORDER BY Scope, StackName, Name",
                MapVaultSecret, ct, ("$sc", scope));
        }
        if (!string.IsNullOrWhiteSpace(stackName))
        {
            return QueryAsync(
                "SELECT * FROM VaultSecrets WHERE LOWER(StackName)=LOWER($st) ORDER BY Scope, StackName, Name",
                MapVaultSecret, ct, ("$st", stackName));
        }
        return QueryAsync("SELECT * FROM VaultSecrets ORDER BY Scope, StackName, Name", MapVaultSecret, ct);
    }

    public Task<VaultSecret?> GetVaultSecretByIdAsync(long id, CancellationToken ct = default)
        => QuerySingleAsync("SELECT * FROM VaultSecrets WHERE Id=$id", MapVaultSecret, ct, ("$id", id));

    public Task<VaultSecret?> GetVaultSecretByNameAsync(string scope, string? stackName, string name, CancellationToken ct = default)
        => QuerySingleAsync(
            "SELECT * FROM VaultSecrets WHERE Scope=$sc AND LOWER(StackName)=LOWER($st) AND Name=$n COLLATE NOCASE",
            MapVaultSecret, ct,
            ("$sc", scope),
            ("$st", string.IsNullOrWhiteSpace(stackName) ? string.Empty : stackName.Trim()),
            ("$n", name.Trim()));

    public async Task<long> UpsertVaultSecretAsync(VaultSecret s, CancellationToken ct = default)
    {
        await _writeGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var normStack = s.Scope == "stack" ? (s.StackName ?? string.Empty).Trim() : string.Empty;
            await using var conn = await OpenAsync(ct).ConfigureAwait(false);
            if (s.Id == 0)
            {
                await using var cmd = await CmdAsync(conn,
                    "INSERT INTO VaultSecrets(Scope, StackName, Name, Kind, Description, TagsJson, CurrentVersion, " +
                    "ExpiresAt, RotationIntervalDays, LastRotatedAt, DefaultHook, CreatedBy, CreatedAt, UpdatedAt) " +
                    "VALUES($sc,$st,$nm,$kd,$ds,$tg,$cv,$ex,$ri,$lr,$hk,$cb,$ca,$ua); SELECT last_insert_rowid();",
                    ct,
                    ("$sc", s.Scope), ("$st", normStack), ("$nm", s.Name), ("$kd", (int)s.Kind),
                    ("$ds", s.Description), ("$tg", s.TagsJson), ("$cv", s.CurrentVersion),
                    ("$ex", s.ExpiresAt.HasValue ? Iso(s.ExpiresAt.Value) : null),
                    ("$ri", s.RotationIntervalDays),
                    ("$lr", s.LastRotatedAt.HasValue ? Iso(s.LastRotatedAt.Value) : null),
                    ("$hk", (int)s.DefaultHook), ("$cb", s.CreatedBy),
                    ("$ca", Iso(s.CreatedAt)), ("$ua", Iso(s.UpdatedAt))).ConfigureAwait(false);
                s.Id = Convert.ToInt64(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false));
                return s.Id;
            }

            await using var upd = await CmdAsync(conn,
                "UPDATE VaultSecrets SET Scope=$sc, StackName=$st, Name=$nm, Kind=$kd, Description=$ds, " +
                "TagsJson=$tg, CurrentVersion=$cv, ExpiresAt=$ex, RotationIntervalDays=$ri, " +
                "LastRotatedAt=$lr, DefaultHook=$hk, UpdatedAt=$ua WHERE Id=$id",
                ct,
                ("$sc", s.Scope), ("$st", normStack), ("$nm", s.Name), ("$kd", (int)s.Kind),
                ("$ds", s.Description), ("$tg", s.TagsJson), ("$cv", s.CurrentVersion),
                ("$ex", s.ExpiresAt.HasValue ? Iso(s.ExpiresAt.Value) : null),
                ("$ri", s.RotationIntervalDays),
                ("$lr", s.LastRotatedAt.HasValue ? Iso(s.LastRotatedAt.Value) : null),
                ("$hk", (int)s.DefaultHook), ("$ua", Iso(s.UpdatedAt)), ("$id", s.Id)).ConfigureAwait(false);
            await upd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            return s.Id;
        }
        finally { _writeGate.Release(); }
    }

    public Task<int> DeleteVaultSecretAsync(long id, CancellationToken ct = default)
        => ExecAsync("DELETE FROM VaultSecrets WHERE Id=$id", ct, ("$id", id));

    private static VaultSecretVersion MapVaultSecretVersion(SqliteDataReader r) => new()
    {
        Id = I64(r, "Id"),
        SecretId = I64(r, "SecretId"),
        Version = I32(r, "Version"),
        WrappedDek = S(r, "WrappedDek") ?? string.Empty,
        EncryptedValue = S(r, "EncryptedValue") ?? string.Empty,
        ValueSha256 = S(r, "ValueSha256") ?? string.Empty,
        ByteLength = I32(r, "ByteLength"),
        ChangeNote = S(r, "ChangeNote"),
        CreatedBy = S(r, "CreatedBy"),
        CreatedAt = ParseIso(S(r, "CreatedAt"))
    };

    public Task<List<VaultSecretVersion>> GetVaultSecretVersionsAsync(long secretId, CancellationToken ct = default)
        => QueryAsync("SELECT * FROM VaultSecretVersions WHERE SecretId=$sid ORDER BY Version DESC",
            MapVaultSecretVersion, ct, ("$sid", secretId));

    public Task<List<VaultSecretVersion>> GetAllVaultSecretVersionsAsync(CancellationToken ct = default)
        => QueryAsync("SELECT * FROM VaultSecretVersions ORDER BY SecretId, Version DESC",
            MapVaultSecretVersion, ct);

    public Task<VaultSecretVersion?> GetVaultSecretVersionAsync(long secretId, int version, CancellationToken ct = default)
        => QuerySingleAsync("SELECT * FROM VaultSecretVersions WHERE SecretId=$sid AND Version=$v",
            MapVaultSecretVersion, ct, ("$sid", secretId), ("$v", version));

    public async Task<long> AddVaultSecretVersionAsync(VaultSecretVersion v, CancellationToken ct = default)
    {
        await _writeGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await using var conn = await OpenAsync(ct).ConfigureAwait(false);
            await using var cmd = await CmdAsync(conn,
                "INSERT INTO VaultSecretVersions(SecretId, Version, WrappedDek, EncryptedValue, ValueSha256, ByteLength, ChangeNote, CreatedBy, CreatedAt) " +
                "VALUES($sid,$v,$wd,$ev,$sh,$bl,$cn,$cb,$ca); SELECT last_insert_rowid();",
                ct,
                ("$sid", v.SecretId), ("$v", v.Version), ("$wd", v.WrappedDek), ("$ev", v.EncryptedValue),
                ("$sh", v.ValueSha256), ("$bl", v.ByteLength), ("$cn", v.ChangeNote),
                ("$cb", v.CreatedBy), ("$ca", Iso(v.CreatedAt))).ConfigureAwait(false);
            v.Id = Convert.ToInt64(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false));
            return v.Id;
        }
        finally { _writeGate.Release(); }
    }

    public Task<int> PruneVaultSecretVersionsAsync(long secretId, int keepLatest, CancellationToken ct = default)
    {
        var keep = Math.Clamp(keepLatest, 1, 100);
        return ExecAsync(
            "DELETE FROM VaultSecretVersions WHERE SecretId=$sid " +
            "AND Version <> COALESCE((SELECT CurrentVersion FROM VaultSecrets WHERE Id=$sid), Version) " +
            "AND Id NOT IN (SELECT Id FROM VaultSecretVersions WHERE SecretId=$sid ORDER BY Version DESC LIMIT $k)",
            ct, ("$sid", secretId), ("$k", keep));
    }

    /// <summary>Atomically updates VaultKeyEnvelope and re-wraps all VaultSecretVersions DEKs inside one SQLite transaction.</summary>
    public async Task RewrapAllVaultDeksAsync(VaultKeyEnvelope newEnvelope, IReadOnlyList<(long VersionId, string NewWrappedDek)> updates,
        CancellationToken ct = default)
    {
        await _writeGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await using var conn = await OpenAsync(ct).ConfigureAwait(false);
            await using var tx = (SqliteTransaction)await conn.BeginTransactionAsync(ct).ConfigureAwait(false);

            await using (var envCmd = conn.CreateCommand())
            {
                envCmd.Transaction = tx;
                envCmd.CommandText =
                    "INSERT INTO VaultKeyEnvelope(Id, KekId, Algorithm, SealedMode, WrappedKek, PassphraseSalt, PassphraseVerifier, CreatedAt, RotatedAt) " +
                    "VALUES(1, $kid, $alg, $sm, $wk, $ps, $pv, $ca, $ra) " +
                    "ON CONFLICT(Id) DO UPDATE SET KekId=excluded.KekId, Algorithm=excluded.Algorithm, SealedMode=excluded.SealedMode, " +
                    "WrappedKek=excluded.WrappedKek, PassphraseSalt=excluded.PassphraseSalt, PassphraseVerifier=excluded.PassphraseVerifier, RotatedAt=excluded.RotatedAt";
                envCmd.Parameters.AddWithValue("$kid", newEnvelope.KekId);
                envCmd.Parameters.AddWithValue("$alg", newEnvelope.Algorithm);
                envCmd.Parameters.AddWithValue("$sm", newEnvelope.SealedMode ? 1 : 0);
                envCmd.Parameters.AddWithValue("$wk", newEnvelope.WrappedKek);
                envCmd.Parameters.AddWithValue("$ps", (object?)newEnvelope.PassphraseSalt ?? DBNull.Value);
                envCmd.Parameters.AddWithValue("$pv", (object?)newEnvelope.PassphraseVerifier ?? DBNull.Value);
                envCmd.Parameters.AddWithValue("$ca", Iso(newEnvelope.CreatedAt));
                envCmd.Parameters.AddWithValue("$ra", newEnvelope.RotatedAt.HasValue ? Iso(newEnvelope.RotatedAt.Value) : DBNull.Value);
                await envCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }

            foreach (var (versionId, newWrappedDek) in updates)
            {
                await using var uCmd = conn.CreateCommand();
                uCmd.Transaction = tx;
                uCmd.CommandText = "UPDATE VaultSecretVersions SET WrappedDek=$wd WHERE Id=$id";
                uCmd.Parameters.AddWithValue("$wd", newWrappedDek);
                uCmd.Parameters.AddWithValue("$id", versionId);
                await uCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }

            await tx.CommitAsync(ct).ConfigureAwait(false);
        }
        finally { _writeGate.Release(); }
    }

    private static VaultBinding MapVaultBinding(SqliteDataReader r) => new()
    {
        Id = I64(r, "Id"),
        SecretId = I64(r, "SecretId"),
        StackName = S(r, "StackName") ?? string.Empty,
        ServiceName = S(r, "ServiceName") ?? string.Empty,
        DeliveryTier = (VaultDeliveryTier)I32(r, "DeliveryTier"),
        TargetPath = S(r, "TargetPath") ?? string.Empty,
        EnvVarName = S(r, "EnvVarName"),
        FileMode = S(r, "FileMode") ?? "0444",
        Uid = S(r, "Uid"),
        Gid = S(r, "Gid"),
        RotationHook = (VaultRotationHook)I32(r, "RotationHook"),
        SyncedVersion = I32(r, "SyncedVersion"),
        LastSyncedAt = ParseIsoNull(S(r, "LastSyncedAt")),
        LastHostId = I64Null(r, "LastHostId")
    };

    public Task<List<VaultBinding>> GetVaultBindingsAsync(long? secretId = null, string? stackName = null, CancellationToken ct = default)
    {
        if (secretId.HasValue && !string.IsNullOrWhiteSpace(stackName))
            return QueryAsync("SELECT * FROM VaultBindings WHERE SecretId=$sid AND LOWER(StackName)=LOWER($st) ORDER BY StackName, ServiceName, TargetPath",
                MapVaultBinding, ct, ("$sid", secretId.Value), ("$st", stackName));
        if (secretId.HasValue)
            return QueryAsync("SELECT * FROM VaultBindings WHERE SecretId=$sid ORDER BY StackName, ServiceName, TargetPath",
                MapVaultBinding, ct, ("$sid", secretId.Value));
        if (!string.IsNullOrWhiteSpace(stackName))
            return QueryAsync("SELECT * FROM VaultBindings WHERE LOWER(StackName)=LOWER($st) ORDER BY ServiceName, TargetPath",
                MapVaultBinding, ct, ("$st", stackName));
        return QueryAsync("SELECT * FROM VaultBindings ORDER BY StackName, ServiceName, TargetPath", MapVaultBinding, ct);
    }

    public async Task<long> UpsertVaultBindingAsync(VaultBinding b, CancellationToken ct = default)
    {
        await _writeGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await using var conn = await OpenAsync(ct).ConfigureAwait(false);
            await using var cmd = await CmdAsync(conn,
                "INSERT INTO VaultBindings(SecretId, StackName, ServiceName, DeliveryTier, TargetPath, EnvVarName, FileMode, Uid, Gid, RotationHook, SyncedVersion, LastSyncedAt, LastHostId) " +
                "VALUES($sid,$st,$sv,$dt,$tp,$ev,$fm,$uid,$gid,$hk,$sync,$lsa,$lhid) " +
                "ON CONFLICT(SecretId, StackName, ServiceName, TargetPath) DO UPDATE SET " +
                "DeliveryTier=excluded.DeliveryTier, EnvVarName=excluded.EnvVarName, FileMode=excluded.FileMode, " +
                "Uid=excluded.Uid, Gid=excluded.Gid, RotationHook=excluded.RotationHook; " +
                "SELECT Id FROM VaultBindings WHERE SecretId=$sid AND StackName=$st AND ServiceName=$sv AND TargetPath=$tp;",
                ct,
                ("$sid", b.SecretId), ("$st", b.StackName), ("$sv", b.ServiceName),
                ("$dt", (int)b.DeliveryTier), ("$tp", b.TargetPath), ("$ev", b.EnvVarName),
                ("$fm", b.FileMode), ("$uid", b.Uid), ("$gid", b.Gid), ("$hk", (int)b.RotationHook),
                ("$sync", b.SyncedVersion),
                ("$lsa", b.LastSyncedAt.HasValue ? Iso(b.LastSyncedAt.Value) : null),
                ("$lhid", b.LastHostId)).ConfigureAwait(false);
            b.Id = Convert.ToInt64(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false));
            return b.Id;
        }
        finally { _writeGate.Release(); }
    }

    public Task UpdateVaultBindingSyncAsync(long bindingId, int syncedVersion, DateTimeOffset syncedAt, long? hostId,
        CancellationToken ct = default)
        => ExecAsync("UPDATE VaultBindings SET SyncedVersion=$sv, LastSyncedAt=$lsa, LastHostId=$hid WHERE Id=$id", ct,
            ("$sv", syncedVersion), ("$lsa", Iso(syncedAt)), ("$hid", hostId), ("$id", bindingId));

    public Task<int> DeleteVaultBindingAsync(long id, CancellationToken ct = default)
        => ExecAsync("DELETE FROM VaultBindings WHERE Id=$id", ct, ("$id", id));

    public Task<int> DeleteVaultBindingsForServiceAsync(string stackName, string serviceName, CancellationToken ct = default)
        => ExecAsync("DELETE FROM VaultBindings WHERE LOWER(StackName)=LOWER($st) AND LOWER(ServiceName)=LOWER($sv)",
            ct, ("$st", stackName), ("$sv", serviceName));

    public Task<int> DeleteVaultBindingsForStackAsync(string stackName, CancellationToken ct = default)
        => ExecAsync("DELETE FROM VaultBindings WHERE LOWER(StackName)=LOWER($st)", ct, ("$st", stackName));

    private static VaultLease MapVaultLease(SqliteDataReader r) => new()
    {
        Id = S(r, "Id") ?? string.Empty,
        StackName = S(r, "StackName") ?? string.Empty,
        ServiceName = S(r, "ServiceName") ?? string.Empty,
        ContainerId = S(r, "ContainerId"),
        AuthType = (VaultLeaseAuthType)I32(r, "AuthType"),
        TokenHash = S(r, "TokenHash"),
        CertSerial = S(r, "CertSerial"),
        WrapConsumed = B(r, "WrapConsumed"),
        AllowedSecretIdsJson = S(r, "AllowedSecretIdsJson") ?? "[]",
        ExpiresAt = ParseIso(S(r, "ExpiresAt")),
        RevokedAt = ParseIsoNull(S(r, "RevokedAt")),
        CreatedAt = ParseIso(S(r, "CreatedAt")),
        LastAccessedAt = ParseIsoNull(S(r, "LastAccessedAt")),
        AccessCount = I64(r, "AccessCount")
    };

    public Task<List<VaultLease>> GetVaultLeasesAsync(bool includeInactive = false, CancellationToken ct = default)
        => QueryAsync(
            includeInactive
                ? "SELECT * FROM VaultLeases ORDER BY CreatedAt DESC LIMIT 200"
                : "SELECT * FROM VaultLeases WHERE RevokedAt IS NULL AND ExpiresAt > $now ORDER BY CreatedAt DESC",
            MapVaultLease, ct, ("$now", Iso(DateTimeOffset.UtcNow)));

    public Task<VaultLease?> GetVaultLeaseByIdAsync(string id, CancellationToken ct = default)
        => QuerySingleAsync("SELECT * FROM VaultLeases WHERE Id=$id", MapVaultLease, ct, ("$id", id));

    public Task<VaultLease?> FindVaultLeaseByTokenHashAsync(string tokenHash, CancellationToken ct = default)
        => QuerySingleAsync("SELECT * FROM VaultLeases WHERE TokenHash=$th", MapVaultLease, ct, ("$th", tokenHash));

    public Task<VaultLease?> FindVaultLeaseByCertSerialAsync(string certSerial, CancellationToken ct = default)
        => QuerySingleAsync("SELECT * FROM VaultLeases WHERE CertSerial=$cs COLLATE NOCASE", MapVaultLease, ct, ("$cs", certSerial));

    public Task UpsertVaultLeaseAsync(VaultLease l, CancellationToken ct = default)
        => ExecAsync(
            "INSERT INTO VaultLeases(Id, StackName, ServiceName, ContainerId, AuthType, TokenHash, CertSerial, WrapConsumed, AllowedSecretIdsJson, ExpiresAt, RevokedAt, CreatedAt, LastAccessedAt, AccessCount) " +
            "VALUES($id,$st,$sv,$cid,$at,$th,$cs,$wc,$asi,$exp,$rev,$ca,$la,$ac) " +
            "ON CONFLICT(Id) DO UPDATE SET ContainerId=excluded.ContainerId, AuthType=excluded.AuthType, TokenHash=excluded.TokenHash, " +
            "CertSerial=excluded.CertSerial, WrapConsumed=excluded.WrapConsumed, AllowedSecretIdsJson=excluded.AllowedSecretIdsJson, " +
            "ExpiresAt=excluded.ExpiresAt, RevokedAt=excluded.RevokedAt, LastAccessedAt=excluded.LastAccessedAt, AccessCount=excluded.AccessCount",
            ct,
            ("$id", l.Id), ("$st", l.StackName), ("$sv", l.ServiceName), ("$cid", l.ContainerId),
            ("$at", (int)l.AuthType), ("$th", l.TokenHash), ("$cs", l.CertSerial),
            ("$wc", l.WrapConsumed ? 1 : 0), ("$asi", l.AllowedSecretIdsJson),
            ("$exp", Iso(l.ExpiresAt)), ("$rev", l.RevokedAt.HasValue ? Iso(l.RevokedAt.Value) : null),
            ("$ca", Iso(l.CreatedAt)), ("$la", l.LastAccessedAt.HasValue ? Iso(l.LastAccessedAt.Value) : null),
            ("$ac", l.AccessCount));

    public async Task<bool> TryConsumeWrappedLeaseAsync(string leaseId, string newTokenHash, DateTimeOffset newExpiresAt,
        CancellationToken ct = default)
    {
        var now = Iso(DateTimeOffset.UtcNow);
        var updated = await ExecAsync(
            "UPDATE VaultLeases SET WrapConsumed=1, AuthType=$leaseType, TokenHash=$nth, ExpiresAt=$nexp, LastAccessedAt=$now, AccessCount=AccessCount+1 " +
            "WHERE Id=$id AND WrapConsumed=0 AND RevokedAt IS NULL AND ExpiresAt > $now",
            ct,
            ("$leaseType", (int)VaultLeaseAuthType.LeaseToken),
            ("$nth", newTokenHash),
            ("$nexp", Iso(newExpiresAt)),
            ("$now", now),
            ("$id", leaseId)).ConfigureAwait(false);
        return updated > 0;
    }

    public Task RecordVaultLeaseAccessAsync(string leaseId, CancellationToken ct = default)
        => ExecAsync("UPDATE VaultLeases SET LastAccessedAt=$now, AccessCount=AccessCount+1 WHERE Id=$id",
            ct, ("$now", Iso(DateTimeOffset.UtcNow)), ("$id", leaseId));

    public Task<int> RevokeVaultLeaseAsync(string leaseId, CancellationToken ct = default)
        => ExecAsync("UPDATE VaultLeases SET RevokedAt=$now WHERE Id=$id AND RevokedAt IS NULL",
            ct, ("$now", Iso(DateTimeOffset.UtcNow)), ("$id", leaseId));

    public Task<int> RevokeVaultLeasesForStackAsync(string stackName, CancellationToken ct = default)
        => ExecAsync("UPDATE VaultLeases SET RevokedAt=$now WHERE LOWER(StackName)=LOWER($st) AND RevokedAt IS NULL",
            ct, ("$now", Iso(DateTimeOffset.UtcNow)), ("$st", stackName));

    public Task ClearAllVaultSecretsAsync(CancellationToken ct = default)
        => ExecAsync("DELETE FROM VaultSecrets", ct);

    private static StackYamlRevision MapStackYamlRevision(SqliteDataReader r) => new()
    {
        Id = I64(r, "Id"),
        StackName = S(r, "StackName") ?? string.Empty,
        Version = I32(r, "Version"),
        YamlContent = S(r, "YamlContent") ?? string.Empty,
        ContentHash = S(r, "ContentHash") ?? string.Empty,
        ServiceCount = I32(r, "ServiceCount"),
        ByteLength = I32(r, "ByteLength"),
        Actor = (ActorKind)I32(r, "Actor"),
        ActorDetail = S(r, "ActorDetail"),
        Source = S(r, "Source") ?? "save",
        ChangeNote = S(r, "ChangeNote"),
        CreatedAt = ParseIso(S(r, "CreatedAt"))
    };

    public async Task<StackYamlRevision> AddStackYamlRevisionAsync(StackYamlRevision rev, int maxKeep = 100,
        CancellationToken ct = default)
    {
        await _writeGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await using var conn = await OpenAsync(ct).ConfigureAwait(false);
            await using var tx = (SqliteTransaction)await conn.BeginTransactionAsync(ct).ConfigureAwait(false);

            await using var maxCmd = conn.CreateCommand();
            maxCmd.Transaction = tx;
            maxCmd.CommandText = "SELECT COALESCE(MAX(Version), 0) FROM StackYamlRevisions WHERE StackName=$s";
            maxCmd.Parameters.AddWithValue("$s", rev.StackName);
            var nextVersion = Convert.ToInt32(await maxCmd.ExecuteScalarAsync(ct).ConfigureAwait(false)) + 1;

            await using var ins = conn.CreateCommand();
            ins.Transaction = tx;
            ins.CommandText =
                "INSERT INTO StackYamlRevisions(StackName, Version, YamlContent, ContentHash, ServiceCount, ByteLength, Actor, ActorDetail, Source, ChangeNote, CreatedAt) " +
                "VALUES($s, $v, $y, $h, $sc, $bl, $ac, $ad, $src, $cn, $ca); SELECT last_insert_rowid();";
            ins.Parameters.AddWithValue("$s", rev.StackName);
            ins.Parameters.AddWithValue("$v", nextVersion);
            ins.Parameters.AddWithValue("$y", rev.YamlContent);
            ins.Parameters.AddWithValue("$h", rev.ContentHash);
            ins.Parameters.AddWithValue("$sc", rev.ServiceCount);
            ins.Parameters.AddWithValue("$bl", rev.ByteLength);
            ins.Parameters.AddWithValue("$ac", (int)rev.Actor);
            ins.Parameters.AddWithValue("$ad", (object?)rev.ActorDetail ?? DBNull.Value);
            ins.Parameters.AddWithValue("$src", rev.Source);
            ins.Parameters.AddWithValue("$cn", (object?)rev.ChangeNote ?? DBNull.Value);
            ins.Parameters.AddWithValue("$ca", Iso(rev.CreatedAt));
            var id = Convert.ToInt64(await ins.ExecuteScalarAsync(ct).ConfigureAwait(false));

            if (maxKeep > 0)
            {
                await using var prune = conn.CreateCommand();
                prune.Transaction = tx;
                prune.CommandText =
                    "DELETE FROM StackYamlRevisions WHERE StackName=$s AND Id NOT IN " +
                    "(SELECT Id FROM StackYamlRevisions WHERE StackName=$s ORDER BY Version DESC, Id DESC LIMIT $keep)";
                prune.Parameters.AddWithValue("$s", rev.StackName);
                prune.Parameters.AddWithValue("$keep", maxKeep);
                await prune.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }

            await tx.CommitAsync(ct).ConfigureAwait(false);
            rev.Id = id;
            rev.Version = nextVersion;
            return rev;
        }
        finally
        {
            _writeGate.Release();
        }
    }

    public Task<StackYamlRevision?> GetLatestStackYamlRevisionAsync(string stackName, CancellationToken ct = default)
        => QuerySingleAsync(
            "SELECT * FROM StackYamlRevisions WHERE StackName=$s ORDER BY Version DESC, Id DESC LIMIT 1",
            MapStackYamlRevision, ct, ("$s", stackName));

    public Task<List<StackYamlRevision>> ListStackYamlRevisionsAsync(string stackName, int limit = 100,
        CancellationToken ct = default)
        => QueryAsync(
            "SELECT * FROM StackYamlRevisions WHERE StackName=$s ORDER BY Version DESC, Id DESC LIMIT $lim",
            MapStackYamlRevision, ct, ("$s", stackName), ("$lim", Math.Clamp(limit, 1, 200)));

    public Task<StackYamlRevision?> GetStackYamlRevisionByIdAsync(string stackName, long id, CancellationToken ct = default)
        => QuerySingleAsync(
            "SELECT * FROM StackYamlRevisions WHERE Id=$id AND StackName=$s",
            MapStackYamlRevision, ct, ("$id", id), ("$s", stackName));

    public async Task<bool> DeleteStackYamlRevisionAsync(string stackName, long id, CancellationToken ct = default)
        => await ExecAsync(
            "DELETE FROM StackYamlRevisions WHERE Id=$id AND StackName=$s",
            ct, ("$id", id), ("$s", stackName)).ConfigureAwait(false) > 0;

    public Task<int> DeleteAllStackYamlRevisionsAsync(string stackName, CancellationToken ct = default)
        => ExecAsync("DELETE FROM StackYamlRevisions WHERE StackName=$s", ct, ("$s", stackName));
}

public sealed record PersistedEvent(long Id, string Level, string Kind, ActorKind Actor, string? ActorDetail,
    string Action, string? Target, string? Detail, bool Success, DateTimeOffset Timestamp);

/// <summary>Thread-safe 500-item ring buffer of recent control-plane and container events backed by SQLite (7-day retention).</summary>
public sealed class EventRingBuffer
{
    public const int Capacity = 500;
    private readonly SqliteWalStore _store;
    private readonly object _gate = new();
    private readonly LinkedList<PersistedEvent> _ring = new();
    private bool _seeded;

    public EventRingBuffer(SqliteWalStore store)
    {
        _store = store;
        _store.OnAuditAdded += Push;
    }

    public async Task EnsureSeededAsync(CancellationToken ct = default)
    {
        if (_seeded) return;
        var persisted = await _store.GetPersistedEventsAsync(Capacity, ct).ConfigureAwait(false);
        List<PersistedEvent> seed;
        if (persisted.Count > 0)
        {
            seed = persisted.Select(p => ToEvent(p.Log, p.Level, p.Kind)).OrderBy(e => e.Id).ToList();
        }
        else
        {
            var recent = await _store.GetAuditLogsAsync(Capacity, ct).ConfigureAwait(false);
            seed = recent.Select(a => ToEvent(a, DeriveLevel(a), DeriveKind(a))).OrderBy(e => e.Id).ToList();
        }
        lock (_gate)
        {
            if (_seeded) return;
            foreach (var item in seed)
                AppendLocked(item);
            _seeded = true;
        }
    }

    public void Push(AuditLog entry)
    {
        var level = DeriveLevel(entry);
        var kind = DeriveKind(entry);
        var evt = ToEvent(entry, level, kind);
        lock (_gate)
        {
            AppendLocked(evt);
        }
        _ = Task.Run(async () =>
        {
            try
            {
                await _store.PersistEventAsync(entry, level, kind, CancellationToken.None).ConfigureAwait(false);
                if (entry.Id % 50 == 0)
                    await _store.PruneEventsOlderThanAsync(DateTimeOffset.UtcNow.AddDays(-7), CancellationToken.None).ConfigureAwait(false);
            }
            catch { /* best effort persistence */ }
        });
    }

    private static string DeriveLevel(AuditLog entry)
    {
        if (!entry.Success) return "error";
        if (entry.Action.Contains("rollback", StringComparison.OrdinalIgnoreCase)
            || entry.Action.Contains("cve", StringComparison.OrdinalIgnoreCase)
            || entry.Action.Contains("delete", StringComparison.OrdinalIgnoreCase)
            || entry.Action.Contains("remove", StringComparison.OrdinalIgnoreCase)
            || entry.Action.Contains("prune", StringComparison.OrdinalIgnoreCase))
            return "warn";
        return "info";
    }

    private static string DeriveKind(AuditLog entry)
    {
        var dot = entry.Action.IndexOf('.');
        return dot > 0 ? entry.Action[..dot].ToLowerInvariant() : entry.Actor.ToString().ToLowerInvariant();
    }

    private static PersistedEvent ToEvent(AuditLog entry, string level, string kind)
        => new(entry.Id, level, kind, entry.Actor, entry.ActorDetail, entry.Action, entry.Target, entry.Detail, entry.Success, entry.Timestamp);

    private void AppendLocked(PersistedEvent entry)
    {
        if (_ring.Last?.Value.Id == entry.Id && entry.Id > 0) return;
        _ring.AddLast(entry);
        while (_ring.Count > Capacity)
            _ring.RemoveFirst();
    }

    public (IReadOnlyList<PersistedEvent> Events, long LatestId, bool Truncated) GetRecent(
        long? sinceId = null, int limit = 100, string? kind = null, string? level = null)
    {
        var clamped = Math.Clamp(limit, 1, Capacity);
        List<PersistedEvent> snapshot;
        lock (_gate)
        {
            snapshot = _ring.ToList();
        }

        var latestId = snapshot.Count > 0 ? snapshot[^1].Id : 0;
        IEnumerable<PersistedEvent> query = snapshot;

        if (!string.IsNullOrWhiteSpace(kind))
        {
            var k = kind.Trim();
            query = query.Where(e =>
                e.Kind.Equals(k, StringComparison.OrdinalIgnoreCase)
                || e.Action.Contains(k, StringComparison.OrdinalIgnoreCase)
                || e.Actor.ToString().Equals(k, StringComparison.OrdinalIgnoreCase));
        }

        if (!string.IsNullOrWhiteSpace(level))
        {
            var lv = level.Trim();
            query = query.Where(e => e.Level.Equals(lv, StringComparison.OrdinalIgnoreCase));
        }

        if (sinceId.HasValue)
        {
            var matched = query.Where(e => e.Id > sinceId.Value).OrderBy(e => e.Id).ToList();
            var truncated = matched.Count > clamped;
            return (matched.Take(clamped).ToList(), latestId, truncated);
        }
        else
        {
            var matched = query.OrderByDescending(e => e.Id).ToList();
            var truncated = matched.Count > clamped;
            return (matched.Take(clamped).ToList(), latestId, truncated);
        }
    }
}
