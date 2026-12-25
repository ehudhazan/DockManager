// File: src/eh.DockManager.Server/Data/SystemBackupService.cs
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using eh.DockManager.Server.Ai;
using eh.DockManager.Server.Models;
using eh.DockManager.Server.Security;

namespace eh.DockManager.Server.Data;

public sealed record ManagedBackupResult(string Path, long Bytes, string Sha256, bool Pinned, string Retention,
    bool IncludesVault = false, bool IncludesPki = false);

public sealed record BackupValidationResult(
    bool Valid,
    string? Error,
    bool HasDatabase,
    bool HasConfig,
    int EntryCount,
    IReadOnlyList<string> Entries,
    bool HasVaultBundle = false,
    bool HasMasterKeyEnvelope = false,
    bool HasPkiBundle = false);

public sealed record RestoreBackupResult(string PreRestoreBackup, int EntryCount, string Mode = "all", bool VaultRestored = false);

/// <summary>Shared backup/restore engine for REST (<c>/api/system/backup|restore</c>) and MCP (<c>create_backup</c>/<c>restore_backup</c>).</summary>
public static class SystemBackupService
{
    public static string BackupDirectory
    {
        get
        {
            var env = Environment.GetEnvironmentVariable("EHDM_BACKUP_DIR");
            return string.IsNullOrWhiteSpace(env)
                ? Path.Combine(EhConstants.DataDir, "backups")
                : env.Trim();
        }
    }

    /// <summary>Deletes unpinned backup archives older than 1 hour from <see cref="BackupDirectory"/>.</summary>
    public static void SweepExpiredBackups(string? directory = null, TimeSpan? maxAge = null)
    {
        var dir = directory ?? BackupDirectory;
        if (!Directory.Exists(dir)) return;
        var cutoff = DateTimeOffset.UtcNow - (maxAge ?? TimeSpan.FromHours(1));
        foreach (var file in Directory.EnumerateFiles(dir, "dockmanager-backup-*.zip"))
        {
            if (file.EndsWith("-pinned.zip", StringComparison.OrdinalIgnoreCase)) continue;
            if (File.Exists(file + ".pin")) continue;
            try
            {
                var written = File.GetLastWriteTimeUtc(file);
                if (written < cutoff.UtcDateTime)
                    File.Delete(file);
            }
            catch { }
        }
    }

    private static readonly byte[] MasterKeyAad = Encoding.UTF8.GetBytes("ehdm-master-key-v1");
    private static readonly byte[] PkiBundleAad = Encoding.UTF8.GetBytes("ehdm-pki-v1");
    private static readonly string[] PkiRelativeFiles =
    {
        "ca.pfx", "ca.crt", "ca-prev.crt", "ca-bundle.pem", "ca-rotation.json",
        "vault-server.pfx", "san-manifest.json", "acme-state.json", "acme-fullchain.pem"
    };

    private sealed class PkiBundleFileEntry
    {
        public string Name { get; set; } = string.Empty;
        public string ContentBase64 { get; set; } = string.Empty;
    }

    /// <summary>Builds a consistent backup zip containing <c>dockmanager.db</c>, <c>config/system.json</c>, <c>stacks/*</c>, and optional passphrase-protected Vault/PKI bundles.</summary>
    public static async Task CreateBackupZipAsync(
        SqliteWalStore store,
        string destZipPath,
        CancellationToken ct,
        CryptoVault? cryptoVault = null,
        VaultBackupService? vaultBackup = null,
        string? backupPassphrase = null,
        bool includePki = false)
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"ehdm-backup-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var snapshotDb = Path.Combine(tempDir, "dockmanager.db");
        var configJsonPath = Path.Combine(tempDir, "system.json");
        try
        {
            await store.CreateBackupSnapshotAsync(snapshotDb, ct).ConfigureAwait(false);

            var portalDomain = await store.GetConfigAsync("portal.domain", ct).ConfigureAwait(false)
                               ?? Environment.GetEnvironmentVariable("EHDM_PORTAL_DOMAIN")
                               ?? "dock.lan";
            var lanIp = await store.GetConfigAsync("portal.lanIp", ct).ConfigureAwait(false)
                        ?? Environment.GetEnvironmentVariable("EHDM_LAN_IP")
                        ?? "";
            var configDoc = JsonSerializer.Serialize(new
            {
                createdAtUtc = DateTimeOffset.UtcNow,
                portalDomain,
                lanIp,
                dataDirectory = EhConstants.DataDir,
                includesEncryptedVault = !string.IsNullOrWhiteSpace(backupPassphrase),
                includesPki = includePki && !string.IsNullOrWhiteSpace(backupPassphrase)
            }, new JsonSerializerOptions { WriteIndented = true });
            await File.WriteAllTextAsync(configJsonPath, configDoc, ct).ConfigureAwait(false);

            var parent = Path.GetDirectoryName(destZipPath);
            if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
            if (File.Exists(destZipPath)) File.Delete(destZipPath);

            using var zip = ZipFile.Open(destZipPath, ZipArchiveMode.Create);
            zip.CreateEntryFromFile(snapshotDb, "dockmanager.db", CompressionLevel.Optimal);
            zip.CreateEntryFromFile(configJsonPath, "config/system.json", CompressionLevel.Optimal);

            var stacksDir = EhConstants.StacksDir;
            if (Directory.Exists(stacksDir))
            {
                foreach (var file in Directory.EnumerateFiles(stacksDir, "*", SearchOption.AllDirectories))
                {
                    var rel = Path.GetRelativePath(EhConstants.DataDir, file).Replace('\\', '/');
                    zip.CreateEntryFromFile(file, rel, CompressionLevel.Optimal);
                }
            }

            var caCrt = Path.Combine(EhConstants.CertsDir, "ca.crt");
            if (File.Exists(caCrt))
                zip.CreateEntryFromFile(caCrt, "certs/ca.crt", CompressionLevel.Optimal);

            if (!string.IsNullOrWhiteSpace(backupPassphrase))
            {
                if (backupPassphrase.Length < 8)
                    throw new ArgumentException("Backup passphrase must be at least 8 characters.", nameof(backupPassphrase));

                if (cryptoVault is not null)
                {
                    var keyCopy = cryptoVault.ExportMasterKeyCopy();
                    try
                    {
                        var sealedKey = VaultCryptoService.EncryptWithPassphrase(keyCopy, backupPassphrase, MasterKeyAad);
                        var entry = zip.CreateEntry("vault/master-key.enc", CompressionLevel.Optimal);
                        await using var s = entry.Open();
                        await JsonSerializer.SerializeAsync(s, sealedKey, cancellationToken: ct).ConfigureAwait(false);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(keyCopy);
                    }
                }

                if (vaultBackup is not null)
                {
                    var exported = await vaultBackup.ExportAsync(
                        backupPassphrase, null, null, includeHistory: true, includeBindings: true,
                        actorDetail: "system-backup", ct: ct, writeAudit: false).ConfigureAwait(false);
                    var entry = zip.CreateEntry("vault/vault-portable.ehvault", CompressionLevel.Optimal);
                    await using var s = entry.Open();
                    await s.WriteAsync(exported.ArchiveBytes, ct).ConfigureAwait(false);
                }

                if (includePki && Directory.Exists(EhConstants.CertsDir))
                {
                    var pkiEntries = new List<PkiBundleFileEntry>();
                    foreach (var relName in PkiRelativeFiles)
                    {
                        var full = Path.Combine(EhConstants.CertsDir, relName);
                        if (!File.Exists(full)) continue;
                        var bytes = await File.ReadAllBytesAsync(full, ct).ConfigureAwait(false);
                        pkiEntries.Add(new PkiBundleFileEntry
                        {
                            Name = relName,
                            ContentBase64 = Convert.ToBase64String(bytes)
                        });
                    }
                    if (pkiEntries.Count > 0)
                    {
                        var rawPki = JsonSerializer.SerializeToUtf8Bytes(pkiEntries);
                        try
                        {
                            var sealedPki = VaultCryptoService.EncryptWithPassphrase(rawPki, backupPassphrase, PkiBundleAad);
                            var entry = zip.CreateEntry("vault/pki-bundle.enc", CompressionLevel.Optimal);
                            await using var s = entry.Open();
                            await JsonSerializer.SerializeAsync(s, sealedPki, cancellationToken: ct).ConfigureAwait(false);
                        }
                        finally
                        {
                            CryptographicOperations.ZeroMemory(rawPki);
                        }
                    }
                }
            }
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    /// <summary>Writes a backup archive to <see cref="BackupDirectory"/> and returns its path, size, and SHA-256 hash.</summary>
    public static async Task<ManagedBackupResult> CreateManagedBackupAsync(
        SqliteWalStore store,
        bool pin,
        CancellationToken ct,
        CryptoVault? cryptoVault = null,
        VaultBackupService? vaultBackup = null,
        string? backupPassphrase = null,
        bool includePki = false)
    {
        var dir = BackupDirectory;
        Directory.CreateDirectory(dir);
        SweepExpiredBackups(dir);

        var stamp = DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss");
        var suffix = pin ? "-pinned" : "";
        var fileName = $"dockmanager-backup-{stamp}-{Guid.NewGuid().ToString("N")[..6]}{suffix}.zip";
        var destPath = Path.Combine(dir, fileName);

        await CreateBackupZipAsync(store, destPath, ct, cryptoVault, vaultBackup, backupPassphrase, includePki)
            .ConfigureAwait(false);

        long bytes;
        string sha256;
        await using (var fs = File.OpenRead(destPath))
        {
            bytes = fs.Length;
            var hash = await SHA256.HashDataAsync(fs, ct).ConfigureAwait(false);
            sha256 = Convert.ToHexString(hash).ToLowerInvariant();
        }

        return new ManagedBackupResult(
            destPath,
            bytes,
            sha256,
            pin,
            pin ? "Pinned (not auto-deleted)" : "Auto-deleted after 1 hour unless pinned",
            IncludesVault: !string.IsNullOrWhiteSpace(backupPassphrase),
            IncludesPki: includePki && !string.IsNullOrWhiteSpace(backupPassphrase));
    }

    /// <summary>Validates that a backup zip contains a valid SQLite <c>dockmanager.db</c> and inspects its entries.</summary>
    public static async Task<BackupValidationResult> ValidateBackupZipAsync(string zipPath, CancellationToken ct)
    {
        if (!File.Exists(zipPath))
            return new BackupValidationResult(false, "Backup archive file not found.", false, false, 0, Array.Empty<string>());

        try
        {
            using var archive = ZipFile.OpenRead(zipPath);
            var entries = archive.Entries.Select(e => e.FullName.Replace('\\', '/')).ToList();
            var dbEntry = archive.Entries.FirstOrDefault(e =>
                string.Equals(e.FullName.Replace('\\', '/'), "dockmanager.db", StringComparison.OrdinalIgnoreCase));
            var hasConfig = entries.Any(e =>
                e.Equals("config", StringComparison.OrdinalIgnoreCase)
                || e.Equals("config.json", StringComparison.OrdinalIgnoreCase)
                || e.StartsWith("config/", StringComparison.OrdinalIgnoreCase));

            var hasVaultBundle = entries.Any(e => e.Equals("vault/vault-portable.ehvault", StringComparison.OrdinalIgnoreCase));
            var hasMasterKey = entries.Any(e => e.Equals("vault/master-key.enc", StringComparison.OrdinalIgnoreCase));
            var hasPki = entries.Any(e => e.Equals("vault/pki-bundle.enc", StringComparison.OrdinalIgnoreCase));

            if (dbEntry is null)
                return new BackupValidationResult(false, "Backup archive must contain dockmanager.db at root.", false, hasConfig, entries.Count, entries.Take(100).ToList(),
                    hasVaultBundle, hasMasterKey, hasPki);

            var header = new byte[16];
            await using (var stream = dbEntry.Open())
            {
                var read = await stream.ReadAsync(header, ct).ConfigureAwait(false);
                if (read < 16 || !Encoding.ASCII.GetString(header, 0, 15).Equals("SQLite format 3", StringComparison.Ordinal))
                    return new BackupValidationResult(false, "dockmanager.db in archive is not a valid SQLite database.", false, hasConfig, entries.Count, entries.Take(100).ToList(),
                        hasVaultBundle, hasMasterKey, hasPki);
            }

            return new BackupValidationResult(true, null, true, hasConfig, entries.Count, entries.Take(100).ToList(),
                hasVaultBundle, hasMasterKey, hasPki);
        }
        catch (InvalidDataException)
        {
            return new BackupValidationResult(false, "Backup archive is not a valid zip file.", false, false, 0, Array.Empty<string>());
        }
    }

    /// <summary>Validates, snapshots a pre-restore copy of the live database, restores stacks and SQLite DB (and optional encrypted Vault/master-key/PKI envelopes).</summary>
    public static async Task<RestoreBackupResult> RestoreBackupZipAsync(
        SqliteWalStore store,
        string zipPath,
        CancellationToken ct,
        CryptoVault? cryptoVault = null,
        VaultBackupService? vaultBackup = null,
        VaultService? vaultService = null,
        string? backupPassphrase = null,
        string mode = "all",
        string? actorDetail = null)
    {
        var validation = await ValidateBackupZipAsync(zipPath, ct).ConfigureAwait(false);
        if (!validation.Valid)
            throw new InvalidOperationException(validation.Error ?? "Invalid backup archive.");

        if (string.Equals(mode, "vault-only", StringComparison.OrdinalIgnoreCase))
        {
            if (string.IsNullOrWhiteSpace(backupPassphrase))
                throw new ArgumentException("Backup passphrase is required for Vault restore.");
            if (vaultBackup is null)
                throw new InvalidOperationException("VaultBackupService is not configured.");

            using var vaultZip = ZipFile.OpenRead(zipPath);
            var ehvaultEntry = vaultZip.Entries.FirstOrDefault(e =>
                string.Equals(e.FullName.Replace('\\', '/'), "vault/vault-portable.ehvault", StringComparison.OrdinalIgnoreCase))
                ?? throw new InvalidOperationException("This archive does not contain vault/vault-portable.ehvault.");
            using var ms = new MemoryStream();
            await using (var s = ehvaultEntry.Open())
                await s.CopyToAsync(ms, ct).ConfigureAwait(false);

            var res = await vaultBackup.RestoreAsync(ms.ToArray(), backupPassphrase,
                VaultBackupConflictMode.OverwriteAsNewVersion, syncStacks: true, actorDetail: actorDetail, ct: ct)
                .ConfigureAwait(false);
            return new RestoreBackupResult(res.PreRestoreSnapshot ?? "none", 1, "vault-only", VaultRestored: true);
        }

        var tempDir = Path.Combine(Path.GetTempPath(), $"ehdm-restore-extract-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            using var archive = ZipFile.OpenRead(zipPath);

            byte[]? unwrappedMasterKey = null;
            byte[]? portableVaultBytes = null;
            List<PkiBundleFileEntry>? restoredPkiEntries = null;

            var mkEntry = archive.Entries.FirstOrDefault(e =>
                string.Equals(e.FullName.Replace('\\', '/'), "vault/master-key.enc", StringComparison.OrdinalIgnoreCase));
            var vbEntry = archive.Entries.FirstOrDefault(e =>
                string.Equals(e.FullName.Replace('\\', '/'), "vault/vault-portable.ehvault", StringComparison.OrdinalIgnoreCase));
            var pkiEntry = archive.Entries.FirstOrDefault(e =>
                string.Equals(e.FullName.Replace('\\', '/'), "vault/pki-bundle.enc", StringComparison.OrdinalIgnoreCase));

            if (!string.IsNullOrWhiteSpace(backupPassphrase))
            {
                if (mkEntry is not null && cryptoVault is not null)
                {
                    await using var s = mkEntry.Open();
                    var sealedKey = await JsonSerializer.DeserializeAsync<VaultCryptoService.PassphraseSealedBlob>(s, cancellationToken: ct)
                        .ConfigureAwait(false);
                    if (sealedKey is not null)
                        unwrappedMasterKey = VaultCryptoService.DecryptWithPassphrase(sealedKey, backupPassphrase, MasterKeyAad);
                }

                if (vbEntry is not null)
                {
                    using var ms = new MemoryStream();
                    await using (var s = vbEntry.Open())
                        await s.CopyToAsync(ms, ct).ConfigureAwait(false);
                    portableVaultBytes = ms.ToArray();
                }

                if (pkiEntry is not null)
                {
                    await using var s = pkiEntry.Open();
                    var sealedPki = await JsonSerializer.DeserializeAsync<VaultCryptoService.PassphraseSealedBlob>(s, cancellationToken: ct)
                        .ConfigureAwait(false);
                    if (sealedPki is not null)
                    {
                        var pkiBytes = VaultCryptoService.DecryptWithPassphrase(sealedPki, backupPassphrase, PkiBundleAad);
                        try
                        {
                            restoredPkiEntries = JsonSerializer.Deserialize<List<PkiBundleFileEntry>>(pkiBytes);
                        }
                        finally
                        {
                            CryptographicOperations.ZeroMemory(pkiBytes);
                        }
                    }
                }
            }

            var dbEntry = archive.Entries.First(e =>
                string.Equals(e.FullName.Replace('\\', '/'), "dockmanager.db", StringComparison.OrdinalIgnoreCase));

            var extractedDb = Path.Combine(tempDir, "dockmanager.db");
            dbEntry.ExtractToFile(extractedDb, overwrite: true);

            var stamp = DateTimeOffset.UtcNow.ToString("yyyyMMddHHmmss");
            var preRestorePath = store.DatabasePath + $".pre-restore-{stamp}";
            await store.CreateBackupSnapshotAsync(preRestorePath, ct).ConfigureAwait(false);

            var stacksRoot = Path.GetFullPath(EhConstants.StacksDir);
            if (!stacksRoot.EndsWith(Path.DirectorySeparatorChar))
                stacksRoot += Path.DirectorySeparatorChar;

            foreach (var entry in archive.Entries)
            {
                var norm = entry.FullName.Replace('\\', '/').TrimStart('/');
                if (!norm.StartsWith("stacks/", StringComparison.OrdinalIgnoreCase) || string.IsNullOrEmpty(entry.Name))
                    continue;
                var dest = Path.GetFullPath(Path.Combine(EhConstants.DataDir, norm));
                if (!dest.StartsWith(stacksRoot, StringComparison.Ordinal))
                    continue;
                Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
                entry.ExtractToFile(dest, overwrite: true);
            }

            if (restoredPkiEntries is { Count: > 0 })
            {
                Directory.CreateDirectory(EhConstants.CertsDir);
                foreach (var pki in restoredPkiEntries)
                {
                    if (!PkiRelativeFiles.Contains(pki.Name, StringComparer.OrdinalIgnoreCase)) continue;
                    var dest = Path.Combine(EhConstants.CertsDir, pki.Name);
                    CryptoVault.WriteRestrictedBytes(dest, Convert.FromBase64String(pki.ContentBase64));
                }
            }

            if (unwrappedMasterKey is not null && cryptoVault is not null)
            {
                try
                {
                    cryptoVault.ReplaceMasterKey(unwrappedMasterKey, $".pre-restore-{stamp}");
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(unwrappedMasterKey);
                }
            }

            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            File.Copy(extractedDb, store.DatabasePath, overwrite: true);
            var wal = store.DatabasePath + "-wal";
            var shm = store.DatabasePath + "-shm";
            if (File.Exists(wal)) File.Delete(wal);
            if (File.Exists(shm)) File.Delete(shm);

            var vaultRestored = false;
            if (vaultService is not null)
            {
                if (unwrappedMasterKey is not null)
                {
                    await vaultService.InitializeAsync(ct).ConfigureAwait(false);
                    vaultRestored = true;
                }
                else if (portableVaultBytes is not null && vaultBackup is not null && !string.IsNullOrWhiteSpace(backupPassphrase))
                {
                    await vaultService.ResetEnvelopeForTargetHostAsync(ct).ConfigureAwait(false);
                    await vaultBackup.RestoreAsync(portableVaultBytes, backupPassphrase,
                        VaultBackupConflictMode.ReplaceAll, syncStacks: true, actorDetail: actorDetail, ct: ct)
                        .ConfigureAwait(false);
                    vaultRestored = true;
                }

                if (vaultRestored && !vaultService.IsSealed)
                    await vaultService.RematerializeAllActiveStacksAsync(ct).ConfigureAwait(false);
            }

            return new RestoreBackupResult(Path.GetFileName(preRestorePath), archive.Entries.Count, "all", vaultRestored);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    /// <summary>Resolves a backup path strictly inside <see cref="BackupDirectory"/> to prevent path traversal.</summary>
    public static string? ResolveBackupPath(string path, string? overrideDirectory = null)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        var root = Path.GetFullPath(string.IsNullOrWhiteSpace(overrideDirectory) ? BackupDirectory : overrideDirectory.Trim());
        var rootWithSep = root.EndsWith(Path.DirectorySeparatorChar) ? root : root + Path.DirectorySeparatorChar;
        var candidate = Path.IsPathRooted(path)
            ? Path.GetFullPath(path)
            : Path.GetFullPath(Path.Combine(root, path));
        return candidate.StartsWith(rootWithSep, StringComparison.Ordinal) ? candidate : null;
    }

    /// <summary>Enforces retention on local scheduled backup archives (<c>dockmanager-sched-*.zip</c>).</summary>
    public static int EnforceScheduledRetention(string directory, int retentionCount)
    {
        if (!Directory.Exists(directory)) return 0;
        var keep = Math.Clamp(retentionCount, 1, 90);
        var files = Directory.EnumerateFiles(directory, "dockmanager-sched-*.zip")
            .OrderByDescending(File.GetLastWriteTimeUtc)
            .ToList();
        var deleted = 0;
        for (var i = keep; i < files.Count; i++)
        {
            try { File.Delete(files[i]); deleted++; } catch { }
        }
        return deleted;
    }

    public static List<ScheduledBackupFileInfo> ListScheduledFiles(string? directory = null)
    {
        var dir = string.IsNullOrWhiteSpace(directory) ? BackupDirectory : directory.Trim();
        if (!Directory.Exists(dir)) return new();
        return Directory.EnumerateFiles(dir, "dockmanager-sched-*.zip")
            .Select(path => new FileInfo(path))
            .OrderByDescending(f => f.LastWriteTimeUtc)
            .Select(f => new ScheduledBackupFileInfo(f.Name, f.Length, new DateTimeOffset(f.LastWriteTimeUtc, TimeSpan.Zero)))
            .ToList();
    }
}

public sealed record ScheduledBackupFileInfo(string Name, long Bytes, DateTimeOffset CreatedAt);

public sealed record ScheduledBackupRunResult(
    bool Success,
    string? FileName,
    long Bytes,
    string? S3Key,
    int PrunedCount,
    string? Error);

/// <summary>
/// Pure-C# S3-compatible uploader using <see cref="AwsSigV4Signer"/> (AWS S3, Cloudflare R2, MinIO, Backblaze B2).
/// Zero external AWS SDK NuGets required.
/// </summary>
public static class S3BackupUploader
{
    public static Uri BuildObjectUri(ScheduledBackupConfig config, string objectKey)
    {
        var bucket = (config.S3Bucket ?? string.Empty).Trim().Trim('/');
        if (string.IsNullOrWhiteSpace(bucket))
            throw new InvalidOperationException("S3 bucket is required.");
        var region = string.IsNullOrWhiteSpace(config.S3Region) ? "us-east-1" : config.S3Region.Trim();
        var cleanKey = objectKey.TrimStart('/');
        var encodedKey = string.Join('/', cleanKey.Split('/').Select(Uri.EscapeDataString));

        if (!string.IsNullOrWhiteSpace(config.S3Endpoint))
        {
            var ep = config.S3Endpoint.Trim().TrimEnd('/');
            if (!ep.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
                && !ep.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                ep = "https://" + ep;
            return config.S3ForcePathStyle
                ? new Uri($"{ep}/{Uri.EscapeDataString(bucket)}/{encodedKey}")
                : InsertSubdomain(new Uri(ep), bucket, encodedKey);
        }
        return new Uri($"https://{bucket}.s3.{region}.amazonaws.com/{encodedKey}");
    }

    private static Uri InsertSubdomain(Uri baseUri, string bucket, string encodedKey)
    {
        var builder = new UriBuilder(baseUri)
        {
            Host = $"{bucket}.{baseUri.Host}",
            Path = "/" + encodedKey
        };
        return builder.Uri;
    }

    public static async Task UploadFileAsync(
        HttpClient http,
        ScheduledBackupConfig config,
        string accessKey,
        string secretKey,
        string objectKey,
        byte[] payload,
        CancellationToken ct)
    {
        var uri = BuildObjectUri(config, objectKey);
        var region = string.IsNullOrWhiteSpace(config.S3Region) ? "us-east-1" : config.S3Region.Trim();
        using var req = new HttpRequestMessage(HttpMethod.Put, uri)
        {
            Content = new ByteArrayContent(payload)
        };
        req.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/zip");
        AwsSigV4Signer.SignRequest(req, payload, region, "s3", accessKey, secretKey);
        using var resp = await http.SendAsync(req, ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
        {
            var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            var snippet = body.Length > 300 ? body[..300] : body;
            throw new InvalidOperationException($"S3 upload failed ({(int)resp.StatusCode}): {snippet}");
        }
    }

    public static async Task<(bool Ok, string Message)> TestConnectionAsync(
        HttpClient http,
        ScheduledBackupConfig config,
        string accessKey,
        string secretKey,
        CancellationToken ct)
    {
        var uri = BuildObjectUri(config, "");
        var region = string.IsNullOrWhiteSpace(config.S3Region) ? "us-east-1" : config.S3Region.Trim();
        using var req = new HttpRequestMessage(HttpMethod.Head, uri);
        AwsSigV4Signer.SignRequest(req, Array.Empty<byte>(), region, "s3", accessKey, secretKey);
        using var resp = await http.SendAsync(req, ct).ConfigureAwait(false);
        if (resp.IsSuccessStatusCode) return (true, $"Connected to bucket '{config.S3Bucket}' ({(int)resp.StatusCode}).");
        var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        return (false, $"Bucket HEAD returned {(int)resp.StatusCode} {resp.ReasonPhrase}{(string.IsNullOrWhiteSpace(body) ? "" : ": " + body[..Math.Min(body.Length, 200)])}");
    }
}

/// <summary>Executes on-demand and scheduled local + S3-compatible backups.</summary>
public sealed class ScheduledBackupService
{
    public const string ConfigKey = "system.backup.schedule";

    private readonly SqliteWalStore _store;
    private readonly CryptoVault _crypto;
    private readonly VaultService _vaultService;
    private readonly VaultBackupService _vaultBackup;
    private readonly IHttpClientFactory _http;
    private readonly IEventNotifier _notifier;
    private readonly ILogger<ScheduledBackupService> _log;
    private readonly SemaphoreSlim _runLock = new(1, 1);

    public ScheduledBackupService(
        SqliteWalStore store,
        CryptoVault crypto,
        VaultService vaultService,
        VaultBackupService vaultBackup,
        IHttpClientFactory http,
        IEventNotifier notifier,
        ILogger<ScheduledBackupService> log)
    {
        _store = store;
        _crypto = crypto;
        _vaultService = vaultService;
        _vaultBackup = vaultBackup;
        _http = http;
        _notifier = notifier;
        _log = log;
    }

    public Task<ScheduledBackupConfig> GetConfigAsync(CancellationToken ct = default)
        => _store.GetConfigObjectAsync(ConfigKey, new ScheduledBackupConfig(), ct);

    public async Task<ScheduledBackupConfig> SaveConfigAsync(ScheduledBackupConfig incoming, CancellationToken ct = default)
    {
        var existing = await GetConfigAsync(ct).ConfigureAwait(false);
        incoming.IntervalMinutes = Math.Clamp(incoming.IntervalMinutes <= 0 ? 1440 : incoming.IntervalMinutes, 15, 43200);
        incoming.RetentionCount = Math.Clamp(incoming.RetentionCount <= 0 ? 7 : incoming.RetentionCount, 1, 90);
        incoming.S3Region = string.IsNullOrWhiteSpace(incoming.S3Region) ? "us-east-1" : incoming.S3Region.Trim();
        incoming.S3Prefix = string.IsNullOrWhiteSpace(incoming.S3Prefix) ? "dockmanager-backups/" : incoming.S3Prefix.Trim();

        incoming.BackupPassphraseEncrypted = !string.IsNullOrWhiteSpace(incoming.BackupPassphrase)
            ? _crypto.ProtectSecret(incoming.BackupPassphrase.Trim())
            : existing.BackupPassphraseEncrypted;
        incoming.S3AccessKeyEncrypted = !string.IsNullOrWhiteSpace(incoming.S3AccessKey)
            ? _crypto.ProtectSecret(incoming.S3AccessKey.Trim())
            : existing.S3AccessKeyEncrypted;
        incoming.S3SecretKeyEncrypted = !string.IsNullOrWhiteSpace(incoming.S3SecretKey)
            ? _crypto.ProtectSecret(incoming.S3SecretKey.Trim())
            : existing.S3SecretKeyEncrypted;

        // Never store plaintext secrets.
        incoming.BackupPassphrase = null;
        incoming.S3AccessKey = null;
        incoming.S3SecretKey = null;

        // Preserve runtime status fields.
        incoming.LastRunAt = existing.LastRunAt;
        incoming.LastStatus = existing.LastStatus;
        incoming.LastError = existing.LastError;
        incoming.LastFile = existing.LastFile;
        incoming.LastBytes = existing.LastBytes;
        incoming.LastS3Key = existing.LastS3Key;

        await _store.SetConfigObjectAsync(ConfigKey, incoming, ct).ConfigureAwait(false);
        return incoming;
    }

    public async Task<(bool Ok, string Message)> TestS3Async(ScheduledBackupConfig? draft, CancellationToken ct = default)
    {
        var existing = await GetConfigAsync(ct).ConfigureAwait(false);
        var cfg = draft ?? existing;
        var ak = !string.IsNullOrWhiteSpace(cfg.S3AccessKey) ? cfg.S3AccessKey.Trim() : Decrypt(existing.S3AccessKeyEncrypted);
        var sk = !string.IsNullOrWhiteSpace(cfg.S3SecretKey) ? cfg.S3SecretKey.Trim() : Decrypt(existing.S3SecretKeyEncrypted);
        if (string.IsNullOrWhiteSpace(ak) || string.IsNullOrWhiteSpace(sk))
            return (false, "S3 Access Key and Secret Key are required.");
        try
        {
            return await S3BackupUploader.TestConnectionAsync(_http.CreateClient("s3"), cfg, ak, sk, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }

    public async Task<ScheduledBackupRunResult> RunNowAsync(ActorKind actor, string? actorDetail, CancellationToken ct = default)
    {
        await _runLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var cfg = await GetConfigAsync(ct).ConfigureAwait(false);
            var dir = string.IsNullOrWhiteSpace(cfg.LocalDirectory) ? SystemBackupService.BackupDirectory : cfg.LocalDirectory.Trim();
            Directory.CreateDirectory(dir);

            var stamp = DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss");
            var fileName = $"dockmanager-sched-{stamp}.zip";
            var destPath = Path.Combine(dir, fileName);
            string? s3Key = null;

            try
            {
                var pass = cfg.IncludeVault ? Decrypt(cfg.BackupPassphraseEncrypted) : null;
                if (cfg.IncludeVault && string.IsNullOrWhiteSpace(pass))
                    throw new InvalidOperationException("IncludeVault is enabled but no backup passphrase is saved.");

                await SystemBackupService.CreateBackupZipAsync(
                    _store, destPath, ct,
                    cfg.IncludeVault ? _crypto : null,
                    cfg.IncludeVault ? _vaultBackup : null,
                    pass,
                    cfg.IncludeVault && cfg.IncludePki).ConfigureAwait(false);

                var bytes = new FileInfo(destPath).Length;

                if (cfg.S3Enabled)
                {
                    var ak = Decrypt(cfg.S3AccessKeyEncrypted);
                    var sk = Decrypt(cfg.S3SecretKeyEncrypted);
                    if (string.IsNullOrWhiteSpace(ak) || string.IsNullOrWhiteSpace(sk))
                        throw new InvalidOperationException("S3 off-site backup is enabled but credentials are missing.");
                    var prefix = (cfg.S3Prefix ?? "dockmanager-backups/").Trim().TrimStart('/');
                    if (prefix.Length > 0 && !prefix.EndsWith('/')) prefix += "/";
                    s3Key = prefix + fileName;
                    var payload = await File.ReadAllBytesAsync(destPath, ct).ConfigureAwait(false);
                    await S3BackupUploader.UploadFileAsync(_http.CreateClient("s3"), cfg, ak, sk, s3Key, payload, ct)
                        .ConfigureAwait(false);
                }

                var pruned = SystemBackupService.EnforceScheduledRetention(dir, cfg.RetentionCount);
                cfg.LastRunAt = DateTimeOffset.UtcNow;
                cfg.LastStatus = "ok";
                cfg.LastError = null;
                cfg.LastFile = fileName;
                cfg.LastBytes = bytes;
                cfg.LastS3Key = s3Key;
                await _store.SetConfigObjectAsync(ConfigKey, cfg, ct).ConfigureAwait(false);

                await _store.AddAuditAsync(new AuditLog
                {
                    Actor = actor,
                    ActorDetail = actorDetail,
                    Action = "system.backup.scheduled",
                    Target = fileName,
                    Detail = $"{bytes} bytes, pruned={pruned}{(s3Key is not null ? $", s3={s3Key}" : "")}",
                    Success = true,
                    Timestamp = DateTimeOffset.UtcNow
                }, ct).ConfigureAwait(false);

                if (cfg.NotifyOnSuccess)
                {
                    await _notifier.NotifyAsync("backup.completed", "Scheduled backup completed",
                        $"Created {fileName} ({bytes / 1024} KB){(s3Key is not null ? $" and uploaded to s3://{cfg.S3Bucket}/{s3Key}" : "")}.",
                        ct).ConfigureAwait(false);
                }

                return new ScheduledBackupRunResult(true, fileName, bytes, s3Key, pruned, null);
            }
            catch (Exception ex)
            {
                _log.LogWarning(ex, "Scheduled backup failed.");
                cfg.LastRunAt = DateTimeOffset.UtcNow;
                cfg.LastStatus = "failed";
                cfg.LastError = ex.Message;
                await _store.SetConfigObjectAsync(ConfigKey, cfg, ct).ConfigureAwait(false);

                await _store.AddAuditAsync(new AuditLog
                {
                    Actor = actor,
                    ActorDetail = actorDetail,
                    Action = "system.backup.scheduled",
                    Target = fileName,
                    Detail = ex.Message,
                    Success = false,
                    Timestamp = DateTimeOffset.UtcNow
                }, ct).ConfigureAwait(false);

                if (cfg.NotifyOnFailure)
                {
                    await _notifier.NotifyAsync("backup.failed", "Scheduled backup failed", ex.Message, ct)
                        .ConfigureAwait(false);
                }

                return new ScheduledBackupRunResult(false, null, 0, null, 0, ex.Message);
            }
        }
        finally
        {
            _runLock.Release();
        }
    }

    private string Decrypt(string? encrypted)
    {
        if (string.IsNullOrWhiteSpace(encrypted)) return string.Empty;
        try { return _crypto.UnprotectSecret(encrypted).Trim(); }
        catch { return string.Empty; }
    }
}

/// <summary>Background worker that triggers <see cref="ScheduledBackupService"/> when enabled and due.</summary>
public sealed class ScheduledBackupWorker : BackgroundService
{
    private readonly ScheduledBackupService _svc;
    private readonly ILogger<ScheduledBackupWorker> _log;

    public ScheduledBackupWorker(ScheduledBackupService svc, ILogger<ScheduledBackupWorker> log)
    {
        _svc = svc;
        _log = log;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try { await Task.Delay(TimeSpan.FromMinutes(2), stoppingToken).ConfigureAwait(false); }
        catch (OperationCanceledException) { return; }

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var cfg = await _svc.GetConfigAsync(stoppingToken).ConfigureAwait(false);
                if (cfg.Enabled)
                {
                    var interval = TimeSpan.FromMinutes(Math.Clamp(cfg.IntervalMinutes <= 0 ? 1440 : cfg.IntervalMinutes, 15, 43200));
                    var due = cfg.LastRunAt is null || DateTimeOffset.UtcNow - cfg.LastRunAt.Value >= interval;
                    if (due)
                        await _svc.RunNowAsync(ActorKind.System, "scheduler", stoppingToken).ConfigureAwait(false);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _log.LogWarning(ex, "ScheduledBackupWorker tick error.");
            }

            try { await Task.Delay(TimeSpan.FromMinutes(5), stoppingToken).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
        }
    }
}
