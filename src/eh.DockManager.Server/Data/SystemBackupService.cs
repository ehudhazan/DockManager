// File: src/eh.DockManager.Server/Data/SystemBackupService.cs
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using eh.DockManager.Server.Models;

namespace eh.DockManager.Server.Data;

public sealed record ManagedBackupResult(string Path, long Bytes, string Sha256, bool Pinned, string Retention);

public sealed record BackupValidationResult(
    bool Valid,
    string? Error,
    bool HasDatabase,
    bool HasConfig,
    int EntryCount,
    IReadOnlyList<string> Entries);

public sealed record RestoreBackupResult(string PreRestoreBackup, int EntryCount);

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

    /// <summary>Builds a consistent backup zip containing <c>dockmanager.db</c>, <c>config/system.json</c> (no secrets), and <c>stacks/*</c>.</summary>
    public static async Task CreateBackupZipAsync(SqliteWalStore store, string destZipPath, CancellationToken ct)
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
                dataDirectory = EhConstants.DataDir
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
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    /// <summary>Writes a backup archive to <see cref="BackupDirectory"/> and returns its path, size, and SHA-256 hash.</summary>
    public static async Task<ManagedBackupResult> CreateManagedBackupAsync(SqliteWalStore store, bool pin, CancellationToken ct)
    {
        var dir = BackupDirectory;
        Directory.CreateDirectory(dir);
        SweepExpiredBackups(dir);

        var stamp = DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss");
        var suffix = pin ? "-pinned" : "";
        var fileName = $"dockmanager-backup-{stamp}-{Guid.NewGuid().ToString("N")[..6]}{suffix}.zip";
        var destPath = Path.Combine(dir, fileName);

        await CreateBackupZipAsync(store, destPath, ct).ConfigureAwait(false);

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
            pin ? "Pinned (not auto-deleted)" : "Auto-deleted after 1 hour unless pinned");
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

            if (dbEntry is null)
                return new BackupValidationResult(false, "Backup archive must contain dockmanager.db at root.", false, hasConfig, entries.Count, entries.Take(100).ToList());

            var header = new byte[16];
            await using (var stream = dbEntry.Open())
            {
                var read = await stream.ReadAsync(header, ct).ConfigureAwait(false);
                if (read < 16 || !Encoding.ASCII.GetString(header, 0, 15).Equals("SQLite format 3", StringComparison.Ordinal))
                    return new BackupValidationResult(false, "dockmanager.db in archive is not a valid SQLite database.", false, hasConfig, entries.Count, entries.Take(100).ToList());
            }

            return new BackupValidationResult(true, null, true, hasConfig, entries.Count, entries.Take(100).ToList());
        }
        catch (InvalidDataException)
        {
            return new BackupValidationResult(false, "Backup archive is not a valid zip file.", false, false, 0, Array.Empty<string>());
        }
    }

    /// <summary>Validates, snapshots a pre-restore copy of the live database, restores stacks and SQLite DB.</summary>
    public static async Task<RestoreBackupResult> RestoreBackupZipAsync(SqliteWalStore store, string zipPath, CancellationToken ct)
    {
        var validation = await ValidateBackupZipAsync(zipPath, ct).ConfigureAwait(false);
        if (!validation.Valid)
            throw new InvalidOperationException(validation.Error ?? "Invalid backup archive.");

        var tempDir = Path.Combine(Path.GetTempPath(), $"ehdm-restore-extract-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            using var archive = ZipFile.OpenRead(zipPath);
            var dbEntry = archive.Entries.First(e =>
                string.Equals(e.FullName.Replace('\\', '/'), "dockmanager.db", StringComparison.OrdinalIgnoreCase));

            var extractedDb = Path.Combine(tempDir, "dockmanager.db");
            dbEntry.ExtractToFile(extractedDb, overwrite: true);

            var preRestorePath = store.DatabasePath + $".pre-restore-{DateTimeOffset.UtcNow:yyyyMMddHHmmss}";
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

            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            File.Copy(extractedDb, store.DatabasePath, overwrite: true);
            var wal = store.DatabasePath + "-wal";
            var shm = store.DatabasePath + "-shm";
            if (File.Exists(wal)) File.Delete(wal);
            if (File.Exists(shm)) File.Delete(shm);

            return new RestoreBackupResult(Path.GetFileName(preRestorePath), archive.Entries.Count);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    /// <summary>Resolves a backup path strictly inside <see cref="BackupDirectory"/> to prevent path traversal.</summary>
    public static string? ResolveBackupPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        var root = Path.GetFullPath(BackupDirectory);
        var rootWithSep = root.EndsWith(Path.DirectorySeparatorChar) ? root : root + Path.DirectorySeparatorChar;
        var candidate = Path.IsPathRooted(path)
            ? Path.GetFullPath(path)
            : Path.GetFullPath(Path.Combine(root, path));
        return candidate.StartsWith(rootWithSep, StringComparison.Ordinal) ? candidate : null;
    }
}
