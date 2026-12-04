// File: src/eh.DockManager.Server/Data/VaultBackupService.cs
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using eh.DockManager.Server.Models;
using eh.DockManager.Server.Security;

namespace eh.DockManager.Server.Data;

public sealed record VaultBackupExportResult(
    byte[] ArchiveBytes,
    string FileName,
    int SecretCount,
    int BindingCount,
    string Sha256);

public sealed record VaultBackupPreviewItem(
    string Scope,
    string? StackName,
    string Name,
    VaultSecretKind Kind,
    int ImportedVersionCount,
    int ImportedActiveVersion,
    int? ExistingActiveVersion,
    string Action);

public sealed record VaultBackupPreviewResult(
    bool Valid,
    string? Error,
    DateTimeOffset? CreatedAtUtc,
    string? SourceInstanceId,
    int SecretCount,
    int BindingCount,
    bool IncludeHistory,
    List<VaultBackupPreviewItem> Items);

public sealed record VaultBackupRestoreResult(
    int CreatedCount,
    int UpdatedCount,
    int SkippedCount,
    int UnchangedCount,
    int BindingCount,
    string? PreRestoreSnapshot,
    List<string> AffectedStacks);

internal sealed class EhVaultArchiveEnvelope
{
    public int FormatVersion { get; set; } = 1;
    public DateTimeOffset CreatedAtUtc { get; set; }
    public string SourceInstanceId { get; set; } = string.Empty;
    public int SecretCount { get; set; }
    public int BindingCount { get; set; }
    public List<string> Scopes { get; set; } = new();
    public bool IncludeHistory { get; set; }
    public string PayloadSha256 { get; set; } = string.Empty;
    public VaultCryptoService.PassphraseSealedBlob SealedPayload { get; set; } = null!;
}

internal sealed class EhVaultPayload
{
    public List<EhVaultSecretEntry> Secrets { get; set; } = new();
    public List<EhVaultBindingEntry> Bindings { get; set; } = new();
}

internal sealed class EhVaultSecretEntry
{
    public long OriginalId { get; set; }
    public string Scope { get; set; } = "global";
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
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset UpdatedAt { get; set; }
    public List<EhVaultVersionEntry> Versions { get; set; } = new();
}

internal sealed class EhVaultVersionEntry
{
    public int Version { get; set; }
    public string Plaintext { get; set; } = string.Empty;
    public string ValueSha256 { get; set; } = string.Empty;
    public int ByteLength { get; set; }
    public string? ChangeNote { get; set; }
    public string? CreatedBy { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
}

internal sealed class EhVaultBindingEntry
{
    public long OriginalSecretId { get; set; }
    public string Scope { get; set; } = "global";
    public string? SecretStackName { get; set; }
    public string SecretName { get; set; } = string.Empty;
    public string StackName { get; set; } = string.Empty;
    public string ServiceName { get; set; } = string.Empty;
    public VaultDeliveryTier DeliveryTier { get; set; }
    public string TargetPath { get; set; } = string.Empty;
    public string? EnvVarName { get; set; }
    public string FileMode { get; set; } = "0400";
    public string? Uid { get; set; }
    public string? Gid { get; set; }
    public VaultRotationHook RotationHook { get; set; } = VaultRotationHook.None;
}

/// <summary>
/// Exports and restores portable passphrase-encrypted <c>.ehvault</c> archives
/// (<c>PBKDF2-HMAC-SHA512</c> 600,000 iterations + <c>AES-256-GCM</c>), safely re-wrapping every
/// secret with a fresh per-secret DEK under the target host's master KEK on restore.
/// </summary>
public sealed class VaultBackupService
{
    private static readonly byte[] ArchiveAad = Encoding.UTF8.GetBytes("ehdm-ehvault-v1");
    private static readonly JsonSerializerOptions JsonOpts = new() { WriteIndented = false };

    private readonly SqliteWalStore _store;
    private readonly VaultCryptoService _crypto;
    private readonly VaultService _vault;
    private readonly IEventNotifier _notifier;
    private readonly ILogger<VaultBackupService> _log;

    public VaultBackupService(
        SqliteWalStore store,
        VaultCryptoService crypto,
        VaultService vault,
        IEventNotifier notifier,
        ILogger<VaultBackupService> log)
    {
        _store = store;
        _crypto = crypto;
        _vault = vault;
        _notifier = notifier;
        _log = log;
    }

    public async Task<VaultBackupExportResult> ExportAsync(
        string passphrase,
        string? scopeFilter = null,
        IReadOnlyList<string>? stackFilter = null,
        bool includeHistory = true,
        bool includeBindings = true,
        string? actorDetail = null,
        CancellationToken ct = default,
        bool writeAudit = true)
    {
        if (string.IsNullOrWhiteSpace(passphrase) || passphrase.Length < 8)
            throw new ArgumentException("Backup passphrase must be at least 8 characters.", nameof(passphrase));
        if (_crypto.IsSealed)
            throw new VaultSealedException("Vault is sealed. Unseal before exporting.");

        var allSecrets = await _store.GetVaultSecretsAsync(ct: ct).ConfigureAwait(false);
        var stackSet = stackFilter is { Count: > 0 }
            ? stackFilter.Where(s => !string.IsNullOrWhiteSpace(s)).Select(s => s.Trim()).ToHashSet(StringComparer.OrdinalIgnoreCase)
            : null;

        var filteredSecrets = allSecrets.Where(s =>
        {
            if (!string.IsNullOrWhiteSpace(scopeFilter) && !string.Equals(scopeFilter, "all", StringComparison.OrdinalIgnoreCase))
            {
                if (!string.Equals(s.Scope, scopeFilter, StringComparison.OrdinalIgnoreCase))
                    return false;
            }
            if (stackSet is not null && s.Scope == "stack")
            {
                if (string.IsNullOrWhiteSpace(s.StackName) || !stackSet.Contains(s.StackName))
                    return false;
            }
            else if (stackSet is not null && string.Equals(scopeFilter, "stack", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
            return true;
        }).ToList();

        var secretIds = filteredSecrets.Select(s => s.Id).ToHashSet();
        var payload = new EhVaultPayload();

        foreach (var s in filteredSecrets)
        {
            var versions = await _store.GetVaultSecretVersionsAsync(s.Id, ct).ConfigureAwait(false);
            if (!includeHistory)
                versions = versions.Where(v => v.Version == s.CurrentVersion).Take(1).ToList();

            var entry = new EhVaultSecretEntry
            {
                OriginalId = s.Id,
                Scope = s.Scope,
                StackName = s.StackName,
                Name = s.Name,
                Kind = s.Kind,
                Description = s.Description,
                TagsJson = s.TagsJson,
                CurrentVersion = s.CurrentVersion,
                ExpiresAt = s.ExpiresAt,
                RotationIntervalDays = s.RotationIntervalDays,
                LastRotatedAt = s.LastRotatedAt,
                DefaultHook = s.DefaultHook,
                CreatedBy = s.CreatedBy,
                CreatedAt = s.CreatedAt,
                UpdatedAt = s.UpdatedAt
            };

            foreach (var v in versions.OrderBy(x => x.Version))
            {
                var plain = _crypto.DecryptSecret(v.WrappedDek, v.EncryptedValue);
                entry.Versions.Add(new EhVaultVersionEntry
                {
                    Version = v.Version,
                    Plaintext = plain,
                    ValueSha256 = v.ValueSha256,
                    ByteLength = v.ByteLength,
                    ChangeNote = v.ChangeNote,
                    CreatedBy = v.CreatedBy,
                    CreatedAt = v.CreatedAt
                });
            }
            payload.Secrets.Add(entry);
        }

        if (includeBindings)
        {
            var allBindings = await _store.GetVaultBindingsAsync(ct: ct).ConfigureAwait(false);
            var secretLookup = filteredSecrets.ToDictionary(s => s.Id);
            foreach (var b in allBindings)
            {
                if (!secretIds.Contains(b.SecretId) || !secretLookup.TryGetValue(b.SecretId, out var sec))
                    continue;
                payload.Bindings.Add(new EhVaultBindingEntry
                {
                    OriginalSecretId = b.SecretId,
                    Scope = sec.Scope,
                    SecretStackName = sec.StackName,
                    SecretName = sec.Name,
                    StackName = b.StackName,
                    ServiceName = b.ServiceName,
                    DeliveryTier = b.DeliveryTier,
                    TargetPath = b.TargetPath,
                    EnvVarName = b.EnvVarName,
                    FileMode = b.FileMode,
                    Uid = b.Uid,
                    Gid = b.Gid,
                    RotationHook = b.RotationHook
                });
            }
        }

        var payloadBytes = JsonSerializer.SerializeToUtf8Bytes(payload, JsonOpts);
        try
        {
            var payloadSha = Convert.ToHexString(SHA256.HashData(payloadBytes)).ToLowerInvariant();
            var sealedBlob = VaultCryptoService.EncryptWithPassphrase(payloadBytes, passphrase, ArchiveAad);
            var instanceId = await EnsureInstanceIdAsync(ct).ConfigureAwait(false);

            var envelope = new EhVaultArchiveEnvelope
            {
                FormatVersion = 1,
                CreatedAtUtc = DateTimeOffset.UtcNow,
                SourceInstanceId = instanceId,
                SecretCount = payload.Secrets.Count,
                BindingCount = payload.Bindings.Count,
                Scopes = payload.Secrets.Select(s => s.Scope == "stack" ? $"stack:{s.StackName}" : "global")
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .OrderBy(x => x, StringComparer.OrdinalIgnoreCase)
                    .ToList(),
                IncludeHistory = includeHistory,
                PayloadSha256 = payloadSha,
                SealedPayload = sealedBlob
            };

            var archiveBytes = JsonSerializer.SerializeToUtf8Bytes(envelope, new JsonSerializerOptions { WriteIndented = true });
            var archiveSha = Convert.ToHexString(SHA256.HashData(archiveBytes)).ToLowerInvariant();
            var fileName = $"dockmanager-vault-{DateTimeOffset.UtcNow:yyyyMMdd-HHmmss}.ehvault";

            if (writeAudit)
            {
                await _store.AddAuditAsync(new AuditLog
                {
                    Actor = ActorKind.WebUi,
                    ActorDetail = actorDetail,
                    Action = "vault.backup.export",
                    Target = fileName,
                    Detail = $"secrets={envelope.SecretCount}, bindings={envelope.BindingCount}, history={includeHistory}, sha256={archiveSha[..12]}",
                    Success = true,
                    Timestamp = DateTimeOffset.UtcNow
                }, ct).ConfigureAwait(false);

                var settings = await _vault.GetSettingsAsync(ct).ConfigureAwait(false);
                if (settings.WebhookOnBackupExport)
                {
                    _ = _notifier.NotifyAsync("vault.backup.export",
                        "Vault backup exported",
                        $"{actorDetail ?? "Admin"} exported {envelope.SecretCount} Vault secret(s) to {fileName}.",
                        new { fileName, secretCount = envelope.SecretCount, actor = actorDetail }, CancellationToken.None);
                }
            }

            return new VaultBackupExportResult(archiveBytes, fileName, envelope.SecretCount, envelope.BindingCount, archiveSha);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payloadBytes);
        }
    }

    public async Task<VaultBackupPreviewResult> PreviewRestoreAsync(
        byte[] archiveBytes,
        string passphrase,
        VaultBackupConflictMode mode,
        CancellationToken ct = default)
    {
        try
        {
            var (env, payload) = DecryptArchive(archiveBytes, passphrase);
            var existingSecrets = await _store.GetVaultSecretsAsync(ct: ct).ConfigureAwait(false);
            var existingVersions = await _store.GetAllVaultSecretVersionsAsync(ct).ConfigureAwait(false);
            var currentShaBySecretId = existingVersions
                .GroupBy(v => v.SecretId)
                .ToDictionary(g => g.Key, g => g.OrderByDescending(v => v.Version).First().ValueSha256);

            var items = new List<VaultBackupPreviewItem>(payload.Secrets.Count);
            foreach (var entry in payload.Secrets)
            {
                var existing = existingSecrets.FirstOrDefault(s =>
                    string.Equals(s.Scope, entry.Scope, StringComparison.OrdinalIgnoreCase)
                    && string.Equals(s.StackName ?? "", entry.StackName ?? "", StringComparison.OrdinalIgnoreCase)
                    && string.Equals(s.Name, entry.Name, StringComparison.OrdinalIgnoreCase));

                string action;
                if (mode == VaultBackupConflictMode.ReplaceAll)
                {
                    action = existing is null ? "New" : "Replace";
                }
                else if (existing is null)
                {
                    action = "New";
                }
                else if (mode == VaultBackupConflictMode.SkipExisting)
                {
                    action = "Skip";
                }
                else
                {
                    var importedActive = entry.Versions.FirstOrDefault(v => v.Version == entry.CurrentVersion)
                                         ?? entry.Versions.LastOrDefault();
                    var existingSha = currentShaBySecretId.GetValueOrDefault(existing.Id);
                    action = importedActive is not null && string.Equals(importedActive.ValueSha256, existingSha, StringComparison.OrdinalIgnoreCase)
                        ? "Unchanged"
                        : "Will add new version";
                }

                items.Add(new VaultBackupPreviewItem(
                    entry.Scope, entry.StackName, entry.Name, entry.Kind,
                    entry.Versions.Count, entry.CurrentVersion, existing?.CurrentVersion, action));
            }

            return new VaultBackupPreviewResult(
                true, null, env.CreatedAtUtc, env.SourceInstanceId,
                payload.Secrets.Count, payload.Bindings.Count, env.IncludeHistory, items);
        }
        catch (Exception ex)
        {
            return new VaultBackupPreviewResult(
                false, ex.Message, null, null, 0, 0, false, new List<VaultBackupPreviewItem>());
        }
    }

    public async Task<VaultBackupRestoreResult> RestoreAsync(
        byte[] archiveBytes,
        string passphrase,
        VaultBackupConflictMode mode,
        bool syncStacks = true,
        string? actorDetail = null,
        CancellationToken ct = default)
    {
        if (_crypto.IsSealed)
            throw new VaultSealedException("Vault is sealed. Unseal before restoring a backup.");

        EhVaultArchiveEnvelope env;
        EhVaultPayload payload;
        try
        {
            (env, payload) = DecryptArchive(archiveBytes, passphrase);
        }
        catch (Exception ex)
        {
            await _store.AddAuditAsync(new AuditLog
            {
                Actor = ActorKind.WebUi,
                ActorDetail = actorDetail,
                Action = "vault.backup.restore_denied",
                Target = "vault.ehvault",
                Detail = $"reason={ex.Message}",
                Success = false,
                Timestamp = DateTimeOffset.UtcNow
            }, ct).ConfigureAwait(false);
            throw;
        }

        // Save pre-restore safety snapshot before modifying any Vault row.
        string? preRestoreName = null;
        try
        {
            var preBackup = await ExportAsync(passphrase, null, null, includeHistory: true, includeBindings: true,
                actorDetail: actorDetail, ct: ct, writeAudit: false).ConfigureAwait(false);
            Directory.CreateDirectory(SystemBackupService.BackupDirectory);
            preRestoreName = $"vault-pre-restore-{DateTimeOffset.UtcNow:yyyyMMdd-HHmmss}.ehvault";
            var prePath = Path.Combine(SystemBackupService.BackupDirectory, preRestoreName);
            await File.WriteAllBytesAsync(prePath, preBackup.ArchiveBytes, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Could not save pre-restore Vault snapshot.");
        }

        if (mode == VaultBackupConflictMode.ReplaceAll)
            await _store.ClearAllVaultSecretsAsync(ct).ConfigureAwait(false);

        int created = 0, updated = 0, skipped = 0, unchanged = 0, bindingCount = 0;
        var secretIdMap = new Dictionary<(string Scope, string Stack, string Name), long>();
        var affectedStacks = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var entry in payload.Secrets)
        {
            var existing = await _store.GetVaultSecretByNameAsync(entry.Scope, entry.StackName, entry.Name, ct)
                .ConfigureAwait(false);
            var key = (entry.Scope, entry.StackName ?? string.Empty, entry.Name);

            if (existing is null)
            {
                var orderedVersions = entry.Versions.OrderBy(v => v.Version).ToList();
                var maxVer = orderedVersions.Count > 0 ? orderedVersions.Max(v => v.Version) : 1;
                var sec = new VaultSecret
                {
                    Scope = entry.Scope,
                    StackName = entry.StackName,
                    Name = entry.Name,
                    Kind = entry.Kind,
                    Description = entry.Description,
                    TagsJson = entry.TagsJson,
                    CurrentVersion = entry.CurrentVersion > 0 ? entry.CurrentVersion : maxVer,
                    ExpiresAt = entry.ExpiresAt,
                    RotationIntervalDays = entry.RotationIntervalDays,
                    LastRotatedAt = entry.LastRotatedAt ?? DateTimeOffset.UtcNow,
                    DefaultHook = entry.DefaultHook,
                    CreatedBy = entry.CreatedBy ?? actorDetail,
                    CreatedAt = entry.CreatedAt == default ? DateTimeOffset.UtcNow : entry.CreatedAt,
                    UpdatedAt = DateTimeOffset.UtcNow
                };
                var newId = await _store.UpsertVaultSecretAsync(sec, ct).ConfigureAwait(false);
                foreach (var ver in orderedVersions)
                {
                    var (wrappedDek, encryptedVal, sha, byteLen) = _crypto.EncryptSecret(ver.Plaintext);
                    await _store.AddVaultSecretVersionAsync(new VaultSecretVersion
                    {
                        SecretId = newId,
                        Version = ver.Version,
                        WrappedDek = wrappedDek,
                        EncryptedValue = encryptedVal,
                        ValueSha256 = sha,
                        ByteLength = byteLen,
                        ChangeNote = ver.ChangeNote ?? "Restored from .ehvault",
                        CreatedBy = ver.CreatedBy ?? actorDetail,
                        CreatedAt = ver.CreatedAt == default ? DateTimeOffset.UtcNow : ver.CreatedAt
                    }, ct).ConfigureAwait(false);
                }
                secretIdMap[key] = newId;
                created++;
                if (sec.Scope == "stack" && !string.IsNullOrWhiteSpace(sec.StackName))
                    affectedStacks.Add(sec.StackName);
            }
            else if (mode == VaultBackupConflictMode.SkipExisting)
            {
                secretIdMap[key] = existing.Id;
                skipped++;
            }
            else
            {
                secretIdMap[key] = existing.Id;
                var curVer = await _store.GetVaultSecretVersionAsync(existing.Id, existing.CurrentVersion, ct)
                    .ConfigureAwait(false);
                var activeImported = entry.Versions.FirstOrDefault(v => v.Version == entry.CurrentVersion)
                                     ?? entry.Versions.OrderBy(v => v.Version).LastOrDefault();
                if (activeImported is null)
                {
                    unchanged++;
                    continue;
                }

                var (wrappedDek, encryptedVal, sha, byteLen) = _crypto.EncryptSecret(activeImported.Plaintext);
                if (curVer is not null && string.Equals(curVer.ValueSha256, sha, StringComparison.OrdinalIgnoreCase))
                {
                    unchanged++;
                    continue;
                }

                var nextVer = existing.CurrentVersion + 1;
                existing.CurrentVersion = nextVer;
                existing.LastRotatedAt = DateTimeOffset.UtcNow;
                existing.UpdatedAt = DateTimeOffset.UtcNow;
                existing.Description = entry.Description ?? existing.Description;
                existing.ExpiresAt = entry.ExpiresAt ?? existing.ExpiresAt;
                existing.DefaultHook = entry.DefaultHook;
                await _store.UpsertVaultSecretAsync(existing, ct).ConfigureAwait(false);
                await _store.AddVaultSecretVersionAsync(new VaultSecretVersion
                {
                    SecretId = existing.Id,
                    Version = nextVer,
                    WrappedDek = wrappedDek,
                    EncryptedValue = encryptedVal,
                    ValueSha256 = sha,
                    ByteLength = byteLen,
                    ChangeNote = $"Restored from .ehvault ({env.CreatedAtUtc:u})",
                    CreatedBy = actorDetail,
                    CreatedAt = DateTimeOffset.UtcNow
                }, ct).ConfigureAwait(false);
                updated++;
                if (existing.Scope == "stack" && !string.IsNullOrWhiteSpace(existing.StackName))
                    affectedStacks.Add(existing.StackName);
            }
        }

        foreach (var b in payload.Bindings)
        {
            var k = (b.Scope, b.SecretStackName ?? string.Empty, b.SecretName);
            if (!secretIdMap.TryGetValue(k, out var newSecretId)) continue;
            await _store.UpsertVaultBindingAsync(new VaultBinding
            {
                SecretId = newSecretId,
                StackName = b.StackName,
                ServiceName = b.ServiceName,
                DeliveryTier = b.DeliveryTier,
                TargetPath = b.TargetPath,
                EnvVarName = b.EnvVarName,
                FileMode = b.FileMode,
                Uid = b.Uid,
                Gid = b.Gid,
                RotationHook = b.RotationHook
            }, ct).ConfigureAwait(false);
            bindingCount++;
            affectedStacks.Add(b.StackName);
        }

        if (syncStacks)
        {
            foreach (var stack in affectedStacks)
            {
                try { await _vault.SyncStackAsync(stack, ActorKind.System, actorDetail, runHooks: false, ct: ct).ConfigureAwait(false); }
                catch (Exception ex) { _log.LogWarning(ex, "Post-restore sync failed for stack {Stack}.", stack); }
            }
        }

        await _store.AddAuditAsync(new AuditLog
        {
            Actor = ActorKind.WebUi,
            ActorDetail = actorDetail,
            Action = "vault.backup.restore",
            Target = env.SourceInstanceId,
            Detail = $"mode={mode}, created={created}, updated={updated}, skipped={skipped}, unchanged={unchanged}, bindings={bindingCount}",
            Success = true,
            Timestamp = DateTimeOffset.UtcNow
        }, ct).ConfigureAwait(false);

        return new VaultBackupRestoreResult(created, updated, skipped, unchanged, bindingCount, preRestoreName, affectedStacks.ToList());
    }

    private static (EhVaultArchiveEnvelope Envelope, EhVaultPayload Payload) DecryptArchive(byte[] archiveBytes, string passphrase)
    {
        if (archiveBytes.Length == 0)
            throw new InvalidOperationException("Archive file is empty.");

        var envelope = JsonSerializer.Deserialize<EhVaultArchiveEnvelope>(archiveBytes)
            ?? throw new InvalidOperationException("Invalid .ehvault archive header.");
        if (envelope.FormatVersion != 1 || envelope.SealedPayload is null)
            throw new InvalidOperationException($"Unsupported .ehvault format version '{envelope.FormatVersion}'.");

        byte[] plainBytes;
        try
        {
            plainBytes = VaultCryptoService.DecryptWithPassphrase(envelope.SealedPayload, passphrase, ArchiveAad);
        }
        catch (CryptographicException)
        {
            throw new CryptographicException("Invalid backup passphrase or corrupted .ehvault payload.");
        }

        try
        {
            var actualSha = Convert.ToHexString(SHA256.HashData(plainBytes)).ToLowerInvariant();
            if (!string.Equals(actualSha, envelope.PayloadSha256, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException(".ehvault checksum verification failed.");

            var payload = JsonSerializer.Deserialize<EhVaultPayload>(plainBytes)
                ?? throw new InvalidOperationException("Invalid decrypted .ehvault payload.");
            return (envelope, payload);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plainBytes);
        }
    }

    private async Task<string> EnsureInstanceIdAsync(CancellationToken ct)
    {
        var existing = await _store.GetConfigAsync("instance.id", ct).ConfigureAwait(false);
        if (!string.IsNullOrWhiteSpace(existing)) return existing;
        var created = Guid.NewGuid().ToString("N")[..12];
        await _store.SetConfigAsync("instance.id", created, ct).ConfigureAwait(false);
        return created;
    }
}
