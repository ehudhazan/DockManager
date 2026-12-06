// File: src/eh.DockManager.Server/Docker/SelfUpdateService.cs
using System.Text.Json;
using System.Text.Json.Nodes;
using eh.DockManager.Server.Data;
using eh.DockManager.Server.Models;
using eh.DockManager.Server.Stacks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace eh.DockManager.Server.Docker;

public sealed record SelfUpdateStatus(
    bool Supported,
    string? UnsupportedReason,
    string CurrentVersion,
    string? ContainerName,
    string? ImageName,
    string? CurrentImageId,
    string? LatestImageId,
    string? LatestVersion,
    bool UpdateAvailable,
    bool Enabled,
    int IntervalMinutes,
    string DailyTime,
    List<WeeklyScheduleSlot> Schedule,
    bool PruneOldImages,
    int KeepRollbackImages,
    DateTimeOffset? LastCheckedAt,
    bool? LastUpdateFound,
    DateTimeOffset? LastUpdatedAt,
    DateTimeOffset? LastRollbackAt,
    bool? LastPreviousImageDeleted,
    DateTimeOffset? LastPreviousImageDeletedAt,
    string? LastPreviousImageId,
    string? LastError);

public sealed record SelfUpdateApplyResult(bool Started, string Message);

public sealed record SelfRollbackImageInfo(
    string ImageId,
    string? RepoTag,
    string? Version,
    DateTimeOffset CreatedAt,
    long SizeBytes,
    bool IsCurrent);

/// <summary>
/// Checks for newer images of DockManager itself and applies zero-dependency self-updates
/// by spawning a short-lived detached updater container from the newly pulled image.
/// </summary>
public sealed class SelfUpdateService
{
    public const string ConfigKey = "system.selfUpdate";

    private readonly DockerClientFactory _docker;
    private readonly SqliteWalStore _store;
    private readonly ILogger<SelfUpdateService> _log;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public SelfUpdateService(DockerClientFactory docker, SqliteWalStore store, ILogger<SelfUpdateService> log)
    {
        _docker = docker;
        _store = store;
        _log = log;
    }

    public async Task<SelfUpdateConfig> GetConfigAsync(CancellationToken ct = default)
    {
        var cfg = await _store.GetConfigObjectAsync(ConfigKey, new SelfUpdateConfig(), ct).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(cfg.DailyTime)) cfg.DailyTime = "04:00";
        cfg.KeepRollbackImages = Math.Clamp(cfg.KeepRollbackImages, 0, 10);
        return cfg;
    }

    public Task SaveConfigAsync(SelfUpdateConfig cfg, CancellationToken ct = default)
    {
        cfg.KeepRollbackImages = Math.Clamp(cfg.KeepRollbackImages, 0, 10);
        return _store.SetConfigObjectAsync(ConfigKey, cfg, ct);
    }

    public async Task<SelfUpdateStatus> GetStatusAsync(string currentVersion, CancellationToken ct = default)
    {
        var cfg = await GetConfigAsync(ct).ConfigureAwait(false);
        var (supported, reason, _, selfName, imageName, currentImageId, _) =
            await TryInspectSelfAsync(ct).ConfigureAwait(false);

        var updateAvailable = supported && cfg.UpdateAvailable &&
                              !string.Equals(currentImageId, cfg.LatestImageId, StringComparison.OrdinalIgnoreCase);
        var latestVersion = updateAvailable
            ? cfg.LatestVersion
            : (cfg.LastCheckedAt is not null ? (cfg.LatestVersion ?? currentVersion) : null);

        return new SelfUpdateStatus(
            supported,
            reason,
            currentVersion,
            selfName,
            imageName ?? cfg.ImageName,
            currentImageId ?? cfg.CurrentImageId,
            cfg.LatestImageId,
            latestVersion,
            updateAvailable,
            cfg.Enabled,
            cfg.IntervalMinutes,
            cfg.DailyTime,
            cfg.Schedule is { Count: > 0 }
                ? cfg.Schedule
                : new List<WeeklyScheduleSlot> { new() { Day = (int)DayOfWeek.Friday, Time = "04:00" } },
            cfg.PruneOldImages,
            Math.Clamp(cfg.KeepRollbackImages, 0, 10),
            cfg.LastCheckedAt,
            cfg.LastUpdateFound,
            cfg.LastUpdatedAt,
            cfg.LastRollbackAt,
            cfg.LastPreviousImageDeleted,
            cfg.LastPreviousImageDeletedAt,
            cfg.LastPreviousImageId,
            cfg.LastError);
    }

    public async Task<SelfUpdateStatus> CheckAsync(string currentVersion, CancellationToken ct = default,
        ActorKind actor = ActorKind.System, string? actorDetail = null)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var checkedAt = DateTimeOffset.UtcNow;
            var cfg = await GetConfigAsync(ct).ConfigureAwait(false);
            var (supported, reason, client, selfName, imageName, currentImageId, inspectDoc) =
                await TryInspectSelfAsync(ct).ConfigureAwait(false);
            using (inspectDoc)
            {
                if (!supported || client is null || string.IsNullOrWhiteSpace(imageName))
                {
                    cfg.LastCheckedAt = checkedAt;
                    cfg.LastUpdateFound = false;
                    cfg.LastError = reason;
                    await SaveConfigAsync(cfg, ct).ConfigureAwait(false);
                    await RecordSelfCheckAsync(selfName ?? "eh-dockmanager", checkedAt, false, imageName, currentImageId, null, reason, actor, actorDetail, ct).ConfigureAwait(false);
                    return await GetStatusAsync(currentVersion, ct).ConfigureAwait(false);
                }

                try
                {
                    var (repo, tag) = SplitImageRef(imageName);
                    var host = repo.Split('/', 2)[0];
                    var registryHost = host.Contains('.') || host.Contains(':') ? host : "docker.io";
                    var registry = await _store.GetRegistryForHostAsync(registryHost, ct).ConfigureAwait(false);

                    await using (var stream = await client.PullImageAsync(repo, tag, registry, ct).ConfigureAwait(false))
                    using (var reader = new StreamReader(stream))
                    {
                        while (!reader.EndOfStream)
                        {
                            var line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
                            if (line is null) break;
                            if (line.Contains("\"error\"", StringComparison.OrdinalIgnoreCase))
                                throw new InvalidOperationException($"Pull failed: {line}");
                        }
                    }

                    using var imgDoc = await client.InspectImageAsync(imageName, ct).ConfigureAwait(false);
                    var latestId = imgDoc.RootElement.ValueKind == JsonValueKind.Object &&
                                   imgDoc.RootElement.TryGetProperty("Id", out var idProp)
                        ? idProp.GetString()
                        : null;
                    var updateAvailable = !string.IsNullOrWhiteSpace(latestId) &&
                                          !string.Equals(currentImageId, latestId, StringComparison.OrdinalIgnoreCase);
                    var latestVersion = ExtractImageVersion(imgDoc.RootElement) ?? (updateAvailable ? null : currentVersion);

                    cfg.ImageName = imageName;
                    cfg.CurrentImageId = currentImageId;
                    cfg.LatestImageId = latestId ?? currentImageId;
                    cfg.LatestVersion = latestVersion;
                    cfg.UpdateAvailable = updateAvailable;
                    cfg.LastCheckedAt = checkedAt;
                    cfg.LastUpdateFound = updateAvailable;
                    cfg.LastError = null;
                    await SaveConfigAsync(cfg, ct).ConfigureAwait(false);

                    await RecordSelfCheckAsync(selfName ?? "eh-dockmanager", checkedAt, updateAvailable, imageName,
                        currentImageId, latestId, null, actor, actorDetail, ct, latestVersion, currentVersion).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    cfg.LastCheckedAt = checkedAt;
                    cfg.LastUpdateFound = false;
                    cfg.LastError = ex.Message;
                    await SaveConfigAsync(cfg, ct).ConfigureAwait(false);
                    await RecordSelfCheckAsync(selfName ?? "eh-dockmanager", checkedAt, false, imageName,
                        currentImageId, null, ex.Message, actor, actorDetail, ct).ConfigureAwait(false);
                    _log.LogWarning(ex, "Self-update check failed.");
                }
            }

            return await GetStatusAsync(currentVersion, ct).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task RecordSelfCheckAsync(
        string targetName, DateTimeOffset checkedAt, bool updateAvailable,
        string? imageRef, string? currentImageId, string? latestImageId, string? error,
        ActorKind actor, string? actorDetail, CancellationToken ct,
        string? latestVersion = null, string? currentVersion = null)
    {
        var detail = error is not null
            ? $"Self-update check failed: {error}"
            : updateAvailable
                ? $"Update available: {currentVersion ?? ShortId(currentImageId)} -> {latestVersion ?? ShortId(latestImageId)}"
                : $"Checked {imageRef ?? targetName}; already on latest ({ShortId(currentImageId)}).";

        await _store.AddUpdateHistoryAsync(new UpdateHistoryEntry
        {
            TargetKind = "self",
            TargetName = targetName,
            EventKind = "check",
            CheckedAt = checkedAt,
            UpdateAvailable = updateAvailable,
            PreviousImageRef = imageRef,
            PreviousImageId = currentImageId,
            NewImageRef = imageRef,
            NewImageId = latestImageId,
            Success = error is null,
            Outcome = error is not null ? "failed" : (updateAvailable ? "update_available" : "no_update"),
            Detail = detail,
            Actor = actor,
            ActorDetail = actorDetail,
            CreatedAt = checkedAt
        }, ct).ConfigureAwait(false);

        await _store.AddAuditAsync(new AuditLog
        {
            Actor = actor,
            ActorDetail = actorDetail,
            Action = "system.self_update.check",
            Target = targetName,
            Detail = detail,
            Success = error is null,
            Timestamp = checkedAt
        }, ct).ConfigureAwait(false);
    }

    public async Task<SelfUpdateApplyResult> ApplyUpdateAsync(string currentVersion, ActorKind actor,
        string? actorDetail, CancellationToken ct = default)
    {
        var status = await CheckAsync(currentVersion, ct, actor, actorDetail).ConfigureAwait(false);
        if (!status.Supported)
            return new SelfUpdateApplyResult(false, status.UnsupportedReason ?? "Self-update is not supported in this environment.");
        if (!string.IsNullOrWhiteSpace(status.LastError))
            return new SelfUpdateApplyResult(false, status.LastError);
        if (!status.UpdateAvailable || string.IsNullOrWhiteSpace(status.LatestImageId))
            return new SelfUpdateApplyResult(false, "DockManager is already running the latest image.");

        var (supported, reason, client, selfName, imageName, currentImageId, inspectDoc) =
            await TryInspectSelfAsync(ct).ConfigureAwait(false);
        if (!supported || client is null || inspectDoc is null || string.IsNullOrWhiteSpace(selfName) || string.IsNullOrWhiteSpace(imageName))
        {
            inspectDoc?.Dispose();
            return new SelfUpdateApplyResult(false, reason ?? "Unable to inspect DockManager container.");
        }

        using (inspectDoc)
        {
            var root = inspectDoc.RootElement;
            var selfId = root.GetProperty("Id").GetString()!;
            using var newImgDoc = await client.InspectImageAsync(status.LatestImageId, ct).ConfigureAwait(false);
            JsonElement? newImgRoot = newImgDoc.RootElement.ValueKind == JsonValueKind.Object ? newImgDoc.RootElement : null;
            var cloneConfigJson = BuildCloneCreateConfig(root, imageName, newImgRoot, status.LatestImageId);
            var cfg = await GetConfigAsync(ct).ConfigureAwait(false);

            if (!string.IsNullOrWhiteSpace(currentImageId))
            {
                await _store.SaveSnapshotAsync(new ContainerImageSnapshot
                {
                    StackName = "__self__",
                    ContainerName = selfName,
                    Image = imageName,
                    ImageId = status.LatestImageId,
                    PreviousImageId = currentImageId,
                    ImageTag = imageName,
                    Version = currentVersion,
                    CapturedAt = DateTimeOffset.UtcNow
                }, ct).ConfigureAwait(false);
            }

            var updaterName = "eh-dockmanager-updater-" + Guid.NewGuid().ToString("n")[..8];
            var updaterConfig = BuildUpdaterConfig(root, status.LatestImageId, selfId, selfName,
                cloneConfigJson, cfg.PruneOldImages, currentImageId ?? "", currentVersion, status.LatestVersion ?? "", isRollback: false);

            await client.CreateContainerAsync(updaterName, updaterConfig, ct).ConfigureAwait(false);

            cfg.CurrentImageId = currentImageId;
            cfg.LastUpdatedAt = DateTimeOffset.UtcNow;
            cfg.UpdateAvailable = false;
            cfg.LastError = null;
            await SaveConfigAsync(cfg, ct).ConfigureAwait(false);

            await _store.AddAuditAsync(new AuditLog
            {
                Actor = actor,
                ActorDetail = actorDetail,
                Action = "system.self_update.apply",
                Target = selfName,
                Detail = $"Starting self-update {imageName} ({ShortId(currentImageId)} -> {ShortId(status.LatestImageId)})",
                Timestamp = DateTimeOffset.UtcNow
            }, ct).ConfigureAwait(false);

            await client.StartContainerAsync(updaterName, ct).ConfigureAwait(false);
            return new SelfUpdateApplyResult(true, "Self-update started; DockManager will restart and auto-verify shortly.");
        }
    }

    public async Task<SelfUpdateApplyResult> RollbackAsync(string targetImageId, string currentVersion,
        ActorKind actor, string? actorDetail, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(targetImageId))
            return new SelfUpdateApplyResult(false, "Target rollback image ID is required.");

        var (supported, reason, client, selfName, imageName, currentImageId, inspectDoc) =
            await TryInspectSelfAsync(ct).ConfigureAwait(false);
        if (!supported || client is null || inspectDoc is null || string.IsNullOrWhiteSpace(selfName))
        {
            inspectDoc?.Dispose();
            return new SelfUpdateApplyResult(false, reason ?? "Unable to inspect DockManager container.");
        }

        using (inspectDoc)
        {
            using var targetImgDoc = await client.InspectImageAsync(targetImageId, ct).ConfigureAwait(false);
            if (targetImgDoc.RootElement.ValueKind != JsonValueKind.Object)
                return new SelfUpdateApplyResult(false, $"Rollback image '{targetImageId}' was not found locally.");

            var resolvedTargetId = targetImgDoc.RootElement.GetProperty("Id").GetString() ?? targetImageId;
            if (string.Equals(resolvedTargetId, currentImageId, StringComparison.OrdinalIgnoreCase))
                return new SelfUpdateApplyResult(false, "DockManager is already running that image.");

            var targetVer = ExtractImageVersion(targetImgDoc.RootElement) ?? ShortId(resolvedTargetId);
            var targetTag = targetImgDoc.RootElement.TryGetProperty("RepoTags", out var rt) && rt.ValueKind == JsonValueKind.Array
                ? rt.EnumerateArray().Select(x => x.GetString()).FirstOrDefault(x => !string.IsNullOrWhiteSpace(x) && x != "<none>:<none>")
                : null;
            var imageRef = targetTag ?? resolvedTargetId;

            var root = inspectDoc.RootElement;
            var selfId = root.GetProperty("Id").GetString()!;
            var cloneConfigJson = BuildCloneCreateConfig(root, imageRef, targetImgDoc.RootElement, resolvedTargetId);
            var cfg = await GetConfigAsync(ct).ConfigureAwait(false);

            var updaterName = "eh-dockmanager-updater-" + Guid.NewGuid().ToString("n")[..8];
            var updaterConfig = BuildUpdaterConfig(root, resolvedTargetId, selfId, selfName,
                cloneConfigJson, pruneOld: false, currentImageId ?? "", currentVersion, targetVer, isRollback: true);

            await client.CreateContainerAsync(updaterName, updaterConfig, ct).ConfigureAwait(false);

            cfg.LastRollbackAt = DateTimeOffset.UtcNow;
            cfg.LastError = null;
            await SaveConfigAsync(cfg, ct).ConfigureAwait(false);

            await _store.AddAuditAsync(new AuditLog
            {
                Actor = actor,
                ActorDetail = actorDetail,
                Action = "system.self_update.rollback",
                Target = selfName,
                Detail = $"Starting DockManager rollback ({ShortId(currentImageId)} -> {ShortId(resolvedTargetId)}, v{targetVer})",
                Timestamp = DateTimeOffset.UtcNow
            }, ct).ConfigureAwait(false);

            await client.StartContainerAsync(updaterName, ct).ConfigureAwait(false);
            return new SelfUpdateApplyResult(true, $"Rollback to {targetVer} started; DockManager will restart shortly.");
        }
    }

    public async Task<List<SelfRollbackImageInfo>> GetRollbackImagesAsync(CancellationToken ct = default)
    {
        var result = new List<SelfRollbackImageInfo>();
        var (supported, _, client, _, imageName, currentImageId, inspectDoc) =
            await TryInspectSelfAsync(ct).ConfigureAwait(false);
        using (inspectDoc)
        {
            if (!supported || client is null) return result;
            var repoPrefix = string.IsNullOrWhiteSpace(imageName) ? "ehudhazan/dockmanager" : SplitImageRef(imageName).Repo;
            var snapshots = await _store.GetRetainedSnapshotsAsync("__self__", includeDeleted: false, ct).ConfigureAwait(false);
            var snapshotIds = snapshots.Select(s => s.PreviousImageId).Where(x => !string.IsNullOrWhiteSpace(x))
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            using var imagesDoc = await client.ListImagesAsync(ct).ConfigureAwait(false);
            if (imagesDoc.RootElement.ValueKind != JsonValueKind.Array) return result;
            foreach (var img in imagesDoc.RootElement.EnumerateArray())
            {
                var id = img.TryGetProperty("Id", out var idEl) ? idEl.GetString() : null;
                if (string.IsNullOrWhiteSpace(id)) continue;
                var tags = img.TryGetProperty("RepoTags", out var rtEl) && rtEl.ValueKind == JsonValueKind.Array
                    ? rtEl.EnumerateArray().Select(x => x.GetString() ?? "").Where(x => x.Length > 0 && x != "<none>:<none>").ToList()
                    : new List<string>();
                var matchesRepo = tags.Any(t => SplitImageRef(t).Repo.Equals(repoPrefix, StringComparison.OrdinalIgnoreCase));
                if (!matchesRepo && !snapshotIds.Contains(id)) continue;

                var preferredTag = tags.FirstOrDefault(t => !t.EndsWith(":latest", StringComparison.OrdinalIgnoreCase)) ?? tags.FirstOrDefault();
                var createdUnix = img.TryGetProperty("Created", out var crEl) && crEl.ValueKind == JsonValueKind.Number ? crEl.GetInt64() : 0;
                var size = img.TryGetProperty("Size", out var szEl) && szEl.ValueKind == JsonValueKind.Number ? szEl.GetInt64() : 0;
                var ver = preferredTag is not null ? SplitImageRef(preferredTag).Tag : null;
                if (string.Equals(ver, "latest", StringComparison.OrdinalIgnoreCase)) ver = null;
                result.Add(new SelfRollbackImageInfo(
                    id,
                    preferredTag,
                    ver,
                    createdUnix > 0 ? DateTimeOffset.FromUnixTimeSeconds(createdUnix) : DateTimeOffset.UtcNow,
                    size,
                    string.Equals(id, currentImageId, StringComparison.OrdinalIgnoreCase)));
            }
            return result.OrderByDescending(x => x.CreatedAt).ToList();
        }
    }

    /// <summary>Sweeps leftover updater/__old_ containers, records post-update outcome, and prunes old DockManager images beyond KeepRollbackImages.</summary>
    public async Task ReconcilePostUpdateAsync(string currentVersion, CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var (supported, _, client, selfName, imageName, currentImageId, inspectDoc) =
                await TryInspectSelfAsync(ct).ConfigureAwait(false);
            using (inspectDoc)
            {
                if (!supported || client is null || string.IsNullOrWhiteSpace(selfName)) return;

                // 1. Always clean up any leftover updater or __old_ containers so previous containers never accumulate.
                try
                {
                    using var containersDoc = await client.ListContainersAsync(all: true, ct).ConfigureAwait(false);
                    if (containersDoc.RootElement.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var c in containersDoc.RootElement.EnumerateArray())
                        {
                            var cid = c.TryGetProperty("Id", out var idEl) ? idEl.GetString() ?? "" : "";
                            var cname = c.TryGetProperty("Names", out var namesEl) && namesEl.ValueKind == JsonValueKind.Array
                                ? namesEl.EnumerateArray().FirstOrDefault().GetString()?.TrimStart('/') ?? ""
                                : "";
                            var cstate = c.TryGetProperty("State", out var stEl) ? stEl.GetString() ?? "" : "";
                            var isOldSelf = cname.StartsWith(selfName + "__old_", StringComparison.OrdinalIgnoreCase);
                            var isDeadUpdater = cname.StartsWith("eh-dockmanager-updater-", StringComparison.OrdinalIgnoreCase)
                                && !string.Equals(cstate, "running", StringComparison.OrdinalIgnoreCase);
                            if (isOldSelf || isDeadUpdater)
                            {
                                try
                                {
                                    if (string.Equals(cstate, "running", StringComparison.OrdinalIgnoreCase))
                                        await client.StopContainerAsync(cid, 10, ct).ConfigureAwait(false);
                                    await client.RemoveContainerAsync(cid, force: true, volumes: false, ct).ConfigureAwait(false);
                                    _log.LogInformation("Cleaned up leftover self-update container {Name}.", cname);
                                }
                                catch (Exception ex)
                                {
                                    _log.LogWarning(ex, "Could not clean up leftover container {Name}.", cname);
                                }
                            }
                        }
                    }
                }
                catch { }

                // 2. Reconcile self-update result marker (or detected image transition) and prune old images per retention policy.
                var cfg = await GetConfigAsync(ct).ConfigureAwait(false);
                var markerPath = Path.Combine(EhConstants.DataDir, ".self-update-result.json");
                SelfUpdateMarker? marker = null;
                if (File.Exists(markerPath))
                {
                    try
                    {
                        marker = JsonSerializer.Deserialize<SelfUpdateMarker>(await File.ReadAllTextAsync(markerPath, ct).ConfigureAwait(false));
                        File.Delete(markerPath);
                    }
                    catch { }
                }

                var transitioned = !string.IsNullOrWhiteSpace(currentImageId)
                    && !string.IsNullOrWhiteSpace(cfg.CurrentImageId)
                    && !string.Equals(currentImageId, cfg.CurrentImageId, StringComparison.OrdinalIgnoreCase);

                if (marker is null && !transitioned)
                {
                    if (!string.IsNullOrWhiteSpace(currentImageId) && string.IsNullOrWhiteSpace(cfg.CurrentImageId))
                    {
                        cfg.CurrentImageId = currentImageId;
                        cfg.ImageName ??= imageName;
                        await SaveConfigAsync(cfg, ct).ConfigureAwait(false);
                    }
                    return;
                }

                var keep = Math.Clamp(cfg.KeepRollbackImages, 0, 10);
                var oldImageId = marker?.OldImageId ?? cfg.CurrentImageId;
                var newImageId = marker?.NewImageId ?? currentImageId;
                var outcome = marker?.Outcome ?? "updated";
                var eventTime = marker?.Timestamp ?? DateTimeOffset.UtcNow;

                var deletedImages = new List<string>();
                var keptImages = new List<string>();
                DateTimeOffset? deletedAt = null;
                bool prevDeleted = false;

                if (outcome == "updated" && cfg.PruneOldImages)
                {
                    var allRollback = await GetRollbackImagesAsync(ct).ConfigureAwait(false);
                    var candidates = allRollback.Where(r => !r.IsCurrent).ToList();
                    keptImages = candidates.Take(keep).Select(c => c.ImageId).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                    var toDelete = candidates.Skip(keep).Select(c => c.ImageId).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

                    var inUse = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    try
                    {
                        using var cdoc = await client.ListContainersAsync(all: true, ct).ConfigureAwait(false);
                        foreach (var c in cdoc.RootElement.EnumerateArray())
                            if (c.TryGetProperty("ImageID", out var iid) && iid.GetString() is { Length: > 0 } s) inUse.Add(s);
                    }
                    catch { }

                    foreach (var imgId in toDelete)
                    {
                        if (await ComposeStackService.RemoveImageIfUnusedAsync(client, imgId, inUse, ct).ConfigureAwait(false))
                        {
                            deletedAt ??= DateTimeOffset.UtcNow;
                            deletedImages.Add(imgId);
                            await _store.MarkSnapshotsDeletedByImageAsync("__self__", imgId, deletedAt.Value, ct).ConfigureAwait(false);
                        }
                    }
                    prevDeleted = !string.IsNullOrWhiteSpace(oldImageId)
                        && deletedImages.Contains(oldImageId, StringComparer.OrdinalIgnoreCase);
                }
                else
                {
                    var allRollback = await GetRollbackImagesAsync(ct).ConfigureAwait(false);
                    keptImages = allRollback.Where(r => !r.IsCurrent).Take(keep).Select(c => c.ImageId).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                }

                cfg.CurrentImageId = currentImageId;
                cfg.ImageName = imageName ?? cfg.ImageName;
                cfg.UpdateAvailable = false;
                if (outcome == "rolled_back")
                {
                    cfg.LastRollbackAt = eventTime;
                    cfg.LastError = marker?.Error ?? "Self-update rolled back to previous healthy image.";
                }
                else
                {
                    cfg.LastUpdatedAt = eventTime;
                    cfg.LastPreviousImageId = oldImageId;
                    cfg.LastPreviousImageDeleted = prevDeleted;
                    cfg.LastPreviousImageDeletedAt = prevDeleted ? deletedAt : null;
                    cfg.LastError = null;
                }
                await SaveConfigAsync(cfg, ct).ConfigureAwait(false);

                var detail = outcome == "rolled_back"
                    ? $"DockManager rolled back to {ShortId(currentImageId)} ({marker?.Error ?? "failed health check"})"
                    : $"DockManager updated ({ShortId(oldImageId)} -> {ShortId(newImageId)}, v{currentVersion}). " +
                      (prevDeleted
                          ? $"Previous image deleted at {deletedAt?.ToString("u")}."
                          : $"Kept {keptImages.Count} rollback image(s) (retention={keep}).") +
                      (deletedImages.Count > 0 ? $" Pruned {deletedImages.Count} older image(s)." : "");

                await _store.AddUpdateHistoryAsync(new UpdateHistoryEntry
                {
                    TargetKind = "self",
                    TargetName = selfName,
                    EventKind = outcome == "rolled_back" ? "rollback" : "update",
                    CheckedAt = cfg.LastCheckedAt ?? eventTime,
                    UpdateAvailable = true,
                    AppliedAt = outcome == "rolled_back" ? null : eventTime,
                    RolledBackAt = outcome == "rolled_back" ? eventTime : null,
                    PreviousImageRef = imageName,
                    PreviousImageId = oldImageId,
                    NewImageRef = imageName,
                    NewImageId = newImageId,
                    PreviousImageDeleted = prevDeleted,
                    PreviousImageDeletedAt = prevDeleted ? deletedAt : null,
                    DeletedImagesJson = JsonSerializer.Serialize(deletedImages),
                    KeptRollbackImagesJson = JsonSerializer.Serialize(keptImages),
                    Success = outcome != "failed",
                    Outcome = outcome,
                    Detail = detail,
                    Actor = ActorKind.Updater,
                    ActorDetail = "self-update",
                    CreatedAt = eventTime
                }, ct).ConfigureAwait(false);

                await _store.AddAuditAsync(new AuditLog
                {
                    Actor = ActorKind.Updater,
                    ActorDetail = "self-update",
                    Action = outcome == "rolled_back" ? "system.self_update.rollback" : "system.self_update.apply",
                    Target = selfName,
                    Detail = detail,
                    Success = outcome != "failed",
                    Timestamp = eventTime
                }, ct).ConfigureAwait(false);

                if (deletedImages.Count > 0 && deletedAt.HasValue)
                {
                    var imgLabel = !string.IsNullOrWhiteSpace(imageName) ? $"{imageName} " : string.Empty;
                    await _store.AddAuditAsync(new AuditLog
                    {
                        Actor = ActorKind.Updater,
                        ActorDetail = "self-update",
                        Action = "system.self_update.prune",
                        Target = selfName,
                        Detail = $"Pruned {deletedImages.Count} old {imgLabel}image(s) [{string.Join(", ", deletedImages.Select(ShortId))}] at {deletedAt.Value:u}; kept [{string.Join(", ", keptImages.Select(ShortId))}]",
                        Success = true,
                        Timestamp = deletedAt.Value
                    }, ct).ConfigureAwait(false);
                }
            }
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Post-self-update reconciliation failed.");
        }
        finally
        {
            _gate.Release();
        }
    }

    private sealed record SelfUpdateMarker(
        string Outcome,
        DateTimeOffset Timestamp,
        string? OldImageId,
        string? NewImageId,
        string? OldVersion,
        string? NewVersion,
        string? Error);

    private async Task<(bool Supported, string? Reason, DockerSocketClient? Client, string? SelfName,
        string? ImageName, string? CurrentImageId, JsonDocument? InspectDoc)> TryInspectSelfAsync(CancellationToken ct)
    {
        try
        {
            var client = await _docker.GetDefaultAsync(ct).ConfigureAwait(false);
            if (!await client.PingAsync(ct).ConfigureAwait(false))
                return (false, "Local Docker socket is unreachable.", null, null, null, null, null);

            var candidates = new List<string>();
            var overrideName = Environment.GetEnvironmentVariable("EHDM_SELF_CONTAINER");
            if (!string.IsNullOrWhiteSpace(overrideName)) candidates.Add(overrideName.Trim());
            if (!string.IsNullOrWhiteSpace(Environment.MachineName)) candidates.Add(Environment.MachineName.Trim());
            candidates.Add("eh-dockmanager");

            foreach (var candidate in candidates.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                var doc = await client.InspectContainerAsync(candidate, ct).ConfigureAwait(false);
                if (doc.RootElement.ValueKind == JsonValueKind.Object &&
                    doc.RootElement.TryGetProperty("Id", out _))
                {
                    var name = doc.RootElement.TryGetProperty("Name", out var n)
                        ? n.GetString()?.TrimStart('/')
                        : candidate;
                    var imageId = doc.RootElement.TryGetProperty("Image", out var img) ? img.GetString() : null;
                    var imageName = doc.RootElement.TryGetProperty("Config", out var c) &&
                                    c.TryGetProperty("Image", out var ci)
                        ? ci.GetString()
                        : null;
                    return (true, null, client, name, imageName, imageId, doc);
                }
                doc.Dispose();
            }

            return (false, "DockManager is not running as a detectable local Docker container.", null, null, null, null, null);
        }
        catch (Exception ex)
        {
            return (false, ex.Message, null, null, null, null, null);
        }
    }

    /// <summary>
    /// Builds a Docker <c>/containers/create</c> payload cloning the inspected container on <paramref name="newImageRef"/>.
    /// When <paramref name="newImageInspect"/> is provided (P12.6), image-owned config (<c>Labels</c>, <c>Healthcheck</c>,
    /// <c>User</c>, <c>WorkingDir</c>, <c>ExposedPorts</c>, <c>Cmd</c>, <c>Entrypoint</c>, and base <c>Env</c>) is taken
    /// from the newly pulled image rather than carrying stale labels/config from the old container.
    /// </summary>
    public static string BuildCloneCreateConfig(
        JsonElement inspectRoot,
        string newImageRef,
        JsonElement? newImageInspect = null,
        string? newImageId = null)
    {
        var cfg = inspectRoot.GetProperty("Config");
        var hostCfg = inspectRoot.GetProperty("HostConfig");
        JsonElement? imgCfg = newImageInspect is { ValueKind: JsonValueKind.Object } imgRoot
                              && imgRoot.TryGetProperty("Config", out var ic)
                              && ic.ValueKind == JsonValueKind.Object
            ? ic
            : null;

        var create = new JsonObject
        {
            ["Image"] = newImageRef
        };

        // Env: start from newly pulled image defaults, then overlay container's runtime env overrides.
        var mergedEnv = MergeEnvArrays(imgCfg, cfg);
        if (mergedEnv is not null)
            create["Env"] = mergedEnv;

        // Labels: keep user/compose labels from the running container, drop stale OCI image labels,
        // update com.docker.compose.image to the new image ID, and overlay the newly pulled image's labels.
        var mergedLabels = MergeLabels(imgCfg, cfg, newImageId);
        if (mergedLabels is not null)
            create["Labels"] = mergedLabels;

        CopyPreferringImage(imgCfg, cfg, create, "ExposedPorts");
        CopyPreferringImage(imgCfg, cfg, create, "User");
        CopyPreferringImage(imgCfg, cfg, create, "WorkingDir");
        CopyPreferringImage(imgCfg, cfg, create, "Cmd");
        CopyPreferringImage(imgCfg, cfg, create, "Entrypoint");
        CopyPreferringImage(imgCfg, cfg, create, "Healthcheck");

        var newHost = new JsonObject();
        CopyIfPresent(hostCfg, newHost, "Binds");
        CopyIfPresent(hostCfg, newHost, "PortBindings");
        CopyIfPresent(hostCfg, newHost, "RestartPolicy");
        CopyIfPresent(hostCfg, newHost, "NetworkMode");
        CopyIfPresent(hostCfg, newHost, "GroupAdd");
        CopyIfPresent(hostCfg, newHost, "CapAdd");
        CopyIfPresent(hostCfg, newHost, "CapDrop");
        CopyIfPresent(hostCfg, newHost, "SecurityOpt");
        CopyIfPresent(hostCfg, newHost, "ReadonlyRootfs");
        CopyIfPresent(hostCfg, newHost, "Tmpfs");
        CopyIfPresent(hostCfg, newHost, "ExtraHosts");
        CopyIfPresent(hostCfg, newHost, "Dns");
        CopyIfPresent(hostCfg, newHost, "Privileged");
        CopyIfPresent(hostCfg, newHost, "PublishAllPorts");
        create["HostConfig"] = newHost;

        if (inspectRoot.TryGetProperty("NetworkSettings", out var netSettings) &&
            netSettings.TryGetProperty("Networks", out var nets) &&
            nets.ValueKind == JsonValueKind.Object)
        {
            var endpoints = new JsonObject();
            foreach (var prop in nets.EnumerateObject())
            {
                if (prop.Name is "bridge" or "host" or "none") continue;
                endpoints[prop.Name] = new JsonObject();
            }
            if (endpoints.Count > 0)
            {
                create["NetworkingConfig"] = new JsonObject { ["EndpointsConfig"] = endpoints };
            }
        }

        return create.ToJsonString();
    }

    private static void CopyPreferringImage(JsonElement? imgCfg, JsonElement oldCfg, JsonObject target, string key)
    {
        if (imgCfg is { ValueKind: JsonValueKind.Object } ic
            && ic.TryGetProperty(key, out var imgVal)
            && imgVal.ValueKind is not JsonValueKind.Null and not JsonValueKind.Undefined)
        {
            target[key] = JsonNode.Parse(imgVal.GetRawText());
            return;
        }
        CopyIfPresent(oldCfg, target, key);
    }

    private static JsonArray? MergeEnvArrays(JsonElement? imgCfg, JsonElement oldCfg)
    {
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        var order = new List<string>();
        void AddEntries(JsonElement source)
        {
            if (!source.TryGetProperty("Env", out var envEl) || envEl.ValueKind != JsonValueKind.Array)
                return;
            foreach (var item in envEl.EnumerateArray())
            {
                var line = item.GetString();
                if (string.IsNullOrEmpty(line)) continue;
                var eq = line.IndexOf('=');
                var key = eq > 0 ? line[..eq] : line;
                if (!map.ContainsKey(key)) order.Add(key);
                map[key] = line;
            }
        }

        if (imgCfg is { ValueKind: JsonValueKind.Object } ic)
            AddEntries(ic);
        AddEntries(oldCfg);
        if (order.Count == 0) return null;

        var arr = new JsonArray();
        foreach (var k in order) arr.Add(map[k]);
        return arr;
    }

    private static JsonObject? MergeLabels(JsonElement? imgCfg, JsonElement oldCfg, string? newImageId)
    {
        var labels = new JsonObject();
        var hasNewImage = imgCfg is { ValueKind: JsonValueKind.Object };

        if (oldCfg.TryGetProperty("Labels", out var oldLabels) && oldLabels.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in oldLabels.EnumerateObject())
            {
                if (hasNewImage && prop.Name.StartsWith("org.opencontainers.image.", StringComparison.OrdinalIgnoreCase))
                    continue;
                if (string.Equals(prop.Name, "com.docker.compose.image", StringComparison.OrdinalIgnoreCase))
                {
                    if (!string.IsNullOrWhiteSpace(newImageId))
                        labels[prop.Name] = newImageId;
                    else if (!hasNewImage)
                        labels[prop.Name] = prop.Value.GetString();
                    continue;
                }
                labels[prop.Name] = prop.Value.GetString();
            }
        }

        if (imgCfg is { ValueKind: JsonValueKind.Object } ic
            && ic.TryGetProperty("Labels", out var newLabels)
            && newLabels.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in newLabels.EnumerateObject())
                labels[prop.Name] = prop.Value.GetString();
        }

        return labels.Count > 0 ? labels : null;
    }

    internal static string BuildUpdaterConfig(JsonElement inspectRoot, string updaterImage, string targetId,
        string targetName, string cloneConfigJson, bool pruneOld, string oldImageId,
        string oldVersion = "", string newVersion = "", bool isRollback = false)
    {
        var hostCfg = inspectRoot.GetProperty("HostConfig");
        var binds = new JsonArray("/var/run/docker.sock:/var/run/docker.sock");
        if (hostCfg.TryGetProperty("Binds", out var bEl) && bEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var b in bEl.EnumerateArray())
            {
                var bs = b.GetString();
                if (string.IsNullOrWhiteSpace(bs)) continue;
                var parts = bs.Split(':');
                if (parts.Length >= 2 && string.Equals(parts[1], "/data", StringComparison.Ordinal))
                    binds.Add(bs);
            }
        }
        var updaterHost = new JsonObject
        {
            ["Binds"] = binds,
            ["AutoRemove"] = true
        };
        CopyIfPresent(hostCfg, updaterHost, "GroupAdd");

        var env = new JsonArray(
            $"EHDM_SELF_UPDATE_TARGET_ID={targetId}",
            $"EHDM_SELF_UPDATE_TARGET_NAME={targetName}",
            $"EHDM_SELF_UPDATE_CONFIG={cloneConfigJson}",
            $"EHDM_SELF_UPDATE_PRUNE={(pruneOld ? "true" : "false")}",
            $"EHDM_SELF_UPDATE_OLD_IMAGE={oldImageId}",
            $"EHDM_SELF_UPDATE_NEW_IMAGE={updaterImage}",
            $"EHDM_SELF_UPDATE_OLD_VERSION={oldVersion}",
            $"EHDM_SELF_UPDATE_NEW_VERSION={newVersion}",
            $"EHDM_SELF_UPDATE_IS_ROLLBACK={(isRollback ? "true" : "false")}",
            $"EHDM_SELF_UPDATE_DATA_DIR={EhConstants.DataDir}");

        var updater = new JsonObject
        {
            ["Image"] = updaterImage,
            ["Cmd"] = new JsonArray("--self-update"),
            ["Env"] = env,
            ["Labels"] = new JsonObject
            {
                ["eh.portal.enable"] = "false",
                ["eh.dockmanager.internal"] = "self-updater"
            },
            ["HostConfig"] = updaterHost
        };
        return updater.ToJsonString();
    }

    private static void CopyIfPresent(JsonElement source, JsonObject target, string key)
    {
        if (source.TryGetProperty(key, out var val) && val.ValueKind is not JsonValueKind.Null and not JsonValueKind.Undefined)
            target[key] = JsonNode.Parse(val.GetRawText());
    }

    private static (string Repo, string Tag) SplitImageRef(string image)
    {
        var lastSlash = image.LastIndexOf('/');
        var lastColon = image.LastIndexOf(':');
        if (lastColon > lastSlash)
            return (image[..lastColon], image[(lastColon + 1)..]);
        return (image, "latest");
    }

    private static string? ExtractImageVersion(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object) return null;

        if (root.TryGetProperty("Config", out var cfg) &&
            cfg.ValueKind == JsonValueKind.Object &&
            cfg.TryGetProperty("Labels", out var labels) &&
            labels.ValueKind == JsonValueKind.Object &&
            labels.TryGetProperty("org.opencontainers.image.version", out var verProp))
        {
            var ver = verProp.GetString()?.Trim();
            if (!string.IsNullOrWhiteSpace(ver)) return ver.TrimStart('v');
        }

        if (root.TryGetProperty("RepoTags", out var tags) && tags.ValueKind == JsonValueKind.Array)
        {
            foreach (var tagEl in tags.EnumerateArray())
            {
                var tag = tagEl.GetString();
                if (string.IsNullOrWhiteSpace(tag)) continue;
                var colon = tag.LastIndexOf(':');
                if (colon <= 0 || colon >= tag.Length - 1) continue;
                var ver = tag[(colon + 1)..].Trim();
                if (!string.Equals(ver, "latest", StringComparison.OrdinalIgnoreCase))
                    return ver.TrimStart('v');
            }
        }

        return null;
    }

    private static string ShortId(string? id)
        => string.IsNullOrWhiteSpace(id) ? "unknown" : id.Replace("sha256:", "")[..Math.Min(12, id.Replace("sha256:", "").Length)];
}

/// <summary>Background worker that checks and applies DockManager self-updates on the configured schedule.</summary>
public sealed class SelfUpdateWorker : BackgroundService
{
    private readonly SelfUpdateService _selfUpdate;
    private readonly ILogger<SelfUpdateWorker> _log;

    public SelfUpdateWorker(SelfUpdateService selfUpdate, ILogger<SelfUpdateWorker> log)
    {
        _selfUpdate = selfUpdate;
        _log = log;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken).ConfigureAwait(false);
        var currentVer = System.Reflection.Assembly.GetEntryAssembly()?.GetName().Version?.ToString() ?? "unknown";
        await _selfUpdate.ReconcilePostUpdateAsync(currentVer, stoppingToken).ConfigureAwait(false);

        await Task.Delay(TimeSpan.FromSeconds(40), stoppingToken).ConfigureAwait(false);
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var cfg = await _selfUpdate.GetConfigAsync(stoppingToken).ConfigureAwait(false);
                if (ScheduleEvaluator.IsDue(cfg.Enabled, cfg.IntervalMinutes, cfg.Schedule,
                        cfg.DailyTime, cfg.LastCheckedAt ?? cfg.ScheduleBaselineAt, DateTimeOffset.Now))
                {
                    var version = System.Reflection.Assembly.GetEntryAssembly()?.GetName().Version?.ToString() ?? "unknown";
                    var res = await _selfUpdate.ApplyUpdateAsync(version, ActorKind.Updater, "self-update", stoppingToken)
                        .ConfigureAwait(false);
                    _log.LogInformation("Scheduled self-update check: {Message}", res.Message);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _log.LogError(ex, "Scheduled self-update cycle failed.");
            }

            try { await Task.Delay(TimeSpan.FromMinutes(1), stoppingToken).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
        }
    }
}

/// <summary>Detached <c>--self-update</c> entrypoint executed inside the temporary updater container.</summary>
public static class EhSelfUpdater
{
    public static async Task RunAsync()
    {
        var targetId = Environment.GetEnvironmentVariable("EHDM_SELF_UPDATE_TARGET_ID");
        var targetName = Environment.GetEnvironmentVariable("EHDM_SELF_UPDATE_TARGET_NAME");
        var configJson = Environment.GetEnvironmentVariable("EHDM_SELF_UPDATE_CONFIG");
        var oldImage = Environment.GetEnvironmentVariable("EHDM_SELF_UPDATE_OLD_IMAGE");
        var newImage = Environment.GetEnvironmentVariable("EHDM_SELF_UPDATE_NEW_IMAGE");
        var oldVersion = Environment.GetEnvironmentVariable("EHDM_SELF_UPDATE_OLD_VERSION");
        var newVersion = Environment.GetEnvironmentVariable("EHDM_SELF_UPDATE_NEW_VERSION");
        var isRollback = string.Equals(Environment.GetEnvironmentVariable("EHDM_SELF_UPDATE_IS_ROLLBACK"), "true", StringComparison.OrdinalIgnoreCase);
        var dataDir = Environment.GetEnvironmentVariable("EHDM_SELF_UPDATE_DATA_DIR") ?? "/data";

        if (string.IsNullOrWhiteSpace(targetId) || string.IsNullOrWhiteSpace(targetName) || string.IsNullOrWhiteSpace(configJson))
        {
            Console.Error.WriteLine("Missing EHDM_SELF_UPDATE_* environment variables.");
            Environment.ExitCode = 1;
            return;
        }

        // Let the parent container finish flushing its HTTP 202 response.
        await Task.Delay(TimeSpan.FromMilliseconds(1200)).ConfigureAwait(false);

        using var loggerFactory = LoggerFactory.Create(b => b.AddSimpleConsole(o => o.SingleLine = true));
        var localHost = new DockerHost
        {
            Name = "local",
            Kind = DockerHostKind.UnixSocket,
            Endpoint = "unix:///var/run/docker.sock",
            Enabled = true
        };
        using var client = new DockerSocketClient(localHost, null!, null!,
            loggerFactory.CreateLogger<DockerSocketClient>());

        var backupName = $"{targetName}__old_{Guid.NewGuid().ToString("n")[..6]}";
        var renamed = false;
        string? createdId = null;

        try
        {
            await client.StopContainerAsync(targetId, 15).ConfigureAwait(false);
            await client.RenameContainerAsync(targetId, backupName).ConfigureAwait(false);
            renamed = true;

            createdId = await client.CreateContainerAsync(targetName, configJson).ConfigureAwait(false);
            await client.StartContainerAsync(createdId).ConfigureAwait(false);

            // Health-guard the new container for up to 25 seconds before deleting the old container.
            var deadline = DateTimeOffset.UtcNow.AddSeconds(25);
            var healthy = false;
            while (DateTimeOffset.UtcNow < deadline)
            {
                using var insp = await client.InspectContainerAsync(createdId).ConfigureAwait(false);
                if (insp.RootElement.ValueKind != JsonValueKind.Object) break;
                if (insp.RootElement.TryGetProperty("State", out var st))
                {
                    var running = st.TryGetProperty("Running", out var r) && r.GetBoolean();
                    if (!running) break;
                    if (st.TryGetProperty("Health", out var h) && h.ValueKind == JsonValueKind.Object
                        && h.TryGetProperty("Status", out var hs))
                    {
                        var status = hs.GetString();
                        if (status == "healthy") { healthy = true; break; }
                        if (status == "unhealthy") break;
                    }
                    else
                    {
                        await Task.Delay(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
                        using var reinsp = await client.InspectContainerAsync(createdId).ConfigureAwait(false);
                        if (reinsp.RootElement.TryGetProperty("State", out var st2)
                            && st2.TryGetProperty("Running", out var r2) && r2.GetBoolean())
                        {
                            healthy = true;
                            break;
                        }
                        break;
                    }
                }
                await Task.Delay(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
            }

            if (!healthy)
                throw new InvalidOperationException("New DockManager container failed post-update health verification.");

            // Immediately remove the old container so zero previous containers remain.
            await client.RemoveContainerAsync(targetId, force: true, volumes: false).ConfigureAwait(false);
            TryWriteMarker(dataDir, isRollback ? "rolled_back" : "updated", oldImage, newImage, oldVersion, newVersion, null);
        }
        catch (Exception ex)
        {
            if (!string.IsNullOrEmpty(createdId))
            {
                try { await client.RemoveContainerAsync(createdId, force: true, volumes: false).ConfigureAwait(false); }
                catch { }
            }
            if (renamed)
            {
                try
                {
                    await client.RenameContainerAsync(targetId, targetName).ConfigureAwait(false);
                    await client.StartContainerAsync(targetId).ConfigureAwait(false);
                }
                catch { }
            }
            TryWriteMarker(dataDir, "rolled_back", oldImage, newImage, oldVersion, newVersion, ex.Message);
            Console.Error.WriteLine($"Self-update rolled back: {ex.Message}");
            Environment.ExitCode = 1;
        }
    }

    private static void TryWriteMarker(string dataDir, string outcome, string? oldImage, string? newImage,
        string? oldVersion, string? newVersion, string? error)
    {
        try
        {
            if (!Directory.Exists(dataDir)) return;
            var marker = JsonSerializer.Serialize(new
            {
                Outcome = outcome,
                Timestamp = DateTimeOffset.UtcNow,
                OldImageId = oldImage,
                NewImageId = newImage,
                OldVersion = oldVersion,
                NewVersion = newVersion,
                Error = error
            });
            File.WriteAllText(Path.Combine(dataDir, ".self-update-result.json"), marker);
        }
        catch { }
    }
}
