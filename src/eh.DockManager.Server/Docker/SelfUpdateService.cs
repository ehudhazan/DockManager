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
    DateTimeOffset? LastCheckedAt,
    DateTimeOffset? LastUpdatedAt,
    string? LastError);

public sealed record SelfUpdateApplyResult(bool Started, string Message);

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
        return cfg;
    }

    public Task SaveConfigAsync(SelfUpdateConfig cfg, CancellationToken ct = default)
        => _store.SetConfigObjectAsync(ConfigKey, cfg, ct);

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
            cfg.LastCheckedAt,
            cfg.LastUpdatedAt,
            cfg.LastError);
    }

    public async Task<SelfUpdateStatus> CheckAsync(string currentVersion, CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var cfg = await GetConfigAsync(ct).ConfigureAwait(false);
            var (supported, reason, client, selfName, imageName, currentImageId, _) =
                await TryInspectSelfAsync(ct).ConfigureAwait(false);

            if (!supported || client is null || string.IsNullOrWhiteSpace(imageName))
            {
                cfg.LastCheckedAt = DateTimeOffset.UtcNow;
                cfg.LastError = reason;
                await SaveConfigAsync(cfg, ct).ConfigureAwait(false);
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
                cfg.LastCheckedAt = DateTimeOffset.UtcNow;
                cfg.LastError = null;
                await SaveConfigAsync(cfg, ct).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                cfg.LastCheckedAt = DateTimeOffset.UtcNow;
                cfg.LastError = ex.Message;
                await SaveConfigAsync(cfg, ct).ConfigureAwait(false);
                _log.LogWarning(ex, "Self-update check failed.");
            }

            return await GetStatusAsync(currentVersion, ct).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<SelfUpdateApplyResult> ApplyUpdateAsync(string currentVersion, ActorKind actor,
        string? actorDetail, CancellationToken ct = default)
    {
        var status = await CheckAsync(currentVersion, ct).ConfigureAwait(false);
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

            var updaterName = "eh-dockmanager-updater-" + Guid.NewGuid().ToString("n")[..8];
            var updaterConfig = BuildUpdaterConfig(root, status.LatestImageId, selfId, selfName,
                cloneConfigJson, cfg.PruneOldImages, currentImageId ?? "");

            await client.CreateContainerAsync(updaterName, updaterConfig, ct).ConfigureAwait(false);

            cfg.LastUpdatedAt = DateTimeOffset.UtcNow;
            cfg.UpdateAvailable = false;
            cfg.LastError = null;
            await SaveConfigAsync(cfg, ct).ConfigureAwait(false);

            await _store.AddAuditAsync(new AuditLog
            {
                Actor = actor,
                ActorDetail = actorDetail,
                Action = "system.self_update",
                Target = selfName,
                Detail = $"Updating {imageName} ({ShortId(currentImageId)} -> {ShortId(status.LatestImageId)})",
                Timestamp = DateTimeOffset.UtcNow
            }, ct).ConfigureAwait(false);

            await client.StartContainerAsync(updaterName, ct).ConfigureAwait(false);
            return new SelfUpdateApplyResult(true, "Self-update started; DockManager will restart shortly.");
        }
    }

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

    private static string BuildUpdaterConfig(JsonElement inspectRoot, string updaterImage, string targetId,
        string targetName, string cloneConfigJson, bool pruneOld, string oldImageId)
    {
        var hostCfg = inspectRoot.GetProperty("HostConfig");
        var updaterHost = new JsonObject
        {
            ["Binds"] = new JsonArray("/var/run/docker.sock:/var/run/docker.sock"),
            ["AutoRemove"] = true
        };
        CopyIfPresent(hostCfg, updaterHost, "GroupAdd");

        var env = new JsonArray(
            $"EHDM_SELF_UPDATE_TARGET_ID={targetId}",
            $"EHDM_SELF_UPDATE_TARGET_NAME={targetName}",
            $"EHDM_SELF_UPDATE_CONFIG={cloneConfigJson}",
            $"EHDM_SELF_UPDATE_PRUNE={(pruneOld ? "true" : "false")}",
            $"EHDM_SELF_UPDATE_OLD_IMAGE={oldImageId}");

        var updater = new JsonObject
        {
            ["Image"] = updaterImage,
            ["Cmd"] = new JsonArray("--self-update"),
            ["Env"] = env,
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
        await Task.Delay(TimeSpan.FromSeconds(45), stoppingToken).ConfigureAwait(false);
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var cfg = await _selfUpdate.GetConfigAsync(stoppingToken).ConfigureAwait(false);
                if (ScheduleEvaluator.IsDue(cfg.Enabled, cfg.IntervalMinutes, cfg.Schedule,
                        cfg.DailyTime, cfg.LastCheckedAt, DateTimeOffset.Now))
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
        var prune = string.Equals(Environment.GetEnvironmentVariable("EHDM_SELF_UPDATE_PRUNE"), "true", StringComparison.OrdinalIgnoreCase);
        var oldImage = Environment.GetEnvironmentVariable("EHDM_SELF_UPDATE_OLD_IMAGE");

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

        await client.StopContainerAsync(targetId, 15).ConfigureAwait(false);
        await client.RemoveContainerAsync(targetId, force: true, volumes: false).ConfigureAwait(false);
        await client.CreateContainerAsync(targetName, configJson).ConfigureAwait(false);
        await client.StartContainerAsync(targetName).ConfigureAwait(false);

        if (prune && !string.IsNullOrWhiteSpace(oldImage))
        {
            try { await client.PruneImagesAsync(danglingOnly: true).ConfigureAwait(false); }
            catch { /* best effort */ }
        }
    }
}
