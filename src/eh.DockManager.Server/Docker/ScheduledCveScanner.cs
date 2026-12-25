// File: src/eh.DockManager.Server/Docker/ScheduledCveScanner.cs
using System.Collections.Concurrent;
using System.Text.Json;
using eh.DockManager.Server.Data;
using eh.DockManager.Server.Models;

namespace eh.DockManager.Server.Docker;

/// <summary>Optional scheduled agentless OSV.dev CVE scan settings (off by default).</summary>
public sealed class ScheduledCveConfig
{
    public bool Enabled { get; set; }
    /// <summary>Scan interval in minutes (60–43200, default 1440 = daily).</summary>
    public int IntervalMinutes { get; set; } = 1440;
    public bool NotifyOnNewCriticalOrHigh { get; set; } = true;
    public DateTimeOffset? LastRunAt { get; set; }
    public int LastContainersScanned { get; set; }
    public int LastTotalVulnerabilities { get; set; }
    public int LastCriticalOrHighCount { get; set; }
    public string? LastError { get; set; }
}

public sealed record ContainerCveSummaryItem(
    string ContainerId,
    string ContainerName,
    int Total,
    int CriticalOrHigh,
    DateTimeOffset ScannedAt);

public sealed class ScheduledCveScanService
{
    public const string ConfigKey = "security.cve.schedule";

    private readonly SqliteWalStore _store;
    private readonly DockerClientFactory _docker;
    private readonly DockerCveScanner _scanner;
    private readonly IEventNotifier _notifier;
    private readonly ILogger<ScheduledCveScanService> _log;
    private readonly ConcurrentDictionary<string, ContainerCveSummaryItem> _latest = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _seenAlertKeys = new(StringComparer.OrdinalIgnoreCase);
    private readonly SemaphoreSlim _scanLock = new(1, 1);

    public ScheduledCveScanService(
        SqliteWalStore store,
        DockerClientFactory docker,
        DockerCveScanner scanner,
        IEventNotifier notifier,
        ILogger<ScheduledCveScanService> log)
    {
        _store = store;
        _docker = docker;
        _scanner = scanner;
        _notifier = notifier;
        _log = log;
    }

    public Task<ScheduledCveConfig> GetConfigAsync(CancellationToken ct = default)
        => _store.GetConfigObjectAsync(ConfigKey, new ScheduledCveConfig(), ct);

    public async Task<ScheduledCveConfig> SaveConfigAsync(ScheduledCveConfig incoming, CancellationToken ct = default)
    {
        var existing = await GetConfigAsync(ct).ConfigureAwait(false);
        incoming.IntervalMinutes = Math.Clamp(incoming.IntervalMinutes <= 0 ? 1440 : incoming.IntervalMinutes, 60, 43200);
        incoming.LastRunAt = existing.LastRunAt;
        incoming.LastContainersScanned = existing.LastContainersScanned;
        incoming.LastTotalVulnerabilities = existing.LastTotalVulnerabilities;
        incoming.LastCriticalOrHighCount = existing.LastCriticalOrHighCount;
        incoming.LastError = existing.LastError;
        await _store.SetConfigObjectAsync(ConfigKey, incoming, ct).ConfigureAwait(false);
        return incoming;
    }

    public List<ContainerCveSummaryItem> GetLatestSummaries()
        => _latest.Values.OrderByDescending(v => v.CriticalOrHigh).ThenByDescending(v => v.Total).ToList();

    public async Task<(ScheduledCveConfig Config, List<ContainerCveSummaryItem> Items)> RunScanNowAsync(
        ActorKind actor, string? actorDetail, CancellationToken ct = default)
    {
        await _scanLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var cfg = await GetConfigAsync(ct).ConfigureAwait(false);
            var client = await _docker.GetDefaultAsync(ct).ConfigureAwait(false);
            using var doc = await client.ListContainersAsync(all: false, ct).ConfigureAwait(false);
            var targets = new List<(string Id, string Name)>();
            if (doc.RootElement.ValueKind == JsonValueKind.Array)
            {
                foreach (var c in doc.RootElement.EnumerateArray())
                {
                    var id = c.TryGetProperty("Id", out var idEl) ? idEl.GetString() ?? "" : "";
                    var name = c.TryGetProperty("Names", out var nEl) && nEl.ValueKind == JsonValueKind.Array
                        ? nEl.EnumerateArray().FirstOrDefault().GetString()?.TrimStart('/') ?? id
                        : id;
                    if (!string.IsNullOrWhiteSpace(id)) targets.Add((id, name));
                }
            }

            var totalVulns = 0;
            var totalHigh = 0;
            var newAlerts = new List<string>();
            var scanned = 0;

            foreach (var (id, name) in targets)
            {
                try
                {
                    var report = await _scanner.ScanDetailedAsync(id, ct).ConfigureAwait(false);
                    var count = report.Findings.Count;
                    var high = report.Findings.Count(f =>
                        string.Equals(f.Severity, "CRITICAL", StringComparison.OrdinalIgnoreCase)
                        || string.Equals(f.Severity, "HIGH", StringComparison.OrdinalIgnoreCase));
                    totalVulns += count;
                    totalHigh += high;
                    scanned++;
                    _latest[name] = new ContainerCveSummaryItem(id, name, count, high, DateTimeOffset.UtcNow);

                    if (cfg.NotifyOnNewCriticalOrHigh && high > 0)
                    {
                        foreach (var f in report.Findings.Where(x =>
                            string.Equals(x.Severity, "CRITICAL", StringComparison.OrdinalIgnoreCase)
                            || string.Equals(x.Severity, "HIGH", StringComparison.OrdinalIgnoreCase)))
                        {
                            var key = $"{name}:{f.Id}:{f.Package}";
                            if (_seenAlertKeys.Add(key))
                                newAlerts.Add($"{name}: {f.Id} ({f.Package} {f.Version})");
                        }
                    }
                }
                catch (Exception ex)
                {
                    _log.LogDebug(ex, "Scheduled CVE scan skipped container {Name}.", name);
                }
            }

            cfg.LastRunAt = DateTimeOffset.UtcNow;
            cfg.LastContainersScanned = scanned;
            cfg.LastTotalVulnerabilities = totalVulns;
            cfg.LastCriticalOrHighCount = totalHigh;
            cfg.LastError = null;
            await _store.SetConfigObjectAsync(ConfigKey, cfg, ct).ConfigureAwait(false);

            await _store.AddAuditAsync(new AuditLog
            {
                Actor = actor,
                ActorDetail = actorDetail,
                Action = "security.cve.scan",
                Target = $"{scanned} containers",
                Detail = $"total={totalVulns}, criticalOrHigh={totalHigh}, newAlerts={newAlerts.Count}",
                Success = true,
                Timestamp = DateTimeOffset.UtcNow
            }, ct).ConfigureAwait(false);

            if (newAlerts.Count > 0 && cfg.NotifyOnNewCriticalOrHigh)
            {
                var preview = string.Join("; ", newAlerts.Take(6));
                if (newAlerts.Count > 6) preview += $" (+{newAlerts.Count - 6} more)";
                await _notifier.NotifyAsync("cve.alert", $"New High/Critical CVEs detected ({newAlerts.Count})", preview, ct)
                    .ConfigureAwait(false);
            }

            return (cfg, GetLatestSummaries());
        }
        catch (Exception ex)
        {
            var cfg = await GetConfigAsync(ct).ConfigureAwait(false);
            cfg.LastRunAt = DateTimeOffset.UtcNow;
            cfg.LastError = ex.Message;
            await _store.SetConfigObjectAsync(ConfigKey, cfg, ct).ConfigureAwait(false);
            return (cfg, GetLatestSummaries());
        }
        finally
        {
            _scanLock.Release();
        }
    }
}

public sealed class ScheduledCveScanWorker : BackgroundService
{
    private readonly ScheduledCveScanService _svc;
    private readonly ILogger<ScheduledCveScanWorker> _log;

    public ScheduledCveScanWorker(ScheduledCveScanService svc, ILogger<ScheduledCveScanWorker> log)
    {
        _svc = svc;
        _log = log;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try { await Task.Delay(TimeSpan.FromMinutes(3), stoppingToken).ConfigureAwait(false); }
        catch (OperationCanceledException) { return; }

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var cfg = await _svc.GetConfigAsync(stoppingToken).ConfigureAwait(false);
                if (cfg.Enabled)
                {
                    var interval = TimeSpan.FromMinutes(Math.Clamp(cfg.IntervalMinutes <= 0 ? 1440 : cfg.IntervalMinutes, 60, 43200));
                    if (cfg.LastRunAt is null || DateTimeOffset.UtcNow - cfg.LastRunAt.Value >= interval)
                        await _svc.RunScanNowAsync(ActorKind.System, "cve-scheduler", stoppingToken).ConfigureAwait(false);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _log.LogWarning(ex, "ScheduledCveScanWorker tick error.");
            }

            try { await Task.Delay(TimeSpan.FromMinutes(15), stoppingToken).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
        }
    }
}
