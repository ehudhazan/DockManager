// File: src/eh.DockManager.Server/Docker/HostMetricsService.cs
using System.Collections.Concurrent;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text.Json;
using eh.DockManager.Server.Data;
using eh.DockManager.Server.Models;

namespace eh.DockManager.Server.Docker;

public sealed record CapabilityField
{
    public bool Available { get; }
    public string? Reason { get; }

    [System.Text.Json.Serialization.JsonConstructor]
    public CapabilityField(bool available, string? reason = null)
    {
        Available = available;
        // Invariant (P6.18): Available == (Reason == null).
        Reason = available
            ? null
            : (string.IsNullOrWhiteSpace(reason) ? "Unavailable" : reason);
    }

    public static CapabilityField Create(bool available, string? unavailableReason)
        => available ? new CapabilityField(true, null) : new CapabilityField(false, unavailableReason ?? "Unavailable");
}

public sealed record HostCapabilities(
    string SourceKind,
    CapabilityField Cpu,
    CapabilityField Memory,
    CapabilityField Pressure,
    CapabilityField Load,
    CapabilityField DiskIo,
    CapabilityField Mounts,
    CapabilityField Network,
    CapabilityField Sensors,
    CapabilityField Identity,
    CapabilityField Processes);

public sealed record HostCpuCoreSample(int Core, double Total, double User, double System, double Iowait, double Steal);

public sealed record HostCpuSample(
    double Total, double User, double System, double Nice, double Iowait,
    double Irq, double Softirq, double Steal, double Guest,
    IReadOnlyList<HostCpuCoreSample> PerCore,
    int PhysicalCores, int LogicalCores, string? Model, double? CurrentMhz);

public sealed record HostMemorySample(
    long TotalBytes, long UsedBytes, long AvailableBytes, long FreeBytes,
    long BuffersBytes, long CachedBytes, long SharedBytes,
    long SwapTotalBytes, long SwapUsedBytes, long DirtyBytes, long WritebackBytes,
    double UsedPercent, double SwapPercent);

public sealed record HostPressureSample(
    double? CpuSome10, double? CpuSome60,
    double? MemSome10, double? MemFull10,
    double? IoSome10, double? IoFull10);

public sealed record HostLoadSample(double Load1, double Load5, double Load15, int RunningThreads, int TotalThreads, int PidMax);

public sealed record HostDiskIoSample(
    string Device, double ReadBps, double WriteBps, double ReadIops, double WriteIops,
    double BusyPercent, double AvgQueue, double AwaitMs);

public sealed record HostMountSample(
    string Path, string Device, string FsType,
    long SizeBytes, long UsedBytes, long AvailBytes,
    double UsedPercent, double InodePercent, bool Warn, bool Crit);

public sealed record HostNetworkSample(
    string Interface, double RxBps, double TxBps, double RxPps, double TxPps,
    long RxErrors, long TxErrors, long RxDrops, long TxDrops,
    int? SpeedMbps, string OperState, bool IsDefaultRoute);

public sealed record HostSensorSample(string Name, string Type, double ValueCelsius, double? HighCelsius, double? CriticalCelsius);

public sealed record HostIdentitySample(
    long UptimeSeconds, string? Kernel, string? Distro, string? Hostname,
    string? Virtualization, DateTimeOffset? BootTimeUtc);

public sealed record HostProcessSample(
    int Pid, int Ppid, string Name, string User, string State,
    double CpuPercent, double MemPercent, long RssBytes, int Threads, long StartTimeTicks);

public sealed record HostMetricsSample(
    long HostId,
    DateTimeOffset TimestampUtc,
    HostCapabilities Capabilities,
    HostCpuSample? Cpu,
    HostMemorySample? Mem,
    HostPressureSample? Pressure,
    HostLoadSample? Load,
    IReadOnlyList<HostDiskIoSample>? DiskIo,
    IReadOnlyList<HostMountSample>? Mounts,
    IReadOnlyList<HostNetworkSample>? Network,
    IReadOnlyList<HostSensorSample>? Sensors,
    HostIdentitySample? Identity,
    IReadOnlyList<HostProcessSample>? Processes);

public sealed record HostAlertRules(
    double CpuWarnPercent = 85,
    double MemWarnPercent = 85,
    double SwapWarnPercent = 70,
    double MountWarnPercent = 85,
    double MountCritPercent = 92,
    double TempWarnCelsius = 80,
    double PressureSomeWarn = 25,
    bool ForwardToWebhooks = false);

public sealed record HostHistoryPoint(
    DateTimeOffset TimestampUtc,
    double? CpuMin, double? CpuAvg, double? CpuMax,
    double? CpuUserAvg, double? CpuSystemAvg, double? CpuIowaitAvg, double? CpuStealAvg,
    double? MemAvg, double? SwapAvg,
    double? Load1Avg,
    double? NetRxBpsAvg, double? NetTxBpsAvg,
    double? DiskReadBpsAvg, double? DiskWriteBpsAvg,
    double? PressureCpu10Avg, double? MaxTempAvg);

public interface IHostMetricsSource
{
    string SourceKind { get; }
    HostCapabilities GetCapabilities();
    Task<HostMetricsSample> SampleAsync(long hostId, CancellationToken ct);
    Task<bool> SignalProcessAsync(int pid, string signal, CancellationToken ct);
}

internal sealed class ProcDeltaState
{
    public DateTimeOffset Timestamp { get; set; }
    public Dictionary<string, long[]> CpuCounters { get; set; } = new(StringComparer.Ordinal);
    public Dictionary<string, (long Reads, long Writes, long ReadSectors, long WriteSectors, long IoMs, long WeightedMs)> DiskCounters { get; set; } = new(StringComparer.Ordinal);
    public Dictionary<string, (long RxBytes, long TxBytes, long RxPkts, long TxPkts)> NetCounters { get; set; } = new(StringComparer.Ordinal);
    public Dictionary<int, long> ProcCpuTicks { get; set; } = new();
    public long TotalCpuTicks { get; set; }
}

/// <summary>Parses Linux <c>/proc</c> and <c>/sys</c> filesystems for host-wide and host-root-scoped metrics.</summary>
public sealed class LinuxProcHostSource : IHostMetricsSource
{
    private readonly string? _hostRoot;
    private readonly bool _isDirectHost;
    private readonly ProcDeltaState _delta = new();
    private readonly object _gate = new();

    public LinuxProcHostSource(string? hostRoot = null, bool? isDirectHost = null)
    {
        _hostRoot = string.IsNullOrWhiteSpace(hostRoot) ? null : hostRoot.TrimEnd('/');
        _isDirectHost = isDirectHost ?? DetectDirectHost();
    }

    public string SourceKind => _isDirectHost ? "DirectProc" : (_hostRoot is not null ? "HostRoot" : "ContainerFallback");

    private static bool DetectDirectHost()
    {
        if (Environment.GetEnvironmentVariable("EHDM_HOST_DIRECT") is "1" or "true") return true;
        if (File.Exists("/.dockerenv") || File.Exists("/run/.containerenv")) return false;
        try
        {
            if (File.Exists("/proc/1/cgroup"))
            {
                var cg = File.ReadAllText("/proc/1/cgroup");
                if (cg.Contains("docker", StringComparison.OrdinalIgnoreCase)
                    || cg.Contains("containerd", StringComparison.OrdinalIgnoreCase)
                    || cg.Contains("kubepods", StringComparison.OrdinalIgnoreCase))
                    return false;
            }
        }
        catch { }
        return OperatingSystem.IsLinux();
    }

    private bool HasHostNamespace => _isDirectHost || (_hostRoot is not null && File.Exists($"{_hostRoot}/proc/stat"));

    private string ProcPath(string rel) => _hostRoot is not null && File.Exists($"{_hostRoot}/proc/{rel}")
        ? $"{_hostRoot}/proc/{rel}"
        : $"/proc/{rel}";

    private string SysPath(string rel) => _hostRoot is not null && Directory.Exists($"{_hostRoot}/sys/{rel}")
        ? $"{_hostRoot}/sys/{rel}"
        : $"/sys/{rel}";

    private string? HostScopedPath(string rel)
    {
        if (_isDirectHost) return $"/{rel.TrimStart('/')}";
        if (_hostRoot is not null)
        {
            var p = $"{_hostRoot}/{rel.TrimStart('/')}";
            return File.Exists(p) || Directory.Exists(p) ? p : null;
        }
        return null;
    }

    public HostCapabilities GetCapabilities()
    {
        var linux = OperatingSystem.IsLinux();
        var nsReason = linux && !HasHostNamespace
            ? "Containerized without host root mount (mount host / at /host or set EHDM_HOST_ROOT)"
            : (!linux ? "Requires Linux /proc" : null);

        return new HostCapabilities(
            SourceKind,
            CapabilityField.Create(linux && File.Exists(ProcPath("stat")), linux ? "Missing /proc/stat" : "Requires Linux /proc/stat"),
            CapabilityField.Create(linux && File.Exists(ProcPath("meminfo")), linux ? "Missing /proc/meminfo" : "Requires Linux /proc/meminfo"),
            CapabilityField.Create(linux && Directory.Exists(ProcPath("pressure")), linux ? "PSI not enabled in kernel" : "Requires Linux"),
            CapabilityField.Create(linux && File.Exists(ProcPath("loadavg")), linux ? "Missing /proc/loadavg" : "Requires Linux /proc/loadavg"),
            CapabilityField.Create(linux && File.Exists(ProcPath("diskstats")), linux ? "Missing /proc/diskstats" : "Requires Linux /proc/diskstats"),
            CapabilityField.Create(HasHostNamespace, nsReason),
            CapabilityField.Create(HasHostNamespace, nsReason),
            CapabilityField.Create(linux && (Directory.Exists(SysPath("class/thermal")) || Directory.Exists(SysPath("class/hwmon"))), linux ? "No thermal/hwmon sysfs" : "Requires Linux sysfs"),
            CapabilityField.Create(HasHostNamespace, nsReason),
            CapabilityField.Create(HasHostNamespace, nsReason));
    }

    public Task<HostMetricsSample> SampleAsync(long hostId, CancellationToken ct)
    {
        var caps = GetCapabilities();
        var now = DateTimeOffset.UtcNow;

        HostCpuSample? cpu = null;
        HostMemorySample? mem = null;
        HostPressureSample? pressure = null;
        HostLoadSample? load = null;
        IReadOnlyList<HostDiskIoSample>? diskIo = null;
        IReadOnlyList<HostMountSample>? mounts = null;
        IReadOnlyList<HostNetworkSample>? network = null;
        IReadOnlyList<HostSensorSample>? sensors = null;
        HostIdentitySample? identity = null;
        IReadOnlyList<HostProcessSample>? processes = null;

        lock (_gate)
        {
            var elapsedSec = _delta.Timestamp == DateTimeOffset.MinValue
                ? 0
                : Math.Max(0.1, (now - _delta.Timestamp).TotalSeconds);

            if (caps.Cpu.Available) cpu = ParseCpu(elapsedSec);
            if (caps.Memory.Available) mem = ParseMemory();
            if (caps.Pressure.Available) pressure = ParsePressure();
            if (caps.Load.Available) load = ParseLoad();
            if (caps.DiskIo.Available) diskIo = ParseDiskIo(elapsedSec);
            if (caps.Sensors.Available) sensors = ParseSensors();

            // Strict correctness rule: never substitute container-relative values for host-namespace-scoped metrics.
            if (HasHostNamespace)
            {
                mounts = ParseMounts();
                network = ParseNetwork(elapsedSec);
                identity = ParseIdentity();
                processes = ParseProcesses(mem?.TotalBytes ?? 0);
            }

            _delta.Timestamp = now;
        }

        return Task.FromResult(new HostMetricsSample(
            hostId, now, caps, cpu, mem, pressure, load, diskIo, mounts, network, sensors, identity, processes));
    }

    public Task<bool> SignalProcessAsync(int pid, string signal, CancellationToken ct)
    {
        if (!_isDirectHost)
            throw new InvalidOperationException("Sending signals to host processes requires DockManager running directly in the host PID namespace.");
        if (pid <= 1)
            throw new ArgumentException("Refusing to signal PID <= 1.");
        var sigNum = signal.Trim().ToUpperInvariant() switch
        {
            "TERM" or "SIGTERM" or "15" => 15,
            "KILL" or "SIGKILL" or "9" => 9,
            "HUP" or "SIGHUP" or "1" => 1,
            "INT" or "SIGINT" or "2" => 2,
            _ => throw new ArgumentException($"Unsupported signal '{signal}'. Allowed: SIGTERM, SIGKILL, SIGHUP, SIGINT.")
        };
        return Task.FromResult(Kill(pid, sigNum) == 0);
    }

    [DllImport("libc", SetLastError = true, EntryPoint = "kill")]
    private static extern int Kill(int pid, int sig);

    [DllImport("libc", SetLastError = true, EntryPoint = "statvfs")]
    private static extern int StatVfs(string path, out StatVfsBuf buf);

    [StructLayout(LayoutKind.Sequential)]
    private struct StatVfsBuf
    {
        public ulong f_bsize;
        public ulong f_frsize;
        public ulong f_blocks;
        public ulong f_bfree;
        public ulong f_bavail;
        public ulong f_files;
        public ulong f_ffree;
        public ulong f_favail;
        public ulong f_fsid;
        public ulong f_flag;
        public ulong f_namemax;
        private int _spare0, _spare1, _spare2, _spare3, _spare4, _spare5;
    }

    private HostCpuSample? ParseCpu(double elapsedSec)
    {
        try
        {
            var lines = File.ReadAllLines(ProcPath("stat"));
            long[]? totalCurr = null;
            var perCore = new List<HostCpuCoreSample>();
            var newCounters = new Dictionary<string, long[]>(StringComparer.Ordinal);

            foreach (var line in lines)
            {
                if (!line.StartsWith("cpu", StringComparison.Ordinal)) continue;
                var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 5) continue;
                var key = parts[0];
                var vals = new long[10];
                for (int i = 1; i < parts.Length && i <= 10; i++)
                    long.TryParse(parts[i], NumberStyles.Integer, CultureInfo.InvariantCulture, out vals[i - 1]);
                newCounters[key] = vals;

                if (key == "cpu")
                {
                    totalCurr = vals;
                }
                else if (int.TryParse(key[3..], out var coreIdx) && _delta.CpuCounters.TryGetValue(key, out var prevCore))
                {
                    var d = ComputeCpuPct(prevCore, vals);
                    perCore.Add(new HostCpuCoreSample(coreIdx, d.Total, d.User, d.System, d.Iowait, d.Steal));
                }
            }

            if (totalCurr is null) return null;
            (double Total, double User, double System, double Nice, double Iowait, double Irq, double Softirq, double Steal, double Guest) agg = default;
            if (_delta.CpuCounters.TryGetValue("cpu", out var prevTotal))
            {
                agg = ComputeCpuPct(prevTotal, totalCurr);
                var sumDelta = 0L;
                for (int i = 0; i < 8; i++) sumDelta += Math.Max(0, totalCurr[i] - prevTotal[i]);
                _delta.TotalCpuTicks = sumDelta;
            }
            _delta.CpuCounters = newCounters;

            var (phys, log, model, mhz) = ParseCpuInfo();
            return new HostCpuSample(
                agg.Total, agg.User, agg.System, agg.Nice, agg.Iowait, agg.Irq, agg.Softirq, agg.Steal, agg.Guest,
                perCore, phys, Math.Max(log, perCore.Count), model, mhz);
        }
        catch { return null; }
    }

    private static (double Total, double User, double System, double Nice, double Iowait, double Irq, double Softirq, double Steal, double Guest)
        ComputeCpuPct(long[] prev, long[] curr)
    {
        var d = new long[10];
        long sum = 0;
        for (int i = 0; i < 8; i++)
        {
            d[i] = curr[i] >= prev[i] ? curr[i] - prev[i] : 0; // guard counter wrap
            sum += d[i];
        }
        if (sum <= 0) return default;
        double Pct(long v) => Math.Round(v * 100.0 / sum, 2);
        var idle = d[3] + d[4];
        var total = Math.Round(Math.Clamp((sum - idle) * 100.0 / sum, 0, 100), 2);
        return (total, Pct(d[0]), Pct(d[2]), Pct(d[1]), Pct(d[4]), Pct(d[5]), Pct(d[6]), Pct(d[7]),
            Pct(curr[8] >= prev[8] ? curr[8] - prev[8] : 0));
    }

    private (int Physical, int Logical, string? Model, double? Mhz) ParseCpuInfo()
    {
        try
        {
            var lines = File.ReadAllLines(ProcPath("cpuinfo"));
            int logical = 0;
            string? model = null;
            double? mhz = null;
            var physIds = new HashSet<string>(StringComparer.Ordinal);
            foreach (var l in lines)
            {
                if (l.StartsWith("processor", StringComparison.Ordinal)) logical++;
                else if (model is null && l.StartsWith("model name", StringComparison.Ordinal))
                    model = l.Split(':', 2).ElementAtOrDefault(1)?.Trim();
                else if (mhz is null && l.StartsWith("cpu MHz", StringComparison.Ordinal)
                         && double.TryParse(l.Split(':', 2).ElementAtOrDefault(1)?.Trim(), NumberStyles.Float, CultureInfo.InvariantCulture, out var m))
                    mhz = Math.Round(m, 0);
                else if (l.StartsWith("physical id", StringComparison.Ordinal))
                    physIds.Add(l.Split(':', 2).ElementAtOrDefault(1)?.Trim() ?? "0");
            }
            return (Math.Max(1, physIds.Count), Math.Max(1, logical), model, mhz);
        }
        catch { return (1, Environment.ProcessorCount, null, null); }
    }

    private HostMemorySample? ParseMemory()
    {
        try
        {
            var map = new Dictionary<string, long>(StringComparer.Ordinal);
            foreach (var line in File.ReadLines(ProcPath("meminfo")))
            {
                var idx = line.IndexOf(':');
                if (idx <= 0) continue;
                var key = line[..idx];
                var rest = line[(idx + 1)..].Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (rest.Length > 0 && long.TryParse(rest[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out var kb))
                    map[key] = kb * 1024L;
            }
            var total = map.GetValueOrDefault("MemTotal");
            var free = map.GetValueOrDefault("MemFree");
            var avail = map.TryGetValue("MemAvailable", out var av) ? av : free;
            var buffers = map.GetValueOrDefault("Buffers");
            var cached = map.GetValueOrDefault("Cached") + map.GetValueOrDefault("SReclaimable");
            var shared = map.GetValueOrDefault("Shmem");
            var used = Math.Max(0, total - avail);
            var swapTotal = map.GetValueOrDefault("SwapTotal");
            var swapFree = map.GetValueOrDefault("SwapFree");
            var swapUsed = Math.Max(0, swapTotal - swapFree);
            var dirty = map.GetValueOrDefault("Dirty");
            var writeback = map.GetValueOrDefault("Writeback");
            var pct = total > 0 ? Math.Round(used * 100.0 / total, 2) : 0;
            var swapPct = swapTotal > 0 ? Math.Round(swapUsed * 100.0 / swapTotal, 2) : 0;
            return new HostMemorySample(total, used, avail, free, buffers, cached, shared, swapTotal, swapUsed, dirty, writeback, pct, swapPct);
        }
        catch { return null; }
    }

    private HostPressureSample? ParsePressure()
    {
        try
        {
            static (double? Some10, double? Some60, double? Full10) ReadPsi(string path)
            {
                if (!File.Exists(path)) return (null, null, null);
                double? s10 = null, s60 = null, f10 = null;
                foreach (var line in File.ReadLines(path))
                {
                    var isSome = line.StartsWith("some ", StringComparison.Ordinal);
                    var isFull = line.StartsWith("full ", StringComparison.Ordinal);
                    if (!isSome && !isFull) continue;
                    foreach (var tok in line.Split(' ', StringSplitOptions.RemoveEmptyEntries).Skip(1))
                    {
                        var kv = tok.Split('=', 2);
                        if (kv.Length != 2 || !double.TryParse(kv[1], NumberStyles.Float, CultureInfo.InvariantCulture, out var v)) continue;
                        if (isSome && kv[0] == "avg10") s10 = v;
                        else if (isSome && kv[0] == "avg60") s60 = v;
                        else if (isFull && kv[0] == "avg10") f10 = v;
                    }
                }
                return (s10, s60, f10);
            }

            var cpu = ReadPsi(ProcPath("pressure/cpu"));
            var mem = ReadPsi(ProcPath("pressure/memory"));
            var io = ReadPsi(ProcPath("pressure/io"));
            return new HostPressureSample(cpu.Some10, cpu.Some60, mem.Some10, mem.Full10, io.Some10, io.Full10);
        }
        catch { return null; }
    }

    private HostLoadSample? ParseLoad()
    {
        try
        {
            var raw = File.ReadAllText(ProcPath("loadavg")).Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (raw.Length < 4) return null;
            double.TryParse(raw[0], NumberStyles.Float, CultureInfo.InvariantCulture, out var l1);
            double.TryParse(raw[1], NumberStyles.Float, CultureInfo.InvariantCulture, out var l5);
            double.TryParse(raw[2], NumberStyles.Float, CultureInfo.InvariantCulture, out var l15);
            var thr = raw[3].Split('/');
            int.TryParse(thr.ElementAtOrDefault(0), out var running);
            int.TryParse(thr.ElementAtOrDefault(1), out var total);
            var pidMax = 32768;
            var pidMaxPath = ProcPath("sys/kernel/pid_max");
            if (File.Exists(pidMaxPath))
                int.TryParse(File.ReadAllText(pidMaxPath).Trim(), out pidMax);
            return new HostLoadSample(l1, l5, l15, running, total, pidMax);
        }
        catch { return null; }
    }

    private IReadOnlyList<HostDiskIoSample>? ParseDiskIo(double elapsedSec)
    {
        try
        {
            var result = new List<HostDiskIoSample>();
            var next = new Dictionary<string, (long Reads, long Writes, long ReadSectors, long WriteSectors, long IoMs, long WeightedMs)>(StringComparer.Ordinal);
            foreach (var line in File.ReadLines(ProcPath("diskstats")))
            {
                var p = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (p.Length < 14) continue;
                var dev = p[2];
                if (dev.StartsWith("loop", StringComparison.Ordinal) || dev.StartsWith("ram", StringComparison.Ordinal)
                    || dev.StartsWith("dm-", StringComparison.Ordinal))
                    continue;
                if (dev.Length > 0 && char.IsDigit(dev[^1]) && !dev.StartsWith("nvme", StringComparison.Ordinal))
                    continue;
                if (dev.StartsWith("nvme", StringComparison.Ordinal) && dev.Contains('p'))
                    continue;

                long.TryParse(p[3], out var reads);
                long.TryParse(p[5], out var readSectors);
                long.TryParse(p[7], out var writes);
                long.TryParse(p[9], out var writeSectors);
                long.TryParse(p[12], out var ioMs);
                long.TryParse(p[13], out var weightedMs);

                var curr = (reads, writes, readSectors, writeSectors, ioMs, weightedMs);
                next[dev] = curr;
                if (elapsedSec > 0 && _delta.DiskCounters.TryGetValue(dev, out var prev))
                {
                    var dReads = Math.Max(0, reads - prev.Reads);
                    var dWrites = Math.Max(0, writes - prev.Writes);
                    var dReadBytes = Math.Max(0, readSectors - prev.ReadSectors) * 512.0;
                    var dWriteBytes = Math.Max(0, writeSectors - prev.WriteSectors) * 512.0;
                    var dIoMs = Math.Max(0, ioMs - prev.IoMs);
                    var dWeighted = Math.Max(0, weightedMs - prev.WeightedMs);
                    var totalOps = dReads + dWrites;
                    result.Add(new HostDiskIoSample(
                        dev,
                        Math.Round(dReadBytes / elapsedSec, 1),
                        Math.Round(dWriteBytes / elapsedSec, 1),
                        Math.Round(dReads / elapsedSec, 2),
                        Math.Round(dWrites / elapsedSec, 2),
                        Math.Round(Math.Clamp(dIoMs / (elapsedSec * 1000.0) * 100.0, 0, 100), 2),
                        Math.Round(dWeighted / (elapsedSec * 1000.0), 3),
                        totalOps > 0 ? Math.Round(dWeighted / (double)totalOps, 2) : 0));
                }
            }
            _delta.DiskCounters = next;
            return result;
        }
        catch { return null; }
    }

    private IReadOnlyList<HostMountSample>? ParseMounts()
    {
        var mountsPath = HostScopedPath("/proc/mounts");
        if (mountsPath is null) return null;
        try
        {
            var seenDevs = new HashSet<string>(StringComparer.Ordinal);
            var list = new List<HostMountSample>();
            var allowedFs = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "ext4", "ext3", "ext2", "xfs", "btrfs", "zfs", "vfat", "exfat", "ntfs", "nfs", "nfs4", "cifs", "smb3", "f2fs"
            };
            foreach (var line in File.ReadLines(mountsPath))
            {
                var p = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (p.Length < 3) continue;
                var dev = p[0];
                var mnt = p[1];
                var fstype = p[2];
                if (!allowedFs.Contains(fstype)) continue;
                if (!seenDevs.Add(dev + "@" + mnt)) continue;
                var probePath = _hostRoot is not null ? $"{_hostRoot}{(mnt == "/" ? "" : mnt)}" : mnt;
                if (!Directory.Exists(probePath)) continue;
                if (StatVfs(probePath, out var st) != 0 || st.f_blocks == 0) continue;

                var bsize = st.f_frsize > 0 ? st.f_frsize : st.f_bsize;
                var size = (long)(st.f_blocks * bsize);
                var avail = (long)(st.f_bavail * bsize);
                var free = (long)(st.f_bfree * bsize);
                var used = Math.Max(0, size - free);
                var denom = used + avail;
                var usedPct = denom > 0 ? Math.Round(used * 100.0 / denom, 2) : 0;
                var inodePct = st.f_files > 0 ? Math.Round((st.f_files - st.f_ffree) * 100.0 / st.f_files, 2) : 0;
                list.Add(new HostMountSample(mnt, dev, fstype, size, used, avail, usedPct, inodePct, usedPct >= 85, usedPct >= 92));
            }
            return list;
        }
        catch { return null; }
    }

    private IReadOnlyList<HostNetworkSample>? ParseNetwork(double elapsedSec)
    {
        var netDevPath = HostScopedPath("/proc/net/dev");
        if (netDevPath is null) return null;
        try
        {
            var defaultIface = ReadDefaultRouteInterface();
            var list = new List<HostNetworkSample>();
            var next = new Dictionary<string, (long RxBytes, long TxBytes, long RxPkts, long TxPkts)>(StringComparer.Ordinal);
            foreach (var line in File.ReadLines(netDevPath).Skip(2))
            {
                var colon = line.IndexOf(':');
                if (colon <= 0) continue;
                var iface = line[..colon].Trim();
                if (iface == "lo" || iface.StartsWith("veth", StringComparison.Ordinal)) continue;
                var p = line[(colon + 1)..].Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (p.Length < 12) continue;

                long.TryParse(p[0], out var rxBytes);
                long.TryParse(p[1], out var rxPkts);
                long.TryParse(p[2], out var rxErr);
                long.TryParse(p[3], out var rxDrop);
                long.TryParse(p[8], out var txBytes);
                long.TryParse(p[9], out var txPkts);
                long.TryParse(p[10], out var txErr);
                long.TryParse(p[11], out var txDrop);

                next[iface] = (rxBytes, txBytes, rxPkts, txPkts);
                double rxBps = 0, txBps = 0, rxPps = 0, txPps = 0;
                if (elapsedSec > 0 && _delta.NetCounters.TryGetValue(iface, out var prev))
                {
                    rxBps = Math.Round(Math.Max(0, rxBytes - prev.RxBytes) / elapsedSec, 1);
                    txBps = Math.Round(Math.Max(0, txBytes - prev.TxBytes) / elapsedSec, 1);
                    rxPps = Math.Round(Math.Max(0, rxPkts - prev.RxPkts) / elapsedSec, 1);
                    txPps = Math.Round(Math.Max(0, txPkts - prev.TxPkts) / elapsedSec, 1);
                }

                var oper = "unknown";
                int? speed = null;
                var sysNet = HostScopedPath($"/sys/class/net/{iface}");
                if (sysNet is not null)
                {
                    try { oper = File.ReadAllText(Path.Combine(sysNet, "operstate")).Trim(); } catch { }
                    try
                    {
                        if (int.TryParse(File.ReadAllText(Path.Combine(sysNet, "speed")).Trim(), out var sp) && sp > 0)
                            speed = sp;
                    }
                    catch { }
                }

                list.Add(new HostNetworkSample(iface, rxBps, txBps, rxPps, txPps, rxErr, txErr, rxDrop, txDrop, speed, oper,
                    string.Equals(iface, defaultIface, StringComparison.Ordinal)));
            }
            _delta.NetCounters = next;
            return list;
        }
        catch { return null; }
    }

    private string? ReadDefaultRouteInterface()
    {
        var routePath = HostScopedPath("/proc/net/route");
        if (routePath is null) return null;
        try
        {
            foreach (var line in File.ReadLines(routePath).Skip(1))
            {
                var p = line.Split('\t', StringSplitOptions.RemoveEmptyEntries);
                if (p.Length >= 2 && p[1] == "00000000") return p[0].Trim();
            }
        }
        catch { }
        return null;
    }

    private IReadOnlyList<HostSensorSample>? ParseSensors()
    {
        var list = new List<HostSensorSample>();
        try
        {
            var thermalDir = SysPath("class/thermal");
            if (Directory.Exists(thermalDir))
            {
                foreach (var dir in Directory.GetDirectories(thermalDir, "thermal_zone*"))
                {
                    var tempFile = Path.Combine(dir, "temp");
                    if (!File.Exists(tempFile)) continue;
                    if (!double.TryParse(File.ReadAllText(tempFile).Trim(), NumberStyles.Float, CultureInfo.InvariantCulture, out var milli))
                        continue;
                    var typeFile = Path.Combine(dir, "type");
                    var name = File.Exists(typeFile) ? File.ReadAllText(typeFile).Trim() : Path.GetFileName(dir);
                    list.Add(new HostSensorSample(name, "thermal", Math.Round(milli / 1000.0, 1), null, null));
                }
            }
            var hwmonDir = SysPath("class/hwmon");
            if (Directory.Exists(hwmonDir))
            {
                foreach (var dir in Directory.GetDirectories(hwmonDir, "hwmon*"))
                {
                    var chipName = File.Exists(Path.Combine(dir, "name")) ? File.ReadAllText(Path.Combine(dir, "name")).Trim() : Path.GetFileName(dir);
                    foreach (var input in Directory.GetFiles(dir, "temp*_input"))
                    {
                        if (!double.TryParse(File.ReadAllText(input).Trim(), NumberStyles.Float, CultureInfo.InvariantCulture, out var milli))
                            continue;
                        var prefix = input[..^"_input".Length];
                        var lbl = File.Exists(prefix + "_label") ? File.ReadAllText(prefix + "_label").Trim() : Path.GetFileName(prefix);
                        double? high = File.Exists(prefix + "_max") && double.TryParse(File.ReadAllText(prefix + "_max").Trim(), out var mx) ? Math.Round(mx / 1000.0, 1) : null;
                        double? crit = File.Exists(prefix + "_crit") && double.TryParse(File.ReadAllText(prefix + "_crit").Trim(), out var cr) ? Math.Round(cr / 1000.0, 1) : null;
                        list.Add(new HostSensorSample($"{chipName}:{lbl}", "hwmon", Math.Round(milli / 1000.0, 1), high, crit));
                    }
                }
            }
        }
        catch { }
        return list;
    }

    private HostIdentitySample? ParseIdentity()
    {
        try
        {
            long uptimeSec = 0;
            if (File.Exists(ProcPath("uptime")))
            {
                var upRaw = File.ReadAllText(ProcPath("uptime")).Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (upRaw.Length > 0 && double.TryParse(upRaw[0], NumberStyles.Float, CultureInfo.InvariantCulture, out var u))
                    uptimeSec = (long)u;
            }
            var kernel = File.Exists(ProcPath("sys/kernel/osrelease")) ? File.ReadAllText(ProcPath("sys/kernel/osrelease")).Trim() : null;
            var hostnamePath = HostScopedPath("/etc/hostname");
            var hostname = hostnamePath is not null ? File.ReadAllText(hostnamePath).Trim() : (_isDirectHost ? Environment.MachineName : null);

            string? distro = null;
            var osRelease = HostScopedPath("/etc/os-release");
            if (osRelease is not null)
            {
                foreach (var l in File.ReadLines(osRelease))
                {
                    if (l.StartsWith("PRETTY_NAME=", StringComparison.Ordinal))
                    {
                        distro = l["PRETTY_NAME=".Length..].Trim().Trim('"');
                        break;
                    }
                }
            }
            var bootTime = uptimeSec > 0 ? DateTimeOffset.UtcNow.AddSeconds(-uptimeSec) : (DateTimeOffset?)null;
            return new HostIdentitySample(uptimeSec, kernel, distro, hostname, null, bootTime);
        }
        catch { return null; }
    }

    private IReadOnlyList<HostProcessSample>? ParseProcesses(long totalMemBytes)
    {
        var procRoot = HostScopedPath("/proc");
        if (procRoot is null) return null;
        try
        {
            var uidMap = ReadPasswdUsers();
            var list = new List<HostProcessSample>();
            var nextTicks = new Dictionary<int, long>();
            var pageSize = Environment.SystemPageSize;
            var cpuTotal = Math.Max(1L, _delta.TotalCpuTicks);

            foreach (var dir in Directory.GetDirectories(procRoot))
            {
                if (!int.TryParse(Path.GetFileName(dir), out var pid)) continue;
                try
                {
                    var statRaw = File.ReadAllText(Path.Combine(dir, "stat"));
                    var lp = statRaw.IndexOf('(');
                    var rp = statRaw.LastIndexOf(')');
                    if (lp < 0 || rp <= lp) continue;
                    var name = statRaw[(lp + 1)..rp];
                    var rest = statRaw[(rp + 2)..].Split(' ', StringSplitOptions.RemoveEmptyEntries);
                    if (rest.Length < 22) continue;

                    var state = rest[0];
                    int.TryParse(rest[1], out var ppid);
                    long.TryParse(rest[11], out var utime);
                    long.TryParse(rest[12], out var stime);
                    int.TryParse(rest[17], out var threads);
                    long.TryParse(rest[19], out var startTicks);
                    long.TryParse(rest[21], out var rssPages);

                    var procTicks = utime + stime;
                    nextTicks[pid] = procTicks;
                    double cpuPct = 0;
                    if (_delta.ProcCpuTicks.TryGetValue(pid, out var prevTicks))
                        cpuPct = Math.Round(Math.Clamp((procTicks - prevTicks) * 100.0 / cpuTotal, 0, 100), 2);

                    var rssBytes = Math.Max(0, rssPages) * pageSize;
                    var memPct = totalMemBytes > 0 ? Math.Round(rssBytes * 100.0 / totalMemBytes, 2) : 0;

                    var user = "root";
                    var statusPath = Path.Combine(dir, "status");
                    if (File.Exists(statusPath))
                    {
                        foreach (var sl in File.ReadLines(statusPath))
                        {
                            if (!sl.StartsWith("Uid:", StringComparison.Ordinal)) continue;
                            var uidStr = sl[4..].Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
                            if (uidStr is not null && uidMap.TryGetValue(uidStr, out var uname)) user = uname;
                            else if (uidStr is not null) user = uidStr;
                            break;
                        }
                    }

                    list.Add(new HostProcessSample(pid, ppid, name, user, state, cpuPct, memPct, rssBytes, threads, startTicks));
                }
                catch { /* process exited mid-scan */ }
            }
            _delta.ProcCpuTicks = nextTicks;
            return list.OrderByDescending(p => p.CpuPercent).ThenByDescending(p => p.RssBytes).Take(50).ToList();
        }
        catch { return null; }
    }

    private Dictionary<string, string> ReadPasswdUsers()
    {
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        var path = HostScopedPath("/etc/passwd");
        if (path is null) return map;
        try
        {
            foreach (var l in File.ReadLines(path))
            {
                var p = l.Split(':');
                if (p.Length >= 3) map[p[2]] = p[0];
            }
        }
        catch { }
        return map;
    }
}

/// <summary>Queries a remote DockManager agent (<c>--agent</c>) over its existing mTLS HTTP channel.</summary>
public sealed class AgentHostMetricsSource : IHostMetricsSource
{
    private readonly DockerHost _host;
    private readonly DockerSocketClient _client;

    public AgentHostMetricsSource(DockerHost host, DockerSocketClient client)
    {
        _host = host;
        _client = client;
    }

    public string SourceKind => "Agent";

    public HostCapabilities GetCapabilities() => new(
        SourceKind,
        new CapabilityField(true), new CapabilityField(true), new CapabilityField(true),
        new CapabilityField(true), new CapabilityField(true), new CapabilityField(true),
        new CapabilityField(true), new CapabilityField(true), new CapabilityField(true),
        new CapabilityField(true));

    public async Task<HostMetricsSample> SampleAsync(long hostId, CancellationToken ct)
    {
        var json = await _client.GetRawAsync("/agent/host-metrics", ct).ConfigureAwait(false);
        var sample = JsonSerializer.Deserialize<HostMetricsSample>(json, new JsonSerializerOptions(JsonSerializerDefaults.Web))
            ?? throw new InvalidOperationException("Invalid agent host-metrics payload.");
        return sample with { HostId = hostId };
    }

    public async Task<bool> SignalProcessAsync(int pid, string signal, CancellationToken ct)
    {
        var payload = JsonSerializer.Serialize(new { signal });
        var resp = await _client.PostRawAsync($"/agent/processes/{pid}/signal", payload, ct).ConfigureAwait(false);
        using var doc = JsonDocument.Parse(resp);
        return doc.RootElement.TryGetProperty("ok", out var ok) && ok.GetBoolean();
    }
}

/// <summary>
/// Periodically samples every enabled Docker host (2 s cadence), maintains a 300-sample in-memory ring,
/// persists 10 s (24 h) and 1 m (7 d) downsampled buckets to SQLite, and evaluates per-host alert rules.
/// </summary>
public sealed class HostMetricsCollector : BackgroundService
{
    private readonly DockerClientFactory _docker;
    private readonly SqliteWalStore _store;
    private readonly IEventNotifier _notifier;
    private readonly ILogger<HostMetricsCollector> _log;

    private readonly ConcurrentDictionary<long, IHostMetricsSource> _sources = new();
    private readonly ConcurrentDictionary<long, LinkedList<HostMetricsSample>> _rings = new();
    private readonly ConcurrentDictionary<long, DateTimeOffset> _last10s = new();
    private readonly ConcurrentDictionary<long, DateTimeOffset> _last1m = new();
    private readonly ConcurrentDictionary<long, DateTimeOffset> _lastAlertNotify = new();

    private readonly string? _hostRoot;

    public HostMetricsCollector(DockerClientFactory docker, SqliteWalStore store, IEventNotifier notifier,
        ILogger<HostMetricsCollector> log)
    {
        _docker = docker;
        _store = store;
        _notifier = notifier;
        _log = log;

        var configured = Environment.GetEnvironmentVariable("EHDM_HOST_ROOT");
        if (!string.IsNullOrWhiteSpace(configured) && Directory.Exists(configured))
            _hostRoot = configured.TrimEnd('/');
        else if (Directory.Exists("/host/proc"))
            _hostRoot = "/host";

        var probe = new LinuxProcHostSource(_hostRoot);
        _log.LogInformation("Host metrics collector initialized: local source kind = {SourceKind} (hostRoot={HostRoot}).",
            probe.SourceKind, _hostRoot ?? "<none>");
    }

    public IHostMetricsSource GetSourceFor(DockerHost? host, DockerSocketClient? client)
    {
        var id = host?.Id ?? 0;
        return _sources.GetOrAdd(id, _ =>
        {
            if (host is null || host.Kind == DockerHostKind.UnixSocket)
                return new LinuxProcHostSource(_hostRoot);
            if (host.Kind == DockerHostKind.AgentMtls && client is not null)
                return new AgentHostMetricsSource(host, client);
            return new UnavailableHostSource($"Host '{host.Name}' ({host.Kind}) does not expose host metrics.");
        });
    }

    public HostMetricsSample? GetLatest(long hostId)
    {
        if (!_rings.TryGetValue(hostId, out var ring)) return null;
        lock (ring) { return ring.Last?.Value; }
    }

    public async Task<HostMetricsSample> SampleOnceAsync(long? hostId, CancellationToken ct)
    {
        var targetId = hostId ?? 0;
        if (GetLatest(targetId) is { } cached && (DateTimeOffset.UtcNow - cached.TimestampUtc).TotalSeconds < 2.5)
            return cached;

        DockerHost? host = targetId > 0 ? await _store.GetDockerHostByIdAsync(targetId, ct).ConfigureAwait(false) : null;
        DockerSocketClient? client = null;
        if (host is not null)
        {
            try { client = await _docker.GetAsync(host.Id, ct).ConfigureAwait(false); } catch { }
        }
        var source = GetSourceFor(host, client);
        var sample = await source.SampleAsync(targetId, ct).ConfigureAwait(false);
        RecordSample(targetId, sample);
        return sample;
    }

    public async Task<HostCapabilities> GetCapabilitiesAsync(long? hostId, CancellationToken ct)
    {
        var targetId = hostId ?? 0;
        DockerHost? host = targetId > 0 ? await _store.GetDockerHostByIdAsync(targetId, ct).ConfigureAwait(false) : null;
        DockerSocketClient? client = null;
        if (host is not null)
        {
            try { client = await _docker.GetAsync(host.Id, ct).ConfigureAwait(false); } catch { }
        }
        return GetSourceFor(host, client).GetCapabilities();
    }

    public async Task<IReadOnlyList<HostHistoryPoint>> GetHistoryAsync(long hostId, string range, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        List<HostMetricsSample> raw;
        if (range == "10m")
        {
            raw = GetRingSnapshot(hostId, now.AddMinutes(-10));
        }
        else if (range == "1h")
        {
            var from10s = await _store.QueryHostSamplesAsync("host_samples_10s", hostId, now.AddHours(-1), ct).ConfigureAwait(false);
            raw = from10s.Count > 0 ? from10s : GetRingSnapshot(hostId, now.AddHours(-1));
        }
        else if (range == "24h")
        {
            raw = await _store.QueryHostSamplesAsync("host_samples_10s", hostId, now.AddHours(-24), ct).ConfigureAwait(false);
        }
        else
        {
            raw = await _store.QueryHostSamplesAsync("host_samples_1m", hostId, now.AddDays(-7), ct).ConfigureAwait(false);
        }
        return Downsample(raw, 360);
    }

    public IReadOnlyList<string> EvaluateAlerts(HostMetricsSample sample, HostAlertRules rules)
    {
        var alerts = new List<string>();
        if (sample.Cpu is { } cpu && cpu.Total >= rules.CpuWarnPercent)
            alerts.Add($"CPU {cpu.Total:F1}% >= {rules.CpuWarnPercent:F0}%");
        if (sample.Mem is { } mem)
        {
            if (mem.UsedPercent >= rules.MemWarnPercent)
                alerts.Add($"Memory {mem.UsedPercent:F1}% >= {rules.MemWarnPercent:F0}%");
            if (mem.SwapTotalBytes > 0 && mem.SwapPercent >= rules.SwapWarnPercent)
                alerts.Add($"Swap {mem.SwapPercent:F1}% >= {rules.SwapWarnPercent:F0}%");
        }
        if (sample.Mounts is { } mounts)
        {
            foreach (var m in mounts.Where(m => m.UsedPercent >= rules.MountWarnPercent))
                alerts.Add($"Mount {m.Path} {m.UsedPercent:F1}% >= {rules.MountWarnPercent:F0}%");
        }
        if (sample.Sensors is { } sensors)
        {
            var maxTemp = sensors.Select(s => s.ValueCelsius).DefaultIfEmpty(0).Max();
            if (maxTemp >= rules.TempWarnCelsius)
                alerts.Add($"Temperature {maxTemp:F1}°C >= {rules.TempWarnCelsius:F0}°C");
        }
        if (sample.Pressure?.CpuSome10 is { } psi && psi >= rules.PressureSomeWarn)
            alerts.Add($"CPU pressure {psi:F1}% >= {rules.PressureSomeWarn:F0}%");
        return alerts;
    }

    public static IReadOnlyList<HostHistoryPoint> Downsample(IReadOnlyList<HostMetricsSample> samples, int maxPoints = 360)
    {
        if (samples.Count == 0) return Array.Empty<HostHistoryPoint>();
        if (samples.Count <= maxPoints)
            return samples.Select(s => AggregateBucket(new[] { s })).ToList();

        var bucketSize = (int)Math.Ceiling(samples.Count / (double)maxPoints);
        var result = new List<HostHistoryPoint>(maxPoints);
        for (int i = 0; i < samples.Count; i += bucketSize)
        {
            var slice = samples.Skip(i).Take(bucketSize).ToList();
            result.Add(AggregateBucket(slice));
        }
        return result;
    }

    private static HostHistoryPoint AggregateBucket(IReadOnlyList<HostMetricsSample> slice)
    {
        var ts = slice[^1].TimestampUtc;
        var cpus = slice.Where(s => s.Cpu is not null).Select(s => s.Cpu!).ToList();
        var mems = slice.Where(s => s.Mem is not null).Select(s => s.Mem!).ToList();
        var loads = slice.Where(s => s.Load is not null).Select(s => s.Load!).ToList();
        var nets = slice.Where(s => s.Network is not null).Select(s => s.Network!).ToList();
        var disks = slice.Where(s => s.DiskIo is not null).Select(s => s.DiskIo!).ToList();
        var psis = slice.Where(s => s.Pressure?.CpuSome10 is not null).Select(s => s.Pressure!.CpuSome10!.Value).ToList();
        var temps = slice.Where(s => s.Sensors is { Count: > 0 }).Select(s => s.Sensors!.Max(x => x.ValueCelsius)).ToList();

        return new HostHistoryPoint(
            ts,
            cpus.Count > 0 ? cpus.Min(c => c.Total) : null,
            cpus.Count > 0 ? Math.Round(cpus.Average(c => c.Total), 2) : null,
            cpus.Count > 0 ? cpus.Max(c => c.Total) : null,
            cpus.Count > 0 ? Math.Round(cpus.Average(c => c.User), 2) : null,
            cpus.Count > 0 ? Math.Round(cpus.Average(c => c.System), 2) : null,
            cpus.Count > 0 ? Math.Round(cpus.Average(c => c.Iowait), 2) : null,
            cpus.Count > 0 ? Math.Round(cpus.Average(c => c.Steal), 2) : null,
            mems.Count > 0 ? Math.Round(mems.Average(m => m.UsedPercent), 2) : null,
            mems.Count > 0 ? Math.Round(mems.Average(m => m.SwapPercent), 2) : null,
            loads.Count > 0 ? Math.Round(loads.Average(l => l.Load1), 2) : null,
            nets.Count > 0 ? Math.Round(nets.Average(n => n.Sum(x => x.RxBps)), 1) : null,
            nets.Count > 0 ? Math.Round(nets.Average(n => n.Sum(x => x.TxBps)), 1) : null,
            disks.Count > 0 ? Math.Round(disks.Average(d => d.Sum(x => x.ReadBps)), 1) : null,
            disks.Count > 0 ? Math.Round(disks.Average(d => d.Sum(x => x.WriteBps)), 1) : null,
            psis.Count > 0 ? Math.Round(psis.Average(), 2) : null,
            temps.Count > 0 ? Math.Round(temps.Average(), 1) : null);
    }

    private List<HostMetricsSample> GetRingSnapshot(long hostId, DateTimeOffset since)
    {
        if (!_rings.TryGetValue(hostId, out var ring)) return new List<HostMetricsSample>();
        lock (ring) { return ring.Where(s => s.TimestampUtc >= since).ToList(); }
    }

    private void RecordSample(long hostId, HostMetricsSample sample)
    {
        var ring = _rings.GetOrAdd(hostId, _ => new LinkedList<HostMetricsSample>());
        lock (ring)
        {
            ring.AddLast(sample);
            while (ring.Count > 300) ring.RemoveFirst();
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Delay(TimeSpan.FromSeconds(2), stoppingToken).ConfigureAwait(false);
        var lastPrune = DateTimeOffset.UtcNow;

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var hosts = await _store.GetDockerHostsAsync(stoppingToken).ConfigureAwait(false);
                var targets = hosts.Where(h => h.Enabled).Select(h => (Host: (DockerHost?)h, Id: h.Id)).ToList();
                if (!targets.Any(t => t.Host?.Kind == DockerHostKind.UnixSocket))
                    targets.Insert(0, (null, 0));

                foreach (var (host, id) in targets)
                {
                    try
                    {
                        DockerSocketClient? client = null;
                        if (host is not null && host.Kind == DockerHostKind.AgentMtls)
                            client = await _docker.GetAsync(host.Id, stoppingToken).ConfigureAwait(false);
                        var source = GetSourceFor(host, client);
                        var sample = await source.SampleAsync(id, stoppingToken).ConfigureAwait(false);
                        RecordSample(id, sample);

                        var now = sample.TimestampUtc;
                        if (!_last10s.TryGetValue(id, out var t10) || (now - t10).TotalSeconds >= 10)
                        {
                            _last10s[id] = now;
                            await _store.InsertHostSampleAsync("host_samples_10s", id, now, sample, stoppingToken).ConfigureAwait(false);
                        }
                        if (!_last1m.TryGetValue(id, out var t1m) || (now - t1m).TotalSeconds >= 60)
                        {
                            _last1m[id] = now;
                            await _store.InsertHostSampleAsync("host_samples_1m", id, now, sample, stoppingToken).ConfigureAwait(false);
                        }

                        var rules = await _store.GetConfigObjectAsync($"host.alerts.{id}", new HostAlertRules(), stoppingToken).ConfigureAwait(false);
                        if (rules.ForwardToWebhooks)
                        {
                            var activeAlerts = EvaluateAlerts(sample, rules);
                            if (activeAlerts.Count > 0 && (!_lastAlertNotify.TryGetValue(id, out var ln) || (now - ln).TotalMinutes >= 15))
                            {
                                _lastAlertNotify[id] = now;
                                await _notifier.NotifyAsync("host.alert", $"Host alert ({host?.Name ?? "local"})",
                                    string.Join("; ", activeAlerts), new { hostId = id, alerts = activeAlerts }, stoppingToken).ConfigureAwait(false);
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        _log.LogDebug(ex, "Host metrics sample failed for host {HostId}.", id);
                    }
                }

                if ((DateTimeOffset.UtcNow - lastPrune).TotalHours >= 1)
                {
                    lastPrune = DateTimeOffset.UtcNow;
                    await _store.PruneHostSamplesAsync(stoppingToken).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex) { _log.LogWarning(ex, "HostMetricsCollector loop error."); }

            try { await Task.Delay(TimeSpan.FromSeconds(2), stoppingToken).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
        }
    }

    private sealed class UnavailableHostSource : IHostMetricsSource
    {
        private readonly string _reason;
        public UnavailableHostSource(string reason) => _reason = reason;
        public string SourceKind => "Unavailable";
        public HostCapabilities GetCapabilities()
        {
            var no = new CapabilityField(false, _reason);
            return new HostCapabilities(SourceKind, no, no, no, no, no, no, no, no, no, no);
        }
        public Task<HostMetricsSample> SampleAsync(long hostId, CancellationToken ct)
            => Task.FromResult(new HostMetricsSample(hostId, DateTimeOffset.UtcNow, GetCapabilities(), null, null, null, null, null, null, null, null, null, null));
        public Task<bool> SignalProcessAsync(int pid, string signal, CancellationToken ct)
            => throw new InvalidOperationException(_reason);
    }
}
