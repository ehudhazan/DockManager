// File: src/eh.DockManager.Server/Docker/HostMetricsService.cs
using System.Collections.Concurrent;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using eh.DockManager.Server.Data;
using eh.DockManager.Server.Models;

namespace eh.DockManager.Server.Docker;

public sealed record CapabilityField
{
    public bool Available { get; }
    public string? Reason { get; }
    public string? SourcePath { get; }

    [System.Text.Json.Serialization.JsonConstructor]
    public CapabilityField(bool available, string? reason = null, string? sourcePath = null)
    {
        Available = available;
        // Invariant (P6.18 / H6): Available == (Reason == null).
        Reason = available
            ? null
            : (string.IsNullOrWhiteSpace(reason) ? "Unavailable" : reason);
        SourcePath = sourcePath;
    }

    public static CapabilityField Create(bool available, string? unavailableReason, string? sourcePath = null)
        => available
            ? new CapabilityField(true, null, sourcePath)
            : new CapabilityField(false, unavailableReason ?? "Unavailable", sourcePath);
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

public sealed record HostMountUsage(
    long SizeBytes, long UsedBytes, long AvailBytes,
    double UsedPercent, long? InodesTotal, long? InodesUsed, double? InodePercent,
    string? FsId = null);

public sealed record HostMountSample(
    string Path, string Device, string FsType,
    long? SizeBytes, long? UsedBytes, long? AvailBytes,
    double? UsedPercent, double? InodePercent, bool Warn, bool Crit,
    string? Options = null, string? MajorMinor = null,
    HostMountUsage? Usage = null, string? UsageReason = null,
    string? FsId = null, bool IdentityVerified = false, bool ReadOnly = false);

public sealed record HostAlertItem(
    string RuleId, string Severity, string Message,
    double Observed, double Threshold, string? Target = null);

public sealed record HostNetworkSample(
    string Interface, double RxBps, double TxBps, double RxPps, double TxPps,
    long RxErrors, long TxErrors, long RxDrops, long TxDrops,
    int? SpeedMbps, string OperState, bool IsDefaultRoute,
    string Role = "physical", int? Mtu = null, string? Address = null);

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
    double? PressureCpu10Avg, double? MaxTempAvg,
    IReadOnlyList<double>? PerCoreAvg = null);

public interface IHostMetricsSource
{
    string SourceKind { get; }
    HostCapabilities GetCapabilities();
    Task<HostMetricsSample> SampleAsync(long hostId, CancellationToken ct);
    Task<HostMetricsSample> SampleAsync(long hostId, bool includeProcesses, CancellationToken ct)
        => SampleAsync(hostId, ct);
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

/// <summary>Result of a <c>statx</c> device-identity probe for a filesystem mount path.</summary>
public readonly record struct StatDevResult(bool Ok, uint Major, uint Minor, int Errno);

/// <summary>Result of a <c>statvfs</c> filesystem usage probe.</summary>
public readonly record struct StatVfsResult(
    bool Ok, ulong BlockSize, ulong Blocks, ulong BlocksFree, ulong BlocksAvail,
    ulong Files, ulong FilesFree, ulong FsId, ulong Flags, int Errno);

/// <summary>Serialized mount probe output emitted by <c>--host-stat</c> (P7.2 Candidate B).</summary>
public sealed record HostMountStatProbe(
    string MountPoint,
    bool DevOk, uint Major, uint Minor, int DevErrno,
    bool VfsOk, ulong BlockSize, ulong Blocks, ulong BlocksFree, ulong BlocksAvail,
    ulong Files, ulong FilesFree, ulong FsId, ulong Flags, int VfsErrno);

/// <summary>Parses Linux <c>/proc</c> and <c>/sys</c> filesystems for host-wide and host-root-scoped metrics.</summary>
public sealed class LinuxProcHostSource : IHostMetricsSource
{
    private readonly string? _hostRoot;
    private readonly bool _isDirectHost;
    private readonly ILogger? _log;
    private readonly Func<string, StatDevResult> _statDev;
    private readonly Func<string, StatVfsResult> _statVfs;
    private readonly Func<IReadOnlyList<string>, (IReadOnlyDictionary<string, HostMountStatProbe>? Results, string? Error)>? _mountHelper;
    private readonly ProcDeltaState _delta = new();
    private readonly object _gate = new();
    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web);

    // Cached static / slow-changing host metadata to eliminate redundant procfs/sysfs I/O on 2s ticks.
    private HostCapabilities? _cachedCaps;
    private DateTimeOffset _capsExpiresAt = DateTimeOffset.MinValue;
    private (int Physical, int Logical, string? Model)? _staticCpuInfo;
    private double? _cachedMhz;
    private DateTimeOffset _mhzExpiresAt = DateTimeOffset.MinValue;
    private int? _cachedPidMax;
    private (string? Kernel, string? Distro, string? Hostname)? _staticIdentity;
    private IReadOnlyList<HostMountSample>? _cachedMounts;
    private DateTimeOffset _mountsExpiresAt = DateTimeOffset.MinValue;
    private IReadOnlyList<HostSensorSample>? _cachedSensors;
    private DateTimeOffset _sensorsExpiresAt = DateTimeOffset.MinValue;
    private Dictionary<string, (string OperState, int? Speed, int? Mtu, string? Address, string Role)>? _cachedNetMeta;
    private string? _cachedDefaultIface;
    private DateTimeOffset _netMetaExpiresAt = DateTimeOffset.MinValue;
    private Dictionary<string, string>? _cachedUidMap;
    private DateTimeOffset _uidMapExpiresAt = DateTimeOffset.MinValue;
    private IReadOnlyList<HostProcessSample>? _cachedProcesses;
    private DateTimeOffset _processesExpiresAt = DateTimeOffset.MinValue;

    public LinuxProcHostSource(
        string? hostRoot = null,
        bool? isDirectHost = null,
        ILogger? log = null,
        Func<string, StatDevResult>? statDev = null,
        Func<string, StatVfsResult>? statVfs = null,
        Func<IReadOnlyList<string>, (IReadOnlyDictionary<string, HostMountStatProbe>? Results, string? Error)>? mountHelper = null)
    {
        _hostRoot = string.IsNullOrWhiteSpace(hostRoot) ? null : hostRoot.TrimEnd('/');
        _isDirectHost = isDirectHost ?? DetectDirectHost();
        _log = log;
        _statDev = statDev ?? DefaultStatDev;
        _statVfs = statVfs ?? DefaultStatVfs;
        _mountHelper = mountHelper;
    }

    /// <summary>
    /// Probes <paramref name="mountPoints"/> under <paramref name="rootPrefix"/> (default <c>/proc/1/root</c>)
    /// using <c>statx</c> + <c>statvfs</c> and returns a JSON array of <see cref="HostMountStatProbe"/>.
    /// Executed by the short-lived <c>--host-stat</c> helper container when Snap Docker hides host submounts.
    /// </summary>
    public static string ProbeHostMountsJson(
        IReadOnlyList<string> mountPoints,
        string rootPrefix = "/proc/1/root",
        Func<string, StatDevResult>? statDev = null,
        Func<string, StatVfsResult>? statVfs = null)
    {
        var devFn = statDev ?? DefaultStatDev;
        var vfsFn = statVfs ?? DefaultStatVfs;
        var prefix = rootPrefix.TrimEnd('/');
        var results = new List<HostMountStatProbe>(mountPoints.Count);
        foreach (var rawMp in mountPoints)
        {
            if (string.IsNullOrWhiteSpace(rawMp)) continue;
            var mp = rawMp.StartsWith('/') ? rawMp : "/" + rawMp;
            var probePath = mp == "/" ? prefix : $"{prefix}/{mp.TrimStart('/')}";
            var dev = devFn(probePath);
            var vfs = dev.Ok ? vfsFn(probePath) : new StatVfsResult(false, 0, 0, 0, 0, 0, 0, 0, 0, dev.Errno);
            results.Add(new HostMountStatProbe(
                mp, dev.Ok, dev.Major, dev.Minor, dev.Errno,
                vfs.Ok, vfs.BlockSize, vfs.Blocks, vfs.BlocksFree, vfs.BlocksAvail,
                vfs.Files, vfs.FilesFree, vfs.FsId, vfs.Flags, vfs.Errno));
        }
        return JsonSerializer.Serialize(results, WebJson);
    }

    public string SourceKind => _isDirectHost ? "DirectProc" : (_hostRoot is not null ? "HostRoot" : "ContainerFallback");

    private static bool DetectDirectHost()
    {
        if (Environment.GetEnvironmentVariable("EHDM_HOST_DIRECT") is "1" or "true") return true;
        if (File.Exists("/.dockerenv") || File.Exists("/run/.containerenv")) return false;
        try
        {
            var cg = ReadProcText("/proc/1/cgroup");
            if (cg is not null
                && (cg.Contains("docker", StringComparison.OrdinalIgnoreCase)
                    || cg.Contains("containerd", StringComparison.OrdinalIgnoreCase)
                    || cg.Contains("kubepods", StringComparison.OrdinalIgnoreCase)))
                return false;
        }
        catch { }
        return OperatingSystem.IsLinux();
    }

    /// <summary>
    /// Resolves a host-relative path (e.g. <c>"proc/1/mountinfo"</c>, <c>"sys/class/net/eno1/operstate"</c>)
    /// through a single root-prefixing rule: <c>/{rel}</c> in DirectProc mode, <c>{_hostRoot}/{rel}</c> in
    /// HostRoot mode, and <c>null</c> in ContainerFallback mode (unless <paramref name="allowKernelGlobalFallback"/>
    /// is true for kernel-global procfs/sysfs counters such as <c>proc/stat</c>).
    /// </summary>
    public string? HostPath(string relativePath, bool allowKernelGlobalFallback = false)
    {
        var rel = relativePath.TrimStart('/');
        if (_isDirectHost) return "/" + rel;
        if (_hostRoot is not null) return $"{_hostRoot}/{rel}";
        return allowKernelGlobalFallback ? "/" + rel : null;
    }

    /// <summary>
    /// Procfs/sysfs-safe text reader: streams until EOF without ever inspecting <c>FileInfo.Length</c>
    /// or pre-allocating from <c>st_size</c> (which is 0 for procfs/sysfs virtual files).
    /// </summary>
    public static string? ReadProcText(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            using var sr = new StreamReader(fs, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, bufferSize: 4096);
            return sr.ReadToEnd();
        }
        catch
        {
            return null;
        }
    }

    private static IReadOnlyList<string> ReadProcLines(string? path)
    {
        var text = ReadProcText(path);
        if (string.IsNullOrEmpty(text)) return Array.Empty<string>();
        return text.Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(l => l.TrimEnd('\r'))
            .ToArray();
    }

    private bool HasHostNamespace
    {
        get
        {
            if (_isDirectHost) return true;
            if (_hostRoot is null) return false;
            var p = HostPath("proc/stat");
            return p is not null && File.Exists(p);
        }
    }

    private string? ResolveMountsSourcePath()
    {
        if (!HasHostNamespace) return null;
        var mountinfo = HostPath("proc/1/mountinfo");
        if (!string.IsNullOrEmpty(ReadProcText(mountinfo))) return mountinfo;
        var mounts = HostPath("proc/1/mounts");
        if (!string.IsNullOrEmpty(ReadProcText(mounts))) return mounts;
        return null;
    }

    private (bool HasAny, string? SourcePath) ProbeSensors()
    {
        var thermalDir = HostPath("sys/class/thermal", allowKernelGlobalFallback: true);
        if (thermalDir is not null && Directory.Exists(thermalDir))
        {
            try
            {
                if (Directory.EnumerateDirectories(thermalDir, "thermal_zone*").Any())
                    return (true, thermalDir);
            }
            catch { }
        }
        var hwmonDir = HostPath("sys/class/hwmon", allowKernelGlobalFallback: true);
        if (hwmonDir is not null && Directory.Exists(hwmonDir))
        {
            try
            {
                if (Directory.EnumerateDirectories(hwmonDir, "hwmon*").Any())
                    return (true, hwmonDir);
            }
            catch { }
        }
        return (false, thermalDir ?? hwmonDir);
    }

    public HostCapabilities GetCapabilities()
    {
        var now = DateTimeOffset.UtcNow;
        lock (_gate)
        {
            if (_cachedCaps is not null && now < _capsExpiresAt)
                return _cachedCaps;
        }
        var caps = ComputeCapabilities();
        lock (_gate)
        {
            _cachedCaps = caps;
            _capsExpiresAt = now.AddMinutes(5);
        }
        return caps;
    }

    private HostCapabilities ComputeCapabilities()
    {
        var linux = OperatingSystem.IsLinux();
        var nsReason = linux && !HasHostNamespace
            ? "Containerized without host root mount (mount host / read-only at /host and set EHDM_HOST_ROOT=/host)"
            : (!linux ? "Requires Linux /proc" : null);

        var cpuPath = HostPath("proc/stat", allowKernelGlobalFallback: true);
        var memPath = HostPath("proc/meminfo", allowKernelGlobalFallback: true);
        var psiPath = HostPath("proc/pressure/cpu", allowKernelGlobalFallback: true);
        var loadPath = HostPath("proc/loadavg", allowKernelGlobalFallback: true);
        var diskPath = HostPath("proc/diskstats", allowKernelGlobalFallback: true);

        var cpuOk = linux && !string.IsNullOrEmpty(ReadProcText(cpuPath));
        var memOk = linux && !string.IsNullOrEmpty(ReadProcText(memPath));
        var psiOk = linux && !string.IsNullOrEmpty(ReadProcText(psiPath));
        var loadOk = linux && !string.IsNullOrEmpty(ReadProcText(loadPath));
        var diskOk = linux && !string.IsNullOrEmpty(ReadProcText(diskPath));

        var mountsPath = linux ? ResolveMountsSourcePath() : null;
        var mountsOk = linux && HasHostNamespace && mountsPath is not null;
        var mountsReason = !linux ? "Requires Linux /proc"
            : !HasHostNamespace ? nsReason
            : mountsOk ? null
            : $"Unable to read {HostPath("proc/1/mountinfo") ?? "proc/1/mountinfo"}";

        var netPath = linux && HasHostNamespace ? HostPath("proc/1/net/dev") : null;
        var netOk = linux && HasHostNamespace && !string.IsNullOrEmpty(ReadProcText(netPath));
        var netReason = !linux ? "Requires Linux /proc"
            : !HasHostNamespace ? nsReason
            : netOk ? null
            : $"Unable to read {netPath ?? "proc/1/net/dev"}";

        var (sensorsOk, sensorsPath) = linux ? ProbeSensors() : (false, null);

        var identityPath = linux && HasHostNamespace ? (HostPath("etc/hostname") ?? HostPath("proc/uptime")) : null;
        var processesPath = linux && HasHostNamespace ? HostPath("proc") : null;

        return new HostCapabilities(
            SourceKind,
            CapabilityField.Create(cpuOk, linux ? "Missing or unreadable proc/stat" : "Requires Linux /proc/stat", cpuPath),
            CapabilityField.Create(memOk, linux ? "Missing or unreadable proc/meminfo" : "Requires Linux /proc/meminfo", memPath),
            CapabilityField.Create(psiOk, linux ? "PSI not enabled or proc/pressure/cpu unreadable" : "Requires Linux", psiPath),
            CapabilityField.Create(loadOk, linux ? "Missing or unreadable proc/loadavg" : "Requires Linux /proc/loadavg", loadPath),
            CapabilityField.Create(diskOk, linux ? "Missing or unreadable proc/diskstats" : "Requires Linux /proc/diskstats", diskPath),
            CapabilityField.Create(mountsOk, mountsReason, mountsPath ?? HostPath("proc/1/mountinfo")),
            CapabilityField.Create(netOk, netReason, netPath),
            CapabilityField.Create(sensorsOk, linux ? "No thermal_zone or hwmon devices under sysfs" : "Requires Linux sysfs", sensorsPath),
            CapabilityField.Create(linux && HasHostNamespace, nsReason, identityPath),
            CapabilityField.Create(linux && HasHostNamespace, nsReason, processesPath));
    }

    public Task<HostMetricsSample> SampleAsync(long hostId, CancellationToken ct)
        => SampleAsync(hostId, includeProcesses: true, ct);

    public Task<HostMetricsSample> SampleAsync(long hostId, bool includeProcesses, CancellationToken ct)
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

            if (caps.Cpu.Available) cpu = ParseCpu(elapsedSec, now);
            if (caps.Memory.Available) mem = ParseMemory();
            if (caps.Pressure.Available) pressure = ParsePressure();
            if (caps.Load.Available) load = ParseLoad();
            if (caps.DiskIo.Available) diskIo = ParseDiskIo(elapsedSec);
            if (caps.Sensors.Available) sensors = ParseSensorsCached(now);

            // Strict correctness rule: never substitute container-relative values for host-namespace-scoped metrics.
            if (caps.Mounts.Available) mounts = ParseMountsCached(now);
            if (caps.Network.Available) network = ParseNetwork(elapsedSec, now);
            if (caps.Identity.Available) identity = ParseIdentity();
            if (includeProcesses && caps.Processes.Available) processes = ParseProcessesCached(mem?.TotalBytes ?? 0, now);

            _delta.Timestamp = now;
        }

        return Task.FromResult(new HostMetricsSample(
            hostId, now, caps, cpu, mem, pressure, load, diskIo, mounts, network, sensors, identity, processes));
    }

    /// <summary>Populates <see cref="HostMetricsSample.Processes"/> on demand without re-sampling CPU/mem/disk/net.</summary>
    public HostMetricsSample WithProcesses(HostMetricsSample sample)
    {
        if (sample.Processes is not null || !sample.Capabilities.Processes.Available)
            return sample;
        var now = DateTimeOffset.UtcNow;
        IReadOnlyList<HostProcessSample>? procs;
        lock (_gate)
        {
            procs = ParseProcessesCached(sample.Mem?.TotalBytes ?? 0, now);
        }
        return sample with { Processes = procs };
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

    private const int AT_FDCWD = -100;
    private const uint STATX_BASIC_STATS = 0x000007ffu;
    private const ulong ST_RDONLY = 1;

    [DllImport("libc", SetLastError = true, EntryPoint = "kill")]
    private static extern int Kill(int pid, int sig);

    [DllImport("libc", SetLastError = true, EntryPoint = "statx")]
    private static extern int StatX(int dirfd, string pathname, int flags, uint mask, out StatXBuf buf);

    [StructLayout(LayoutKind.Explicit, Size = 256)]
    private struct StatXBuf
    {
        [FieldOffset(0)] public uint stx_mask;
        [FieldOffset(136)] public uint stx_dev_major;
        [FieldOffset(140)] public uint stx_dev_minor;
    }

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

    public static StatDevResult DefaultStatDev(string path)
    {
        if (StatX(AT_FDCWD, path, 0, STATX_BASIC_STATS, out var buf) != 0)
            return new StatDevResult(false, 0, 0, Marshal.GetLastPInvokeError());
        return new StatDevResult(true, buf.stx_dev_major, buf.stx_dev_minor, 0);
    }

    public static StatVfsResult DefaultStatVfs(string path)
    {
        if (StatVfs(path, out var st) != 0)
            return new StatVfsResult(false, 0, 0, 0, 0, 0, 0, 0, 0, Marshal.GetLastPInvokeError());
        var bsize = st.f_frsize > 0 ? st.f_frsize : st.f_bsize;
        return new StatVfsResult(true, bsize, st.f_blocks, st.f_bfree, st.f_bavail, st.f_files, st.f_ffree, st.f_fsid, st.f_flag, 0);
    }

    private HostCpuSample? ParseCpu(double elapsedSec, DateTimeOffset now)
    {
        try
        {
            var lines = ReadProcLines(HostPath("proc/stat", allowKernelGlobalFallback: true));
            if (lines.Count == 0) return null;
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

            var (phys, log, model, mhz) = ParseCpuInfo(now);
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

    private (int Physical, int Logical, string? Model, double? Mhz) ParseCpuInfo(DateTimeOffset now)
    {
        try
        {
            if (_staticCpuInfo is { } cached)
            {
                if (now >= _mhzExpiresAt)
                {
                    _mhzExpiresAt = now.AddSeconds(30);
                    var khzText = ReadProcText(HostPath("sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq", allowKernelGlobalFallback: true))?.Trim();
                    if (double.TryParse(khzText, NumberStyles.Float, CultureInfo.InvariantCulture, out var khz) && khz > 0)
                        _cachedMhz = Math.Round(khz / 1000.0, 0);
                }
                return (cached.Physical, cached.Logical, cached.Model, _cachedMhz);
            }

            var lines = ReadProcLines(HostPath("proc/cpuinfo", allowKernelGlobalFallback: true));
            if (lines.Count == 0) return (1, Environment.ProcessorCount, null, null);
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
            var info = (Math.Max(1, physIds.Count), Math.Max(1, logical), model);
            _staticCpuInfo = info;
            _cachedMhz = mhz;
            _mhzExpiresAt = now.AddSeconds(30);
            return (info.Item1, info.Item2, info.Item3, mhz);
        }
        catch { return (1, Environment.ProcessorCount, null, null); }
    }

    private HostMemorySample? ParseMemory()
    {
        try
        {
            var lines = ReadProcLines(HostPath("proc/meminfo", allowKernelGlobalFallback: true));
            if (lines.Count == 0) return null;
            var map = new Dictionary<string, long>(StringComparer.Ordinal);
            foreach (var line in lines)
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
            static (double? Some10, double? Some60, double? Full10) ReadPsi(string? path)
            {
                var lines = ReadProcLines(path);
                if (lines.Count == 0) return (null, null, null);
                double? s10 = null, s60 = null, f10 = null;
                foreach (var line in lines)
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

            var cpu = ReadPsi(HostPath("proc/pressure/cpu", allowKernelGlobalFallback: true));
            var mem = ReadPsi(HostPath("proc/pressure/memory", allowKernelGlobalFallback: true));
            var io = ReadPsi(HostPath("proc/pressure/io", allowKernelGlobalFallback: true));
            return new HostPressureSample(cpu.Some10, cpu.Some60, mem.Some10, mem.Full10, io.Some10, io.Full10);
        }
        catch { return null; }
    }

    private HostLoadSample? ParseLoad()
    {
        try
        {
            var text = ReadProcText(HostPath("proc/loadavg", allowKernelGlobalFallback: true));
            if (string.IsNullOrWhiteSpace(text)) return null;
            var raw = text.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (raw.Length < 4) return null;
            double.TryParse(raw[0], NumberStyles.Float, CultureInfo.InvariantCulture, out var l1);
            double.TryParse(raw[1], NumberStyles.Float, CultureInfo.InvariantCulture, out var l5);
            double.TryParse(raw[2], NumberStyles.Float, CultureInfo.InvariantCulture, out var l15);
            var thr = raw[3].Split('/');
            int.TryParse(thr.ElementAtOrDefault(0), out var running);
            int.TryParse(thr.ElementAtOrDefault(1), out var total);
            if (!_cachedPidMax.HasValue)
            {
                var pidMaxVal = 32768;
                var pidMaxText = ReadProcText(HostPath("proc/sys/kernel/pid_max", allowKernelGlobalFallback: true));
                if (!string.IsNullOrWhiteSpace(pidMaxText))
                    int.TryParse(pidMaxText.Trim(), out pidMaxVal);
                _cachedPidMax = pidMaxVal;
            }
            return new HostLoadSample(l1, l5, l15, running, total, _cachedPidMax.Value);
        }
        catch { return null; }
    }

    private IReadOnlyList<HostDiskIoSample>? ParseDiskIo(double elapsedSec)
    {
        try
        {
            var lines = ReadProcLines(HostPath("proc/diskstats", allowKernelGlobalFallback: true));
            if (lines.Count == 0) return null;
            var result = new List<HostDiskIoSample>();
            var next = new Dictionary<string, (long Reads, long Writes, long ReadSectors, long WriteSectors, long IoMs, long WeightedMs)>(StringComparer.Ordinal);
            foreach (var line in lines)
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

    private static readonly HashSet<string> DroppedFsTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "proc", "sysfs", "cgroup", "cgroup2", "devpts", "mqueue", "tmpfs", "devtmpfs",
        "overlay", "shm", "autofs", "securityfs", "debugfs", "tracefs", "pstore", "bpf",
        "configfs", "fusectl", "hugetlbfs", "rpc_pipefs", "nsfs", "ramfs", "squashfs",
        "binfmt_misc", "efivarfs", "fuse.lxcfs", "fuse.portal", "sunrpc", "selinuxfs"
    };

    private static readonly HashSet<string> AllowedFsTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "ext4", "ext3", "ext2", "xfs", "btrfs", "zfs", "vfat", "exfat",
        "ntfs", "ntfs3", "nfs", "nfs4", "cifs", "smb3", "f2fs", "fuseblk"
    };

    public static string UnescapeMountField(string raw)
    {
        if (string.IsNullOrEmpty(raw) || !raw.Contains('\\')) return raw;
        var sb = new StringBuilder(raw.Length);
        for (int i = 0; i < raw.Length; i++)
        {
            if (raw[i] == '\\' && i + 3 < raw.Length
                && raw[i + 1] is >= '0' and <= '7'
                && raw[i + 2] is >= '0' and <= '7'
                && raw[i + 3] is >= '0' and <= '7')
            {
                var oct = ((raw[i + 1] - '0') << 6) | ((raw[i + 2] - '0') << 3) | (raw[i + 3] - '0');
                sb.Append((char)oct);
                i += 3;
            }
            else
            {
                sb.Append(raw[i]);
            }
        }
        return sb.ToString();
    }

    public sealed record ParsedMountEntry(string MountPoint, string Source, string FsType, string Options, string MajorMinor);

    public static IReadOnlyList<ParsedMountEntry> ParseMountInfoLines(IEnumerable<string> lines)
    {
        var entries = new List<ParsedMountEntry>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var line in lines)
        {
            var p = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (p.Length < 10) continue;
            var sep = Array.IndexOf(p, "-");
            if (sep < 6 || sep + 2 >= p.Length) continue;

            var majorMinor = p[2];
            var mnt = UnescapeMountField(p[4]);
            var opts = p[5];
            var fstype = p[sep + 1];
            var source = UnescapeMountField(p[sep + 2]);

            if (!ShouldIncludeMount(fstype, source)) continue;
            if (!seen.Add(mnt)) continue;
            entries.Add(new ParsedMountEntry(mnt, source, fstype, opts, majorMinor));
        }
        return entries;
    }

    public static IReadOnlyList<ParsedMountEntry> ParseProcMountsLines(IEnumerable<string> lines)
    {
        var entries = new List<ParsedMountEntry>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var line in lines)
        {
            var p = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (p.Length < 4) continue;
            var source = UnescapeMountField(p[0]);
            var mnt = UnescapeMountField(p[1]);
            var fstype = p[2];
            var opts = p[3];

            if (!ShouldIncludeMount(fstype, source)) continue;
            if (!seen.Add(mnt)) continue;
            entries.Add(new ParsedMountEntry(mnt, source, fstype, opts, ""));
        }
        return entries;
    }

    private static bool ShouldIncludeMount(string fstype, string source)
    {
        if (DroppedFsTypes.Contains(fstype) || fstype.StartsWith("cgroup", StringComparison.OrdinalIgnoreCase))
            return false;
        if (AllowedFsTypes.Contains(fstype)) return true;
        return source.StartsWith("/dev/", StringComparison.Ordinal);
    }

    private static bool IsReadOnlyMount(string? options, string? fsType)
    {
        if (string.Equals(fsType, "squashfs", StringComparison.OrdinalIgnoreCase))
            return true;
        if (string.IsNullOrWhiteSpace(options))
            return false;
        foreach (var opt in options.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (string.Equals(opt, "ro", StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private IReadOnlyList<HostMountSample>? ParseMountsCached(DateTimeOffset now)
    {
        if (_cachedMounts is not null && now < _mountsExpiresAt)
            return _cachedMounts;
        var fresh = ParseMounts();
        _cachedMounts = fresh;
        _mountsExpiresAt = now.AddSeconds(30);
        return fresh;
    }

    private IReadOnlyList<HostMountSample>? ParseMounts()
    {
        var mountInfoPath = HostPath("proc/1/mountinfo");
        var mountInfoLines = ReadProcLines(mountInfoPath);
        IReadOnlyList<ParsedMountEntry> parsed;
        if (mountInfoLines.Count > 0)
        {
            parsed = ParseMountInfoLines(mountInfoLines);
        }
        else
        {
            var mountsLines = ReadProcLines(HostPath("proc/1/mounts"));
            if (mountsLines.Count == 0) return null;
            parsed = ParseProcMountsLines(mountsLines);
        }

        try
        {
            var list = new List<HostMountSample>(parsed.Count);
            foreach (var entry in parsed)
            {
                var isReadOnly = IsReadOnlyMount(entry.Options, entry.FsType);
                var candidates = BuildMountProbeCandidates(entry.MountPoint);
                HostMountSample? resolved = null;
                string? failureReason = null;

                foreach (var candidatePath in candidates)
                {
                    var dev = _statDev(candidatePath);
                    if (!dev.Ok)
                    {
                        _log?.LogDebug(
                            "Mount {MountPoint}: statx({Candidate}) failed errno={Errno} (expected {Expected})",
                            entry.MountPoint, candidatePath, dev.Errno, entry.MajorMinor);
                        failureReason ??= dev.Errno == 13
                            ? $"submount not visible through bind (permission denied on {candidatePath})"
                            : $"Mount path not accessible at {candidatePath} (errno {dev.Errno})";
                        continue;
                    }

                    var actualDev = $"{dev.Major}:{dev.Minor}";
                    if (!string.IsNullOrEmpty(entry.MajorMinor)
                        && !string.Equals(actualDev, entry.MajorMinor, StringComparison.Ordinal))
                    {
                        _log?.LogDebug(
                            "Mount {MountPoint}: candidate={Candidate} st_dev={Actual} != expected={Expected}; rejecting",
                            entry.MountPoint, candidatePath, actualDev, entry.MajorMinor);
                        failureReason = $"submount not visible through bind (expected {entry.MajorMinor}, saw {actualDev})";
                        continue;
                    }

                    var vfs = _statVfs(candidatePath);
                    if (!vfs.Ok)
                    {
                        _log?.LogDebug(
                            "Mount {MountPoint}: statvfs({Candidate}) failed errno={Errno}",
                            entry.MountPoint, candidatePath, vfs.Errno);
                        failureReason = $"statvfs failed (errno {vfs.Errno})";
                        break;
                    }

                    var resolvedSample = BuildResolvedMountSample(entry, isReadOnly, actualDev, vfs, candidatePath);
                    if (resolvedSample is null)
                    {
                        failureReason = "statvfs reported 0 blocks";
                        break;
                    }
                    resolved = resolvedSample;
                    break;
                }

                if (resolved is not null)
                {
                    list.Add(resolved);
                }
                else
                {
                    list.Add(new HostMountSample(
                        entry.MountPoint, entry.Source, entry.FsType,
                        SizeBytes: null, UsedBytes: null, AvailBytes: null,
                        UsedPercent: null, InodePercent: null,
                        Warn: false, Crit: false,
                        Options: entry.Options, MajorMinor: entry.MajorMinor,
                        Usage: null, UsageReason: failureReason ?? "submount not visible through bind",
                        FsId: null, IdentityVerified: false, ReadOnly: isReadOnly));
                }
            }

            // P7.2 Candidate B: when HostRoot bind probes fail st_dev verification (e.g. Snap Docker),
            // query the host mount namespace through the short-lived --host-stat helper container.
            if (!_isDirectHost && _mountHelper is not null)
            {
                var unresolvedIndices = new List<int>();
                var unresolvedPaths = new List<string>();
                for (int i = 0; i < list.Count; i++)
                {
                    if (list[i].Usage is null)
                    {
                        unresolvedIndices.Add(i);
                        unresolvedPaths.Add(parsed[i].MountPoint);
                    }
                }

                if (unresolvedPaths.Count > 0)
                {
                    var (helperResults, helperError) = _mountHelper(unresolvedPaths);
                    foreach (var idx in unresolvedIndices)
                    {
                        var entry = parsed[idx];
                        var current = list[idx];
                        if (helperResults is not null && helperResults.TryGetValue(entry.MountPoint, out var probe))
                        {
                            if (!probe.DevOk)
                            {
                                list[idx] = current with
                                {
                                    UsageReason = $"{current.UsageReason}; host-namespace helper statx failed (errno {probe.DevErrno})"
                                };
                                continue;
                            }

                            var actualDev = $"{probe.Major}:{probe.Minor}";
                            if (!string.IsNullOrEmpty(entry.MajorMinor)
                                && !string.Equals(actualDev, entry.MajorMinor, StringComparison.Ordinal))
                            {
                                list[idx] = current with
                                {
                                    UsageReason = $"{current.UsageReason}; host-namespace helper st_dev mismatch (expected {entry.MajorMinor}, saw {actualDev})"
                                };
                                continue;
                            }

                            if (!probe.VfsOk)
                            {
                                list[idx] = current with
                                {
                                    UsageReason = $"{current.UsageReason}; host-namespace helper statvfs failed (errno {probe.VfsErrno})"
                                };
                                continue;
                            }

                            var vfs = new StatVfsResult(
                                true, probe.BlockSize, probe.Blocks, probe.BlocksFree, probe.BlocksAvail,
                                probe.Files, probe.FilesFree, probe.FsId, probe.Flags, 0);
                            var resolvedByHelper = BuildResolvedMountSample(
                                entry, current.ReadOnly, actualDev, vfs, $"nsenter:/proc/1/root{entry.MountPoint}");
                            if (resolvedByHelper is not null)
                                list[idx] = resolvedByHelper;
                        }
                        else if (!string.IsNullOrWhiteSpace(helperError))
                        {
                            list[idx] = current with
                            {
                                UsageReason = $"{current.UsageReason}; {helperError}"
                            };
                        }
                    }
                }
            }

            return list;
        }
        catch { return null; }
    }

    private HostMountSample? BuildResolvedMountSample(
        ParsedMountEntry entry, bool isReadOnly, string actualDev, StatVfsResult vfs, string resolvedPath)
    {
        if (vfs.Blocks == 0)
            return null;

        var ro = isReadOnly || (vfs.Flags & ST_RDONLY) != 0;
        var size = (long)(vfs.Blocks * vfs.BlockSize);
        var avail = (long)(vfs.BlocksAvail * vfs.BlockSize);
        var free = (long)(vfs.BlocksFree * vfs.BlockSize);
        var used = Math.Max(0, size - free);
        var denom = used + avail;
        var usedPct = denom > 0 ? Math.Round(used * 100.0 / denom, 2) : 0;

        long? inodesTotal = null;
        long? inodesUsed = null;
        double? inodePct = null;
        if (vfs.Files > 0)
        {
            inodesTotal = (long)vfs.Files;
            inodesUsed = (long)(vfs.Files >= vfs.FilesFree ? vfs.Files - vfs.FilesFree : 0);
            inodePct = Math.Round(inodesUsed.Value * 100.0 / vfs.Files, 2);
        }

        var fsId = vfs.FsId != 0 ? $"0x{vfs.FsId:x}" : actualDev;
        var identityVerified = !string.IsNullOrEmpty(entry.MajorMinor) || _isDirectHost;

        _log?.LogDebug(
            "Mount {MountPoint}: resolved={Candidate} st_dev={Actual} expected={Expected} f_fsid={FsId} ro={ReadOnly}",
            entry.MountPoint, resolvedPath, actualDev, entry.MajorMinor, fsId, ro);

        var usage = new HostMountUsage(size, used, avail, usedPct, inodesTotal, inodesUsed, inodePct, fsId);
        var canAlert = identityVerified && !ro && !string.Equals(entry.FsType, "squashfs", StringComparison.OrdinalIgnoreCase);

        return new HostMountSample(
            entry.MountPoint, entry.Source, entry.FsType,
            size, used, avail, usedPct, inodePct,
            canAlert && usedPct >= 85, canAlert && usedPct >= 92,
            entry.Options, entry.MajorMinor,
            usage, UsageReason: null,
            FsId: fsId, IdentityVerified: identityVerified, ReadOnly: ro);
    }

    private IReadOnlyList<string> BuildMountProbeCandidates(string mountPoint)
    {
        if (_isDirectHost)
            return new[] { mountPoint };
        if (_hostRoot is null)
            return Array.Empty<string>();
        var suffix = mountPoint == "/" ? "" : mountPoint;
        // Candidate A: host mount namespace via /proc/1/root; Candidate B: direct /host bind.
        // Both are gated by st_dev == mountinfo major:minor so a wrong filesystem is never reported.
        return new[]
        {
            $"{_hostRoot}/proc/1/root{suffix}",
            string.IsNullOrEmpty(suffix) ? _hostRoot : $"{_hostRoot}{suffix}"
        };
    }

    public static string ClassifyInterfaceRole(string iface, string? sysNetDir = null)
    {
        if (string.Equals(iface, "lo", StringComparison.Ordinal)) return "loopback";
        if (iface.StartsWith("veth", StringComparison.Ordinal)) return "veth";
        if (iface.StartsWith("docker", StringComparison.Ordinal)
            || iface.StartsWith("podman", StringComparison.Ordinal)
            || iface.StartsWith("cni", StringComparison.Ordinal)
            || iface.StartsWith("flannel", StringComparison.Ordinal)
            || iface.StartsWith("cali", StringComparison.Ordinal)
            || iface.StartsWith("cilium", StringComparison.Ordinal)
            || string.Equals(iface, "hassio", StringComparison.Ordinal))
            return "container";
        if (iface.StartsWith("br-", StringComparison.Ordinal)
            || iface.StartsWith("virbr", StringComparison.Ordinal)
            || iface.StartsWith("vmbr", StringComparison.Ordinal)
            || (sysNetDir is not null && Directory.Exists(Path.Combine(sysNetDir, "bridge"))))
            return "bridge";
        if (sysNetDir is not null && Directory.Exists(Path.Combine(sysNetDir, "device")))
            return "physical";
        if (iface.StartsWith("en", StringComparison.Ordinal)
            || iface.StartsWith("eth", StringComparison.Ordinal)
            || iface.StartsWith("wl", StringComparison.Ordinal)
            || iface.StartsWith("ww", StringComparison.Ordinal)
            || iface.StartsWith("bond", StringComparison.Ordinal))
            return "physical";
        return "bridge";
    }

    private IReadOnlyList<HostNetworkSample>? ParseNetwork(double elapsedSec, DateTimeOffset now)
    {
        // IMPORTANT: /proc/net is a symlink to self/net (the container's network namespace).
        // Reading proc/1/net/dev reads PID 1's (the host's) network namespace.
        var netDevPath = HostPath("proc/1/net/dev");
        var lines = ReadProcLines(netDevPath);
        if (lines.Count <= 2) return null;
        try
        {
            var refreshMeta = _cachedNetMeta is null || now >= _netMetaExpiresAt;
            if (refreshMeta)
            {
                _cachedDefaultIface = ReadDefaultRouteInterface();
                _cachedNetMeta = new Dictionary<string, (string OperState, int? Speed, int? Mtu, string? Address, string Role)>(StringComparer.Ordinal);
                _netMetaExpiresAt = now.AddSeconds(30);
            }
            var defaultIface = _cachedDefaultIface;
            var metaCache = _cachedNetMeta!;
            var list = new List<HostNetworkSample>();
            var next = new Dictionary<string, (long RxBytes, long TxBytes, long RxPkts, long TxPkts)>(StringComparer.Ordinal);
            foreach (var line in lines.Skip(2))
            {
                var colon = line.IndexOf(':');
                if (colon <= 0) continue;
                var iface = line[..colon].Trim();
                var p = line[(colon + 1)..].Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (p.Length < 12) continue;

                long.TryParse(p[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out var rxBytes);
                long.TryParse(p[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out var rxPkts);
                long.TryParse(p[2], NumberStyles.Integer, CultureInfo.InvariantCulture, out var rxErr);
                long.TryParse(p[3], NumberStyles.Integer, CultureInfo.InvariantCulture, out var rxDrop);
                long.TryParse(p[8], NumberStyles.Integer, CultureInfo.InvariantCulture, out var txBytes);
                long.TryParse(p[9], NumberStyles.Integer, CultureInfo.InvariantCulture, out var txPkts);
                long.TryParse(p[10], NumberStyles.Integer, CultureInfo.InvariantCulture, out var txErr);
                long.TryParse(p[11], NumberStyles.Integer, CultureInfo.InvariantCulture, out var txDrop);

                next[iface] = (rxBytes, txBytes, rxPkts, txPkts);
                double rxBps = 0, txBps = 0, rxPps = 0, txPps = 0;
                if (elapsedSec > 0 && _delta.NetCounters.TryGetValue(iface, out var prev))
                {
                    rxBps = Math.Round(Math.Max(0, rxBytes - prev.RxBytes) / elapsedSec, 1);
                    txBps = Math.Round(Math.Max(0, txBytes - prev.TxBytes) / elapsedSec, 1);
                    rxPps = Math.Round(Math.Max(0, rxPkts - prev.RxPkts) / elapsedSec, 1);
                    txPps = Math.Round(Math.Max(0, txPkts - prev.TxPkts) / elapsedSec, 1);
                }

                if (!metaCache.TryGetValue(iface, out var meta))
                {
                    var oper = "unknown";
                    int? speed = null;
                    int? mtu = null;
                    string? address = null;
                    var sysNet = HostPath($"sys/class/net/{iface}");
                    if (sysNet is not null && Directory.Exists(sysNet))
                    {
                        var operText = ReadProcText(Path.Combine(sysNet, "operstate"))?.Trim();
                        if (!string.IsNullOrEmpty(operText)) oper = operText;
                        var speedText = ReadProcText(Path.Combine(sysNet, "speed"))?.Trim();
                        if (int.TryParse(speedText, NumberStyles.Integer, CultureInfo.InvariantCulture, out var sp) && sp > 0)
                            speed = sp;
                        var mtuText = ReadProcText(Path.Combine(sysNet, "mtu"))?.Trim();
                        if (int.TryParse(mtuText, NumberStyles.Integer, CultureInfo.InvariantCulture, out var m) && m > 0)
                            mtu = m;
                        var addrText = ReadProcText(Path.Combine(sysNet, "address"))?.Trim();
                        if (!string.IsNullOrEmpty(addrText)) address = addrText;
                    }
                    var role = ClassifyInterfaceRole(iface, sysNet);
                    meta = (oper, speed, mtu, address, role);
                    metaCache[iface] = meta;
                }

                list.Add(new HostNetworkSample(iface, rxBps, txBps, rxPps, txPps, rxErr, txErr, rxDrop, txDrop,
                    meta.Speed, meta.OperState,
                    string.Equals(iface, defaultIface, StringComparison.Ordinal), meta.Role, meta.Mtu, meta.Address));
            }
            _delta.NetCounters = next;
            return list;
        }
        catch { return null; }
    }

    private string? ReadDefaultRouteInterface()
    {
        var routeLines = ReadProcLines(HostPath("proc/1/net/route"));
        foreach (var line in routeLines.Skip(1))
        {
            var p = line.Split(new[] { '\t', ' ' }, StringSplitOptions.RemoveEmptyEntries);
            if (p.Length >= 2 && p[1] == "00000000") return p[0].Trim();
        }
        var ipv6Lines = ReadProcLines(HostPath("proc/1/net/ipv6_route"));
        foreach (var line in ipv6Lines)
        {
            var p = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (p.Length >= 10 && p[0] == "00000000000000000000000000000000" && p[1] == "00" && p[9] != "lo")
                return p[9].Trim();
        }
        return null;
    }

    private IReadOnlyList<HostSensorSample>? ParseSensorsCached(DateTimeOffset now)
    {
        if (_cachedSensors is not null && now < _sensorsExpiresAt)
            return _cachedSensors;
        var fresh = ParseSensors();
        _cachedSensors = fresh;
        _sensorsExpiresAt = now.AddSeconds(10);
        return fresh;
    }

    private IReadOnlyList<HostSensorSample>? ParseSensors()
    {
        var list = new List<HostSensorSample>();
        try
        {
            var thermalDir = HostPath("sys/class/thermal", allowKernelGlobalFallback: true);
            if (thermalDir is not null && Directory.Exists(thermalDir))
            {
                foreach (var dir in Directory.GetDirectories(thermalDir, "thermal_zone*"))
                {
                    var tempRaw = ReadProcText(Path.Combine(dir, "temp"))?.Trim();
                    if (tempRaw is null || !double.TryParse(tempRaw, NumberStyles.Float, CultureInfo.InvariantCulture, out var milli))
                        continue;
                    var name = ReadProcText(Path.Combine(dir, "type"))?.Trim();
                    if (string.IsNullOrEmpty(name)) name = Path.GetFileName(dir);
                    list.Add(new HostSensorSample(name, "thermal", Math.Round(milli / 1000.0, 1), null, null));
                }
            }
            var hwmonDir = HostPath("sys/class/hwmon", allowKernelGlobalFallback: true);
            if (hwmonDir is not null && Directory.Exists(hwmonDir))
            {
                foreach (var dir in Directory.GetDirectories(hwmonDir, "hwmon*"))
                {
                    var chipName = ReadProcText(Path.Combine(dir, "name"))?.Trim();
                    if (string.IsNullOrEmpty(chipName)) chipName = Path.GetFileName(dir);
                    foreach (var input in Directory.GetFiles(dir, "temp*_input"))
                    {
                        var valRaw = ReadProcText(input)?.Trim();
                        if (valRaw is null || !double.TryParse(valRaw, NumberStyles.Float, CultureInfo.InvariantCulture, out var milli))
                            continue;
                        var prefix = input[..^"_input".Length];
                        var lbl = ReadProcText(prefix + "_label")?.Trim();
                        if (string.IsNullOrEmpty(lbl)) lbl = Path.GetFileName(prefix);
                        var maxRaw = ReadProcText(prefix + "_max")?.Trim();
                        double? high = maxRaw is not null && double.TryParse(maxRaw, NumberStyles.Float, CultureInfo.InvariantCulture, out var mx) ? Math.Round(mx / 1000.0, 1) : null;
                        var critRaw = ReadProcText(prefix + "_crit")?.Trim();
                        double? crit = critRaw is not null && double.TryParse(critRaw, NumberStyles.Float, CultureInfo.InvariantCulture, out var cr) ? Math.Round(cr / 1000.0, 1) : null;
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
            var upText = ReadProcText(HostPath("proc/uptime", allowKernelGlobalFallback: true));
            if (!string.IsNullOrWhiteSpace(upText))
            {
                var upRaw = upText.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (upRaw.Length > 0 && double.TryParse(upRaw[0], NumberStyles.Float, CultureInfo.InvariantCulture, out var u))
                    uptimeSec = (long)u;
            }
            if (_staticIdentity is null)
            {
                var kernel = ReadProcText(HostPath("proc/sys/kernel/osrelease", allowKernelGlobalFallback: true))?.Trim();
                var hostname = ReadProcText(HostPath("etc/hostname"))?.Trim();
                if (string.IsNullOrEmpty(hostname) && _isDirectHost) hostname = Environment.MachineName;

                string? distro = null;
                foreach (var l in ReadProcLines(HostPath("etc/os-release")))
                {
                    if (l.StartsWith("PRETTY_NAME=", StringComparison.Ordinal))
                    {
                        distro = l["PRETTY_NAME=".Length..].Trim().Trim('"');
                        break;
                    }
                }
                _staticIdentity = (kernel, distro, hostname);
            }
            var (k, d, h) = _staticIdentity.Value;
            var bootTime = uptimeSec > 0 ? DateTimeOffset.UtcNow.AddSeconds(-uptimeSec) : (DateTimeOffset?)null;
            return new HostIdentitySample(uptimeSec, k, d, h, null, bootTime);
        }
        catch { return null; }
    }

    private IReadOnlyList<HostProcessSample>? ParseProcessesCached(long totalMemBytes, DateTimeOffset now)
    {
        if (_cachedProcesses is not null && now < _processesExpiresAt)
            return _cachedProcesses;
        var fresh = ParseProcesses(totalMemBytes, now);
        _cachedProcesses = fresh;
        _processesExpiresAt = now.AddSeconds(3);
        return fresh;
    }

    private IReadOnlyList<HostProcessSample>? ParseProcesses(long totalMemBytes, DateTimeOffset now)
    {
        var procRoot = HostPath("proc");
        if (procRoot is null || !Directory.Exists(procRoot)) return null;
        try
        {
            var uidMap = ReadPasswdUsersCached(now);
            var rawList = new List<(int Pid, int Ppid, string Dir, string Name, string State, double CpuPct, double MemPct, long RssBytes, int Threads, long StartTicks)>();
            var nextTicks = new Dictionary<int, long>();
            var pageSize = Environment.SystemPageSize;
            var cpuTotal = Math.Max(1L, _delta.TotalCpuTicks);

            foreach (var dir in Directory.EnumerateDirectories(procRoot))
            {
                if (!int.TryParse(Path.GetFileName(dir), out var pid)) continue;
                try
                {
                    var statRaw = ReadProcText(Path.Combine(dir, "stat"));
                    if (string.IsNullOrEmpty(statRaw)) continue;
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

                    rawList.Add((pid, ppid, dir, name, state, cpuPct, memPct, rssBytes, threads, startTicks));
                }
                catch { /* process exited mid-scan */ }
            }
            _delta.ProcCpuTicks = nextTicks;

            // Only read /proc/<pid>/status (Uid) for the Top 50 processes instead of every PID on the host.
            var top = rawList.OrderByDescending(p => p.CpuPct).ThenByDescending(p => p.RssBytes).Take(50);
            var result = new List<HostProcessSample>(50);
            foreach (var p in top)
            {
                var user = "root";
                foreach (var sl in ReadProcLines(Path.Combine(p.Dir, "status")))
                {
                    if (!sl.StartsWith("Uid:", StringComparison.Ordinal)) continue;
                    var uidStr = sl[4..].Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
                    if (uidStr is not null && uidMap.TryGetValue(uidStr, out var uname)) user = uname;
                    else if (uidStr is not null) user = uidStr;
                    break;
                }
                result.Add(new HostProcessSample(p.Pid, p.Ppid, p.Name, user, p.State, p.CpuPct, p.MemPct, p.RssBytes, p.Threads, p.StartTicks));
            }
            return result;
        }
        catch { return null; }
    }

    private Dictionary<string, string> ReadPasswdUsersCached(DateTimeOffset now)
    {
        if (_cachedUidMap is not null && now < _uidMapExpiresAt)
            return _cachedUidMap;
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var l in ReadProcLines(HostPath("etc/passwd")))
        {
            var p = l.Split(':');
            if (p.Length >= 3) map[p[2]] = p[0];
        }
        _cachedUidMap = map;
        _uidMapExpiresAt = now.AddMinutes(5);
        return map;
    }
}

/// <summary>Queries a remote DockManager agent (<c>--agent</c>) over its existing mTLS HTTP channel.</summary>
public sealed class AgentHostMetricsSource : IHostMetricsSource
{
    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web);
    private readonly DockerHost _host;
    private readonly DockerClientFactory _factory;

    public AgentHostMetricsSource(DockerHost host, DockerClientFactory factory)
    {
        _host = host;
        _factory = factory;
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
        var client = await _factory.GetAsync(_host.Id, ct).ConfigureAwait(false);
        var json = await client.GetRawAsync("/agent/host-metrics", ct).ConfigureAwait(false);
        var sample = JsonSerializer.Deserialize<HostMetricsSample>(json, WebJson)
            ?? throw new InvalidOperationException("Invalid agent host-metrics payload.");
        return sample with { HostId = hostId };
    }

    public async Task<bool> SignalProcessAsync(int pid, string signal, CancellationToken ct)
    {
        var client = await _factory.GetAsync(_host.Id, ct).ConfigureAwait(false);
        var payload = JsonSerializer.Serialize(new { signal });
        var resp = await client.PostRawAsync($"/agent/processes/{pid}/signal", payload, ct).ConfigureAwait(false);
        using var doc = JsonDocument.Parse(resp);
        return doc.RootElement.TryGetProperty("ok", out var ok) && ok.GetBoolean();
    }
}

/// <summary>
/// P7.2 Candidate B: runs DockManager's own image in a short-lived <c>--pid=host --privileged</c> container
/// (<c>--host-stat &lt;mounts...&gt;</c>) via the local Docker socket when Snap-packaged Docker hides host submounts
/// from the <c>/host</c> bind. Results are cached for 30 s (errors for 60 s) so 2 s sampling ticks never spam Docker.
/// Disable with <c>EHDM_HOST_MOUNT_HELPER=false</c>.
/// </summary>
public sealed class DockerHostMountHelper
{
    public const string HelperNamePrefix = "eh-dockmanager-mstat-";
    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web);
    private readonly DockerClientFactory _docker;
    private readonly ILogger _log;
    private readonly TimeSpan _cacheTtl = TimeSpan.FromSeconds(30);
    private readonly TimeSpan _errorBackoff = TimeSpan.FromSeconds(60);
    private readonly TimeSpan _probeTimeout;
    private readonly object _gate = new();
    private Dictionary<string, HostMountStatProbe>? _cached;
    private string? _lastError;
    private DateTimeOffset _expiresAt = DateTimeOffset.MinValue;
    private DateTimeOffset _lastSweepUtc = DateTimeOffset.MinValue;
    private int _needsSweep;
    private int _refreshRunning;
    private string? _selfImageId;

    public DockerHostMountHelper(DockerClientFactory docker, ILogger log, TimeSpan? probeTimeout = null)
    {
        _docker = docker;
        _log = log;
        _probeTimeout = probeTimeout ?? TimeSpan.FromSeconds(15);
    }

    public static bool IsEnabled()
    {
        var val = Environment.GetEnvironmentVariable("EHDM_HOST_MOUNT_HELPER");
        if (string.IsNullOrWhiteSpace(val)) return true;
        return !val.Trim().Equals("false", StringComparison.OrdinalIgnoreCase)
               && !val.Trim().Equals("0", StringComparison.OrdinalIgnoreCase)
               && !val.Trim().Equals("off", StringComparison.OrdinalIgnoreCase);
    }

    public (IReadOnlyDictionary<string, HostMountStatProbe>? Results, string? Error) Probe(IReadOnlyList<string> mountPoints)
    {
        if (!IsEnabled())
            return (null, "host-namespace helper disabled (EHDM_HOST_MOUNT_HELPER=false)");

        var now = DateTimeOffset.UtcNow;
        lock (_gate)
        {
            if (now < _expiresAt)
                return (_cached, _lastError);
        }

        // Kick off an async refresh if one isn't already running; wait briefly on cold start
        // so the very first boot/API sample can already carry real numbers without blocking 2 s ticks.
        if (Interlocked.CompareExchange(ref _refreshRunning, 1, 0) == 0)
        {
            var refreshTask = Task.Run(() => RefreshAsync(mountPoints));
            try { refreshTask.Wait(TimeSpan.FromSeconds(4)); }
            catch { /* refresh continues in background */ }
        }

        lock (_gate)
        {
            return (_cached, _lastError ?? (_cached is null ? "host-namespace helper warming up" : null));
        }
    }

    private async Task RefreshAsync(IReadOnlyList<string> mountPoints)
    {
        try
        {
            using var cts = new CancellationTokenSource(_probeTimeout);
            var ct = cts.Token;
            var client = await _docker.GetDefaultAsync(ct).ConfigureAwait(false);
            var imageId = await ResolveSelfImageAsync(client, ct).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(imageId))
            {
                SetError("host-namespace helper unavailable: DockManager container image not detected");
                return;
            }

            if (Interlocked.Exchange(ref _needsSweep, 0) == 1
                || (DateTimeOffset.UtcNow - _lastSweepUtc) >= TimeSpan.FromMinutes(5))
            {
                _lastSweepUtc = DateTimeOffset.UtcNow;
                await SweepOrphansAsync(client, excludeName: null, minAge: TimeSpan.FromSeconds(60), _log, ct)
                    .ConfigureAwait(false);
            }

            var cmd = new JsonArray("--host-stat");
            foreach (var mp in mountPoints.Distinct(StringComparer.Ordinal))
                cmd.Add(mp);

            var payload = new JsonObject
            {
                ["Image"] = imageId,
                ["Cmd"] = cmd,
                ["User"] = "0",
                ["Labels"] = new JsonObject
                {
                    ["eh.portal.enable"] = "false",
                    ["eh.dockmanager.internal"] = "host-mount-helper"
                },
                ["HostConfig"] = new JsonObject
                {
                    ["PidMode"] = "host",
                    ["Privileged"] = true,
                    ["ReadonlyRootfs"] = true,
                    ["NetworkMode"] = "none"
                }
            };

            var helperName = HelperNamePrefix + Guid.NewGuid().ToString("n")[..8];
            string? containerId = null;
            try
            {
                containerId = await client.CreateContainerAsync(helperName, payload.ToJsonString(), ct).ConfigureAwait(false);
                await client.StartContainerAsync(containerId, ct).ConfigureAwait(false);
                await client.PostRawAsync($"/containers/{Uri.EscapeDataString(containerId)}/wait", "", ct).ConfigureAwait(false);

                await using var logStream = await client.GetLogsStreamAsync(containerId, follow: false, tail: 50, timestamps: false, ct: ct).ConfigureAwait(false);
                var sb = new StringBuilder();
                await foreach (var (streamType, data) in DockerStreamDemuxer.DemuxAsync(logStream, ct).ConfigureAwait(false))
                {
                    if (streamType == DockerStreamType.Stdout)
                        sb.Append(Encoding.UTF8.GetString(data));
                }

                var rawJson = sb.ToString().Trim();
                var parsed = ParseHelperOutput(rawJson);
                lock (_gate)
                {
                    _cached = parsed;
                    _lastError = parsed.Count == 0 ? "host-namespace helper returned no mount stats" : null;
                    _expiresAt = DateTimeOffset.UtcNow + _cacheTtl;
                }
            }
            finally
            {
                // Always clean up by containerId OR helperName: if CreateContainerAsync timed out
                // after the daemon created the container, containerId is still null while the
                // container exists under helperName in "created" state.
                var cleanupTarget = !string.IsNullOrWhiteSpace(containerId) ? containerId : helperName;
                if (!await RemoveHelperBestEffortAsync(client, cleanupTarget, _log).ConfigureAwait(false))
                    Interlocked.Exchange(ref _needsSweep, 1);
            }
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Host mount helper probe failed.");
            SetError($"host-namespace helper denied/failed ({ex.Message})");
        }
        finally
        {
            Interlocked.Exchange(ref _refreshRunning, 0);
        }
    }

    private static async Task<bool> RemoveHelperBestEffortAsync(DockerSocketClient client, string target, ILogger log)
    {
        for (int attempt = 0; attempt < 2; attempt++)
        {
            try
            {
                using var rmCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                await client.RemoveContainerAsync(target, force: true, volumes: false, rmCts.Token).ConfigureAwait(false);
                return true;
            }
            catch (DockerApiException ex) when (ex.StatusCode == System.Net.HttpStatusCode.NotFound)
            {
                return true;
            }
            catch (Exception ex)
            {
                if (attempt == 0)
                {
                    try { await Task.Delay(500).ConfigureAwait(false); } catch { }
                    continue;
                }
                log.LogWarning(ex, "Failed to remove host mount helper container {Target}; scheduled for orphan sweep.", target);
                return false;
            }
        }
        return false;
    }

    /// <summary>
    /// Removes orphaned <c>eh-dockmanager-mstat-*</c> helper containers left behind by timeouts,
    /// transient Docker errors, or DockManager restarts.
    /// </summary>
    public static async Task<int> SweepOrphansAsync(
        DockerSocketClient client,
        string? excludeName = null,
        TimeSpan? minAge = null,
        ILogger? log = null,
        CancellationToken ct = default)
    {
        var ageThreshold = minAge ?? TimeSpan.FromSeconds(60);
        var nowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var removed = 0;
        try
        {
            using var doc = await client.ListContainersAsync(all: true, ct).ConfigureAwait(false);
            if (doc.RootElement.ValueKind != JsonValueKind.Array)
                return 0;

            foreach (var c in doc.RootElement.EnumerateArray())
            {
                string? matchedName = null;
                if (c.TryGetProperty("Names", out var namesEl) && namesEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (var n in namesEl.EnumerateArray())
                    {
                        var clean = (n.GetString() ?? string.Empty).Trim().TrimStart('/');
                        if (clean.StartsWith(HelperNamePrefix, StringComparison.OrdinalIgnoreCase))
                        {
                            matchedName = clean;
                            break;
                        }
                    }
                }
                if (matchedName is null) continue;
                if (!string.IsNullOrWhiteSpace(excludeName)
                    && string.Equals(matchedName, excludeName.Trim().TrimStart('/'), StringComparison.OrdinalIgnoreCase))
                    continue;

                var state = c.TryGetProperty("State", out var stEl) ? (stEl.GetString() ?? string.Empty) : string.Empty;
                var createdUnix = c.TryGetProperty("Created", out var crEl) && crEl.TryGetInt64(out var ts) ? ts : 0;
                var ageSec = createdUnix > 0 ? nowUnix - createdUnix : long.MaxValue;

                var isRunning = string.Equals(state, "running", StringComparison.OrdinalIgnoreCase);
                if (isRunning && ageSec < ageThreshold.TotalSeconds)
                    continue;
                if (!isRunning && ageThreshold > TimeSpan.Zero && ageSec < ageThreshold.TotalSeconds && string.Equals(state, "created", StringComparison.OrdinalIgnoreCase))
                    continue;

                var id = c.TryGetProperty("Id", out var idEl) ? idEl.GetString() : null;
                var target = !string.IsNullOrWhiteSpace(id) ? id! : matchedName;
                try
                {
                    using var rmCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                    await client.RemoveContainerAsync(target, force: true, volumes: false, rmCts.Token).ConfigureAwait(false);
                    removed++;
                }
                catch (DockerApiException ex) when (ex.StatusCode == System.Net.HttpStatusCode.NotFound) { }
                catch (Exception ex)
                {
                    log?.LogDebug(ex, "Failed to sweep orphaned mount helper container {Name}.", matchedName);
                }
            }

            if (removed > 0)
                log?.LogInformation("Swept {Count} orphaned eh-dockmanager-mstat-* helper container(s).", removed);
        }
        catch (Exception ex)
        {
            log?.LogDebug(ex, "Orphaned mount helper sweep failed.");
        }
        return removed;
    }

    public static Dictionary<string, HostMountStatProbe> ParseHelperOutput(string rawJson)
    {
        var map = new Dictionary<string, HostMountStatProbe>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(rawJson)) return map;
        var start = rawJson.IndexOf('[');
        var end = rawJson.LastIndexOf(']');
        if (start < 0 || end <= start) return map;
        var probes = JsonSerializer.Deserialize<List<HostMountStatProbe>>(
            rawJson[start..(end + 1)], WebJson);
        if (probes is null) return map;
        foreach (var p in probes)
        {
            if (!string.IsNullOrWhiteSpace(p.MountPoint))
                map[p.MountPoint] = p;
        }
        return map;
    }

    private async Task<string?> ResolveSelfImageAsync(DockerSocketClient client, CancellationToken ct)
    {
        if (!string.IsNullOrWhiteSpace(_selfImageId))
            return _selfImageId;

        var candidates = new List<string>();
        var overrideName = Environment.GetEnvironmentVariable("EHDM_SELF_CONTAINER");
        if (!string.IsNullOrWhiteSpace(overrideName)) candidates.Add(overrideName.Trim());
        if (!string.IsNullOrWhiteSpace(Environment.MachineName)) candidates.Add(Environment.MachineName.Trim());
        candidates.Add("eh-dockmanager");

        foreach (var candidate in candidates.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                using var doc = await client.InspectContainerAsync(candidate, ct).ConfigureAwait(false);
                if (doc.RootElement.ValueKind == JsonValueKind.Object
                    && doc.RootElement.TryGetProperty("Image", out var imgProp))
                {
                    var img = imgProp.GetString();
                    if (!string.IsNullOrWhiteSpace(img))
                    {
                        _selfImageId = img;
                        return img;
                    }
                }
            }
            catch { }
        }
        return null;
    }

    private void SetError(string err)
    {
        lock (_gate)
        {
            _lastError = err;
            _expiresAt = DateTimeOffset.UtcNow + _errorBackoff;
        }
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

    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web);
    private readonly ConcurrentDictionary<long, IHostMetricsSource> _sources = new();
    private readonly ConcurrentDictionary<long, LinkedList<HostMetricsSample>> _rings = new();
    private readonly ConcurrentDictionary<long, DateTimeOffset> _last10s = new();
    private readonly ConcurrentDictionary<long, DateTimeOffset> _last1m = new();
    private readonly ConcurrentDictionary<long, DateTimeOffset> _lastAlertNotify = new();
    private readonly ConcurrentDictionary<long, (DateTimeOffset ExpiresAt, HostAlertRules Rules)> _alertRulesCache = new();
    private List<DockerHost>? _cachedHosts;
    private DateTimeOffset _hostsCacheExpiresAt = DateTimeOffset.MinValue;
    private readonly object _hostsCacheLock = new();

    private readonly string? _hostRoot;
    private readonly LinuxProcHostSource _localSource;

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

        var mountHelper = _hostRoot is not null ? new DockerHostMountHelper(_docker, _log) : null;
        _localSource = new LinuxProcHostSource(
            _hostRoot,
            log: _log,
            mountHelper: mountHelper is not null ? mountHelper.Probe : null);
        var bootSample = _localSource.SampleAsync(0, includeProcesses: false, CancellationToken.None).GetAwaiter().GetResult();
        RecordSample(0, bootSample);
        var rootLabel = _localSource.SourceKind == "DirectProc" ? "/" : (_hostRoot ?? "none");
        _log.LogInformation(
            "Host metrics source: {SourceKind} ({HostRoot}) — mounts={Mounts} net={Net} sensors={Sensors}",
            _localSource.SourceKind,
            rootLabel,
            bootSample.Mounts?.Count ?? 0,
            bootSample.Network?.Count ?? 0,
            bootSample.Sensors?.Count ?? 0);
    }

    public IHostMetricsSource GetSourceFor(DockerHost? host, DockerSocketClient? client)
    {
        if (host is null || host.Kind == DockerHostKind.UnixSocket)
            return _localSource;
        var id = host.Id;
        return _sources.GetOrAdd(id, _ =>
        {
            if (host.Kind == DockerHostKind.AgentMtls)
                return new AgentHostMetricsSource(host, _docker);
            return new UnavailableHostSource($"Host '{host.Name}' ({host.Kind}) does not expose host metrics.");
        });
    }

    private async Task<List<DockerHost>> GetDockerHostsCachedAsync(CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        lock (_hostsCacheLock)
        {
            if (_cachedHosts is not null && now < _hostsCacheExpiresAt)
                return _cachedHosts;
        }
        var hosts = await _store.GetDockerHostsAsync(ct).ConfigureAwait(false);
        lock (_hostsCacheLock)
        {
            _cachedHosts = hosts;
            _hostsCacheExpiresAt = now.AddSeconds(15);
        }
        return hosts;
    }

    public HostMetricsSample? GetLatest(long hostId)
    {
        if (!_rings.TryGetValue(hostId, out var ring)) return null;
        lock (ring) { return ring.Last?.Value; }
    }

    /// <summary>Resolves <c>0</c> or <c>null</c> to the canonical local UnixSocket host ID.</summary>
    public async Task<long> ResolveTargetHostIdAsync(long? hostId, CancellationToken ct)
    {
        if (hostId.HasValue && hostId.Value > 0) return hostId.Value;
        try
        {
            var hosts = await GetDockerHostsCachedAsync(ct).ConfigureAwait(false);
            var local = hosts.FirstOrDefault(h => h.Enabled && h.Kind == DockerHostKind.UnixSocket);
            if (local is not null) return local.Id;
        }
        catch { }
        return 0;
    }

    public async Task<(long HostId, HostAlertRules Rules)> GetAlertRulesAsync(long? hostId, CancellationToken ct)
    {
        var resolvedId = await ResolveTargetHostIdAsync(hostId, ct).ConfigureAwait(false);
        var now = DateTimeOffset.UtcNow;
        if (_alertRulesCache.TryGetValue(resolvedId, out var cached) && now < cached.ExpiresAt)
            return (resolvedId, cached.Rules);

        var raw = await _store.GetConfigAsync($"host.alerts.{resolvedId}", ct).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(raw) && resolvedId > 0)
            raw = await _store.GetConfigAsync("host.alerts.0", ct).ConfigureAwait(false);
        HostAlertRules rules = new();
        if (!string.IsNullOrWhiteSpace(raw))
        {
            try
            {
                var parsed = JsonSerializer.Deserialize<HostAlertRules>(raw, WebJson);
                if (parsed is not null) rules = parsed;
            }
            catch { }
        }
        _alertRulesCache[resolvedId] = (now.AddSeconds(30), rules);
        return (resolvedId, rules);
    }

    public async Task<long> SaveAlertRulesAsync(long? hostId, HostAlertRules rules, CancellationToken ct)
    {
        var resolvedId = await ResolveTargetHostIdAsync(hostId, ct).ConfigureAwait(false);
        await _store.SetConfigObjectAsync($"host.alerts.{resolvedId}", rules, ct).ConfigureAwait(false);
        _alertRulesCache[resolvedId] = (DateTimeOffset.UtcNow.AddSeconds(30), rules);
        return resolvedId;
    }

    public static HostMetricsSample ApplyAlertRulesToSample(HostMetricsSample sample, HostAlertRules rules)
    {
        if (sample.Mounts is null || sample.Mounts.Count == 0) return sample;
        var updated = new List<HostMountSample>(sample.Mounts.Count);
        foreach (var m in sample.Mounts)
        {
            var canAlert = m.Usage is not null
                && m.IdentityVerified
                && !m.ReadOnly
                && !string.Equals(m.FsType, "squashfs", StringComparison.OrdinalIgnoreCase);
            var warn = canAlert && m.Usage!.UsedPercent >= rules.MountWarnPercent;
            var crit = canAlert && m.Usage!.UsedPercent >= rules.MountCritPercent;
            updated.Add(m with { Warn = warn, Crit = crit });
        }
        return sample with { Mounts = updated };
    }

    public async Task<HostMetricsSample> SampleOnceAsync(long? hostId, CancellationToken ct)
    {
        var targetId = await ResolveTargetHostIdAsync(hostId, ct).ConfigureAwait(false);
        HostMetricsSample sample;
        if (GetLatest(targetId) is { } cached && (DateTimeOffset.UtcNow - cached.TimestampUtc).TotalSeconds < 2.5)
        {
            sample = cached.Processes is null && cached.Capabilities.Processes.Available
                     && (targetId == 0 || ReferenceEquals(GetSourceFor(null, null), _localSource))
                ? _localSource.WithProcesses(cached)
                : cached;
        }
        else
        {
            DockerHost? host = targetId > 0 ? await _store.GetDockerHostByIdAsync(targetId, ct).ConfigureAwait(false) : null;
            var source = GetSourceFor(host, null);
            sample = await source.SampleAsync(targetId, includeProcesses: true, ct).ConfigureAwait(false);
            RecordSample(targetId, sample);
        }
        var (_, rules) = await GetAlertRulesAsync(targetId, ct).ConfigureAwait(false);
        return ApplyAlertRulesToSample(sample, rules);
    }

    public async Task<HostCapabilities> GetCapabilitiesAsync(long? hostId, CancellationToken ct)
    {
        var targetId = await ResolveTargetHostIdAsync(hostId, ct).ConfigureAwait(false);
        DockerHost? host = targetId > 0 ? await _store.GetDockerHostByIdAsync(targetId, ct).ConfigureAwait(false) : null;
        DockerSocketClient? client = null;
        if (host is not null && host.Kind == DockerHostKind.AgentMtls)
        {
            try { client = await _docker.GetAsync(host.Id, ct).ConfigureAwait(false); } catch { }
        }
        return GetSourceFor(host, client).GetCapabilities();
    }

    public static readonly string[] HistoryRanges =
    {
        "1m", "5m", "15m", "30m", "1h", "12h", "1d", "7d", "1M"
    };

    public static bool IsSupportedHistoryRange(string? range) => range is
        "1m" or "5m" or "10m" or "15m" or "30m" or "1h" or "12h" or "1d" or "24h" or "7d" or "1M";

    public static string NormalizeHistoryRange(string? range, string fallback = "15m")
        => IsSupportedHistoryRange(range) ? range! : fallback;

    public async Task<IReadOnlyList<HostHistoryPoint>> GetHistoryAsync(long hostId, string range, CancellationToken ct)
    {
        var (_, _, points) = await GetHistoryWithMetaAsync(hostId == 0 ? null : hostId, range, ct).ConfigureAwait(false);
        return points;
    }

    public async Task<(long HostId, DateTimeOffset? SinceUtc, IReadOnlyList<HostHistoryPoint> Points)> GetHistoryWithMetaAsync(
        long? hostId, string range, CancellationToken ct)
    {
        var targetId = await ResolveTargetHostIdAsync(hostId, ct).ConfigureAwait(false);
        var now = DateTimeOffset.UtcNow;
        List<HostMetricsSample> raw;
        switch (range)
        {
            case "1m":
                raw = await MergeShortRangeWithSqliteAsync(targetId, now.AddMinutes(-1), ct).ConfigureAwait(false);
                break;
            case "5m":
                raw = await MergeShortRangeWithSqliteAsync(targetId, now.AddMinutes(-5), ct).ConfigureAwait(false);
                break;
            case "10m":
                raw = await MergeShortRangeWithSqliteAsync(targetId, now.AddMinutes(-10), ct).ConfigureAwait(false);
                break;
            case "15m":
            {
                var from10s = await _store.QueryHostSamplesAsync("host_samples_10s", targetId, now.AddMinutes(-15), ct).ConfigureAwait(false);
                raw = from10s.Count > 1 ? from10s : GetRingSnapshot(targetId, now.AddMinutes(-15));
                break;
            }
            case "30m":
            {
                var from10s = await _store.QueryHostSamplesAsync("host_samples_10s", targetId, now.AddMinutes(-30), ct).ConfigureAwait(false);
                raw = from10s.Count > 1 ? from10s : GetRingSnapshot(targetId, now.AddMinutes(-30));
                break;
            }
            case "1h":
            {
                var from10s = await _store.QueryHostSamplesAsync("host_samples_10s", targetId, now.AddHours(-1), ct).ConfigureAwait(false);
                raw = from10s.Count > 1 ? from10s : GetRingSnapshot(targetId, now.AddHours(-1));
                break;
            }
            case "12h":
            {
                var from10s = await _store.QueryHostSamplesAsync("host_samples_10s", targetId, now.AddHours(-12), ct).ConfigureAwait(false);
                raw = from10s.Count > 1 ? from10s : GetRingSnapshot(targetId, now.AddHours(-12));
                break;
            }
            case "1d":
            case "24h":
            {
                var from10s = await _store.QueryHostSamplesAsync("host_samples_10s", targetId, now.AddHours(-24), ct).ConfigureAwait(false);
                if (from10s.Count > 1)
                    raw = from10s;
                else
                {
                    var from1m = await _store.QueryHostSamplesAsync("host_samples_1m", targetId, now.AddHours(-24), ct).ConfigureAwait(false);
                    raw = from1m.Count > 1 ? from1m : GetRingSnapshot(targetId, now.AddHours(-24));
                }
                break;
            }
            case "7d":
            {
                var from1m = await _store.QueryHostSamplesAsync("host_samples_1m", targetId, now.AddDays(-7), ct).ConfigureAwait(false);
                raw = from1m.Count > 1 ? from1m : await _store.QueryHostSamplesAsync("host_samples_10s", targetId, now.AddDays(-7), ct).ConfigureAwait(false);
                break;
            }
            case "1M":
            {
                var from1m = await _store.QueryHostSamplesAsync("host_samples_1m", targetId, now.AddDays(-30), ct).ConfigureAwait(false);
                raw = from1m.Count > 1 ? from1m : await _store.QueryHostSamplesAsync("host_samples_10s", targetId, now.AddDays(-30), ct).ConfigureAwait(false);
                break;
            }
            default:
            {
                var from10s = await _store.QueryHostSamplesAsync("host_samples_10s", targetId, now.AddMinutes(-15), ct).ConfigureAwait(false);
                raw = from10s.Count > 1 ? from10s : GetRingSnapshot(targetId, now.AddMinutes(-15));
                break;
            }
        }
        var points = Downsample(raw, 360);
        var sinceUtc = points.Count > 0 ? points[0].TimestampUtc : (DateTimeOffset?)null;
        return (targetId, sinceUtc, points);
    }

    private async Task<List<HostMetricsSample>> MergeShortRangeWithSqliteAsync(long targetId, DateTimeOffset since, CancellationToken ct)
    {
        var ring = GetRingSnapshot(targetId, since);
        var persisted = await _store.QueryHostSamplesAsync("host_samples_10s", targetId, since, ct).ConfigureAwait(false);
        if (persisted.Count == 0) return ring;
        if (ring.Count == 0) return persisted;
        var ringStart = ring[0].TimestampUtc;
        var merged = new List<HostMetricsSample>(persisted.Count + ring.Count);
        foreach (var p in persisted)
        {
            if (p.TimestampUtc < ringStart)
                merged.Add(p);
        }
        merged.AddRange(ring);
        return merged;
    }

    public IReadOnlyList<HostAlertItem> EvaluateAlertItems(HostMetricsSample sample, HostAlertRules rules)
    {
        var alerts = new List<HostAlertItem>();
        if (sample.Cpu is { } cpu && cpu.Total >= rules.CpuWarnPercent)
            alerts.Add(new HostAlertItem("cpu_warn", "warning", $"CPU {cpu.Total:F1}% >= {rules.CpuWarnPercent:F0}%", cpu.Total, rules.CpuWarnPercent));
        if (sample.Mem is { } mem)
        {
            if (mem.UsedPercent >= rules.MemWarnPercent)
                alerts.Add(new HostAlertItem("mem_warn", "warning", $"Memory {mem.UsedPercent:F1}% >= {rules.MemWarnPercent:F0}%", mem.UsedPercent, rules.MemWarnPercent));
            if (mem.SwapTotalBytes > 0 && mem.SwapPercent >= rules.SwapWarnPercent)
                alerts.Add(new HostAlertItem("swap_warn", "warning", $"Swap {mem.SwapPercent:F1}% >= {rules.SwapWarnPercent:F0}%", mem.SwapPercent, rules.SwapWarnPercent));
        }
        if (sample.Mounts is { } mounts)
        {
            foreach (var m in mounts)
            {
                // P7.4: alert only on verified, writable, non-squashfs mounts with non-null usage.
                if (m.Usage is null || !m.IdentityVerified || m.ReadOnly
                    || string.Equals(m.FsType, "squashfs", StringComparison.OrdinalIgnoreCase))
                    continue;
                if (m.Usage.UsedPercent >= rules.MountCritPercent)
                    alerts.Add(new HostAlertItem("mount_crit", "critical", $"Mount {m.Path} {m.Usage.UsedPercent:F1}% >= {rules.MountCritPercent:F0}%", m.Usage.UsedPercent, rules.MountCritPercent, m.Path));
                else if (m.Usage.UsedPercent >= rules.MountWarnPercent)
                    alerts.Add(new HostAlertItem("mount_warn", "warning", $"Mount {m.Path} {m.Usage.UsedPercent:F1}% >= {rules.MountWarnPercent:F0}%", m.Usage.UsedPercent, rules.MountWarnPercent, m.Path));
            }
        }
        if (sample.Sensors is { Count: > 0 } sensors)
        {
            var maxTemp = sensors.Max(s => s.ValueCelsius);
            if (maxTemp >= rules.TempWarnCelsius)
                alerts.Add(new HostAlertItem("temp_warn", "warning", $"Temperature {maxTemp:F1}°C >= {rules.TempWarnCelsius:F0}°C", maxTemp, rules.TempWarnCelsius));
        }
        if (sample.Pressure?.CpuSome10 is { } psi && psi >= rules.PressureSomeWarn)
            alerts.Add(new HostAlertItem("pressure_warn", "warning", $"CPU pressure {psi:F1}% >= {rules.PressureSomeWarn:F0}%", psi, rules.PressureSomeWarn));
        return alerts;
    }

    public IReadOnlyList<string> EvaluateAlerts(HostMetricsSample sample, HostAlertRules rules)
        => EvaluateAlertItems(sample, rules).Select(a => a.Message).ToList();

    public static IReadOnlyList<HostHistoryPoint> Downsample(IReadOnlyList<HostMetricsSample> samples, int maxPoints = 360)
    {
        if (samples.Count == 0) return Array.Empty<HostHistoryPoint>();
        if (samples.Count <= maxPoints)
        {
            var single = new List<HostHistoryPoint>(samples.Count);
            for (int i = 0; i < samples.Count; i++)
                single.Add(AggregateRange(samples, i, 1));
            return single;
        }

        var bucketSize = (int)Math.Ceiling(samples.Count / (double)maxPoints);
        var result = new List<HostHistoryPoint>(maxPoints);
        for (int i = 0; i < samples.Count; i += bucketSize)
        {
            var count = Math.Min(bucketSize, samples.Count - i);
            result.Add(AggregateRange(samples, i, count));
        }
        return result;
    }

    private static HostHistoryPoint AggregateRange(IReadOnlyList<HostMetricsSample> samples, int start, int count)
    {
        var ts = samples[start + count - 1].TimestampUtc;
        int cpuCount = 0, memCount = 0, loadCount = 0, netCount = 0, diskCount = 0, psiCount = 0, tempCount = 0;
        double cpuMin = double.MaxValue, cpuMax = double.MinValue;
        double cpuSum = 0, cpuUserSum = 0, cpuSysSum = 0, cpuIoSum = 0, cpuStealSum = 0;
        double memSum = 0, swapSum = 0, loadSum = 0;
        double netRxSum = 0, netTxSum = 0, diskReadSum = 0, diskWriteSum = 0;
        double psiSum = 0, tempSum = 0;
        int maxCores = 0;

        for (int i = start; i < start + count; i++)
        {
            var s = samples[i];
            if (s.Cpu is { } c)
            {
                cpuCount++;
                if (c.Total < cpuMin) cpuMin = c.Total;
                if (c.Total > cpuMax) cpuMax = c.Total;
                cpuSum += c.Total;
                cpuUserSum += c.User;
                cpuSysSum += c.System;
                cpuIoSum += c.Iowait;
                cpuStealSum += c.Steal;
                if (c.PerCore is { Count: > 0 } pc && pc.Count > maxCores)
                    maxCores = pc.Count;
            }
            if (s.Mem is { } m)
            {
                memCount++;
                memSum += m.UsedPercent;
                swapSum += m.SwapPercent;
            }
            if (s.Load is { } l)
            {
                loadCount++;
                loadSum += l.Load1;
            }
            if (s.Network is { } n)
            {
                netCount++;
                var (rx, tx) = PrimaryNetRates(n);
                netRxSum += rx;
                netTxSum += tx;
            }
            if (s.DiskIo is { } d)
            {
                diskCount++;
                double r = 0, w = 0;
                for (int j = 0; j < d.Count; j++) { r += d[j].ReadBps; w += d[j].WriteBps; }
                diskReadSum += r;
                diskWriteSum += w;
            }
            if (s.Pressure?.CpuSome10 is { } psi)
            {
                psiCount++;
                psiSum += psi;
            }
            if (s.Sensors is { Count: > 0 } sens)
            {
                double maxT = double.MinValue;
                for (int j = 0; j < sens.Count; j++) if (sens[j].ValueCelsius > maxT) maxT = sens[j].ValueCelsius;
                tempCount++;
                tempSum += maxT;
            }
        }

        double[]? perCoreAvg = null;
        if (maxCores > 0)
        {
            perCoreAvg = new double[maxCores];
            var coreCounts = new int[maxCores];
            for (int i = start; i < start + count; i++)
            {
                var pc = samples[i].Cpu?.PerCore;
                if (pc is null || pc.Count == 0) continue;
                for (int cIdx = 0; cIdx < pc.Count; cIdx++)
                {
                    perCoreAvg[cIdx] += pc[cIdx].Total;
                    coreCounts[cIdx]++;
                }
            }
            for (int cIdx = 0; cIdx < maxCores; cIdx++)
                perCoreAvg[cIdx] = coreCounts[cIdx] > 0 ? Math.Round(perCoreAvg[cIdx] / coreCounts[cIdx], 1) : 0;
        }

        return new HostHistoryPoint(
            ts,
            cpuCount > 0 ? cpuMin : null,
            cpuCount > 0 ? Math.Round(cpuSum / cpuCount, 2) : null,
            cpuCount > 0 ? cpuMax : null,
            cpuCount > 0 ? Math.Round(cpuUserSum / cpuCount, 2) : null,
            cpuCount > 0 ? Math.Round(cpuSysSum / cpuCount, 2) : null,
            cpuCount > 0 ? Math.Round(cpuIoSum / cpuCount, 2) : null,
            cpuCount > 0 ? Math.Round(cpuStealSum / cpuCount, 2) : null,
            memCount > 0 ? Math.Round(memSum / memCount, 2) : null,
            memCount > 0 ? Math.Round(swapSum / memCount, 2) : null,
            loadCount > 0 ? Math.Round(loadSum / loadCount, 2) : null,
            netCount > 0 ? Math.Round(netRxSum / netCount, 1) : null,
            netCount > 0 ? Math.Round(netTxSum / netCount, 1) : null,
            diskCount > 0 ? Math.Round(diskReadSum / diskCount, 1) : null,
            diskCount > 0 ? Math.Round(diskWriteSum / diskCount, 1) : null,
            psiCount > 0 ? Math.Round(psiSum / psiCount, 2) : null,
            tempCount > 0 ? Math.Round(tempSum / tempCount, 1) : null,
            perCoreAvg);
    }

    private static (double Rx, double Tx) PrimaryNetRates(IReadOnlyList<HostNetworkSample> list)
    {
        double physRx = 0, physTx = 0, otherRx = 0, otherTx = 0;
        bool hasPhysical = false;
        for (int i = 0; i < list.Count; i++)
        {
            var x = list[i];
            if (x.Role == "physical")
            {
                hasPhysical = true;
                physRx += x.RxBps;
                physTx += x.TxBps;
            }
            else if (x.Role != "loopback")
            {
                otherRx += x.RxBps;
                otherTx += x.TxBps;
            }
        }
        return hasPhysical ? (physRx, physTx) : (otherRx, otherTx);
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
        var lastDbFlush = DateTimeOffset.UtcNow;
        var pendingDbBatch = new List<(string Table, long HostId, DateTimeOffset Ts, HostMetricsSample Sample)>(32);

        // Best-effort startup sweep for any eh-dockmanager-mstat-* helper containers orphaned
        // by a prior crash, restart, or timeout (runs even when EHDM_HOST_MOUNT_HELPER=false).
        try
        {
            var localClient = await _docker.GetDefaultAsync(stoppingToken).ConfigureAwait(false);
            await DockerHostMountHelper.SweepOrphansAsync(localClient, excludeName: null, minAge: TimeSpan.FromSeconds(30), _log, stoppingToken)
                .ConfigureAwait(false);
        }
        catch { /* non-fatal */ }

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var hosts = await GetDockerHostsCachedAsync(stoppingToken).ConfigureAwait(false);
                var targets = hosts.Where(h => h.Enabled).Select(h => (Host: (DockerHost?)h, Id: h.Id)).ToList();
                if (!targets.Any(t => t.Host?.Kind == DockerHostKind.UnixSocket))
                    targets.Insert(0, (null, 0));

                foreach (var (host, id) in targets)
                {
                    try
                    {
                        var source = GetSourceFor(host, null);
                        // Skip heavy /proc/<pid> process-table enumeration in the 2s background loop;
                        // processes are populated on demand when Monitor is actively viewed.
                        var sample = await source.SampleAsync(id, includeProcesses: false, stoppingToken).ConfigureAwait(false);
                        RecordSample(id, sample);

                        var now = sample.TimestampUtc;
                        if (!_last10s.TryGetValue(id, out var t10) || (now - t10).TotalSeconds >= 10)
                        {
                            _last10s[id] = now;
                            pendingDbBatch.Add(("host_samples_10s", id, now, sample));
                        }
                        if (!_last1m.TryGetValue(id, out var t1m) || (now - t1m).TotalSeconds >= 60)
                        {
                            _last1m[id] = now;
                            pendingDbBatch.Add(("host_samples_1m", id, now, sample));
                        }

                        var (_, rules) = await GetAlertRulesAsync(id, stoppingToken).ConfigureAwait(false);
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

                // Flush buffered 10s/1m samples in ONE batched SQLite transaction every 60 seconds
                // (short-range queries already merge the 10-minute in-memory ring buffer), eliminating
                // per-10s disk writes and WAL checkpoint I/O spikes.
                if (pendingDbBatch.Count > 0 && (DateTimeOffset.UtcNow - lastDbFlush).TotalSeconds >= 60)
                {
                    lastDbFlush = DateTimeOffset.UtcNow;
                    await _store.InsertHostSamplesBatchAsync(pendingDbBatch, stoppingToken).ConfigureAwait(false);
                    pendingDbBatch.Clear();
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

        if (pendingDbBatch.Count > 0)
        {
            try { await _store.InsertHostSamplesBatchAsync(pendingDbBatch, CancellationToken.None).ConfigureAwait(false); }
            catch { /* best effort on shutdown */ }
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
