// File: src/eh.DockManager.Server/Security/VaultService.cs
using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using eh.DockManager.Server.Data;
using eh.DockManager.Server.Docker;
using eh.DockManager.Server.Models;

namespace eh.DockManager.Server.Security;

public sealed record MaterializedSecretFile(
    string TargetName,
    string Content,
    string FileMode = "0444",
    string? Uid = null,
    string? Gid = null,
    string? CustomContainerPath = null);

public sealed record EnvBridgeMapping(
    string EnvVarName,
    string SecretFileName);

public sealed record MaterializedTlsBundle(
    string CaBundlePem,
    string ClientCertPem,
    string ClientKeyPem);

public sealed record MaterializeServiceResult(
    string ServiceDir,
    string HostServiceDir,
    List<string> BindSpecs);

public sealed record ContainerHostMount(
    string Type,
    string Source,
    string Destination,
    bool ReadWrite);

public sealed class RemoteSecretSyncPayload
{
    public string StackName { get; set; } = string.Empty;
    public string ServiceName { get; set; } = string.Empty;
    public List<RemoteSecretFileEntry> Files { get; set; } = new();
    public List<EnvBridgeMapping> EnvBridge { get; set; } = new();
    public MaterializedTlsBundle? Tls { get; set; }
}

public sealed class RemoteSecretFileEntry
{
    public string TargetName { get; set; } = string.Empty;
    public string ContentBase64 { get; set; } = string.Empty;
    public string FileMode { get; set; } = "0444";
    public string? CustomContainerPath { get; set; }
}

/// <summary>
/// Materializes Tier-1 secrets into a RAM-backed <c>tmpfs</c> tree using the Kubernetes
/// <c>..v&lt;seq&gt;/</c> + atomic <c>..data</c> symlink swap pattern so live secret rotations update
/// <c>/run/secrets/*</c> atomically with zero container restarts.
/// </summary>
public sealed class VaultTmpfsMaterializer
{
    private static readonly Regex SafeSegmentRegex = new("^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$", RegexOptions.Compiled);
    private static readonly Regex MountInfoContainerIdRegex = new(@"/containers/([0-9a-f]{64})/", RegexOptions.Compiled | RegexOptions.IgnoreCase);
    private static readonly Regex CgroupContainerIdRegex = new(@"(?:docker[/-]|containerd[/-]|cri-containerd-)([0-9a-f]{64})", RegexOptions.Compiled | RegexOptions.IgnoreCase);
    private readonly ILogger<VaultTmpfsMaterializer> _log;
    private readonly object _gate = new();
    private readonly List<ContainerHostMount> _hostMounts = new();
    private long _seq;
    private string? _resolvedRoot;
    private bool _hasHostMounts;
    private bool _loggedFallback;
    private bool? _inContainerOverride;

    public VaultTmpfsMaterializer(ILogger<VaultTmpfsMaterializer> log)
    {
        _log = log;
    }

    public static bool DetectRunningInContainer()
        => string.Equals(Environment.GetEnvironmentVariable("DOTNET_RUNNING_IN_CONTAINER"), "true", StringComparison.OrdinalIgnoreCase)
            || File.Exists("/.dockerenv")
            || File.Exists("/run/.containerenv");

    public bool IsRunningInContainer => _inContainerOverride ?? DetectRunningInContainer();

    public bool HasHostMountInfo
    {
        get { lock (_gate) return _hasHostMounts; }
    }

    public string SecretsRoot => ResolveWritableRoot().Root;

    public string HostSecretsRoot
    {
        get
        {
            var resolved = ResolveWritableRoot();
            return TryTranslateToHostPath(resolved.Root, out var mapped) ? mapped : resolved.Root;
        }
    }

    public bool IsWritable => ResolveWritableRoot().Writable;

    public bool IsHostMapped => TryTranslateToHostPath(SecretsRoot, out _);

    public void SetHostMounts(IReadOnlyList<ContainerHostMount> mounts, bool? inContainerOverride = null)
    {
        lock (_gate)
        {
            _hostMounts.Clear();
            if (mounts is not null)
                _hostMounts.AddRange(mounts);
            _hasHostMounts = true;
            if (inContainerOverride.HasValue)
                _inContainerOverride = inContainerOverride;
            _resolvedRoot = null;
        }
    }

    public static List<string> CollectSelfContainerCandidates(string? fallbackName = "eh-dockmanager")
    {
        var candidates = new List<string>();
        var overrideName = Environment.GetEnvironmentVariable("EHDM_SELF_CONTAINER");
        if (!string.IsNullOrWhiteSpace(overrideName))
            candidates.Add(overrideName.Trim());

        if (OperatingSystem.IsLinux())
        {
            try
            {
                if (File.Exists("/proc/self/mountinfo"))
                {
                    foreach (var line in File.ReadLines("/proc/self/mountinfo"))
                    {
                        var m = MountInfoContainerIdRegex.Match(line);
                        if (m.Success)
                        {
                            candidates.Add(m.Groups[1].Value);
                            break;
                        }
                    }
                }
            }
            catch { }

            try
            {
                if (File.Exists("/proc/self/cgroup"))
                {
                    foreach (var line in File.ReadLines("/proc/self/cgroup"))
                    {
                        var m = CgroupContainerIdRegex.Match(line);
                        if (m.Success)
                        {
                            candidates.Add(m.Groups[1].Value);
                            break;
                        }
                    }
                }
            }
            catch { }
        }

        if (!string.IsNullOrWhiteSpace(Environment.MachineName))
            candidates.Add(Environment.MachineName.Trim());
        if (!string.IsNullOrWhiteSpace(fallbackName))
            candidates.Add(fallbackName.Trim());

        return candidates.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    public static List<ContainerHostMount> ParseContainerHostMounts(JsonElement inspectRoot)
    {
        var mounts = new List<ContainerHostMount>();
        if (inspectRoot.ValueKind != JsonValueKind.Object
            || !inspectRoot.TryGetProperty("Mounts", out var mountsEl)
            || mountsEl.ValueKind != JsonValueKind.Array)
        {
            return mounts;
        }

        foreach (var item in mountsEl.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object) continue;
            var type = item.TryGetProperty("Type", out var tEl) ? tEl.GetString() ?? string.Empty : string.Empty;
            var source = item.TryGetProperty("Source", out var sEl) ? sEl.GetString() ?? string.Empty : string.Empty;
            var destination = item.TryGetProperty("Destination", out var dEl) ? dEl.GetString() ?? string.Empty : string.Empty;
            var rw = !item.TryGetProperty("RW", out var rwEl) || rwEl.ValueKind != JsonValueKind.False;
            if (!string.IsNullOrWhiteSpace(destination) && !string.IsNullOrWhiteSpace(source))
                mounts.Add(new ContainerHostMount(type, source, destination, rw));
        }

        return mounts;
    }

    public bool TryTranslateToHostPath(string containerPath, out string hostPath)
    {
        lock (_gate)
            return TryTranslateToHostPathInternal(containerPath, out hostPath);
    }

    private static string NormalizeUnixPath(string path)
    {
        var p = Path.GetFullPath(path);
        return p.Length > 1 ? p.TrimEnd('/') : p;
    }

    private static bool IsSameOrSubPath(string candidate, string root)
    {
        if (string.Equals(candidate, root, StringComparison.Ordinal)) return true;
        if (root == "/") return candidate.StartsWith('/');
        return candidate.StartsWith(root + "/", StringComparison.Ordinal);
    }

    private bool TryTranslateToHostPathInternal(string containerPath, out string hostPath)
    {
        var normPath = NormalizeUnixPath(containerPath);
        var normSecretsDir = NormalizeUnixPath(EhConstants.SecretsDir);
        var explicitHostDir = Environment.GetEnvironmentVariable("EHDM_HOST_SECRETS_DIR");
        if (!string.IsNullOrWhiteSpace(explicitHostDir) && IsSameOrSubPath(normPath, normSecretsDir))
        {
            var normExplicit = NormalizeUnixPath(explicitHostDir);
            if (!string.Equals(normExplicit, normSecretsDir, StringComparison.Ordinal))
            {
                var suffix = normPath.Length == normSecretsDir.Length ? string.Empty : normPath[normSecretsDir.Length..].TrimStart('/');
                hostPath = string.IsNullOrEmpty(suffix) ? normExplicit : Path.Combine(normExplicit, suffix);
                return true;
            }
        }

        if (_hasHostMounts)
        {
            ContainerHostMount? best = null;
            var bestDest = string.Empty;
            var bestTypeScore = -1;
            foreach (var m in _hostMounts)
            {
                if (!m.ReadWrite) continue;
                var isBind = string.Equals(m.Type, "bind", StringComparison.OrdinalIgnoreCase);
                var isHostPathVolume = string.Equals(m.Type, "volume", StringComparison.OrdinalIgnoreCase) && m.Source.StartsWith('/');
                if (!isBind && !isHostPathVolume) continue;
                if (string.IsNullOrWhiteSpace(m.Destination) || string.IsNullOrWhiteSpace(m.Source)) continue;

                var dest = NormalizeUnixPath(m.Destination);
                if (!IsSameOrSubPath(normPath, dest)) continue;
                var typeScore = isBind ? 1 : 0;
                if (best is null || dest.Length > bestDest.Length || (dest.Length == bestDest.Length && typeScore > bestTypeScore))
                {
                    best = m;
                    bestDest = dest;
                    bestTypeScore = typeScore;
                }
            }

            if (best is not null)
            {
                var normSource = NormalizeUnixPath(best.Source);
                var suffix = normPath.Length == bestDest.Length ? string.Empty : normPath[bestDest.Length..].TrimStart('/');
                hostPath = string.IsNullOrEmpty(suffix) ? normSource : Path.Combine(normSource, suffix);
                return true;
            }

            hostPath = normPath;
            return false;
        }

        if (IsSameOrSubPath(normPath, normSecretsDir))
        {
            var normHostSecretsDir = NormalizeUnixPath(EhConstants.HostSecretsDir);
            var suffix = normPath.Length == normSecretsDir.Length ? string.Empty : normPath[normSecretsDir.Length..].TrimStart('/');
            hostPath = string.IsNullOrEmpty(suffix) ? normHostSecretsDir : Path.Combine(normHostSecretsDir, suffix);
            return true;
        }

        if (!IsRunningInContainer)
        {
            hostPath = normPath;
            return true;
        }

        hostPath = normPath;
        return false;
    }

    public bool IsRamBacked()
    {
        if (!OperatingSystem.IsLinux()) return false;
        var root = Path.GetFullPath(SecretsRoot);
        try
        {
            var mountsPath = File.Exists("/proc/self/mountinfo") ? "/proc/self/mountinfo" : "/proc/mounts";
            if (!File.Exists(mountsPath)) return false;
            string bestMount = string.Empty;
            string bestFs = string.Empty;
            foreach (var line in File.ReadLines(mountsPath))
            {
                if (mountsPath.EndsWith("mountinfo", StringComparison.Ordinal))
                {
                    var sepIdx = line.IndexOf(" - ", StringComparison.Ordinal);
                    if (sepIdx < 0) continue;
                    var left = line[..sepIdx].Split(' ', StringSplitOptions.RemoveEmptyEntries);
                    var right = line[(sepIdx + 3)..].Split(' ', StringSplitOptions.RemoveEmptyEntries);
                    if (left.Length < 5 || right.Length < 1) continue;
                    var mp = left[4].Replace("\\040", " ");
                    var fs = right[0];
                    if ((root == mp || root.StartsWith(mp.TrimEnd('/') + "/", StringComparison.Ordinal) || mp == "/")
                        && mp.Length >= bestMount.Length)
                    {
                        bestMount = mp;
                        bestFs = fs;
                    }
                }
                else
                {
                    var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length < 3) continue;
                    var mp = parts[1];
                    var fs = parts[2];
                    if ((root == mp || root.StartsWith(mp.TrimEnd('/') + "/", StringComparison.Ordinal) || mp == "/")
                        && mp.Length >= bestMount.Length)
                    {
                        bestMount = mp;
                        bestFs = fs;
                    }
                }
            }
            return bestFs is "tmpfs" or "ramfs";
        }
        catch
        {
            return false;
        }
    }

    public MaterializeServiceResult MaterializeService(
        string stackName,
        string serviceName,
        IReadOnlyList<MaterializedSecretFile> files,
        IReadOnlyList<EnvBridgeMapping>? envBridge = null,
        MaterializedTlsBundle? tlsBundle = null)
    {
        var safeStack = ValidateSegment(stackName, nameof(stackName));
        var safeService = ValidateSegment(serviceName, nameof(serviceName));
        var resolved = ResolveWritableRoot();
        var root = resolved.Root;
        var hostMapped = TryTranslateToHostPath(root, out var hostRoot);
        if (!resolved.Writable)
        {
            throw new InvalidOperationException(
                $"No writable host-mapped Vault secrets directory is available (checked {EhConstants.SecretsDir}, {Path.Combine(EhConstants.DataDir, ".run-secrets")}). " +
                $"Mount a writable host directory at {EhConstants.SecretsDir} (owned by uid 64198) or bind-mount {EhConstants.DataDir}.");
        }
        if (IsRunningInContainer && HasHostMountInfo && !hostMapped)
        {
            throw new InvalidOperationException(
                $"Vault secrets directory '{root}' is inside container-local storage and cannot be bind-mounted into sibling containers. " +
                $"Mount a writable host directory at {EhConstants.SecretsDir} (owned by uid 64198) or bind-mount {EhConstants.DataDir}.");
        }

        var serviceDir = Path.Combine(root, safeStack, safeService);
        var hostServiceDir = Path.Combine(hostRoot, safeStack, safeService);
        Directory.CreateDirectory(serviceDir);
        CryptoVault.TryRestrict(Path.Combine(root, safeStack),
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        // Service/version dirs need world execute (+rx) so non-root target containers can traverse /run/secrets.
        const UnixFileMode traversableDirMode =
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
            UnixFileMode.GroupRead | UnixFileMode.GroupExecute |
            UnixFileMode.OtherRead | UnixFileMode.OtherExecute;
        const UnixFileMode worldReadFileMode =
            UnixFileMode.UserRead | UnixFileMode.GroupRead | UnixFileMode.OtherRead;
        CryptoVault.TryRestrict(serviceDir, traversableDirMode);

        lock (_gate)
        {
            var seq = Interlocked.Increment(ref _seq);
            var versionName = $"..v{DateTimeOffset.UtcNow:yyyyMMddHHmmss}-{seq}";
            var versionDir = Path.Combine(serviceDir, versionName);
            Directory.CreateDirectory(versionDir);
            CryptoVault.TryRestrict(versionDir, traversableDirMode);

            var bindSpecs = new List<string>();
            var activeTargets = new HashSet<string>(StringComparer.Ordinal);
            var activeCustomTargets = new HashSet<string>(StringComparer.Ordinal);

            foreach (var file in files)
            {
                var safeFile = ValidateFileName(file.TargetName);
                var mode = ParseOctalFileMode(file.FileMode);
                var bytes = Encoding.UTF8.GetBytes(file.Content ?? string.Empty);

                var filePath = Path.Combine(versionDir, safeFile);
                WriteFileWithMode(filePath, bytes, mode);
                activeTargets.Add(safeFile);

                if (!string.IsNullOrWhiteSpace(file.CustomContainerPath))
                {
                    var containerPath = ValidateCustomContainerPath(file.CustomContainerPath);
                    var customDir = Path.Combine(versionDir, "_custom");
                    Directory.CreateDirectory(customDir);
                    CryptoVault.TryRestrict(customDir, traversableDirMode);
                    var customName = SanitizeCustomName(containerPath);
                    var customFile = Path.Combine(customDir, customName);
                    WriteFileWithMode(customFile, bytes, mode);
                    activeCustomTargets.Add(customName);
                    bindSpecs.Add($"{Path.Combine(hostServiceDir, "_custom", customName)}:{containerPath}:ro");
                }
            }

            if (envBridge is { Count: > 0 })
            {
                var mapJson = JsonSerializer.Serialize(envBridge.ToDictionary(m => m.EnvVarName, m => "/run/secrets/" + ValidateFileName(m.SecretFileName)));
                WriteFileWithMode(Path.Combine(versionDir, ".bridge-map.json"), Encoding.UTF8.GetBytes(mapJson),
                    worldReadFileMode);
                activeTargets.Add(".bridge-map.json");

                var envLines = new StringBuilder();
                foreach (var m in envBridge)
                {
                    if (!Regex.IsMatch(m.EnvVarName, "^[A-Za-z_][A-Za-z0-9_]*$"))
                        throw new ArgumentException($"Invalid environment variable name '{m.EnvVarName}'.");
                    envLines.Append(m.EnvVarName).Append('=').Append(ValidateFileName(m.SecretFileName)).Append('\n');
                }
                WriteFileWithMode(Path.Combine(versionDir, ".bridge-map.env"), Encoding.UTF8.GetBytes(envLines.ToString()),
                    worldReadFileMode);
                activeTargets.Add(".bridge-map.env");

                // POSIX shell escape-hatch bridge works on glibc, musl/Alpine, and busybox images without needing DockManager binary inside target image.
                const string bridgeScript =
                    "#!/bin/sh\n" +
                    "set -e\n" +
                    "MAP=\"/run/secrets/.bridge-map.env\"\n" +
                    "if [ -r \"$MAP\" ]; then\n" +
                    "  while IFS='=' read -r VAR_NAME SECRET_FILE || [ -n \"$VAR_NAME\" ]; do\n" +
                    "    [ -z \"$VAR_NAME\" ] && continue\n" +
                    "    if [ -r \"/run/secrets/$SECRET_FILE\" ]; then\n" +
                    "      VAL=$(cat \"/run/secrets/$SECRET_FILE\")\n" +
                    "      export \"$VAR_NAME=$VAL\"\n" +
                    "    else\n" +
                    "      echo \"vault-exec: warning: /run/secrets/$SECRET_FILE is missing or unreadable for $VAR_NAME\" >&2\n" +
                    "    fi\n" +
                    "  done < \"$MAP\"\n" +
                    "elif [ -e \"$MAP\" ]; then\n" +
                    "  echo \"vault-exec: warning: $MAP exists but is not readable by uid $(id -u 2>/dev/null || echo unknown)\" >&2\n" +
                    "fi\n" +
                    "exec \"$@\"\n";
                WriteFileWithMode(Path.Combine(versionDir, ".vault-exec.sh"), Encoding.UTF8.GetBytes(bridgeScript),
                    UnixFileMode.UserRead | UnixFileMode.UserExecute | UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
                activeTargets.Add(".vault-exec.sh");
            }

            if (tlsBundle is not null)
            {
                var tlsDir = Path.Combine(versionDir, ".tls");
                Directory.CreateDirectory(tlsDir);
                CryptoVault.TryRestrict(tlsDir, traversableDirMode);
                WriteFileWithMode(Path.Combine(tlsDir, "ca-bundle.pem"), Encoding.UTF8.GetBytes(tlsBundle.CaBundlePem),
                    worldReadFileMode);
                WriteFileWithMode(Path.Combine(tlsDir, "client.crt"), Encoding.UTF8.GetBytes(tlsBundle.ClientCertPem),
                    worldReadFileMode);
                WriteFileWithMode(Path.Combine(tlsDir, "client.key"), Encoding.UTF8.GetBytes(tlsBundle.ClientKeyPem),
                    worldReadFileMode);
                activeTargets.Add(".tls");
            }

            // Atomically point `..data` to the newly populated version directory.
            AtomicSwapSymlink(serviceDir, "..data", versionName);

            foreach (var target in activeTargets)
            {
                var linkTarget = Path.Combine("..data", target);
                AtomicSwapSymlink(serviceDir, target, linkTarget);
            }

            if (activeCustomTargets.Count > 0)
            {
                var customRoot = Path.Combine(serviceDir, "_custom");
                Directory.CreateDirectory(customRoot);
                CryptoVault.TryRestrict(customRoot, traversableDirMode);
                foreach (var customName in activeCustomTargets)
                {
                    AtomicSwapSymlink(customRoot, customName, Path.Combine("..", "..data", "_custom", customName));
                }
            }

            // Remove stale secret symlinks in serviceDir that are no longer bound.
            foreach (var entry in Directory.EnumerateFileSystemEntries(serviceDir))
            {
                var name = Path.GetFileName(entry);
                if (name is "..data" or "_custom" || name.StartsWith("..v", StringComparison.Ordinal))
                    continue;
                if (!activeTargets.Contains(name))
                    TryDeleteEntry(entry);
            }

            // Remove previous version directories after symlink swap completes.
            foreach (var dir in Directory.EnumerateDirectories(serviceDir, "..v*"))
            {
                if (!string.Equals(Path.GetFileName(dir), versionName, StringComparison.Ordinal))
                    TryDeleteEntry(dir);
            }

            var finalBinds = new List<string> { $"{hostServiceDir}:/run/secrets:ro" };
            finalBinds.AddRange(bindSpecs.Distinct(StringComparer.Ordinal));
            return new MaterializeServiceResult(serviceDir, hostServiceDir, finalBinds);
        }
    }

    /// <summary>
    /// Verifies that Tier-1/Tier-3 secret files and env-bridge helpers for <paramref name="stackName"/>/<paramref name="serviceName"/>
    /// are already materialized on disk (without touching the Vault KEK or reading secret plaintext) so an already-running
    /// local service can be recreated during an image update or rollback even while the Vault is sealed.
    /// </summary>
    public MaterializeServiceResult? TryReuseExistingServiceMaterialization(
        string stackName,
        string serviceName,
        IReadOnlyList<(string TargetFileName, string? CustomContainerPath)> expectedFiles,
        IReadOnlyList<EnvBridgeMapping>? envBridge = null)
    {
        var safeStack = ValidateSegment(stackName, nameof(stackName));
        var safeService = ValidateSegment(serviceName, nameof(serviceName));

        lock (_gate)
        {
            var (root, writable) = ResolveWritableRoot();
            if (!writable) return null;
            if (IsRunningInContainer && !TryTranslateToHostPathInternal(root, out _))
                return null;

            var serviceDir = Path.Combine(root, safeStack, safeService);
            var hostServiceDir = TryTranslateToHostPathInternal(serviceDir, out var mappedHostDir)
                ? mappedHostDir
                : serviceDir;

            if (!Directory.Exists(serviceDir)) return null;
            if (!Directory.Exists(Path.Combine(serviceDir, "..data"))) return null;

            var bindSpecs = new List<string>();
            foreach (var (targetFileName, customContainerPath) in expectedFiles)
            {
                var safeName = ValidateFileName(targetFileName);
                if (!File.Exists(Path.Combine(serviceDir, safeName)))
                    return null;

                if (!string.IsNullOrWhiteSpace(customContainerPath))
                {
                    var containerPath = ValidateCustomContainerPath(customContainerPath);
                    var customName = SanitizeCustomName(containerPath);
                    if (!File.Exists(Path.Combine(serviceDir, "_custom", customName)))
                        return null;
                    bindSpecs.Add($"{Path.Combine(hostServiceDir, "_custom", customName)}:{containerPath}:ro");
                }
            }

            if (envBridge is { Count: > 0 })
            {
                var bridgeScriptPath = Path.Combine(serviceDir, ".vault-exec.sh");
                var bridgeMapPath = Path.Combine(serviceDir, ".bridge-map.env");
                if (!File.Exists(bridgeScriptPath) || !File.Exists(bridgeMapPath))
                    return null;

                var existingMap = new Dictionary<string, string>(StringComparer.Ordinal);
                try
                {
                    foreach (var line in File.ReadLines(bridgeMapPath))
                    {
                        var eq = line.IndexOf('=');
                        if (eq <= 0) continue;
                        existingMap[line[..eq].Trim()] = line[(eq + 1)..].Trim();
                    }
                }
                catch
                {
                    return null;
                }

                foreach (var m in envBridge)
                {
                    var expectedFile = ValidateFileName(m.SecretFileName);
                    if (!existingMap.TryGetValue(m.EnvVarName, out var actualFile)
                        || !string.Equals(actualFile, expectedFile, StringComparison.Ordinal))
                    {
                        return null;
                    }
                }
            }

            var finalBinds = new List<string> { $"{hostServiceDir}:/run/secrets:ro" };
            finalBinds.AddRange(bindSpecs.Distinct(StringComparer.Ordinal));
            return new MaterializeServiceResult(serviceDir, hostServiceDir, finalBinds);
        }
    }

    public void WipeService(string stackName, string serviceName)
    {
        var safeStack = ValidateSegment(stackName, nameof(stackName));
        var safeService = ValidateSegment(serviceName, nameof(serviceName));
        var root = ResolveWritableRoot().Root;
        var dir = Path.Combine(root, safeStack, safeService);
        TryDeleteEntry(dir);
    }

    public void WipeStack(string stackName)
    {
        var safeStack = ValidateSegment(stackName, nameof(stackName));
        var root = ResolveWritableRoot().Root;
        var dir = Path.Combine(root, safeStack);
        TryDeleteEntry(dir);
    }

    private (string Root, bool Writable) ResolveWritableRoot()
    {
        lock (_gate)
        {
            if (_resolvedRoot is not null)
                return (_resolvedRoot, true);

            var candidates = new[]
            {
                EhConstants.SecretsDir,
                Path.Combine(EhConstants.DataDir, ".run-secrets"),
                Path.Combine(Path.GetTempPath(), "ehdm-secrets")
            };

            string? firstWritableUnmapped = null;
            foreach (var candidate in candidates)
            {
                try
                {
                    Directory.CreateDirectory(candidate);
                    var probe = Path.Combine(candidate, $".probe-{Guid.NewGuid():N}");
                    File.WriteAllText(probe, "ok");
                    File.Delete(probe);

                    if (_hasHostMounts && !TryTranslateToHostPathInternal(candidate, out _))
                    {
                        firstWritableUnmapped ??= candidate;
                        _log.LogDebug("Skipping writable secrets candidate {Dir} because it has no host bind mount.", candidate);
                        continue;
                    }

                    _resolvedRoot = candidate;
                    if (!_loggedFallback && !string.Equals(candidate, EhConstants.SecretsDir, StringComparison.Ordinal))
                    {
                        _loggedFallback = true;
                        TryTranslateToHostPathInternal(candidate, out var mappedHost);
                        _log.LogWarning(
                            "Vault secrets directory {SecretsDir} is not writable or not host-mounted; falling back to {FallbackDir} (host bind: {HostDir}). " +
                            "For RAM-backed tmpfs secrets across reboots, mount {SecretsDir} with uid 64198 ownership.",
                            EhConstants.SecretsDir, candidate, mappedHost, EhConstants.SecretsDir);
                    }
                    return (candidate, true);
                }
                catch (Exception ex)
                {
                    _log.LogDebug(ex, "Secrets directory candidate {Dir} is not writable; checking fallback.", candidate);
                }
            }

            if (firstWritableUnmapped is not null)
                return (firstWritableUnmapped, true);

            return (EhConstants.SecretsDir, false);
        }
    }

    private static string ValidateSegment(string value, string paramName)
    {
        var trimmed = (value ?? string.Empty).Trim();
        if (trimmed is "." or ".." || trimmed.Contains("..", StringComparison.Ordinal)
            || trimmed.Contains('/') || trimmed.Contains('\\')
            || !SafeSegmentRegex.IsMatch(trimmed))
        {
            throw new ArgumentException($"Invalid {paramName} '{value}'.", paramName);
        }
        return trimmed;
    }

    private static string ValidateFileName(string name)
    {
        var trimmed = (name ?? string.Empty).Trim();
        if (trimmed.StartsWith("/run/secrets/", StringComparison.Ordinal))
            trimmed = trimmed["/run/secrets/".Length..];
        if (trimmed is "." or ".." || trimmed.Contains("..", StringComparison.Ordinal)
            || trimmed.Contains('/') || trimmed.Contains('\\')
            || !SafeSegmentRegex.IsMatch(trimmed))
        {
            throw new ArgumentException($"Invalid secret file target '{name}'.", nameof(name));
        }
        return trimmed;
    }

    internal static string ValidateCustomContainerPath(string path)
    {
        var trimmed = (path ?? string.Empty).Trim();
        if (!trimmed.StartsWith('/') || trimmed.Contains("..", StringComparison.Ordinal) || trimmed.Contains('\\')
            || trimmed.Length > 240 || trimmed.Any(char.IsControl))
        {
            throw new ArgumentException($"Invalid custom secret container path '{path}'.", nameof(path));
        }
        return trimmed;
    }

    private static string SanitizeCustomName(string path)
    {
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(path)))[..8].ToLowerInvariant();
        var baseName = Path.GetFileName(path);
        var clean = Regex.Replace(baseName, "[^A-Za-z0-9._-]", "_");
        if (string.IsNullOrEmpty(clean)) clean = "secret";
        return $"{hash}-{clean}";
    }

    private static UnixFileMode ParseOctalFileMode(string? modeText)
    {
        const UnixFileMode defaultReadable = UnixFileMode.UserRead | UnixFileMode.GroupRead | UnixFileMode.OtherRead;
        if (string.IsNullOrWhiteSpace(modeText))
            return defaultReadable;
        var clean = modeText.Trim().TrimStart('0');
        if (clean.Length == 0) clean = "444";
        if (int.TryParse(clean, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var _)
            && TryParseOctal(modeText.Trim(), out var parsed))
        {
            return parsed;
        }
        return defaultReadable;
    }

    private static bool TryParseOctal(string raw, out UnixFileMode mode)
    {
        mode = UnixFileMode.None;
        try
        {
            var val = Convert.ToInt32(raw, 8);
            if ((val & 0b100_000_000) != 0) mode |= UnixFileMode.UserRead;
            if ((val & 0b010_000_000) != 0) mode |= UnixFileMode.UserWrite;
            if ((val & 0b001_000_000) != 0) mode |= UnixFileMode.UserExecute;
            if ((val & 0b000_100_000) != 0) mode |= UnixFileMode.GroupRead;
            if ((val & 0b000_010_000) != 0) mode |= UnixFileMode.GroupWrite;
            if ((val & 0b000_001_000) != 0) mode |= UnixFileMode.GroupExecute;
            if ((val & 0b000_000_100) != 0) mode |= UnixFileMode.OtherRead;
            if ((val & 0b000_000_010) != 0) mode |= UnixFileMode.OtherWrite;
            if ((val & 0b000_000_001) != 0) mode |= UnixFileMode.OtherExecute;
            return val > 0;
        }
        catch
        {
            return false;
        }
    }

    private static void WriteFileWithMode(string path, byte[] bytes, UnixFileMode finalMode)
    {
        if (!OperatingSystem.IsWindows())
        {
            if (File.Exists(path))
            {
                CryptoVault.TryRestrict(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
            var options = new FileStreamOptions
            {
                Mode = FileMode.Create,
                Access = FileAccess.Write,
                Share = FileShare.None,
                UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite
            };
            using (var fs = new FileStream(path, options))
            {
                fs.Write(bytes, 0, bytes.Length);
                fs.Flush(flushToDisk: true);
            }
            CryptoVault.TryRestrict(path, finalMode);
            return;
        }
        File.WriteAllBytes(path, bytes);
    }

    [DllImport("libc", EntryPoint = "rename", SetLastError = true)]
    private static extern int PosixRename(string oldPath, string newPath);

    private static void AtomicSwapSymlink(string parentDir, string linkName, string target)
    {
        var linkPath = Path.Combine(parentDir, linkName);
        if (!OperatingSystem.IsWindows())
        {
            var tmpName = $".{linkName}.tmp.{Guid.NewGuid():N}";
            var tmpPath = Path.Combine(parentDir, tmpName);
            try
            {
                File.CreateSymbolicLink(tmpPath, target);
                if (PosixRename(tmpPath, linkPath) == 0)
                    return;
            }
            catch
            {
            }
            TryDeleteEntry(tmpPath);
        }

        TryDeleteEntry(linkPath);
        File.CreateSymbolicLink(linkPath, target);
    }

    private static void TryDeleteEntry(string path)
    {
        try
        {
            var info = new FileInfo(path);
            if (info.LinkTarget is not null || File.Exists(path))
            {
                File.Delete(path);
                return;
            }
            if (Directory.Exists(path))
                Directory.Delete(path, recursive: true);
        }
        catch { }
    }
}

/// <summary>
/// Full Secret Vault orchestration service: CRUD, versioning, drift tracking, runtime Tier-1/Tier-2/Tier-3 delivery,
/// coalesced container audit logging, KEK/CA rotation, and seal/unseal lifecycle.
/// </summary>
public sealed class VaultService
{
    public const string SettingsConfigKey = "vault.settings";
    public const string LegacyMigratedConfigKey = "vault.legacy_migrated_v1";
    private static readonly Regex ValidSecretNameRegex = new("^[A-Za-z0-9_.-]{1,128}$", RegexOptions.Compiled);
    private static readonly Regex TemplateRefRegex = new(@"\{\{\s*vault\s+""([^""]+)""\s*\}\}",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private readonly SqliteWalStore _store;
    private readonly VaultCryptoService _crypto;
    private readonly CertificateManager _certs;
    private readonly VaultTmpfsMaterializer _materializer;
    private readonly DockerClientFactory _docker;
    private readonly IEventNotifier _notifier;
    private readonly ILogger<VaultService> _log;

    private readonly ConcurrentDictionary<string, FetchCoalesceState> _fetchCoalesce = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, string> _expiryAlerted = new(StringComparer.Ordinal);
    private Func<string, ActorKind, string?, long?, CancellationToken, Task>? _recreateStackCallback;
    private volatile bool _hostMountsDiscovered;

    private sealed class FetchCoalesceState
    {
        public int Version { get; set; }
        public DateTimeOffset WindowStart { get; set; }
        public int SuppressedCount { get; set; }
        public string ActorDetail { get; set; } = string.Empty;
        public string Target { get; set; } = string.Empty;
        public string DetailPrefix { get; set; } = string.Empty;
    }

    public VaultService(
        SqliteWalStore store,
        VaultCryptoService crypto,
        CertificateManager certs,
        VaultTmpfsMaterializer materializer,
        DockerClientFactory docker,
        IEventNotifier notifier,
        ILogger<VaultService> log)
    {
        _store = store;
        _crypto = crypto;
        _certs = certs;
        _materializer = materializer;
        _docker = docker;
        _notifier = notifier;
        _log = log;
    }

    public bool IsSealed => _crypto.IsSealed;
    public VaultTmpfsMaterializer Materializer => _materializer;

    public void RegisterStackRecreateHandler(Func<string, ActorKind, string?, long?, CancellationToken, Task> callback)
        => _recreateStackCallback = callback;

    /// <summary>
    /// Inspects DockManager's own Docker container to discover host bind mounts so fallback secret trees
    /// (e.g. <c>/data/.run-secrets</c>) always map to valid host bind sources when starting sibling containers.
    /// </summary>
    public async Task DiscoverHostMountMappingsAsync(CancellationToken ct = default)
    {
        if (!_materializer.IsRunningInContainer)
        {
            _hostMountsDiscovered = true;
            return;
        }

        try
        {
            var client = await _docker.GetDefaultAsync(ct).ConfigureAwait(false);
            if (!await client.PingAsync(ct).ConfigureAwait(false))
                return;

            foreach (var candidate in VaultTmpfsMaterializer.CollectSelfContainerCandidates())
            {
                try
                {
                    using var doc = await client.InspectContainerAsync(candidate, ct).ConfigureAwait(false);
                    if (doc.RootElement.ValueKind != JsonValueKind.Object || !doc.RootElement.TryGetProperty("Id", out _))
                        continue;

                    var mounts = VaultTmpfsMaterializer.ParseContainerHostMounts(doc.RootElement);
                    _materializer.SetHostMounts(mounts);
                    _hostMountsDiscovered = true;
                    _log.LogInformation(
                        "Vault secrets root resolved to {SecretsRoot} -> host bind {HostSecretsRoot} (RAM tmpfs: {IsRam}, hostMapped: {HostMapped}).",
                        _materializer.SecretsRoot, _materializer.HostSecretsRoot, _materializer.IsRamBacked(), _materializer.IsHostMapped);
                    return;
                }
                catch (Exception ex)
                {
                    _log.LogDebug(ex, "Host mount discovery skipped candidate {Candidate}.", candidate);
                }
            }
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Host mount discovery did not complete.");
        }
    }

    /// <summary>Loads or initializes the Vault envelope and performs one-time idempotent migration of legacy <c>secret:*</c> keys.</summary>
    public async Task InitializeAsync(CancellationToken ct = default)
    {
        var existing = await _store.GetVaultKeyEnvelopeAsync(ct).ConfigureAwait(false);
        var (env, created) = _crypto.Initialize(existing);
        if (created)
            await _store.UpsertVaultKeyEnvelopeAsync(env, ct).ConfigureAwait(false);

        if (!_crypto.IsSealed)
            await MigrateLegacyConfigSecretsAsync(ct).ConfigureAwait(false);
    }

    internal async Task ResetEnvelopeForTargetHostAsync(CancellationToken ct = default)
    {
        var env = _crypto.CreateFreshEnvelopeForCurrentHost();
        await _store.UpsertVaultKeyEnvelopeAsync(env, ct).ConfigureAwait(false);
    }

    public async Task<int> MigrateLegacyConfigSecretsAsync(CancellationToken ct = default)
    {
        if (_crypto.IsSealed) return 0;
        var keys = await _store.ListConfigKeysByPrefixAsync("secret:", ct).ConfigureAwait(false);
        var migrated = 0;

        foreach (var key in keys)
        {
            var rest = key["secret:".Length..];
            if (string.IsNullOrEmpty(rest)) continue;
            string scope;
            string? stackName;
            string name;
            var sep = rest.IndexOf(':');
            if (sep > 0 && sep < rest.Length - 1)
            {
                scope = "stack";
                stackName = rest[..sep];
                name = rest[(sep + 1)..];
            }
            else if (sep < 0)
            {
                scope = "global";
                stackName = null;
                name = rest;
            }
            else continue;

            if (!ValidSecretNameRegex.IsMatch(name)) continue;

            var existingSecret = await _store.GetVaultSecretByNameAsync(scope, stackName, name, ct).ConfigureAwait(false);
            if (existingSecret is not null) continue;

            var enc = await _store.GetConfigAsync(key, ct).ConfigureAwait(false);
            if (string.IsNullOrEmpty(enc)) continue;

            try
            {
                // Legacy secrets were stored in Config encrypted directly with CryptoVault.
                var plain = _crypto.MasterVault.DecryptOrNull(enc);
                if (plain is null) continue;

                await CreateSecretInternalAsync(scope, stackName, name, VaultSecretKind.Text,
                    "Migrated from legacy encrypted Config store", new List<string> { "legacy-migrated" },
                    plain, null, null, VaultRotationHook.None, "system:migration", "Initial legacy secret migration",
                    audit: false, ct).ConfigureAwait(false);
                migrated++;
            }
            catch (Exception ex)
            {
                _log.LogWarning(ex, "Skipped migrating legacy Config secret {Key}.", key);
            }
        }

        if (migrated > 0)
        {
            await _store.SetConfigAsync(LegacyMigratedConfigKey, "1", ct).ConfigureAwait(false);
            _log.LogInformation("Migrated {Count} legacy secret(s) into VaultSecrets.", migrated);
        }
        else if (await _store.GetConfigAsync(LegacyMigratedConfigKey, ct).ConfigureAwait(false) is null)
        {
            await _store.SetConfigAsync(LegacyMigratedConfigKey, "1", ct).ConfigureAwait(false);
        }

        return migrated;
    }

    public async Task<VaultSettingsDto> GetSettingsAsync(CancellationToken ct = default)
    {
        var raw = await _store.GetConfigAsync(SettingsConfigKey, ct).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(raw))
        {
            return new VaultSettingsDto(
                Kv2CompatEnabled: true,
                FetchAuditCoalesceSeconds: 60,
                RequireTotpForReveal: true,
                WebhookOnReveal: false,
                WebhookOnFetchDenied: true,
                WebhookOnBackupExport: true,
                WebhookOnDelete: true,
                WebhookOnExpiring: true);
        }
        try
        {
            var parsed = JsonSerializer.Deserialize<VaultSettingsDto>(raw);
            return parsed ?? new VaultSettingsDto(true, 60, true, false, true, true, true, true);
        }
        catch
        {
            return new VaultSettingsDto(true, 60, true, false, true, true, true, true);
        }
    }

    public async Task<VaultSettingsDto> SaveSettingsAsync(VaultSettingsDto dto, string? actorDetail, CancellationToken ct = default)
    {
        var normalized = dto with
        {
            FetchAuditCoalesceSeconds = Math.Clamp(dto.FetchAuditCoalesceSeconds, 0, 3600)
        };
        await _store.SetConfigAsync(SettingsConfigKey, JsonSerializer.Serialize(normalized), ct).ConfigureAwait(false);
        await AddAuditAsync(ActorKind.WebUi, actorDetail, "vault.settings.update", "vault",
            $"kv2={normalized.Kv2CompatEnabled}, coalesce={normalized.FetchAuditCoalesceSeconds}s, totpReveal={normalized.RequireTotpForReveal}",
            true, ct).ConfigureAwait(false);
        return normalized;
    }

    public async Task<VaultStatusDto> GetStatusAsync(CancellationToken ct = default)
    {
        if (!_hostMountsDiscovered)
            await DiscoverHostMountMappingsAsync(ct).ConfigureAwait(false);

        var env = _crypto.Envelope;
        var secrets = await _store.GetVaultSecretsAsync(ct: ct).ConfigureAwait(false);
        var bindings = await _store.GetVaultBindingsAsync(ct: ct).ConfigureAwait(false);
        var leases = await _store.GetVaultLeasesAsync(includeInactive: false, ct: ct).ConfigureAwait(false);
        var settings = await GetSettingsAsync(ct).ConfigureAwait(false);

        var secretVersions = secrets.ToDictionary(s => s.Id, s => s.CurrentVersion);
        var drifted = bindings.Count(b => secretVersions.TryGetValue(b.SecretId, out var cv) && b.SyncedVersion < cv);
        var now = DateTimeOffset.UtcNow;
        var expired = secrets.Count(s => s.ExpiresAt.HasValue && s.ExpiresAt.Value <= now);
        var expiringSoon = secrets.Count(s => s.ExpiresAt.HasValue && s.ExpiresAt.Value > now && s.ExpiresAt.Value <= now.AddDays(14));
        var port = int.TryParse(Environment.GetEnvironmentVariable("EHDM_VAULT_PORT"), out var vp) ? vp : 8444;

        return new VaultStatusDto(
            Sealed: _crypto.IsSealed,
            SealedMode: env.SealedMode,
            KekId: env.KekId,
            Algorithm: env.Algorithm,
            KekCreatedAt: env.CreatedAt == default ? null : env.CreatedAt,
            KekRotatedAt: env.RotatedAt,
            TotalSecrets: secrets.Count,
            GlobalSecrets: secrets.Count(s => s.Scope == "global"),
            StackSecrets: secrets.Count(s => s.Scope == "stack"),
            ActiveBindings: bindings.Count,
            DriftedBindings: drifted,
            ExpiredSecrets: expired,
            ExpiringSoonSecrets: expiringSoon,
            ActiveLeases: leases.Count,
            SecretsDir: _materializer.SecretsRoot,
            HostSecretsDir: _materializer.HostSecretsRoot,
            SecretsDirWritable: _materializer.IsWritable,
            SecretsDirIsRamBacked: _materializer.IsRamBacked(),
            VaultPort: port,
            VaultTlsCertificate: _certs.GetVaultServerCertificateInfo(),
            CaStatus: _certs.GetCaRotationStatus(),
            Settings: settings,
            SecretsDirHostMapped: _materializer.IsHostMapped);
    }

    private async Task<Dictionary<(string Stack, string Service), string>> ResolveComposeContainerNamesAsync(CancellationToken ct)
    {
        var map = new Dictionary<(string Stack, string Service), string>();
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(2));
            var client = await _docker.GetDefaultAsync(cts.Token).ConfigureAwait(false);
            using var doc = await client.ListContainersAsync(all: true, cts.Token).ConfigureAwait(false);
            if (doc.RootElement.ValueKind != JsonValueKind.Array) return map;
            foreach (var c in doc.RootElement.EnumerateArray())
            {
                if (!c.TryGetProperty("Labels", out var labels) || labels.ValueKind != JsonValueKind.Object) continue;
                var stack = labels.TryGetProperty(EhConstants.ComposeProjectLabel, out var pEl) ? pEl.GetString() : null;
                var svc = labels.TryGetProperty(EhConstants.ComposeServiceLabel, out var sEl) ? sEl.GetString() : null;
                if (string.IsNullOrWhiteSpace(stack) || string.IsNullOrWhiteSpace(svc)) continue;

                string? cname = null;
                if (c.TryGetProperty("Names", out var names) && names.ValueKind == JsonValueKind.Array)
                {
                    foreach (var n in names.EnumerateArray())
                    {
                        var s = n.GetString()?.TrimStart('/');
                        if (!string.IsNullOrWhiteSpace(s)) { cname = s; break; }
                    }
                }
                if (!string.IsNullOrWhiteSpace(cname))
                    map[(stack.Trim().ToLowerInvariant(), svc.Trim().ToLowerInvariant())] = cname;
            }
        }
        catch
        {
            // Docker socket unavailable or offline during test/startup: fall back to default compose naming.
        }
        return map;
    }

    private static List<VaultSecretUsageDto> BuildUsageList(
        IReadOnlyList<VaultBinding>? bindings,
        int currentVersion,
        IReadOnlyDictionary<(string Stack, string Service), string> containerMap)
    {
        if (bindings is null || bindings.Count == 0) return new List<VaultSecretUsageDto>();
        return bindings
            .GroupBy(b => (Stack: b.StackName.Trim().ToLowerInvariant(), Service: b.ServiceName.Trim().ToLowerInvariant()))
            .Select(g =>
            {
                var first = g.First();
                var containerName = containerMap.TryGetValue(g.Key, out var actual)
                    ? actual
                    : $"{first.StackName}-{first.ServiceName}";
                return new VaultSecretUsageDto(
                    first.StackName,
                    first.ServiceName,
                    containerName,
                    first.DeliveryTier,
                    g.Any(b => b.SyncedVersion < currentVersion));
            })
            .OrderBy(u => u.StackName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(u => u.ServiceName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public async Task<List<VaultSecretSummaryDto>> ListSecretsAsync(
        string? scope = null,
        string? stackName = null,
        VaultSecretKind? kind = null,
        string? health = null,
        string? query = null,
        CancellationToken ct = default)
    {
        var secrets = await _store.GetVaultSecretsAsync(scope, stackName, ct).ConfigureAwait(false);
        var bindings = await _store.GetVaultBindingsAsync(ct: ct).ConfigureAwait(false);
        var allVersions = await _store.GetAllVaultSecretVersionsAsync(ct).ConfigureAwait(false);
        var containerMap = bindings.Count > 0
            ? await ResolveComposeContainerNamesAsync(ct).ConfigureAwait(false)
            : new Dictionary<(string Stack, string Service), string>();

        var bindingsBySecret = bindings.GroupBy(b => b.SecretId).ToDictionary(g => g.Key, g => g.ToList());
        var currentVerBySecret = allVersions
            .GroupBy(v => v.SecretId)
            .ToDictionary(g => g.Key, g => g.OrderByDescending(v => v.Version).FirstOrDefault());

        var now = DateTimeOffset.UtcNow;
        var list = new List<VaultSecretSummaryDto>(secrets.Count);
        foreach (var s in secrets)
        {
            if (kind.HasValue && s.Kind != kind.Value) continue;
            var tags = ParseTags(s.TagsJson);
            bindingsBySecret.TryGetValue(s.Id, out var sb);
            var usedBy = BuildUsageList(sb, s.CurrentVersion, containerMap);
            if (!string.IsNullOrWhiteSpace(query))
            {
                var q = query.Trim();
                var hit = s.Name.Contains(q, StringComparison.OrdinalIgnoreCase)
                    || (s.Description?.Contains(q, StringComparison.OrdinalIgnoreCase) ?? false)
                    || (s.StackName?.Contains(q, StringComparison.OrdinalIgnoreCase) ?? false)
                    || tags.Any(t => t.Contains(q, StringComparison.OrdinalIgnoreCase))
                    || usedBy.Any(u => u.StackName.Contains(q, StringComparison.OrdinalIgnoreCase)
                        || u.ServiceName.Contains(q, StringComparison.OrdinalIgnoreCase)
                        || u.ContainerName.Contains(q, StringComparison.OrdinalIgnoreCase));
                if (!hit) continue;
            }

            var bCount = sb?.Count ?? 0;
            var driftedCount = sb?.Count(b => b.SyncedVersion < s.CurrentVersion) ?? 0;
            var isExpired = s.ExpiresAt.HasValue && s.ExpiresAt.Value <= now;
            var isExpiringSoon = s.ExpiresAt.HasValue && !isExpired && s.ExpiresAt.Value <= now.AddDays(14);
            var isRotationDue = s.RotationIntervalDays is > 0 &&
                (s.LastRotatedAt ?? s.UpdatedAt).AddDays(s.RotationIntervalDays.Value) <= now;

            if (!string.IsNullOrWhiteSpace(health))
            {
                var h = health.Trim().ToLowerInvariant();
                var matches = h switch
                {
                    "drifted" => driftedCount > 0,
                    "expiring" => isExpired || isExpiringSoon || isRotationDue,
                    "expired" => isExpired,
                    "unused" => bCount == 0,
                    _ => true
                };
                if (!matches) continue;
            }

            currentVerBySecret.TryGetValue(s.Id, out var curVer);
            var shaPrefix = curVer is not null && curVer.ValueSha256.Length >= 12
                ? curVer.ValueSha256[..12]
                : (curVer?.ValueSha256 ?? string.Empty);

            list.Add(new VaultSecretSummaryDto(
                s.Id, s.Scope, s.StackName, s.Name, s.Kind, s.Description, tags,
                s.CurrentVersion, shaPrefix, curVer?.ByteLength ?? 0,
                s.ExpiresAt, s.RotationIntervalDays, s.LastRotatedAt, s.DefaultHook,
                s.CreatedBy, s.CreatedAt, s.UpdatedAt,
                bCount, driftedCount, isExpired, isExpiringSoon, isRotationDue,
                usedBy));
        }
        return list;
    }

    public async Task<VaultSecretDetailDto?> GetSecretDetailAsync(long id, CancellationToken ct = default)
    {
        var s = await _store.GetVaultSecretByIdAsync(id, ct).ConfigureAwait(false);
        if (s is null) return null;

        var versions = await _store.GetVaultSecretVersionsAsync(id, ct).ConfigureAwait(false);
        var bindings = await _store.GetVaultBindingsAsync(secretId: id, ct: ct).ConfigureAwait(false);
        var containerMap = bindings.Count > 0
            ? await ResolveComposeContainerNamesAsync(ct).ConfigureAwait(false)
            : new Dictionary<(string Stack, string Service), string>();
        var usedBy = BuildUsageList(bindings, s.CurrentVersion, containerMap);

        var now = DateTimeOffset.UtcNow;
        var isExpired = s.ExpiresAt.HasValue && s.ExpiresAt.Value <= now;
        var isExpiringSoon = s.ExpiresAt.HasValue && !isExpired && s.ExpiresAt.Value <= now.AddDays(14);
        var isRotationDue = s.RotationIntervalDays is > 0 &&
            (s.LastRotatedAt ?? s.UpdatedAt).AddDays(s.RotationIntervalDays.Value) <= now;
        var curVer = versions.FirstOrDefault(v => v.Version == s.CurrentVersion) ?? versions.FirstOrDefault();
        var shaPrefix = curVer is not null && curVer.ValueSha256.Length >= 12
            ? curVer.ValueSha256[..12]
            : (curVer?.ValueSha256 ?? string.Empty);

        var summary = new VaultSecretSummaryDto(
            s.Id, s.Scope, s.StackName, s.Name, s.Kind, s.Description, ParseTags(s.TagsJson),
            s.CurrentVersion, shaPrefix, curVer?.ByteLength ?? 0,
            s.ExpiresAt, s.RotationIntervalDays, s.LastRotatedAt, s.DefaultHook,
            s.CreatedBy, s.CreatedAt, s.UpdatedAt,
            bindings.Count, bindings.Count(b => b.SyncedVersion < s.CurrentVersion),
            isExpired, isExpiringSoon, isRotationDue,
            usedBy);

        var verDtos = versions.Select(v => new VaultSecretVersionDto(
            v.Id, v.Version,
            v.ValueSha256.Length >= 12 ? v.ValueSha256[..12] : v.ValueSha256,
            v.ByteLength, v.ChangeNote, v.CreatedBy, v.CreatedAt,
            v.Version == s.CurrentVersion)).ToList();

        var bindDtos = bindings.Select(b => new VaultBindingSummaryDto(
            b.Id, b.SecretId, b.StackName, b.ServiceName, b.DeliveryTier, b.TargetPath,
            b.EnvVarName, b.FileMode, b.Uid, b.Gid, b.RotationHook, b.SyncedVersion,
            s.CurrentVersion, b.SyncedVersion < s.CurrentVersion, b.LastSyncedAt, b.LastHostId)).ToList();

        return new VaultSecretDetailDto(summary, verDtos, bindDtos);
    }

    public static string FormatAuditTarget(VaultSecret s, int? version = null)
    {
        var baseTarget = s.Scope == "stack" && !string.IsNullOrWhiteSpace(s.StackName)
            ? $"stack:{s.StackName}:{s.Name}"
            : $"global:{s.Name}";
        return version.HasValue ? $"{baseTarget}@v{version.Value}" : baseTarget;
    }

    public async Task<VaultSecretSummaryDto> CreateSecretAsync(
        string scope,
        string? stackName,
        string name,
        VaultSecretKind kind,
        string value,
        string? description = null,
        List<string>? tags = null,
        DateTimeOffset? expiresAt = null,
        int? rotationIntervalDays = null,
        VaultRotationHook defaultHook = VaultRotationHook.None,
        ActorKind actor = ActorKind.WebUi,
        string? actorDetail = null,
        string? changeNote = null,
        CancellationToken ct = default)
    {
        var secret = await CreateSecretInternalAsync(
            scope, stackName, name, kind, description, tags ?? new List<string>(),
            value, expiresAt, rotationIntervalDays, defaultHook, actorDetail, changeNote,
            audit: true, ct, actor).ConfigureAwait(false);
        return (await GetSecretDetailAsync(secret.Id, ct).ConfigureAwait(false))!.Summary;
    }

    private async Task<VaultSecret> CreateSecretInternalAsync(
        string scope,
        string? stackName,
        string name,
        VaultSecretKind kind,
        string? description,
        List<string> tags,
        string value,
        DateTimeOffset? expiresAt,
        int? rotationIntervalDays,
        VaultRotationHook defaultHook,
        string? actorDetail,
        string? changeNote,
        bool audit,
        CancellationToken ct,
        ActorKind actor = ActorKind.WebUi)
    {
        var cleanScope = string.Equals(scope, "stack", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(stackName)
            ? "stack"
            : "global";
        var cleanStack = cleanScope == "stack" ? stackName!.Trim() : null;
        var cleanName = ValidateSecretName(name);

        var existing = await _store.GetVaultSecretByNameAsync(cleanScope, cleanStack, cleanName, ct).ConfigureAwait(false);
        if (existing is not null)
            throw new InvalidOperationException($"A {cleanScope} secret named '{cleanName}' already exists.");

        var knownNames = (await _store.GetVaultSecretsAsync(ct: ct).ConfigureAwait(false))
            .Select(x => x.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var valCheck = VaultCryptoService.ValidateContent(kind, value, knownNames);
        if (!valCheck.Valid)
            throw new ArgumentException(string.Join(" ", valCheck.Errors));

        var (wrappedDek, encryptedValue, sha256, byteLen) = _crypto.EncryptSecret(value);
        var now = DateTimeOffset.UtcNow;
        var secret = new VaultSecret
        {
            Scope = cleanScope,
            StackName = cleanStack,
            Name = cleanName,
            Kind = kind,
            Description = string.IsNullOrWhiteSpace(description) ? null : description.Trim(),
            TagsJson = JsonSerializer.Serialize(tags.Where(t => !string.IsNullOrWhiteSpace(t)).Select(t => t.Trim()).Distinct(StringComparer.OrdinalIgnoreCase).ToList()),
            CurrentVersion = 1,
            ExpiresAt = expiresAt,
            RotationIntervalDays = rotationIntervalDays is > 0 ? rotationIntervalDays : null,
            LastRotatedAt = now,
            DefaultHook = defaultHook,
            CreatedBy = actorDetail,
            CreatedAt = now,
            UpdatedAt = now
        };
        await _store.UpsertVaultSecretAsync(secret, ct).ConfigureAwait(false);

        await _store.AddVaultSecretVersionAsync(new VaultSecretVersion
        {
            SecretId = secret.Id,
            Version = 1,
            WrappedDek = wrappedDek,
            EncryptedValue = encryptedValue,
            ValueSha256 = sha256,
            ByteLength = byteLen,
            ChangeNote = string.IsNullOrWhiteSpace(changeNote) ? "Initial version" : changeNote.Trim(),
            CreatedBy = actorDetail,
            CreatedAt = now
        }, ct).ConfigureAwait(false);

        if (audit)
        {
            await AddAuditAsync(actor, actorDetail, "vault.secret.create", FormatAuditTarget(secret, 1),
                $"kind={kind}, bytes={byteLen}", true, ct).ConfigureAwait(false);
        }
        return secret;
    }

    public async Task<(VaultSecretDetailDto Detail, VaultSyncResult[] SyncResults)> UpdateOrRotateSecretAsync(
        long id,
        string? newValue,
        VaultSecretKind? kind = null,
        string? description = null,
        List<string>? tags = null,
        DateTimeOffset? expiresAt = null,
        bool clearExpiresAt = false,
        int? rotationIntervalDays = null,
        VaultRotationHook? defaultHook = null,
        string? changeNote = null,
        bool syncNow = true,
        ActorKind actor = ActorKind.WebUi,
        string? actorDetail = null,
        CancellationToken ct = default)
    {
        var secret = await _store.GetVaultSecretByIdAsync(id, ct).ConfigureAwait(false)
            ?? throw new KeyNotFoundException($"Vault secret #{id} not found.");

        if (kind.HasValue) secret.Kind = kind.Value;
        if (description is not null) secret.Description = string.IsNullOrWhiteSpace(description) ? null : description.Trim();
        if (tags is not null)
        {
            secret.TagsJson = JsonSerializer.Serialize(tags
                .Where(t => !string.IsNullOrWhiteSpace(t))
                .Select(t => t.Trim())
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList());
        }
        if (clearExpiresAt) secret.ExpiresAt = null;
        else if (expiresAt.HasValue) secret.ExpiresAt = expiresAt.Value;
        if (rotationIntervalDays.HasValue)
            secret.RotationIntervalDays = rotationIntervalDays.Value > 0 ? rotationIntervalDays.Value : null;
        if (defaultHook.HasValue) secret.DefaultHook = defaultHook.Value;

        var now = DateTimeOffset.UtcNow;
        secret.UpdatedAt = now;
        var rotated = newValue is not null;
        if (rotated)
        {
            var knownNames = (await _store.GetVaultSecretsAsync(ct: ct).ConfigureAwait(false))
                .Select(x => x.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var check = VaultCryptoService.ValidateContent(secret.Kind, newValue!, knownNames);
            if (!check.Valid)
                throw new ArgumentException(string.Join(" ", check.Errors));

            var oldVer = secret.CurrentVersion;
            var nextVer = oldVer + 1;
            var (wrappedDek, encryptedValue, sha256, byteLen) = _crypto.EncryptSecret(newValue!);
            secret.CurrentVersion = nextVer;
            secret.LastRotatedAt = now;
            await _store.UpsertVaultSecretAsync(secret, ct).ConfigureAwait(false);
            await _store.AddVaultSecretVersionAsync(new VaultSecretVersion
            {
                SecretId = secret.Id,
                Version = nextVer,
                WrappedDek = wrappedDek,
                EncryptedValue = encryptedValue,
                ValueSha256 = sha256,
                ByteLength = byteLen,
                ChangeNote = string.IsNullOrWhiteSpace(changeNote) ? $"Rotated from v{oldVer}" : changeNote.Trim(),
                CreatedBy = actorDetail,
                CreatedAt = now
            }, ct).ConfigureAwait(false);

            await AddAuditAsync(actor, actorDetail, "vault.secret.rotate", FormatAuditTarget(secret, nextVer),
                $"transition=v{oldVer}->v{nextVer}, bytes={byteLen}", true, ct).ConfigureAwait(false);
        }
        else
        {
            await _store.UpsertVaultSecretAsync(secret, ct).ConfigureAwait(false);
            await AddAuditAsync(actor, actorDetail, "vault.secret.update", FormatAuditTarget(secret, secret.CurrentVersion),
                "metadata updated", true, ct).ConfigureAwait(false);
        }

        var syncResults = new List<VaultSyncResult>();
        if (rotated && syncNow)
        {
            var bindings = await _store.GetVaultBindingsAsync(secretId: secret.Id, ct: ct).ConfigureAwait(false);
            foreach (var stack in bindings.Select(b => b.StackName).Distinct(StringComparer.OrdinalIgnoreCase))
            {
                try
                {
                    var hostId = bindings.FirstOrDefault(b => b.StackName.Equals(stack, StringComparison.OrdinalIgnoreCase))?.LastHostId;
                    syncResults.Add(await SyncStackAsync(stack, actor, actorDetail, hostId, runHooks: true, ct).ConfigureAwait(false));
                }
                catch (Exception ex)
                {
                    _log.LogWarning(ex, "Post-rotation stack sync failed for {Stack}.", stack);
                    syncResults.Add(new VaultSyncResult(false, stack, 0, 0, new List<string>(), new List<string> { ex.Message }));
                }
            }
        }

        var detail = (await GetSecretDetailAsync(secret.Id, ct).ConfigureAwait(false))!;
        return (detail, syncResults.ToArray());
    }

    public async Task<VaultRevealResult> RevealSecretAsync(
        long id,
        int? version,
        string? actorDetail,
        string? sourceIp,
        string authMechanism,
        CancellationToken ct = default)
    {
        var secret = await _store.GetVaultSecretByIdAsync(id, ct).ConfigureAwait(false)
            ?? throw new KeyNotFoundException($"Vault secret #{id} not found.");
        var verNum = version ?? secret.CurrentVersion;
        var ver = await _store.GetVaultSecretVersionAsync(id, verNum, ct).ConfigureAwait(false)
            ?? throw new KeyNotFoundException($"Version v{verNum} of secret '{secret.Name}' not found.");

        var plain = _crypto.DecryptSecret(ver.WrappedDek, ver.EncryptedValue);
        var certInfo = VaultCryptoService.InspectCertificate(plain);

        var target = FormatAuditTarget(secret, verNum);
        await AddAuditAsync(ActorKind.WebUi, actorDetail, "vault.secret.reveal", target,
            $"auth={authMechanism}, ip={sourceIp ?? "unknown"}", true, ct).ConfigureAwait(false);

        var settings = await GetSettingsAsync(ct).ConfigureAwait(false);
        if (settings.WebhookOnReveal)
        {
            _ = _notifier.NotifyAsync("vault.secret.reveal",
                $"Vault secret revealed: {target}",
                $"Revealed by {actorDetail ?? "unknown"} via {authMechanism} from {sourceIp ?? "unknown"}.",
                new { target, actor = actorDetail, authMechanism }, CancellationToken.None);
        }

        return new VaultRevealResult(secret.Id, secret.Name, secret.Scope, secret.StackName, verNum, secret.Kind, plain, certInfo);
    }

    public async Task<(VaultSecretDetailDto Detail, VaultSyncResult[] SyncResults)> RollbackVersionAsync(
        long id,
        int targetVersion,
        bool syncNow,
        ActorKind actor,
        string? actorDetail,
        CancellationToken ct = default)
    {
        var secret = await _store.GetVaultSecretByIdAsync(id, ct).ConfigureAwait(false)
            ?? throw new KeyNotFoundException($"Vault secret #{id} not found.");
        var source = await _store.GetVaultSecretVersionAsync(id, targetVersion, ct).ConfigureAwait(false)
            ?? throw new KeyNotFoundException($"Version v{targetVersion} of secret '{secret.Name}' not found.");

        var plain = _crypto.DecryptSecret(source.WrappedDek, source.EncryptedValue);
        var (wrappedDek, encryptedValue, sha256, byteLen) = _crypto.EncryptSecret(plain);
        var now = DateTimeOffset.UtcNow;
        var oldVer = secret.CurrentVersion;
        var nextVer = oldVer + 1;

        secret.CurrentVersion = nextVer;
        secret.LastRotatedAt = now;
        secret.UpdatedAt = now;
        await _store.UpsertVaultSecretAsync(secret, ct).ConfigureAwait(false);
        await _store.AddVaultSecretVersionAsync(new VaultSecretVersion
        {
            SecretId = secret.Id,
            Version = nextVer,
            WrappedDek = wrappedDek,
            EncryptedValue = encryptedValue,
            ValueSha256 = sha256,
            ByteLength = byteLen,
            ChangeNote = $"Rolled back to v{targetVersion}",
            CreatedBy = actorDetail,
            CreatedAt = now
        }, ct).ConfigureAwait(false);

        await AddAuditAsync(actor, actorDetail, "vault.secret.rollback", FormatAuditTarget(secret, nextVer),
            $"transition=v{oldVer}->v{nextVer} (from v{targetVersion})", true, ct).ConfigureAwait(false);

        var syncResults = new List<VaultSyncResult>();
        if (syncNow)
        {
            var bindings = await _store.GetVaultBindingsAsync(secretId: secret.Id, ct: ct).ConfigureAwait(false);
            foreach (var stack in bindings.Select(b => b.StackName).Distinct(StringComparer.OrdinalIgnoreCase))
            {
                try
                {
                    var hostId = bindings.FirstOrDefault(b => b.StackName.Equals(stack, StringComparison.OrdinalIgnoreCase))?.LastHostId;
                    syncResults.Add(await SyncStackAsync(stack, actor, actorDetail, hostId, runHooks: true, ct).ConfigureAwait(false));
                }
                catch (Exception ex)
                {
                    syncResults.Add(new VaultSyncResult(false, stack, 0, 0, new List<string>(), new List<string> { ex.Message }));
                }
            }
        }

        var detail = (await GetSecretDetailAsync(secret.Id, ct).ConfigureAwait(false))!;
        return (detail, syncResults.ToArray());
    }

    public async Task<bool> DeleteSecretAsync(
        long id,
        bool force,
        ActorKind actor,
        string? actorDetail,
        CancellationToken ct = default)
    {
        var secret = await _store.GetVaultSecretByIdAsync(id, ct).ConfigureAwait(false);
        if (secret is null) return false;

        var bindings = await _store.GetVaultBindingsAsync(secretId: id, ct: ct).ConfigureAwait(false);
        if (bindings.Count > 0 && !force)
        {
            var boundList = string.Join(", ", bindings.Select(b => $"{b.StackName}/{b.ServiceName}").Distinct());
            throw new InvalidOperationException(
                $"Secret '{secret.Name}' is still bound to {bindings.Count} service target(s) ({boundList}). Pass force=true to confirm deletion.");
        }

        var target = FormatAuditTarget(secret, secret.CurrentVersion);
        var affectedStacks = bindings.Select(b => b.StackName).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        await _store.DeleteVaultSecretAsync(id, ct).ConfigureAwait(false);

        await AddAuditAsync(actor, actorDetail, "vault.secret.delete", target,
            $"bindingsCleared={bindings.Count}, force={force}", true, ct).ConfigureAwait(false);

        var settings = await GetSettingsAsync(ct).ConfigureAwait(false);
        if (settings.WebhookOnDelete)
        {
            _ = _notifier.NotifyAsync("vault.secret.delete",
                $"Vault secret deleted: {target}",
                $"Deleted by {actorDetail ?? "unknown"} (cleared {bindings.Count} binding(s)).",
                new { target, actor = actorDetail, bindingsCount = bindings.Count }, CancellationToken.None);
        }

        foreach (var stack in affectedStacks)
        {
            try { await SyncStackAsync(stack, actor, actorDetail, null, runHooks: false, ct).ConfigureAwait(false); }
            catch { }
        }
        return true;
    }

    public async Task<int> PruneSecretVersionsAsync(long id, int keepLatest, string? actorDetail, CancellationToken ct = default)
    {
        var secret = await _store.GetVaultSecretByIdAsync(id, ct).ConfigureAwait(false)
            ?? throw new KeyNotFoundException($"Vault secret #{id} not found.");
        var deleted = await _store.PruneVaultSecretVersionsAsync(id, keepLatest, ct).ConfigureAwait(false);
        await AddAuditAsync(ActorKind.WebUi, actorDetail, "vault.secret.version_prune", FormatAuditTarget(secret),
            $"pruned={deleted}, keepLatest={Math.Clamp(keepLatest, 1, 100)}", true, ct).ConfigureAwait(false);
        return deleted;
    }

    // ── Secret lookup & template rendering ──────────────────────────────────

    public async Task<(VaultSecret Secret, VaultSecretVersion Version, string Plaintext)?> ResolveSecretWithMetaAsync(
        string reference,
        string? stackName,
        CancellationToken ct = default)
    {
        var raw = (reference ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(raw)) return null;

        VaultSecret? secret = null;
        if (raw.StartsWith("global:", StringComparison.OrdinalIgnoreCase))
        {
            secret = await _store.GetVaultSecretByNameAsync("global", null, raw["global:".Length..], ct).ConfigureAwait(false);
        }
        else if (raw.Contains(':', StringComparison.Ordinal))
        {
            var idx = raw.IndexOf(':');
            var explicitStack = raw[..idx];
            var name = raw[(idx + 1)..];
            secret = await _store.GetVaultSecretByNameAsync("stack", explicitStack, name, ct).ConfigureAwait(false)
                  ?? await _store.GetVaultSecretByNameAsync("global", null, name, ct).ConfigureAwait(false);
        }
        else
        {
            if (!string.IsNullOrWhiteSpace(stackName))
                secret = await _store.GetVaultSecretByNameAsync("stack", stackName, raw, ct).ConfigureAwait(false);
            secret ??= await _store.GetVaultSecretByNameAsync("global", null, raw, ct).ConfigureAwait(false);
        }

        if (secret is null) return null;
        var ver = await _store.GetVaultSecretVersionAsync(secret.Id, secret.CurrentVersion, ct).ConfigureAwait(false);
        if (ver is null) return null;
        var plain = _crypto.DecryptSecret(ver.WrappedDek, ver.EncryptedValue);
        return (secret, ver, plain);
    }

    public async Task<string?> ResolvePlaintextByNameAsync(string reference, string? stackName, CancellationToken ct = default)
    {
        var resolved = await ResolveSecretWithMetaAsync(reference, stackName, ct).ConfigureAwait(false);
        if (resolved is null) return null;
        if (resolved.Value.Secret.Kind == VaultSecretKind.Template)
        {
            var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { CanonicalSecretKey(resolved.Value.Secret) };
            return await RenderTemplateAsync(resolved.Value.Plaintext, stackName, visited, 1, ct).ConfigureAwait(false);
        }
        return resolved.Value.Plaintext;
    }

    public async Task<string> RenderTemplateAsync(
        string template,
        string? stackName,
        HashSet<string>? visited = null,
        int depth = 0,
        CancellationToken ct = default)
    {
        if (depth > 8)
            throw new InvalidOperationException("Vault template reference depth limit exceeded (circular reference suspected).");
        visited ??= new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var matches = TemplateRefRegex.Matches(template);
        if (matches.Count == 0) return template;

        var cache = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (Match m in matches)
        {
            var refName = m.Groups[1].Value.Trim();
            if (cache.ContainsKey(refName)) continue;
            var resolved = await ResolveSecretWithMetaAsync(refName, stackName, ct).ConfigureAwait(false)
                ?? throw new InvalidOperationException($"Vault template references missing secret '{refName}'.");
            var key = CanonicalSecretKey(resolved.Secret);
            string rendered;
            if (resolved.Secret.Kind == VaultSecretKind.Template)
            {
                if (!visited.Add(key))
                    throw new InvalidOperationException($"Circular Vault template reference involving '{resolved.Secret.Name}'.");
                try
                {
                    rendered = await RenderTemplateAsync(resolved.Plaintext, stackName, visited, depth + 1, ct).ConfigureAwait(false);
                }
                finally
                {
                    visited.Remove(key);
                }
            }
            else
            {
                rendered = resolved.Plaintext;
            }
            cache[refName] = rendered;
        }

        return TemplateRefRegex.Replace(template, m =>
        {
            var refName = m.Groups[1].Value.Trim();
            return cache.TryGetValue(refName, out var val) ? val : m.Value;
        });
    }

    // ── Legacy compatibility helpers (ComposeStackService §1.5) ─────────────

    public async Task SetSimpleSecretAsync(string name, string plaintext, string? stackName = null,
        ActorKind actor = ActorKind.WebUi, string? actorDetail = null, CancellationToken ct = default)
    {
        var scope = string.IsNullOrWhiteSpace(stackName) ? "global" : "stack";
        var existing = await _store.GetVaultSecretByNameAsync(scope, stackName, name, ct).ConfigureAwait(false);
        if (existing is null)
        {
            await CreateSecretAsync(scope, stackName, name, VaultSecretKind.Text, plaintext,
                actor: actor, actorDetail: actorDetail, ct: ct).ConfigureAwait(false);
        }
        else
        {
            await UpdateOrRotateSecretAsync(existing.Id, plaintext, syncNow: true,
                actor: actor, actorDetail: actorDetail, ct: ct).ConfigureAwait(false);
        }
    }

    public async Task<bool> DeleteSimpleSecretAsync(string name, string? stackName = null,
        ActorKind actor = ActorKind.WebUi, string? actorDetail = null, CancellationToken ct = default)
    {
        var scope = string.IsNullOrWhiteSpace(stackName) ? "global" : "stack";
        var existing = await _store.GetVaultSecretByNameAsync(scope, stackName, name, ct).ConfigureAwait(false);
        if (existing is null) return false;
        return await DeleteSecretAsync(existing.Id, force: true, actor: actor, actorDetail: actorDetail, ct: ct)
            .ConfigureAwait(false);
    }

    // ── Binding & Runtime Sync / Materialization ────────────────────────────

    public async Task<VaultBinding> UpsertBindingAsync(VaultBinding binding, CancellationToken ct = default)
    {
        await _store.UpsertVaultBindingAsync(binding, ct).ConfigureAwait(false);
        await AddAuditAsync(ActorKind.System, null, "vault.binding.save",
            $"{binding.StackName}/{binding.ServiceName}",
            $"secretId={binding.SecretId}, tier={binding.DeliveryTier}, target={binding.TargetPath}",
            true, ct).ConfigureAwait(false);
        return binding;
    }

    public async Task<MaterializeServiceResult?> MaterializeServiceForDeployAsync(
        string stackName,
        string serviceName,
        IReadOnlyList<(VaultSecret Secret, VaultBinding Binding)> entries,
        IReadOnlyList<EnvBridgeMapping> envBridge,
        MaterializedTlsBundle? tlsBundle,
        long? hostId,
        ActorKind actor,
        string? actorDetail,
        CancellationToken ct = default)
    {
        if (!_hostMountsDiscovered)
            await DiscoverHostMountMappingsAsync(ct).ConfigureAwait(false);

        if (entries.Count == 0 && tlsBundle is null) return null;

        var files = new List<MaterializedSecretFile>();
        var allSecrets = await _store.GetVaultSecretsAsync(ct: ct).ConfigureAwait(false);
        foreach (var (secret, binding) in entries)
        {
            var ver = await _store.GetVaultSecretVersionAsync(secret.Id, secret.CurrentVersion, ct).ConfigureAwait(false)
                ?? throw new InvalidOperationException($"Missing active version for secret '{secret.Name}'.");
            var content = _crypto.DecryptSecret(ver.WrappedDek, ver.EncryptedValue);
            if (secret.Kind == VaultSecretKind.Template)
            {
                var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { CanonicalSecretKey(secret) };
                content = await RenderTemplateAsync(content, stackName, visited, 1, ct).ConfigureAwait(false);
            }

            var targetPath = binding.TargetPath;
            string fileName;
            string? customPath = null;
            if (targetPath.StartsWith("/run/secrets/", StringComparison.Ordinal))
            {
                fileName = targetPath["/run/secrets/".Length..];
            }
            else if (targetPath.StartsWith('/'))
            {
                fileName = Path.GetFileName(targetPath);
                if (string.IsNullOrWhiteSpace(fileName)) fileName = secret.Name;
                customPath = targetPath;
            }
            else
            {
                fileName = targetPath;
            }

            files.Add(new MaterializedSecretFile(fileName, content, binding.FileMode, binding.Uid, binding.Gid, customPath));
        }

        MaterializeServiceResult result;
        var host = hostId.HasValue ? await _store.GetDockerHostByIdAsync(hostId.Value, ct).ConfigureAwait(false) : null;
        if (host is not null && host.Kind == DockerHostKind.AgentMtls)
        {
            var client = await _docker.GetAsync(host.Id, ct).ConfigureAwait(false);
            var payload = new RemoteSecretSyncPayload
            {
                StackName = stackName,
                ServiceName = serviceName,
                Files = files.Select(f => new RemoteSecretFileEntry
                {
                    TargetName = f.TargetName,
                    ContentBase64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(f.Content)),
                    FileMode = f.FileMode,
                    CustomContainerPath = f.CustomContainerPath
                }).ToList(),
                EnvBridge = envBridge.ToList(),
                Tls = tlsBundle
            };
            var respJson = await client.PostRawAsync("/agent/secrets/sync", JsonSerializer.Serialize(payload), ct)
                .ConfigureAwait(false);
            result = JsonSerializer.Deserialize<MaterializeServiceResult>(respJson, new JsonSerializerOptions(JsonSerializerDefaults.Web))
                ?? _materializer.MaterializeService(stackName, serviceName, files, envBridge, tlsBundle);
        }
        else
        {
            result = _materializer.MaterializeService(stackName, serviceName, files, envBridge, tlsBundle);
        }

        var now = DateTimeOffset.UtcNow;
        foreach (var (secret, binding) in entries)
        {
            await _store.UpdateVaultBindingSyncAsync(binding.Id, secret.CurrentVersion, now, hostId, ct).ConfigureAwait(false);
        }

        await AddAuditAsync(actor, actorDetail, "vault.container.materialize", $"{stackName}/{serviceName}",
            $"files={files.Count}, tier={(envBridge.Count > 0 ? "EnvBridge+Mount" : tlsBundle is not null ? "PullApi+Mount" : "Mount")}",
            true, ct).ConfigureAwait(false);

        return result;
    }

    public async Task<VaultSyncResult> SyncStackAsync(
        string stackName,
        ActorKind actor,
        string? actorDetail,
        long? hostId = null,
        bool runHooks = true,
        CancellationToken ct = default)
    {
        var bindings = await _store.GetVaultBindingsAsync(stackName: stackName, ct: ct).ConfigureAwait(false);
        var secrets = (await _store.GetVaultSecretsAsync(ct: ct).ConfigureAwait(false)).ToDictionary(s => s.Id);
        var warnings = new List<string>();
        var hooksExecuted = new List<string>();

        if (bindings.Count == 0)
        {
            _materializer.WipeStack(stackName);
            await AddAuditAsync(actor, actorDetail, "vault.stack.sync", stackName, "0 bindings (wiped)", true, ct)
                .ConfigureAwait(false);
            return new VaultSyncResult(true, stackName, 0, 0, hooksExecuted, warnings);
        }

        var byService = bindings.GroupBy(b => b.ServiceName, StringComparer.OrdinalIgnoreCase).ToList();
        var syncedBindings = 0;
        var needRecreate = false;

        foreach (var group in byService)
        {
            var entries = new List<(VaultSecret Secret, VaultBinding Binding)>();
            var envBridge = new List<EnvBridgeMapping>();
            var hasPullApi = false;
            var changedBindings = new List<VaultBinding>();

            foreach (var b in group)
            {
                if (!secrets.TryGetValue(b.SecretId, out var s)) continue;
                entries.Add((s, b));
                if (b.SyncedVersion != s.CurrentVersion) changedBindings.Add(b);
                if (b.DeliveryTier == VaultDeliveryTier.EnvBridge && !string.IsNullOrWhiteSpace(b.EnvVarName))
                {
                    var fileName = b.TargetPath.StartsWith("/run/secrets/", StringComparison.Ordinal)
                        ? b.TargetPath["/run/secrets/".Length..]
                        : Path.GetFileName(b.TargetPath);
                    envBridge.Add(new EnvBridgeMapping(b.EnvVarName!, string.IsNullOrWhiteSpace(fileName) ? s.Name : fileName));
                }
                if (b.DeliveryTier == VaultDeliveryTier.PullApi) hasPullApi = true;
            }

            MaterializedTlsBundle? tlsBundle = null;
            if (hasPullApi)
            {
                var leases = await _store.GetVaultLeasesAsync(includeInactive: false, ct: ct).ConfigureAwait(false);
                var existingMtls = leases.FirstOrDefault(l =>
                    l.AuthType == VaultLeaseAuthType.MtlsCert
                    && string.Equals(l.StackName, stackName, StringComparison.OrdinalIgnoreCase)
                    && string.Equals(l.ServiceName, group.Key, StringComparison.OrdinalIgnoreCase));
                if (existingMtls is not null)
                {
                    var (_, certPem, keyPem, serial, expiresAt) = _certs.IssueVaultServiceClientCertificate(stackName, group.Key, 24);
                    existingMtls.CertSerial = serial;
                    existingMtls.ExpiresAt = expiresAt;
                    await _store.UpsertVaultLeaseAsync(existingMtls, ct).ConfigureAwait(false);
                    tlsBundle = new MaterializedTlsBundle(_certs.CaBundlePem, certPem, keyPem);
                }
            }

            var effHostId = hostId ?? group.Select(g => g.LastHostId).FirstOrDefault(h => h.HasValue);
            await MaterializeServiceForDeployAsync(stackName, group.Key, entries, envBridge, tlsBundle,
                effHostId, actor, actorDetail, ct).ConfigureAwait(false);
            syncedBindings += entries.Count;

            if (runHooks && changedBindings.Count > 0)
            {
                var hook = changedBindings.Max(b => b.RotationHook);
                if (hook == VaultRotationHook.None && entries.Count > 0)
                    hook = entries.Max(e => e.Secret.DefaultHook);
                if (hook == VaultRotationHook.Recreate)
                {
                    needRecreate = true;
                }
                else if (hook != VaultRotationHook.None)
                {
                    var hookResult = await ExecuteContainerHookAsync(stackName, group.Key, hook, effHostId, ct).ConfigureAwait(false);
                    if (hookResult is not null) hooksExecuted.Add(hookResult);
                }
            }
        }

        if (needRecreate && _recreateStackCallback is not null)
        {
            var effHost = hostId ?? bindings.Select(b => b.LastHostId).FirstOrDefault(h => h.HasValue);
            await _recreateStackCallback(stackName, actor, actorDetail, effHost, ct).ConfigureAwait(false);
            hooksExecuted.Add($"{stackName}:recreate");
        }

        await AddAuditAsync(actor, actorDetail, "vault.stack.sync", stackName,
            $"services={byService.Count}, bindings={syncedBindings}, hooks=[{string.Join(',', hooksExecuted)}]",
            true, ct).ConfigureAwait(false);
        return new VaultSyncResult(true, stackName, byService.Count, syncedBindings, hooksExecuted, warnings);
    }

    private async Task<(bool CanReuse, string? BlockReason)> TryVerifySealedReuseAsync(
        string stackName,
        IReadOnlyList<VaultBinding> bindings,
        bool isRemoteAgent,
        CancellationToken ct)
    {
        if (isRemoteAgent)
        {
            return (false,
                $"Vault is sealed. Remote agent secrets for stack '{stackName}' cannot be verified while sealed. Unseal the Vault first.");
        }

        if (!_hostMountsDiscovered)
            await DiscoverHostMountMappingsAsync(ct).ConfigureAwait(false);

        foreach (var group in bindings.GroupBy(b => b.ServiceName, StringComparer.OrdinalIgnoreCase))
        {
            var expectedFiles = new List<(string TargetFileName, string? CustomContainerPath)>();
            var envBridge = new List<EnvBridgeMapping>();

            foreach (var b in group)
            {
                if (b.DeliveryTier == VaultDeliveryTier.PullApi)
                {
                    return (false,
                        $"Vault is sealed. Service '{stackName}/{group.Key}' uses Tier-2 pull API secrets and requires an unsealed Vault to start.");
                }

                var tp = b.TargetPath ?? string.Empty;
                string fileName;
                string? customPath = null;
                if (tp.StartsWith("/run/secrets/", StringComparison.Ordinal))
                {
                    fileName = tp["/run/secrets/".Length..];
                }
                else if (tp.StartsWith('/'))
                {
                    fileName = Path.GetFileName(tp);
                    if (string.IsNullOrWhiteSpace(fileName)) fileName = $"secret_{b.SecretId}";
                    customPath = tp;
                }
                else
                {
                    fileName = tp;
                }

                expectedFiles.Add((fileName, customPath));
                if (!string.IsNullOrWhiteSpace(b.EnvVarName))
                    envBridge.Add(new EnvBridgeMapping(b.EnvVarName!, fileName));
            }

            if (_materializer.TryReuseExistingServiceMaterialization(stackName, group.Key, expectedFiles, envBridge) is null)
            {
                return (false,
                    $"Vault is sealed and materialized secret files for '{stackName}/{group.Key}' are missing on disk (e.g. after reboot). Unseal the Vault to rematerialize secrets before starting.");
            }
        }

        return (true, null);
    }

    /// <summary>Ensures bound secrets for <paramref name="stackName"/> are materialized before container start/restart.</summary>
    public async Task EnsureStackMaterializedAsync(
        string stackName, long? hostId, ActorKind actor, string? actorDetail, CancellationToken ct = default,
        string? serviceName = null, bool isRemoteAgent = false)
    {
        if (string.IsNullOrWhiteSpace(stackName)) return;
        var bindings = await _store.GetVaultBindingsAsync(stackName: stackName, ct: ct).ConfigureAwait(false);
        if (!string.IsNullOrWhiteSpace(serviceName))
            bindings = bindings.Where(b => string.Equals(b.ServiceName, serviceName, StringComparison.OrdinalIgnoreCase)).ToList();
        if (bindings.Count == 0) return;

        if (_crypto.IsSealed)
        {
            var (canReuse, reason) = await TryVerifySealedReuseAsync(stackName, bindings, isRemoteAgent, ct).ConfigureAwait(false);
            if (canReuse)
            {
                _log.LogInformation(
                    "Vault is sealed; reusing already-materialized local secrets for stack {Stack} ({Service}).",
                    stackName, serviceName ?? "all-services");
                return;
            }
            throw new VaultSealedException(reason ?? $"Vault is sealed. Unseal the Vault before starting stack '{stackName}'.");
        }

        await SyncStackAsync(stackName, actor, actorDetail ?? "start-sync", hostId, runHooks: false, ct).ConfigureAwait(false);
    }

    /// <summary>Inspects a single container before start/restart and materializes its owning stack's Vault secrets if bound.</summary>
    public async Task EnsureContainerMaterializedAsync(
        DockerSocketClient client, string containerIdOrName, long? hostId, ActorKind actor, string? actorDetail,
        CancellationToken ct = default)
    {
        string? stackName = null;
        string? serviceName = null;
        string? mountedSecretsSource = null;

        try
        {
            using var doc = await client.InspectContainerAsync(containerIdOrName, ct).ConfigureAwait(false);
            if (doc.RootElement.ValueKind != JsonValueKind.Object) return;

            if (doc.RootElement.TryGetProperty("Config", out var cfg)
                && cfg.TryGetProperty("Labels", out var labels)
                && labels.ValueKind == JsonValueKind.Object)
            {
                if (labels.TryGetProperty(EhConstants.ComposeProjectLabel, out var projEl))
                    stackName = projEl.GetString();
                if (labels.TryGetProperty(EhConstants.ComposeServiceLabel, out var svcEl))
                    serviceName = svcEl.GetString();
            }

            if (doc.RootElement.TryGetProperty("Mounts", out var mountsEl) && mountsEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var m in mountsEl.EnumerateArray())
                {
                    if (m.ValueKind != JsonValueKind.Object) continue;
                    var dest = m.TryGetProperty("Destination", out var dEl) ? dEl.GetString() : null;
                    if (string.Equals(dest, "/run/secrets", StringComparison.Ordinal))
                    {
                        mountedSecretsSource = m.TryGetProperty("Source", out var sEl) ? sEl.GetString() : null;
                        break;
                    }
                }
            }
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Could not inspect container {Container} before start.", containerIdOrName);
            return;
        }

        if (string.IsNullOrWhiteSpace(stackName)) return;

        var isRemoteAgent = client.Host.Kind == DockerHostKind.AgentMtls;
        await EnsureStackMaterializedAsync(
            stackName, hostId, actor, actorDetail ?? "container-start", ct,
            serviceName: serviceName, isRemoteAgent: isRemoteAgent).ConfigureAwait(false);

        if (!string.IsNullOrWhiteSpace(serviceName)
            && !string.IsNullOrWhiteSpace(mountedSecretsSource)
            && client.Host.Kind != DockerHostKind.AgentMtls)
        {
            var expectedPrefix = Path.GetFullPath(Path.Combine(_materializer.HostSecretsRoot, stackName, serviceName))
                .TrimEnd('/');
            var actual = mountedSecretsSource.TrimEnd('/');
            if (!string.Equals(actual, expectedPrefix, StringComparison.Ordinal))
            {
                _log.LogWarning(
                    "Container {Container} ({Stack}/{Service}) mounts {ActualSource} at /run/secrets instead of active Vault path {ExpectedSource}; redeploy the stack to recreate it with the current mount.",
                    containerIdOrName, stackName, serviceName, mountedSecretsSource, expectedPrefix);
            }
        }
    }

    private async Task<string?> ExecuteContainerHookAsync(
        string stackName, string serviceName, VaultRotationHook hook, long? hostId, CancellationToken ct)
    {
        try
        {
            var client = hostId.HasValue
                ? await _docker.GetAsync(hostId.Value, ct).ConfigureAwait(false)
                : await _docker.GetDefaultAsync(ct).ConfigureAwait(false);
            using var doc = await client.ListContainersAsync(all: false, ct).ConfigureAwait(false);
            if (doc.RootElement.ValueKind != JsonValueKind.Array) return null;

            string? targetId = null;
            string? targetName = null;
            foreach (var c in doc.RootElement.EnumerateArray())
            {
                var labels = c.TryGetProperty("Labels", out var lEl) && lEl.ValueKind == JsonValueKind.Object ? lEl : default;
                var proj = labels.ValueKind == JsonValueKind.Object && labels.TryGetProperty(EhConstants.ComposeProjectLabel, out var pEl) ? pEl.GetString() : null;
                var svc = labels.ValueKind == JsonValueKind.Object && labels.TryGetProperty(EhConstants.ComposeServiceLabel, out var sEl) ? sEl.GetString() : null;
                var cname = c.TryGetProperty("Names", out var nEl) && nEl.ValueKind == JsonValueKind.Array
                    ? nEl.EnumerateArray().FirstOrDefault().GetString()?.TrimStart('/')
                    : null;
                if ((string.Equals(proj, stackName, StringComparison.OrdinalIgnoreCase)
                     && string.Equals(svc, serviceName, StringComparison.OrdinalIgnoreCase))
                    || string.Equals(cname, $"{stackName}-{serviceName}", StringComparison.OrdinalIgnoreCase))
                {
                    targetId = c.TryGetProperty("Id", out var idEl) ? idEl.GetString() : null;
                    targetName = cname ?? targetId;
                    break;
                }
            }
            if (string.IsNullOrEmpty(targetId)) return null;

            switch (hook)
            {
                case VaultRotationHook.Sighup:
                    await client.KillContainerAsync(targetId, "SIGHUP", ct).ConfigureAwait(false);
                    return $"{targetName}:SIGHUP";
                case VaultRotationHook.Sigusr1:
                    await client.KillContainerAsync(targetId, "SIGUSR1", ct).ConfigureAwait(false);
                    return $"{targetName}:SIGUSR1";
                case VaultRotationHook.Restart:
                    await client.RestartContainerAsync(targetId, 10, ct).ConfigureAwait(false);
                    return $"{targetName}:restart";
                default:
                    return null;
            }
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Post-rotation hook {Hook} failed for {Stack}/{Service}.", hook, stackName, serviceName);
            return $"{stackName}/{serviceName}:{hook}-failed";
        }
    }

    public async Task<int> RematerializeAllActiveStacksAsync(CancellationToken ct = default)
    {
        if (_crypto.IsSealed) return 0;
        var bindings = await _store.GetVaultBindingsAsync(ct: ct).ConfigureAwait(false);
        var stacks = bindings.Select(b => b.StackName).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var count = 0;
        foreach (var stack in stacks)
        {
            try
            {
                await SyncStackAsync(stack, ActorKind.System, "boot-sync", runHooks: false, ct: ct).ConfigureAwait(false);
                count++;
            }
            catch (Exception ex)
            {
                _log.LogWarning(ex, "Failed to re-materialize Vault secrets for stack {Stack}.", stack);
            }
        }
        return count;
    }

    public async Task CleanupStackRuntimeAsync(string stackName, long? hostId = null, CancellationToken ct = default)
    {
        _materializer.WipeStack(stackName);
        if (hostId.HasValue)
        {
            try
            {
                var host = await _store.GetDockerHostByIdAsync(hostId.Value, ct).ConfigureAwait(false);
                if (host is not null && host.Kind == DockerHostKind.AgentMtls)
                {
                    var client = await _docker.GetAsync(host.Id, ct).ConfigureAwait(false);
                    await client.DeleteRawAsync($"/agent/secrets/{Uri.EscapeDataString(stackName)}", ct).ConfigureAwait(false);
                }
            }
            catch { }
        }
        await _store.RevokeVaultLeasesForStackAsync(stackName, ct).ConfigureAwait(false);
    }

    // ── Tier 2 Runtime Pull Leases & Authentication ─────────────────────────

    public async Task<(VaultLease Lease, string CertPem, string KeyPem, string CaBundlePem)> IssueMtlsLeaseAsync(
        string stackName, string serviceName, string? containerId, IReadOnlyList<long> allowedSecretIds,
        int validHours = 24, CancellationToken ct = default)
    {
        var (_, certPem, keyPem, serial, expiresAt) = _certs.IssueVaultServiceClientCertificate(stackName, serviceName, validHours);
        var lease = new VaultLease
        {
            Id = "lease_" + Convert.ToHexString(RandomNumberGenerator.GetBytes(8)).ToLowerInvariant(),
            StackName = stackName,
            ServiceName = serviceName,
            ContainerId = containerId,
            AuthType = VaultLeaseAuthType.MtlsCert,
            CertSerial = serial,
            AllowedSecretIdsJson = JsonSerializer.Serialize(allowedSecretIds.Distinct().ToList()),
            ExpiresAt = expiresAt,
            CreatedAt = DateTimeOffset.UtcNow
        };
        await _store.UpsertVaultLeaseAsync(lease, ct).ConfigureAwait(false);
        await AddAuditAsync(ActorKind.System, null, "vault.lease.issue", $"{stackName}/{serviceName}",
            $"leaseId={lease.Id}, auth=mtls-cert, serial={serial}", true, ct).ConfigureAwait(false);
        return (lease, certPem, keyPem, _certs.CaBundlePem);
    }

    public async Task<(VaultLease Lease, string WrappedToken)> IssueWrappedTokenAsync(
        string stackName, string serviceName, string? containerId, IReadOnlyList<long> allowedSecretIds,
        int ttlSeconds = 30, CancellationToken ct = default)
    {
        var rawSecret = Convert.ToBase64String(RandomNumberGenerator.GetBytes(24))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var token = "ehv_wrap_" + rawSecret;
        var lease = new VaultLease
        {
            Id = "lease_" + Convert.ToHexString(RandomNumberGenerator.GetBytes(8)).ToLowerInvariant(),
            StackName = stackName,
            ServiceName = serviceName,
            ContainerId = containerId,
            AuthType = VaultLeaseAuthType.WrappedToken,
            TokenHash = HashToken(token),
            WrapConsumed = false,
            AllowedSecretIdsJson = JsonSerializer.Serialize(allowedSecretIds.Distinct().ToList()),
            ExpiresAt = DateTimeOffset.UtcNow.AddSeconds(Math.Clamp(ttlSeconds, 5, 600)),
            CreatedAt = DateTimeOffset.UtcNow
        };
        await _store.UpsertVaultLeaseAsync(lease, ct).ConfigureAwait(false);
        await AddAuditAsync(ActorKind.System, null, "vault.lease.issue", $"{stackName}/{serviceName}",
            $"leaseId={lease.Id}, auth=wrapped-token, ttl={ttlSeconds}s", true, ct).ConfigureAwait(false);
        return (lease, token);
    }

    public async Task<(VaultLease Lease, string LeaseToken)?> UnwrapTokenAsync(
        string wrappedToken, string? remoteIp, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(wrappedToken) || !wrappedToken.StartsWith("ehv_wrap_", StringComparison.Ordinal))
        {
            await RecordDeniedContainerFetchAsync("unknown", "wrapped-token", "malformed wrapped token", remoteIp, ct)
                .ConfigureAwait(false);
            return null;
        }

        var hash = HashToken(wrappedToken.Trim());
        var lease = await _store.FindVaultLeaseByTokenHashAsync(hash, ct).ConfigureAwait(false);
        if (lease is null)
        {
            await RecordDeniedContainerFetchAsync("unknown", "wrapped-token", "unknown or already burned wrap token", remoteIp, ct)
                .ConfigureAwait(false);
            return null;
        }

        var containerActor = FormatContainerActor(lease);
        if (lease.RevokedAt.HasValue)
        {
            await RecordDeniedContainerFetchAsync(containerActor, lease.Id, "revoked lease wrap attempt", remoteIp, ct)
                .ConfigureAwait(false);
            return null;
        }
        if (lease.WrapConsumed || lease.AuthType != VaultLeaseAuthType.WrappedToken)
        {
            await RecordDeniedContainerFetchAsync(containerActor, lease.Id, "burned wrap token replay", remoteIp, ct)
                .ConfigureAwait(false);
            return null;
        }
        if (lease.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            await RecordDeniedContainerFetchAsync(containerActor, lease.Id, "expired wrap token", remoteIp, ct)
                .ConfigureAwait(false);
            return null;
        }

        var leaseToken = "ehv_lease_" + Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var newExpiresAt = DateTimeOffset.UtcNow.AddHours(24);
        var ok = await _store.TryConsumeWrappedLeaseAsync(lease.Id, HashToken(leaseToken), newExpiresAt, ct)
            .ConfigureAwait(false);
        if (!ok)
        {
            await RecordDeniedContainerFetchAsync(containerActor, lease.Id, "concurrent wrap token replay", remoteIp, ct)
                .ConfigureAwait(false);
            return null;
        }

        lease.WrapConsumed = true;
        lease.AuthType = VaultLeaseAuthType.LeaseToken;
        lease.ExpiresAt = newExpiresAt;
        await AddAuditAsync(ActorKind.Container, containerActor, "vault.lease.unwrap", $"{lease.StackName}/{lease.ServiceName}",
            $"leaseId={lease.Id}, ip={remoteIp ?? "unknown"}", true, ct).ConfigureAwait(false);
        return (lease, leaseToken);
    }

    public async Task<VaultLease?> AuthenticateContainerPullAsync(
        X509Certificate2? clientCert, string? token, string? remoteIp, CancellationToken ct = default)
    {
        if (clientCert is not null)
        {
            if (!_certs.ValidateClientCertificate(clientCert))
            {
                await RecordDeniedContainerFetchAsync(clientCert.Subject ?? "unknown-cert", clientCert.SerialNumber,
                    "invalid or untrusted mTLS client certificate", remoteIp, ct).ConfigureAwait(false);
                return null;
            }
            var lease = await _store.FindVaultLeaseByCertSerialAsync(clientCert.SerialNumber, ct).ConfigureAwait(false);
            if (lease is null || lease.RevokedAt.HasValue || lease.ExpiresAt <= DateTimeOffset.UtcNow)
            {
                await RecordDeniedContainerFetchAsync(clientCert.Subject ?? "unknown-cert", clientCert.SerialNumber,
                    lease is null ? "mTLS cert serial not bound to active lease"
                        : lease.RevokedAt.HasValue ? "revoked mTLS lease" : "expired mTLS lease",
                    remoteIp, ct).ConfigureAwait(false);
                return null;
            }
            await _store.RecordVaultLeaseAccessAsync(lease.Id, ct).ConfigureAwait(false);
            return lease;
        }

        if (!string.IsNullOrWhiteSpace(token))
        {
            var trimmed = token.Trim();
            if (!trimmed.StartsWith("ehv_lease_", StringComparison.Ordinal))
            {
                await RecordDeniedContainerFetchAsync("unknown", "bearer-token", "invalid lease token format", remoteIp, ct)
                    .ConfigureAwait(false);
                return null;
            }
            var lease = await _store.FindVaultLeaseByTokenHashAsync(HashToken(trimmed), ct).ConfigureAwait(false);
            if (lease is null || lease.AuthType != VaultLeaseAuthType.LeaseToken || lease.RevokedAt.HasValue || lease.ExpiresAt <= DateTimeOffset.UtcNow)
            {
                var actor = lease is not null ? FormatContainerActor(lease) : "unknown";
                await RecordDeniedContainerFetchAsync(actor, lease?.Id ?? "bearer-token",
                    lease is null ? "unknown lease token" : lease.RevokedAt.HasValue ? "revoked lease" : "expired lease",
                    remoteIp, ct).ConfigureAwait(false);
                return null;
            }
            await _store.RecordVaultLeaseAccessAsync(lease.Id, ct).ConfigureAwait(false);
            return lease;
        }

        await RecordDeniedContainerFetchAsync("anonymous", "none", "missing mTLS certificate or Vault token", remoteIp, ct)
            .ConfigureAwait(false);
        return null;
    }

    public sealed record RuntimeSecretPayload(
        string Name,
        int Version,
        string Kind,
        string Value,
        DateTimeOffset? ExpiresAt);

    public async Task<RuntimeSecretPayload?> FetchSecretForLeaseAsync(
        VaultLease lease, string name, string? remoteIp, CancellationToken ct = default)
    {
        var allowedIds = ParseAllowedSecretIds(lease.AllowedSecretIdsJson);
        var resolved = await ResolveSecretWithMetaAsync(name, lease.StackName, ct).ConfigureAwait(false);
        var containerActor = FormatContainerActor(lease);
        if (resolved is null)
        {
            await RecordDeniedContainerFetchAsync(containerActor, $"{lease.StackName}:{name}", "secret not found", remoteIp, ct)
                .ConfigureAwait(false);
            return null;
        }

        var (secret, ver, plain) = resolved.Value;
        var bindings = await _store.GetVaultBindingsAsync(secretId: secret.Id, stackName: lease.StackName, ct: ct)
            .ConfigureAwait(false);
        var boundToService = bindings.Any(b => string.Equals(b.ServiceName, lease.ServiceName, StringComparison.OrdinalIgnoreCase));
        if (!allowedIds.Contains(secret.Id) && !boundToService)
        {
            await RecordDeniedContainerFetchAsync(containerActor, FormatAuditTarget(secret, secret.CurrentVersion),
                "403 secret not bound to service", remoteIp, ct).ConfigureAwait(false);
            return null;
        }

        if (secret.Kind == VaultSecretKind.Template)
        {
            var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { CanonicalSecretKey(secret) };
            plain = await RenderTemplateAsync(plain, lease.StackName, visited, 1, ct).ConfigureAwait(false);
        }

        await RecordContainerFetchAuditAsync(lease, secret, ver.Version, remoteIp, ct).ConfigureAwait(false);
        return new RuntimeSecretPayload(secret.Name, ver.Version, secret.Kind.ToString(), plain, secret.ExpiresAt);
    }

    public async Task<List<RuntimeSecretPayload>> FetchBundleForLeaseAsync(
        VaultLease lease, string? remoteIp, CancellationToken ct = default)
    {
        var allowedIds = ParseAllowedSecretIds(lease.AllowedSecretIdsJson);
        var bindings = await _store.GetVaultBindingsAsync(stackName: lease.StackName, ct: ct).ConfigureAwait(false);
        var boundIds = bindings
            .Where(b => string.Equals(b.ServiceName, lease.ServiceName, StringComparison.OrdinalIgnoreCase))
            .Select(b => b.SecretId)
            .ToHashSet();
        foreach (var id in allowedIds) boundIds.Add(id);

        var result = new List<RuntimeSecretPayload>();
        foreach (var sid in boundIds)
        {
            var s = await _store.GetVaultSecretByIdAsync(sid, ct).ConfigureAwait(false);
            if (s is null) continue;
            var ver = await _store.GetVaultSecretVersionAsync(s.Id, s.CurrentVersion, ct).ConfigureAwait(false);
            if (ver is null) continue;
            var plain = _crypto.DecryptSecret(ver.WrappedDek, ver.EncryptedValue);
            if (s.Kind == VaultSecretKind.Template)
            {
                var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { CanonicalSecretKey(s) };
                plain = await RenderTemplateAsync(plain, lease.StackName, visited, 1, ct).ConfigureAwait(false);
            }
            result.Add(new RuntimeSecretPayload(s.Name, ver.Version, s.Kind.ToString(), plain, s.ExpiresAt));
            await RecordContainerFetchAuditAsync(lease, s, ver.Version, remoteIp, ct).ConfigureAwait(false);
        }
        return result;
    }

    public async Task<List<VaultLeaseDto>> ListLeasesAsync(bool includeInactive = false, CancellationToken ct = default)
    {
        var leases = await _store.GetVaultLeasesAsync(includeInactive, ct).ConfigureAwait(false);
        var now = DateTimeOffset.UtcNow;
        return leases.Select(l => new VaultLeaseDto(
            l.Id, l.StackName, l.ServiceName, l.ContainerId, l.AuthType, l.CertSerial,
            l.WrapConsumed, ParseAllowedSecretIds(l.AllowedSecretIdsJson).ToList(),
            l.ExpiresAt, l.RevokedAt, l.CreatedAt, l.LastAccessedAt, l.AccessCount,
            !l.RevokedAt.HasValue && l.ExpiresAt > now)).ToList();
    }

    public async Task<bool> RevokeLeaseAsync(string leaseId, string? actorDetail, CancellationToken ct = default)
    {
        var lease = await _store.GetVaultLeaseByIdAsync(leaseId, ct).ConfigureAwait(false);
        var changed = await _store.RevokeVaultLeaseAsync(leaseId, ct).ConfigureAwait(false) > 0;
        if (changed)
        {
            await AddAuditAsync(ActorKind.WebUi, actorDetail, "vault.lease.revoke",
                lease is not null ? $"{lease.StackName}/{lease.ServiceName}" : leaseId,
                $"leaseId={leaseId}", true, ct).ConfigureAwait(false);
        }
        return changed;
    }

    // ── Fetch coalescing & security denial auditing ─────────────────────────

    private async Task RecordContainerFetchAuditAsync(
        VaultLease lease, VaultSecret secret, int version, string? remoteIp, CancellationToken ct)
    {
        var settings = await GetSettingsAsync(ct).ConfigureAwait(false);
        var windowSec = settings.FetchAuditCoalesceSeconds;
        var target = FormatAuditTarget(secret, version);
        var actorDetail = FormatContainerActor(lease);
        var authMechanism = lease.AuthType == VaultLeaseAuthType.MtlsCert ? $"mtls-cert:{lease.CertSerial}" : $"lease:{lease.Id}";
        var detailPrefix = $"auth={authMechanism}, ip={remoteIp ?? "unknown"}";

        if (windowSec <= 0)
        {
            await AddAuditAsync(ActorKind.Container, actorDetail, "vault.container.fetch", target, detailPrefix, true, ct)
                .ConfigureAwait(false);
            return;
        }

        var key = $"{lease.Id}:{secret.Id}";
        var now = DateTimeOffset.UtcNow;
        var shouldLogImmediate = false;
        string? flushSummary = null;
        FetchCoalesceState? existingState = null;

        _fetchCoalesce.AddOrUpdate(
            key,
            _ =>
            {
                shouldLogImmediate = true;
                return new FetchCoalesceState
                {
                    Version = version,
                    WindowStart = now,
                    SuppressedCount = 0,
                    ActorDetail = actorDetail,
                    Target = target,
                    DetailPrefix = detailPrefix
                };
            },
            (_, state) =>
            {
                existingState = state;
                lock (state)
                {
                    if (state.Version != version || (now - state.WindowStart).TotalSeconds >= windowSec)
                    {
                        if (state.SuppressedCount > 0)
                            flushSummary = $"{state.DetailPrefix}, coalescedFetches={state.SuppressedCount + 1}";
                        shouldLogImmediate = true;
                        state.Version = version;
                        state.WindowStart = now;
                        state.SuppressedCount = 0;
                        state.ActorDetail = actorDetail;
                        state.Target = target;
                        state.DetailPrefix = detailPrefix;
                    }
                    else
                    {
                        state.SuppressedCount++;
                    }
                }
                return state;
            });

        if (flushSummary is not null && existingState is not null)
        {
            await AddAuditAsync(ActorKind.Container, existingState.ActorDetail, "vault.container.fetch",
                existingState.Target, flushSummary, true, ct).ConfigureAwait(false);
        }
        else if (shouldLogImmediate)
        {
            await AddAuditAsync(ActorKind.Container, actorDetail, "vault.container.fetch", target, detailPrefix, true, ct)
                .ConfigureAwait(false);
        }
    }

    public async Task FlushCoalescedFetchesAsync(CancellationToken ct = default)
    {
        var settings = await GetSettingsAsync(ct).ConfigureAwait(false);
        var windowSec = Math.Max(10, settings.FetchAuditCoalesceSeconds);
        var now = DateTimeOffset.UtcNow;
        foreach (var kv in _fetchCoalesce)
        {
            string? summary = null;
            string actorDetail = string.Empty;
            string target = string.Empty;
            lock (kv.Value)
            {
                if (kv.Value.SuppressedCount > 0 && (now - kv.Value.WindowStart).TotalSeconds >= windowSec)
                {
                    summary = $"{kv.Value.DetailPrefix}, coalescedFetches={kv.Value.SuppressedCount}";
                    actorDetail = kv.Value.ActorDetail;
                    target = kv.Value.Target;
                    kv.Value.SuppressedCount = 0;
                    kv.Value.WindowStart = now;
                }
            }
            if (summary is not null)
                await AddAuditAsync(ActorKind.Container, actorDetail, "vault.container.fetch", target, summary, true, ct)
                    .ConfigureAwait(false);
        }
    }

    private async Task RecordDeniedContainerFetchAsync(
        string actorDetail, string target, string reason, string? remoteIp, CancellationToken ct)
    {
        await AddAuditAsync(ActorKind.Container, actorDetail, "vault.container.fetch_denied", target,
            $"reason={reason}, ip={remoteIp ?? "unknown"}", false, ct).ConfigureAwait(false);
        var settings = await GetSettingsAsync(ct).ConfigureAwait(false);
        if (settings.WebhookOnFetchDenied)
        {
            _ = _notifier.NotifyAsync("vault.container.fetch_denied",
                "Denied Vault container access",
                $"{actorDetail} denied access to '{target}': {reason} (IP {remoteIp ?? "unknown"}).",
                new { actorDetail, target, reason, remoteIp }, CancellationToken.None);
        }
    }

    // ── Seal, Unseal, KEK Rotation, CA Rotation ─────────────────────────────

    public async Task SealAsync(string? actorDetail, CancellationToken ct = default)
    {
        _crypto.Seal();
        await AddAuditAsync(ActorKind.WebUi, actorDetail, "vault.seal", "vault",
            "Cleared Vault KEK from memory", true, ct).ConfigureAwait(false);
    }

    public async Task<bool> UnsealAsync(string? passphrase, string? actorDetail, CancellationToken ct = default)
    {
        var ok = _crypto.Unseal(passphrase);
        await AddAuditAsync(ActorKind.WebUi, actorDetail, "vault.unseal", "vault",
            ok ? "Unsealed Vault KEK in memory" : "Invalid Vault passphrase", ok, ct).ConfigureAwait(false);
        if (ok)
        {
            await MigrateLegacyConfigSecretsAsync(ct).ConfigureAwait(false);
            await RematerializeAllActiveStacksAsync(ct).ConfigureAwait(false);
        }
        return ok;
    }

    public async Task<VaultKeyEnvelope> SetSealModeAsync(
        bool enableSealedMode, string? passphrase, string? actorDetail, CancellationToken ct = default)
    {
        var updated = _crypto.ConfigureSealedMode(enableSealedMode, passphrase);
        await _store.UpsertVaultKeyEnvelopeAsync(updated, ct).ConfigureAwait(false);
        await AddAuditAsync(ActorKind.WebUi, actorDetail,
            enableSealedMode ? "vault.seal" : "vault.unseal",
            "vault.seal_mode",
            $"sealedMode={enableSealedMode}", true, ct).ConfigureAwait(false);
        return updated;
    }

    public async Task<VaultKeyEnvelope> RotateMasterKekAsync(
        string? currentPassphrase, string? actorDetail, CancellationToken ct = default)
    {
        var allVersions = await _store.GetAllVaultSecretVersionsAsync(ct).ConfigureAwait(false);
        var (newEnv, newKek, updates) = _crypto.PrepareKekRotation(allVersions, currentPassphrase);
        try
        {
            await _store.RewrapAllVaultDeksAsync(newEnv, updates, ct).ConfigureAwait(false);
            _crypto.CommitKekRotation(newEnv, newKek);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(newKek);
            throw;
        }
        await AddAuditAsync(ActorKind.WebUi, actorDetail, "vault.kek.rotate", newEnv.KekId,
            $"Re-wrapped {updates.Count} secret version DEK(s)", true, ct).ConfigureAwait(false);
        return newEnv;
    }

    public async Task<(VaultCaRotationStatusDto CaStatus, int ResyncedStacks)> RotateCaAndResyncAsync(
        int graceDays, string? actorDetail, CancellationToken ct = default)
    {
        var status = _certs.RotateRootCa(graceDays);
        await AddAuditAsync(ActorKind.WebUi, actorDetail, "vault.ca.rotate", status.CurrentCaThumbprint,
            $"graceDays={graceDays}, previous={status.PreviousCaThumbprint}", true, ct).ConfigureAwait(false);
        var resynced = await RematerializeAllActiveStacksAsync(ct).ConfigureAwait(false);
        return (status, resynced);
    }

    public async Task<VaultCaRotationStatusDto> RetirePreviousCaAsync(string? actorDetail, CancellationToken ct = default)
    {
        var status = _certs.RetirePreviousCa();
        await AddAuditAsync(ActorKind.WebUi, actorDetail, "vault.ca.retire", status.CurrentCaThumbprint,
            "Retired previous CA from ca-bundle.pem", true, ct).ConfigureAwait(false);
        return status;
    }

    public async Task CheckExpiringSecretsAsync(CancellationToken ct = default)
    {
        var secrets = await _store.GetVaultSecretsAsync(ct: ct).ConfigureAwait(false);
        var settings = await GetSettingsAsync(ct).ConfigureAwait(false);
        if (!settings.WebhookOnExpiring) return;

        var now = DateTimeOffset.UtcNow;
        foreach (var s in secrets)
        {
            if (!s.ExpiresAt.HasValue) continue;
            var remaining = s.ExpiresAt.Value - now;
            string? tier = remaining.TotalSeconds <= 0 ? "expired"
                : remaining.TotalDays <= 3 ? "3d"
                : remaining.TotalDays <= 14 ? "14d"
                : null;
            if (tier is null) continue;

            var cacheKey = $"{s.Id}:{s.CurrentVersion}:{tier}";
            if (!_expiryAlerted.TryAdd(cacheKey, tier)) continue;

            var target = FormatAuditTarget(s, s.CurrentVersion);
            await _notifier.NotifyAsync("vault.secret.expiring",
                tier == "expired" ? $"Vault secret EXPIRED: {target}" : $"Vault secret expiring soon ({tier}): {target}",
                tier == "expired"
                    ? $"Secret '{target}' expired at {s.ExpiresAt.Value:u}. Rotate and re-sync bound services."
                    : $"Secret '{target}' expires at {s.ExpiresAt.Value:u} ({Math.Max(0, (int)Math.Ceiling(remaining.TotalDays))}d left).",
                new { target, tier, expiresAt = s.ExpiresAt.Value }, ct).ConfigureAwait(false);
        }
    }

    public async Task<int> RenewExpiringMtlsLeasesAsync(CancellationToken ct = default)
    {
        if (_crypto.IsSealed) return 0;
        var leases = await _store.GetVaultLeasesAsync(includeInactive: false, ct: ct).ConfigureAwait(false);
        var now = DateTimeOffset.UtcNow;
        var renewed = 0;

        foreach (var lease in leases.Where(l => l.AuthType == VaultLeaseAuthType.MtlsCert))
        {
            var totalSpan = lease.ExpiresAt - lease.CreatedAt;
            var halfLifePoint = lease.CreatedAt + TimeSpan.FromTicks(totalSpan.Ticks / 2);
            if (now < halfLifePoint) continue;

            try
            {
                await SyncStackAsync(lease.StackName, ActorKind.System, "cert-renewal", runHooks: false, ct: ct)
                    .ConfigureAwait(false);
                renewed++;
            }
            catch (Exception ex)
            {
                _log.LogWarning(ex, "Failed to renew Tier-2 mTLS cert for lease {LeaseId} ({Stack}/{Service}).",
                    lease.Id, lease.StackName, lease.ServiceName);
            }
        }
        return renewed;
    }

    // ── Helpers ─────────────────────────────────────────────────────────────

    public static string ValidateSecretName(string name)
    {
        var trimmed = (name ?? string.Empty).Trim();
        if (!ValidSecretNameRegex.IsMatch(trimmed))
            throw new ArgumentException("Secret name must match [A-Za-z0-9_.-]{1,128}.", nameof(name));
        return trimmed;
    }

    private static string CanonicalSecretKey(VaultSecret s)
        => s.Scope == "stack" ? $"stack:{s.StackName}:{s.Name}" : $"global:{s.Name}";

    private static List<string> ParseTags(string? tagsJson)
    {
        if (string.IsNullOrWhiteSpace(tagsJson)) return new List<string>();
        try { return JsonSerializer.Deserialize<List<string>>(tagsJson) ?? new List<string>(); }
        catch { return new List<string>(); }
    }

    private static HashSet<long> ParseAllowedSecretIds(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return new HashSet<long>();
        try { return (JsonSerializer.Deserialize<List<long>>(json) ?? new List<long>()).ToHashSet(); }
        catch { return new HashSet<long>(); }
    }

    private static string HashToken(string token)
        => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token))).ToLowerInvariant();

    private static string FormatContainerActor(VaultLease lease)
    {
        var shortId = !string.IsNullOrWhiteSpace(lease.ContainerId) && lease.ContainerId.Length > 12
            ? lease.ContainerId[..12]
            : (lease.ContainerId ?? lease.Id);
        return $"{lease.StackName}/{lease.ServiceName} ({shortId})";
    }

    private Task AddAuditAsync(ActorKind actor, string? actorDetail, string action, string? target, string? detail,
        bool success, CancellationToken ct)
        => _store.AddAuditAsync(new AuditLog
        {
            Actor = actor,
            ActorDetail = actorDetail,
            Action = action,
            Target = target,
            Detail = detail,
            Success = success,
            Timestamp = DateTimeOffset.UtcNow
        }, ct);
}

/// <summary>Periodically checks expiring Vault secrets and flushes coalesced container fetch audit summaries.</summary>
public sealed class VaultLifecycleWorker : BackgroundService
{
    private readonly VaultService _vault;
    private readonly ILogger<VaultLifecycleWorker> _log;
    private DateTimeOffset _lastExpiryCheck = DateTimeOffset.MinValue;

    public VaultLifecycleWorker(VaultService vault, ILogger<VaultLifecycleWorker> log)
    {
        _vault = vault;
        _log = log;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Delay(TimeSpan.FromSeconds(15), stoppingToken).ConfigureAwait(false);
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await _vault.FlushCoalescedFetchesAsync(stoppingToken).ConfigureAwait(false);
                if (DateTimeOffset.UtcNow - _lastExpiryCheck >= TimeSpan.FromHours(6))
                {
                    await _vault.CheckExpiringSecretsAsync(stoppingToken).ConfigureAwait(false);
                    _lastExpiryCheck = DateTimeOffset.UtcNow;
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { break; }
            catch (Exception ex) { _log.LogWarning(ex, "VaultLifecycleWorker cycle error."); }

            try { await Task.Delay(TimeSpan.FromSeconds(60), stoppingToken).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
        }
    }
}

/// <summary>Renews active Tier-2 service mTLS client certificates at 50% lifetime and swaps them atomically in RAM.</summary>
public sealed class VaultCertRenewalWorker : BackgroundService
{
    private readonly VaultService _vault;
    private readonly ILogger<VaultCertRenewalWorker> _log;

    public VaultCertRenewalWorker(VaultService vault, ILogger<VaultCertRenewalWorker> log)
    {
        _vault = vault;
        _log = log;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Delay(TimeSpan.FromSeconds(30), stoppingToken).ConfigureAwait(false);
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await _vault.RenewExpiringMtlsLeasesAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { break; }
            catch (Exception ex) { _log.LogWarning(ex, "VaultCertRenewalWorker cycle error."); }

            try { await Task.Delay(TimeSpan.FromMinutes(30), stoppingToken).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
        }
    }
}
