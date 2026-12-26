// File: src/eh.DockManager.Server/Stacks/ComposeAndConverters.cs
using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using eh.DockManager.Server.Data;
using eh.DockManager.Server.Docker;
using eh.DockManager.Server.Models;
using eh.DockManager.Server.Security;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

namespace eh.DockManager.Server.Stacks;

/// <summary>Top-level compose <c>secrets:</c> entry.</summary>
public sealed class ComposeTopLevelSecret
{
    public string Name { get; set; } = string.Empty;
    public string? VaultRef { get; set; }
    public string? File { get; set; }
    public bool External { get; set; }
    public string? ExternalName { get; set; }
}

/// <summary>Service-level compose <c>secrets:</c> reference.</summary>
public sealed class ComposeServiceSecret
{
    public string Source { get; set; } = string.Empty;
    public string? Target { get; set; }
    public string? Uid { get; set; }
    public string? Gid { get; set; }
    public string? Mode { get; set; }
    public string? EnvVarName { get; set; }
}

/// <summary>A single compose service definition.</summary>
public sealed class ComposeService
{
    public string Name { get; set; } = string.Empty;
    public string? Image { get; set; }
    public string? Build { get; set; }
    public string? ContainerName { get; set; }
    public bool? Privileged { get; set; }
    public bool? ReadOnly { get; set; }
    public bool? Init { get; set; }
    public bool? StdinOpen { get; set; }
    public bool? Tty { get; set; }
    public bool? OomKillDisable { get; set; }
    public int? OomScoreAdj { get; set; }
    public long? PidsLimit { get; set; }
    public long? ShmSize { get; set; }
    public string? ShmSizeRaw { get; set; }
    public long? MemLimit { get; set; }
    public long? NanoCpus { get; set; }
    public string? Hostname { get; set; }
    public string? Domainname { get; set; }
    public string? MacAddress { get; set; }
    public string? IpcMode { get; set; }
    public string? PidMode { get; set; }
    public string? UsernsMode { get; set; }
    public string? Runtime { get; set; }
    public string? CgroupParent { get; set; }
    public string? StopSignal { get; set; }
    public int? StopGracePeriodSeconds { get; set; }
    public List<string> SecurityOpt { get; set; } = new();
    public List<string> Tmpfs { get; set; } = new();
    public List<string> ExtraHosts { get; set; } = new();
    public List<string> Dns { get; set; } = new();
    public List<string> DnsSearch { get; set; } = new();
    public List<string> Expose { get; set; } = new();
    public Dictionary<string, string> Sysctls { get; set; } = new();
    public string? Restart { get; set; }
    public string? NetworkMode { get; set; }
    public string? Platform { get; set; }
    public string? User { get; set; }
    public string? WorkingDir { get; set; }
    public string? Entrypoint { get; set; }
    public List<string>? EntrypointArgs { get; set; }
    public string? Command { get; set; }
    public List<string>? CommandArgs { get; set; }
    public List<string> Ports { get; set; } = new();
    public List<string> Volumes { get; set; } = new();
    public List<string> Devices { get; set; } = new();
    public List<string> DeviceCgroupRules { get; set; } = new();
    public List<string> Networks { get; set; } = new();
    public List<string> DependsOn { get; set; } = new();
    public List<string> EnvFiles { get; set; } = new();
    public Dictionary<string, string> Environment { get; set; } = new();
    public Dictionary<string, string> Labels { get; set; } = new();
    public List<string> CapAdd { get; set; } = new();
    public List<string> CapDrop { get; set; } = new();
    public List<ComposeServiceSecret> Secrets { get; set; } = new();
    public string? VaultEnvBridge { get; set; }
    public string? VaultPullAuth { get; set; }
    [System.Text.Json.Serialization.JsonIgnore] public List<string> ExtraSecretBinds { get; set; } = new();
    [System.Text.Json.Serialization.JsonIgnore] public List<string>? OverrideEntrypoint { get; set; }
    [System.Text.Json.Serialization.JsonIgnore] public List<string>? OverrideCommand { get; set; }
    [System.Text.Json.Serialization.JsonIgnore] public Dictionary<string, string>? ExtraEnv { get; set; }
    public List<string> UnsupportedKeys { get; set; } = new();
    public string? HealthcheckTest { get; set; }
    public int? HealthcheckIntervalSeconds { get; set; }
    public string? ImageId { get; set; }
    public string? ConfigHash { get; set; }
}

/// <summary>A parsed compose document (compose.yaml).</summary>
public sealed class ComposeDocument
{
    public string Name { get; set; } = string.Empty;
    public string? Version { get; set; }
    public Dictionary<string, ComposeService> Services { get; set; } = new();
    public List<string> Networks { get; set; } = new();
    public List<string> Volumes { get; set; } = new();
    public Dictionary<string, ComposeTopLevelSecret> Secrets { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public string RawYaml { get; set; } = string.Empty;

    public string ComputeHash()
    {
        using var sha = SHA256.Create();
        var canonical = new StringBuilder();
        foreach (var sec in Secrets.Values.OrderBy(s => s.Name, StringComparer.Ordinal))
        {
            canonical.Append("SEC:").Append(sec.Name).Append('=').Append(sec.VaultRef ?? sec.File ?? sec.ExternalName)
                .Append(':').Append(sec.External ? '1' : '0').Append('\n');
        }
        foreach (var svc in Services.Values.OrderBy(s => s.Name, StringComparer.Ordinal))
        {
            canonical.Append(svc.Name).Append('|').Append(svc.Image).Append('|')
                .Append(string.Join(',', svc.Ports.OrderBy(p => p, StringComparer.Ordinal))).Append('|')
                .Append(string.Join(',', svc.Volumes.OrderBy(v => v, StringComparer.Ordinal))).Append('|')
                .Append(string.Join(',', svc.Devices.OrderBy(d => d, StringComparer.Ordinal))).Append('|')
                .Append(string.Join(',', svc.DeviceCgroupRules.OrderBy(r => r, StringComparer.Ordinal))).Append('|')
                .Append(svc.Privileged == true ? "priv=1" : "priv=0").Append('|')
                .Append(svc.ShmSize.HasValue ? $"shm={svc.ShmSize.Value}" : string.Empty).Append('|')
                .Append(string.Join(',', svc.CapAdd.OrderBy(c => c, StringComparer.Ordinal))).Append('|')
                .Append(string.Join(',', svc.CapDrop.OrderBy(c => c, StringComparer.Ordinal))).Append('|')
                .Append(svc.Restart).Append('|').Append(svc.NetworkMode).Append('|')
                .Append(svc.User).Append('|').Append(svc.WorkingDir).Append('|')
                .Append(string.Join(',', svc.Environment.OrderBy(e => e.Key, StringComparer.Ordinal)
                    .Select(e => e.Key + "=" + e.Value))).Append('|')
                .Append(string.Join(',', svc.Secrets.OrderBy(s => s.Source, StringComparer.Ordinal)
                    .Select(s => $"{s.Source}:{s.Target}:{s.Mode}:{s.Uid}:{s.Gid}:{s.EnvVarName}"))).Append('|')
                .Append(svc.VaultEnvBridge).Append('|').Append(svc.VaultPullAuth).Append('|')
                .Append(svc.EntrypointArgs is not null ? string.Join('\0', svc.EntrypointArgs) : svc.Entrypoint).Append('|')
                .Append(svc.CommandArgs is not null ? string.Join('\0', svc.CommandArgs) : svc.Command).Append('\n');
        }
        return Convert.ToHexString(sha.ComputeHash(Encoding.UTF8.GetBytes(canonical.ToString()))).ToLowerInvariant();
    }
}

/// <summary>Parses and emits compose YAML with full anchor/alias and merge-key support.</summary>
public sealed class ComposeParser
{
    private readonly IDeserializer _deserializer = new DeserializerBuilder()
        .WithNamingConvention(NullNamingConvention.Instance)
        .Build();

    private const int MaxYamlBytes = 1024 * 1024;
    private const int MaxMergeDepth = 32;

    public ComposeDocument Parse(string yaml, string defaultName = "stack")
    {
        if (yaml is not null && Encoding.UTF8.GetByteCount(yaml) > MaxYamlBytes)
            throw new InvalidOperationException($"Compose YAML exceeds the {MaxYamlBytes / 1024} KB limit.");

        Dictionary<object, object>? root;
        try
        {
            root = _deserializer.Deserialize<Dictionary<object, object>>(yaml ?? string.Empty);
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException($"Invalid compose YAML: {ex.Message}", ex);
        }

        var doc = new ComposeDocument { RawYaml = yaml ?? string.Empty, Name = defaultName };
        if (root is null) return doc;

        if (root.TryGetValue("name", out var n) && n is string nameStr && !string.IsNullOrWhiteSpace(nameStr))
            doc.Name = nameStr;
        if (root.TryGetValue("version", out var v) && v is not null)
            doc.Version = v.ToString();

        if (root.TryGetValue("services", out var servicesObj) && servicesObj is IDictionary<object, object> services)
        {
            foreach (var kv in services)
            {
                var serviceName = kv.Key.ToString() ?? string.Empty;
                var map = ResolveMerge(kv.Value);
                doc.Services[serviceName] = MapService(serviceName, map);
            }
        }

        doc.Networks = TopLevelKeys(root, "networks");
        doc.Volumes = TopLevelKeys(root, "volumes");
        doc.Secrets = ParseTopLevelSecrets(root);
        return doc;
    }

    private static Dictionary<string, ComposeTopLevelSecret> ParseTopLevelSecrets(Dictionary<object, object> root)
    {
        var result = new Dictionary<string, ComposeTopLevelSecret>(StringComparer.OrdinalIgnoreCase);
        if (!root.TryGetValue("secrets", out var raw) || raw is not IDictionary<object, object> map)
            return result;

        foreach (var kv in map)
        {
            var name = kv.Key?.ToString()?.Trim() ?? string.Empty;
            if (string.IsNullOrEmpty(name)) continue;
            var entry = new ComposeTopLevelSecret { Name = name };
            if (kv.Value is IDictionary<object, object> props)
            {
                if (props.TryGetValue("x-vault", out var xv)) entry.VaultRef = xv?.ToString()?.Trim();
                if (props.TryGetValue("file", out var fp)) entry.File = fp?.ToString()?.Trim();
                if (props.TryGetValue("external", out var ext)) entry.External = ParseBool(ext) ?? false;
                if (props.TryGetValue("name", out var nm)) entry.ExternalName = nm?.ToString()?.Trim();
            }
            result[name] = entry;
        }
        return result;
    }

    private static List<string> TopLevelKeys(Dictionary<object, object> root, string key)
    {
        if (root.TryGetValue(key, out var value) && value is IDictionary<object, object> map)
            return map.Keys.Select(k => k.ToString() ?? "").Where(s => s.Length > 0).ToList();
        return new List<string>();
    }

    /// <summary>Resolves YAML merge keys (<c>&lt;&lt;</c>) recursively with a strict depth cap.</summary>
    private static Dictionary<object, object> ResolveMerge(object? value, int depth = 0)
    {
        if (depth > MaxMergeDepth)
            throw new InvalidOperationException("YAML merge depth limit exceeded.");
        if (value is not IDictionary<object, object> source) return new Dictionary<object, object>();

        var result = new Dictionary<object, object>();
        // Merge keys first so explicit values win.
        foreach (var kv in source)
        {
            var key = kv.Key.ToString();
            if (key != "<<") continue;
            if (kv.Value is IDictionary<object, object> mergeMap)
                foreach (var mk in ResolveMerge(mergeMap, depth + 1)) result[mk.Key] = mk.Value;
            else if (kv.Value is IEnumerable<object> mergeList)
                foreach (var item in mergeList)
                    foreach (var mk in ResolveMerge(item, depth + 1)) result[mk.Key] = mk.Value;
        }
        foreach (var kv in source)
        {
            if (kv.Key.ToString() == "<<") continue;
            result[kv.Key] = kv.Value;
        }
        return result;
    }

    private static List<ComposeServiceSecret> ParseServiceSecrets(object? value)
    {
        var list = new List<ComposeServiceSecret>();
        if (value is null) return list;
        if (value is string single && !string.IsNullOrWhiteSpace(single))
        {
            list.Add(new ComposeServiceSecret { Source = single.Trim() });
            return list;
        }
        if (value is not IEnumerable<object> items) return list;

        foreach (var item in items)
        {
            if (item is IDictionary<object, object> m)
            {
                var src = m.TryGetValue("source", out var sVal) ? sVal?.ToString()?.Trim() : null;
                if (string.IsNullOrWhiteSpace(src)) continue;
                list.Add(new ComposeServiceSecret
                {
                    Source = src,
                    Target = m.TryGetValue("target", out var tVal) ? tVal?.ToString()?.Trim() : null,
                    Uid = m.TryGetValue("uid", out var uVal) ? uVal?.ToString()?.Trim() : null,
                    Gid = m.TryGetValue("gid", out var gVal) ? gVal?.ToString()?.Trim() : null,
                    Mode = m.TryGetValue("mode", out var mVal) ? mVal?.ToString()?.Trim() : null,
                    EnvVarName = m.TryGetValue("x-vault-env", out var evVal) ? evVal?.ToString()?.Trim() : null
                });
            }
            else
            {
                var str = item?.ToString()?.Trim();
                if (!string.IsNullOrWhiteSpace(str))
                    list.Add(new ComposeServiceSecret { Source = str });
            }
        }
        return list;
    }

    /// <summary>Service keys actively applied by DockManager's compose deploy engine.</summary>
    public static readonly HashSet<string> AppliedServiceKeys = new(StringComparer.Ordinal)
    {
        "image", "build", "container_name", "restart", "network_mode", "platform",
        "user", "working_dir", "privileged", "read_only", "init", "stdin_open", "tty",
        "oom_kill_disable", "oom_score_adj", "pids_limit", "shm_size", "mem_limit", "cpus",
        "hostname", "domainname", "mac_address", "ipc", "pid", "userns_mode", "runtime",
        "cgroup_parent", "stop_signal", "stop_grace_period", "security_opt", "tmpfs",
        "extra_hosts", "dns", "dns_search", "expose", "sysctls",
        "entrypoint", "command",
        "ports", "volumes", "devices", "device_cgroup_rules", "networks",
        "depends_on", "env_file", "cap_add", "cap_drop", "environment", "labels", "healthcheck",
        "secrets"
    };

    private static ComposeService MapService(string name, Dictionary<object, object> map)
    {
        var svc = new ComposeService { Name = name };
        object? Get(params string[] keys)
        {
            foreach (var key in keys)
                if (map.TryGetValue(key, out var value)) return value;
            return null;
        }

        svc.Image = Get("image")?.ToString();
        svc.Build = Get("build") is IDictionary<object, object> buildMap
            ? (buildMap.TryGetValue("context", out var ctx) ? ctx?.ToString() : ".")
            : Get("build")?.ToString();
        svc.ContainerName = Get("container_name")?.ToString();
        svc.Restart = Get("restart")?.ToString();
        svc.NetworkMode = Get("network_mode")?.ToString();
        svc.Platform = Get("platform")?.ToString();
        svc.User = Get("user")?.ToString();
        svc.WorkingDir = Get("working_dir")?.ToString();
        svc.Privileged = ParseBool(Get("privileged"));
        svc.ReadOnly = ParseBool(Get("read_only"));
        svc.Init = ParseBool(Get("init"));
        svc.StdinOpen = ParseBool(Get("stdin_open"));
        svc.Tty = ParseBool(Get("tty"));
        svc.OomKillDisable = ParseBool(Get("oom_kill_disable"));
        if (int.TryParse(Get("oom_score_adj")?.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var oomScore))
            svc.OomScoreAdj = oomScore;
        if (long.TryParse(Get("pids_limit")?.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var pidsLimit))
            svc.PidsLimit = pidsLimit;
        var rawShmSize = Get("shm_size");
        if (rawShmSize is not null)
        {
            svc.ShmSizeRaw = rawShmSize.ToString()?.Trim();
            svc.ShmSize = ParseByteSize(svc.ShmSizeRaw);
        }
        var rawMemLimit = Get("mem_limit");
        if (rawMemLimit is not null)
            svc.MemLimit = ParseByteSize(rawMemLimit.ToString()?.Trim());
        if (double.TryParse(Get("cpus")?.ToString(), NumberStyles.Float, CultureInfo.InvariantCulture, out var cpus) && cpus > 0)
            svc.NanoCpus = (long)Math.Round(cpus * 1_000_000_000d);
        svc.Hostname = Get("hostname")?.ToString();
        svc.Domainname = Get("domainname")?.ToString();
        svc.MacAddress = Get("mac_address")?.ToString();
        svc.IpcMode = Get("ipc")?.ToString();
        svc.PidMode = Get("pid")?.ToString();
        svc.UsernsMode = Get("userns_mode")?.ToString();
        svc.Runtime = Get("runtime")?.ToString();
        svc.CgroupParent = Get("cgroup_parent")?.ToString();
        svc.StopSignal = Get("stop_signal")?.ToString();
        var rawStopGrace = Get("stop_grace_period")?.ToString()?.Trim();
        if (!string.IsNullOrWhiteSpace(rawStopGrace))
        {
            if (int.TryParse(rawStopGrace, NumberStyles.Integer, CultureInfo.InvariantCulture, out var secs))
                svc.StopGracePeriodSeconds = secs;
            else if (rawStopGrace.EndsWith('s') && int.TryParse(rawStopGrace[..^1], NumberStyles.Integer, CultureInfo.InvariantCulture, out var sVal))
                svc.StopGracePeriodSeconds = sVal;
            else if (rawStopGrace.EndsWith('m') && int.TryParse(rawStopGrace[..^1], NumberStyles.Integer, CultureInfo.InvariantCulture, out var mVal))
                svc.StopGracePeriodSeconds = mVal * 60;
        }
        svc.SecurityOpt = StringList(Get("security_opt"));
        svc.Tmpfs = StringList(Get("tmpfs"));
        svc.ExtraHosts = StringList(Get("extra_hosts"));
        svc.Dns = StringList(Get("dns"));
        svc.DnsSearch = StringList(Get("dns_search"));
        svc.Expose = StringList(Get("expose"));
        svc.Sysctls = KeyValues(Get("sysctls"));

        var rawEntrypoint = Get("entrypoint");
        if (rawEntrypoint is IEnumerable<object> epList && rawEntrypoint is not string)
        {
            svc.EntrypointArgs = epList.Select(x => x?.ToString() ?? string.Empty).ToList();
            svc.Entrypoint = string.Join(" ", svc.EntrypointArgs);
        }
        else
        {
            svc.Entrypoint = Stringify(rawEntrypoint);
        }

        var rawCommand = Get("command");
        if (rawCommand is IEnumerable<object> cmdList && rawCommand is not string)
        {
            svc.CommandArgs = cmdList.Select(x => x?.ToString() ?? string.Empty).ToList();
            svc.Command = string.Join(" ", svc.CommandArgs);
        }
        else
        {
            svc.Command = Stringify(rawCommand);
        }

        svc.Ports = StringList(Get("ports"));
        svc.Volumes = StringList(Get("volumes"));
        svc.Devices = DeviceList(Get("devices"));
        svc.DeviceCgroupRules = StringList(Get("device_cgroup_rules"));
        svc.Networks = NetworkList(Get("networks"));
        svc.DependsOn = StringList(Get("depends_on"));
        svc.EnvFiles = StringList(Get("env_file"));
        svc.CapAdd = StringList(Get("cap_add"));
        svc.CapDrop = StringList(Get("cap_drop"));
        svc.Environment = KeyValues(Get("environment"));
        svc.Labels = KeyValues(Get("labels"));
        svc.Secrets = ParseServiceSecrets(Get("secrets"));
        svc.VaultEnvBridge = Get("x-vault-env-bridge")?.ToString()?.Trim();
        svc.VaultPullAuth = Get("x-vault-pull")?.ToString()?.Trim();

        foreach (var k in map.Keys)
        {
            var keyName = k?.ToString() ?? string.Empty;
            if (keyName.Length == 0 || keyName.StartsWith("x-", StringComparison.Ordinal)) continue;
            if (!AppliedServiceKeys.Contains(keyName))
                svc.UnsupportedKeys.Add(keyName);
        }

        if (Get("healthcheck") is IDictionary<object, object> hc)
        {
            svc.HealthcheckTest = Stringify(hc.TryGetValue("test", out var t) ? t : null);
            if (hc.TryGetValue("interval", out var interval))
                svc.HealthcheckIntervalSeconds = ParseDuration(interval?.ToString());
        }
        return svc;
    }

    private static bool? ParseBool(object? value)
    {
        if (value is null) return null;
        if (value is bool b) return b;
        var s = value.ToString()?.Trim();
        if (string.Equals(s, "true", StringComparison.OrdinalIgnoreCase) || s == "1" || string.Equals(s, "yes", StringComparison.OrdinalIgnoreCase))
            return true;
        if (string.Equals(s, "false", StringComparison.OrdinalIgnoreCase) || s == "0" || string.Equals(s, "no", StringComparison.OrdinalIgnoreCase))
            return false;
        return null;
    }

    private static long? ParseByteSize(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var s = raw.Trim();
        var i = 0;
        while (i < s.Length && (char.IsDigit(s[i]) || s[i] == '.')) i++;
        if (i == 0) return null;
        if (!double.TryParse(s[..i], System.Globalization.NumberStyles.Float,
                System.Globalization.CultureInfo.InvariantCulture, out var num) || num <= 0)
            return null;
        var unit = s[i..].Trim().ToLowerInvariant();
        long multiplier = unit switch
        {
            "" or "b" => 1L,
            "k" or "kb" or "kib" => 1024L,
            "m" or "mb" or "mib" => 1024L * 1024L,
            "g" or "gb" or "gib" => 1024L * 1024L * 1024L,
            _ => -1L
        };
        if (multiplier < 0) return null;
        var bytes = (long)Math.Round(num * multiplier);
        return bytes > 0 ? bytes : null;
    }

    private static List<string> DeviceList(object? value)
    {
        var result = new List<string>();
        if (value is null) return result;
        if (value is string s && !string.IsNullOrWhiteSpace(s))
        {
            result.Add(s.Trim());
            return result;
        }
        if (value is IEnumerable<object> list)
        {
            foreach (var item in list)
            {
                if (item is IDictionary<object, object> m)
                {
                    var src = m.TryGetValue("source", out var sv) ? sv?.ToString()?.Trim() : null;
                    var tgt = m.TryGetValue("target", out var tv) ? tv?.ToString()?.Trim() : src;
                    var perms = m.TryGetValue("permissions", out var pv) ? pv?.ToString()?.Trim() : "rwm";
                    if (!string.IsNullOrEmpty(src))
                        result.Add($"{src}:{tgt ?? src}:{(string.IsNullOrEmpty(perms) ? "rwm" : perms)}");
                }
                else
                {
                    var str = item?.ToString()?.Trim();
                    if (!string.IsNullOrEmpty(str)) result.Add(str);
                }
            }
        }
        return result;
    }

    private static List<string> StringList(object? value)
    {
        if (value is null) return new List<string>();
        if (value is string s) return new List<string> { s };
        if (value is IEnumerable<object> list)
            return list.Select(i => i switch
            {
                IDictionary<object, object> m when m.Count > 0 => m.Values.First()?.ToString() ?? "",
                _ => i?.ToString() ?? ""
            }).Where(x => x.Length > 0).ToList();
        return new List<string>();
    }

    private static List<string> NetworkList(object? value)
    {
        if (value is IDictionary<object, object> map) return map.Keys.Select(k => k.ToString() ?? "").ToList();
        return StringList(value);
    }

    private static Dictionary<string, string> KeyValues(object? value)
    {
        var result = new Dictionary<string, string>();
        if (value is IDictionary<object, object> map)
        {
            foreach (var kv in map)
            {
                var key = kv.Key.ToString() ?? "";
                var val = kv.Value switch
                {
                    null => "",
                    bool b => b ? "true" : "false",
                    IDictionary<object, object> m => string.Join(" ", m.Select(x => x.Key + "=" + x.Value)),
                    _ => kv.Value?.ToString() ?? ""
                };
                if (key.Length > 0) result[key] = val;
            }
        }
        else if (value is IEnumerable<object> list)
        {
            foreach (var item in list)
            {
                var entry = item?.ToString() ?? "";
                int idx = entry.IndexOf('=');
                if (idx > 0) result[entry[..idx]] = entry[(idx + 1)..];
                else if (entry.Length > 0) result[entry] = "";
            }
        }
        return result;
    }

    private static string? Stringify(object? value)
    {
        if (value is null) return null;
        if (value is string s) return s;
        if (value is IEnumerable<object> list) return string.Join(" ", list.Select(x => x?.ToString()));
        return value.ToString();
    }

    private static int? ParseDuration(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var match = Regex.Match(value, @"^(\d+)");
        return match.Success ? int.Parse(match.Groups[1].Value, CultureInfo.InvariantCulture) : null;
    }

    public string Serialize(ComposeDocument doc)
    {
        var services = new Dictionary<string, object>();
        foreach (var svc in doc.Services.Values)
        {
            var map = new Dictionary<string, object>();
            if (!string.IsNullOrEmpty(svc.Image)) map["image"] = svc.Image!;
            if (!string.IsNullOrEmpty(svc.ContainerName)) map["container_name"] = svc.ContainerName!;
            if (!string.IsNullOrEmpty(svc.Restart)) map["restart"] = svc.Restart!;
            if (svc.Ports.Count > 0) map["ports"] = svc.Ports;
            if (svc.Volumes.Count > 0) map["volumes"] = svc.Volumes;
            if (svc.Environment.Count > 0) map["environment"] = svc.Environment;
            if (svc.Labels.Count > 0) map["labels"] = svc.Labels;
            if (svc.Networks.Count > 0) map["networks"] = svc.Networks;
            if (svc.DependsOn.Count > 0) map["depends_on"] = svc.DependsOn;
            if (!string.IsNullOrEmpty(svc.Command)) map["command"] = svc.Command!;
            if (svc.Privileged == true) map["privileged"] = true;
            if (!string.IsNullOrWhiteSpace(svc.ShmSizeRaw)) map["shm_size"] = svc.ShmSizeRaw!;
            else if (svc.ShmSize is > 0) map["shm_size"] = svc.ShmSize.Value;
            if (svc.Secrets.Count > 0)
            {
                map["secrets"] = svc.Secrets.Select(s =>
                    string.IsNullOrWhiteSpace(s.Target) && string.IsNullOrWhiteSpace(s.Mode)
                        && string.IsNullOrWhiteSpace(s.Uid) && string.IsNullOrWhiteSpace(s.Gid)
                        && string.IsNullOrWhiteSpace(s.EnvVarName)
                    ? (object)s.Source
                    : new Dictionary<string, object>
                    {
                        ["source"] = s.Source,
                        ["target"] = s.Target ?? s.Source
                    }).ToList();
            }
            if (!string.IsNullOrWhiteSpace(svc.VaultEnvBridge))
                map["x-vault-env-bridge"] = svc.VaultEnvBridge!;
            if (!string.IsNullOrWhiteSpace(svc.VaultPullAuth))
                map["x-vault-pull"] = svc.VaultPullAuth!;
            services[svc.Name] = map;
        }
        var root = new Dictionary<string, object> { ["name"] = doc.Name, ["services"] = services };
        if (doc.Networks.Count > 0)
            root["networks"] = doc.Networks.ToDictionary(n => n, _ => (object)new Dictionary<string, object>());
        if (doc.Secrets.Count > 0)
        {
            root["secrets"] = doc.Secrets.ToDictionary(
                kv => kv.Key,
                kv =>
                {
                    var m = new Dictionary<string, object>();
                    if (!string.IsNullOrWhiteSpace(kv.Value.VaultRef)) m["x-vault"] = kv.Value.VaultRef!;
                    else if (!string.IsNullOrWhiteSpace(kv.Value.File)) m["file"] = kv.Value.File!;
                    else if (kv.Value.External) m["external"] = true;
                    if (!string.IsNullOrWhiteSpace(kv.Value.ExternalName)) m["name"] = kv.Value.ExternalName!;
                    return (object)m;
                });
        }
        return new SerializerBuilder().WithNamingConvention(NullNamingConvention.Instance).Build().Serialize(root);
    }
}

/// <summary>Result of a compose deploy/recreate operation.</summary>
public sealed record StackDeployResult(
    bool Success,
    string StackName,
    string? ConfigHash,
    List<string> Recreated,
    List<string> Started,
    string? Error,
    List<string>? Warnings = null,
    DateTimeOffset? CheckedAt = null,
    bool? UpdateAvailable = null,
    bool? PreviousImageDeleted = null,
    DateTimeOffset? PreviousImageDeletedAt = null,
    List<string>? DeletedImages = null,
    List<string>? KeptRollbackImages = null,
    bool Deferred = false);

public sealed record StackServiceUpdateCheck(
    string ServiceName,
    string ContainerName,
    string? Image,
    string? CurrentImageId,
    string? LatestImageId,
    bool UpdateAvailable,
    string? Error = null);

public sealed record StackUpdateCheckResult(
    string StackName,
    DateTimeOffset CheckedAt,
    bool UpdateAvailable,
    List<StackServiceUpdateCheck> Services,
    string? Error = null);

public sealed record RetainedImageInfo(
    string ImageId,
    string ImageRef,
    string ContainerName,
    DateTimeOffset CapturedAt,
    bool IsCurrent = false);

/// <summary>
/// Owns the on-disk compose stacks under <c>/data/stacks/{name}/compose.yaml</c> and orchestrates them
/// against a Docker host, including selective hash-based recreation and vault substitution.
/// </summary>
public sealed class ComposeStackService
{
    private readonly SqliteWalStore _store;
    private readonly DockerClientFactory _docker;
    private readonly CryptoVault _vault;
    private readonly ComposeParser _parser;
    private readonly ILogger<ComposeStackService> _log;
    private readonly VaultService? _vaultService;
    private readonly string _stacksDir;

    public ComposeStackService(SqliteWalStore store, DockerClientFactory docker, CryptoVault vault,
        ComposeParser parser, ILogger<ComposeStackService> log, VaultService? vaultService = null)
    {
        _store = store;
        _docker = docker;
        _vault = vault;
        _parser = parser;
        _log = log;
        _vaultService = vaultService;
        _stacksDir = EhConstants.StacksDir;
        Directory.CreateDirectory(_stacksDir);
        _vaultService?.RegisterStackRecreateHandler((stack, actor, detail, hostId, ct) =>
            DeployAsync(stack, actor, detail, forceRecreate: true, hostId: hostId, ct: ct));
    }

    private static readonly Regex SafeStackNameRegex = new("^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$", RegexOptions.Compiled);

    private string ValidateStackName(string name)
    {
        if (string.IsNullOrWhiteSpace(name))
            throw new ArgumentException("Stack name is required.", nameof(name));
        var trimmed = name.Trim();
        if (trimmed is "." or ".." || trimmed.Contains("..", StringComparison.Ordinal)
            || trimmed.Contains('/') || trimmed.Contains('\\')
            || !SafeStackNameRegex.IsMatch(trimmed))
        {
            throw new ArgumentException($"Invalid stack name '{name}'.", nameof(name));
        }
        var root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(_stacksDir)) + Path.DirectorySeparatorChar;
        var resolved = Path.GetFullPath(Path.Combine(_stacksDir, trimmed));
        if (!resolved.StartsWith(root, StringComparison.Ordinal))
            throw new ArgumentException($"Stack path escapes stacks root for '{name}'.", nameof(name));
        return trimmed;
    }

    public string StackDirectory(string name) => Path.Combine(_stacksDir, ValidateStackName(name));
    public string ComposePath(string name) => Path.Combine(StackDirectory(name), "compose.yaml");
    public string EnvPath(string name) => Path.Combine(StackDirectory(name), ".env");

    public List<string> ListStackNames()
    {
        if (!Directory.Exists(_stacksDir)) return new List<string>();
        return Directory.EnumerateDirectories(_stacksDir)
            .Where(d => File.Exists(Path.Combine(d, "compose.yaml")) || File.Exists(Path.Combine(d, "docker-compose.yml")))
            .Select(Path.GetFileName)
            .Where(n => !string.IsNullOrEmpty(n))
            .Select(n => n!)
            .OrderBy(n => n, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public async Task<ComposeDocument> LoadAsync(string name, CancellationToken ct = default)
    {
        var dir = StackDirectory(name);
        var path = File.Exists(ComposePath(name)) ? ComposePath(name)
            : Path.Combine(dir, "docker-compose.yml");
        if (!File.Exists(path)) throw new FileNotFoundException($"Stack '{name}' not found.", path);
        var yaml = await File.ReadAllTextAsync(path, ct).ConfigureAwait(false);
        var doc = _parser.Parse(yaml, name);
        doc.Name = name;
        return doc;
    }

    public static string ComputeYamlSha256(string yaml)
        => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(yaml ?? string.Empty))).ToLowerInvariant();

    public async Task<string?> ReadCurrentYamlHashAsync(string name, CancellationToken ct = default)
    {
        var clean = ValidateStackName(name);
        var dir = StackDirectory(clean);
        var path = File.Exists(ComposePath(clean)) ? ComposePath(clean)
            : Path.Combine(dir, "docker-compose.yml");
        if (!File.Exists(path)) return null;
        var currentYaml = await File.ReadAllTextAsync(path, ct).ConfigureAwait(false);
        return ComputeYamlSha256(currentYaml);
    }

    public async Task<ComposeDocument> SaveAsync(
        string name,
        string yaml,
        CancellationToken ct = default,
        ActorKind actor = ActorKind.WebUi,
        string? actorDetail = null,
        string source = "save",
        string? changeNote = null)
    {
        if (string.IsNullOrWhiteSpace(name)) throw new ArgumentException("Stack name is required.", nameof(name));
        name = SanitizeStackName(name);
        var doc = _parser.Parse(yaml, name);
        doc.Name = name;
        var dir = StackDirectory(name);
        Directory.CreateDirectory(dir);

        var newHash = ComputeYamlSha256(yaml);
        var primaryPath = ComposePath(name);
        var legacyPath = Path.Combine(dir, "docker-compose.yml");
        var existingPath = File.Exists(primaryPath) ? primaryPath
            : (File.Exists(legacyPath) ? legacyPath : null);

        var latest = await _store.GetLatestStackYamlRevisionAsync(name, ct).ConfigureAwait(false);
        if (existingPath is not null)
        {
            var existingYaml = await File.ReadAllTextAsync(existingPath, ct).ConfigureAwait(false);
            var existingHash = ComputeYamlSha256(existingYaml);
            if (latest is null || !string.Equals(latest.ContentHash, existingHash, StringComparison.OrdinalIgnoreCase))
            {
                var existingServices = 0;
                try { existingServices = _parser.Parse(existingYaml, name).Services.Count; } catch { }
                var lastWrite = new DateTimeOffset(File.GetLastWriteTimeUtc(existingPath), TimeSpan.Zero);
                latest = await _store.AddStackYamlRevisionAsync(new StackYamlRevision
                {
                    StackName = name,
                    YamlContent = existingYaml,
                    ContentHash = existingHash,
                    ServiceCount = existingServices,
                    ByteLength = Encoding.UTF8.GetByteCount(existingYaml),
                    Actor = latest is null ? ActorKind.System : ActorKind.Cli,
                    ActorDetail = latest is null ? "disk" : "external",
                    Source = latest is null ? "baseline" : "external",
                    ChangeNote = latest is null
                        ? "Captured existing compose.yaml before edit"
                        : "Captured external on-disk change before save",
                    CreatedAt = lastWrite
                }, ct: ct).ConfigureAwait(false);
            }
        }

        await File.WriteAllTextAsync(primaryPath, yaml, ct).ConfigureAwait(false);

        var meta = await _store.GetStackAsync(name, ct).ConfigureAwait(false) ?? new StackMeta { Name = name };
        meta.ConfigHash = doc.ComputeHash();
        meta.State = StackState.Stopped;
        await _store.UpsertStackAsync(meta, ct).ConfigureAwait(false);

        if (latest is null || !string.Equals(latest.ContentHash, newHash, StringComparison.OrdinalIgnoreCase))
        {
            await _store.AddStackYamlRevisionAsync(new StackYamlRevision
            {
                StackName = name,
                YamlContent = yaml,
                ContentHash = newHash,
                ServiceCount = doc.Services.Count,
                ByteLength = Encoding.UTF8.GetByteCount(yaml),
                Actor = actor,
                ActorDetail = actorDetail,
                Source = string.IsNullOrWhiteSpace(source) ? "save" : source.Trim(),
                ChangeNote = string.IsNullOrWhiteSpace(changeNote) ? null : changeNote.Trim(),
                CreatedAt = DateTimeOffset.UtcNow
            }, ct: ct).ConfigureAwait(false);
        }

        return doc;
    }

    public Task<List<StackYamlRevision>> ListYamlHistoryAsync(string name, int limit = 100, CancellationToken ct = default)
        => _store.ListStackYamlRevisionsAsync(ValidateStackName(name), limit, ct);

    public Task<StackYamlRevision?> GetYamlRevisionAsync(string name, long revisionId, CancellationToken ct = default)
        => _store.GetStackYamlRevisionByIdAsync(ValidateStackName(name), revisionId, ct);

    public async Task<(ComposeDocument Doc, StackYamlRevision RestoredFrom, StackYamlRevision? CurrentRevision)> RestoreYamlRevisionAsync(
        string name, long revisionId, ActorKind actor, string? actorDetail, CancellationToken ct = default)
    {
        var clean = ValidateStackName(name);
        var target = await _store.GetStackYamlRevisionByIdAsync(clean, revisionId, ct).ConfigureAwait(false)
            ?? throw new KeyNotFoundException($"YAML revision #{revisionId} not found for stack '{clean}'.");
        var doc = await SaveAsync(clean, target.YamlContent, ct, actor, actorDetail,
            source: "restore", changeNote: $"Restored from v{target.Version}").ConfigureAwait(false);
        var current = await _store.GetLatestStackYamlRevisionAsync(clean, ct).ConfigureAwait(false);
        return (doc, target, current);
    }

    public Task<bool> DeleteYamlRevisionAsync(string name, long revisionId, CancellationToken ct = default)
        => _store.DeleteStackYamlRevisionAsync(ValidateStackName(name), revisionId, ct);

    public Task<int> ClearYamlHistoryAsync(string name, CancellationToken ct = default)
        => _store.DeleteAllStackYamlRevisionsAsync(ValidateStackName(name), ct);

    public async Task DeleteAsync(string name, CancellationToken ct = default, long? hostId = null)
    {
        name = ValidateStackName(name);
        // Stop and delete the stack's containers before its definition disappears.
        try
        {
            var client = await ResolveDockerAsync(hostId, ct).ConfigureAwait(false);
            var found = await ListStackContainersAsync(client, name, ct).ConfigureAwait(false);
            try
            {
                var doc = await LoadAsync(name, ct).ConfigureAwait(false);
                foreach (var service in doc.Services.Values)
                    found.AddRange(MatchServiceContainers(found, name, service));
            }
            catch (Exception ex) { _log.LogDebug(ex, "Could not load stack {Stack} definition for container cleanup.", name); }
            await RemoveContainersCleanlyAsync(client, found.DistinctBy(c => c.Id).ToList(), ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _log.LogWarning(ex, "Could not remove containers of stack {Stack} during delete.", name);
        }
        if (_vaultService is not null)
        {
            await _vaultService.CleanupStackRuntimeAsync(name, null, ct).ConfigureAwait(false);
            await _store.DeleteVaultBindingsForStackAsync(name, ct).ConfigureAwait(false);
        }
        var dir = StackDirectory(name);
        if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        await _store.DeleteStackAsync(name, ct).ConfigureAwait(false);
        await _store.DeleteAllStackYamlRevisionsAsync(name, ct).ConfigureAwait(false);
    }

    private static string SanitizeStackName(string name)
    {
        var sb = new StringBuilder(name.Length);
        foreach (var c in name)
            sb.Append(char.IsLetterOrDigit(c) || c is '-' or '_' or '.' ? c : '-');
        var cleaned = sb.ToString().Trim('-', '.');
        while (cleaned.Contains("..", StringComparison.Ordinal))
            cleaned = cleaned.Replace("..", "-", StringComparison.Ordinal);
        if (cleaned.Length == 0 || !SafeStackNameRegex.IsMatch(cleaned))
            throw new ArgumentException($"Invalid stack name '{name}'.", nameof(name));
        return cleaned;
    }

    public async Task<string> ReadEnvAsync(string name, CancellationToken ct = default)
    {
        var path = EnvPath(name);
        return File.Exists(path) ? await File.ReadAllTextAsync(path, ct).ConfigureAwait(false) : "";
    }

    public async Task SaveEnvAsync(string name, string envContent, CancellationToken ct = default)
    {
        var dir = StackDirectory(name);
        Directory.CreateDirectory(dir);
        await File.WriteAllTextAsync(EnvPath(name), envContent ?? "", ct).ConfigureAwait(false);
    }

    // ── Secret vault substitution ─────────────────────────────────────────

    private static string ValidateSecretName(string secretName)
    {
        var trimmed = (secretName ?? "").Trim();
        if (trimmed.Length == 0 || trimmed.Length > 128 || trimmed.Contains(':') || trimmed.Any(char.IsWhiteSpace))
            throw new ArgumentException("Secret name must be 1–128 non-whitespace characters without ':'.", nameof(secretName));
        return trimmed;
    }

    public async Task SetSecretAsync(string secretName, string plaintext, CancellationToken ct = default)
    {
        var clean = ValidateSecretName(secretName);
        if (_vaultService is not null)
        {
            await _vaultService.SetSimpleSecretAsync(clean, plaintext, null, ct: ct).ConfigureAwait(false);
            return;
        }
        await _store.SetConfigAsync("secret:" + clean, _vault.EncryptString(plaintext), ct).ConfigureAwait(false);
    }

    /// <summary>Stores a secret scoped to one stack so target-limited keys cannot overwrite another stack's secrets.</summary>
    public async Task SetStackSecretAsync(string stackName, string secretName, string plaintext, CancellationToken ct = default)
    {
        var valid = ValidateStackName(stackName);
        var clean = ValidateSecretName(secretName);
        if (_vaultService is not null)
        {
            await _vaultService.SetSimpleSecretAsync(clean, plaintext, valid, ct: ct).ConfigureAwait(false);
            return;
        }
        await _store.SetConfigAsync($"secret:{valid}:{clean}", _vault.EncryptString(plaintext), ct).ConfigureAwait(false);
    }

    /// <summary>Lists secret names and scopes (global vs stack-scoped) without reading or decrypting values.</summary>
    public async Task<List<StackSecretMeta>> ListSecretMetadataAsync(string? stackName = null, CancellationToken ct = default)
    {
        var filterStack = string.IsNullOrWhiteSpace(stackName) ? null : ValidateStackName(stackName);
        if (_vaultService is not null)
        {
            var all = await _vaultService.ListSecretsAsync(ct: ct).ConfigureAwait(false);
            return all
                .Where(s => s.Scope == "global" || filterStack is null || string.Equals(s.StackName, filterStack, StringComparison.OrdinalIgnoreCase))
                .Select(s => new StackSecretMeta(s.Name, s.Scope, s.StackName))
                .OrderBy(s => s.Scope == "stack" ? 0 : 1)
                .ThenBy(s => s.Name, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }
        var keys = await _store.ListConfigKeysByPrefixAsync("secret:", ct).ConfigureAwait(false);
        var list = new List<StackSecretMeta>();
        foreach (var key in keys)
        {
            var rest = key["secret:".Length..];
            if (string.IsNullOrEmpty(rest)) continue;
            var sep = rest.IndexOf(':');
            if (sep > 0 && sep < rest.Length - 1)
            {
                var stack = rest[..sep];
                var name = rest[(sep + 1)..];
                if (filterStack is null || string.Equals(stack, filterStack, StringComparison.OrdinalIgnoreCase))
                    list.Add(new StackSecretMeta(name, "stack", stack));
            }
            else if (sep < 0)
            {
                list.Add(new StackSecretMeta(rest, "global", null));
            }
        }
        return list.OrderBy(s => s.Scope == "stack" ? 0 : 1)
            .ThenBy(s => s.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public async Task<bool> DeleteSecretAsync(string secretName, string? stackName = null, CancellationToken ct = default)
    {
        var cleanName = ValidateSecretName(secretName);
        if (_vaultService is not null)
        {
            var validStack = string.IsNullOrWhiteSpace(stackName) ? null : ValidateStackName(stackName);
            return await _vaultService.DeleteSimpleSecretAsync(cleanName, validStack, ct: ct).ConfigureAwait(false);
        }
        var key = !string.IsNullOrWhiteSpace(stackName)
            ? $"secret:{ValidateStackName(stackName)}:{cleanName}"
            : $"secret:{cleanName}";
        return await _store.DeleteConfigAsync(key, ct).ConfigureAwait(false) > 0;
    }

    public sealed record StackSecretMeta(string Name, string Scope, string? Stack);

    public async Task<string?> GetSecretAsync(string secretName, CancellationToken ct = default, string? stackName = null)
    {
        if (_vaultService is not null)
        {
            var validStack = string.IsNullOrWhiteSpace(stackName) ? null : ValidateStackName(stackName);
            return await _vaultService.ResolvePlaintextByNameAsync(secretName, validStack, ct).ConfigureAwait(false);
        }
        if (!string.IsNullOrWhiteSpace(stackName))
        {
            var scoped = await _store.GetConfigAsync($"secret:{ValidateStackName(stackName)}:{secretName}", ct)
                .ConfigureAwait(false);
            if (!string.IsNullOrEmpty(scoped)) return _vault.DecryptOrNull(scoped);
        }
        var enc = await _store.GetConfigAsync("secret:" + secretName, ct).ConfigureAwait(false);
        return _vault.DecryptOrNull(enc);
    }

    /// <summary>Resolves <c>${VAULT:NAME}</c> and stack-local <c>env_file</c> entries in memory only.</summary>
    public async Task<Dictionary<string, string>> ResolveEnvironmentAsync(ComposeService service,
        CancellationToken ct = default, string? stackName = null)
    {
        var result = new Dictionary<string, string>(service.Environment);
        var ownerStack = !string.IsNullOrWhiteSpace(stackName) ? stackName : service.Name;
        var dir = Path.TrimEndingDirectorySeparator(Path.GetFullPath(StackDirectory(ownerStack)));
        var dirPrefix = dir + Path.DirectorySeparatorChar;
        foreach (var file in service.EnvFiles)
        {
            if (string.IsNullOrWhiteSpace(file) || Path.IsPathRooted(file))
                throw new InvalidOperationException($"env_file '{file}' must be a relative path inside the stack directory.");
            var path = Path.GetFullPath(Path.Combine(dir, file));
            if (!path.StartsWith(dirPrefix, StringComparison.Ordinal))
                throw new InvalidOperationException($"env_file '{file}' escapes the stack directory.");
            if (!File.Exists(path)) continue;
            foreach (var line in await File.ReadAllLinesAsync(path, ct).ConfigureAwait(false))
            {
                var trimmed = line.Trim();
                if (trimmed.Length == 0 || trimmed.StartsWith('#')) continue;
                int idx = trimmed.IndexOf('=');
                if (idx > 0) result[trimmed[..idx]] = trimmed[(idx + 1)..];
            }
        }

        foreach (var key in result.Keys.ToList())
        {
            var value = result[key];
            var match = Regex.Match(value, @"^\$\{VAULT:([A-Za-z0-9_\-.]+)\}$");
            if (match.Success)
            {
                if (_vaultService is not null && _vaultService.IsSealed)
                    throw new VaultSealedException("Vault is sealed. Unseal the Vault before deploying services that reference ${VAULT:...} secrets.");
                result[key] = await GetSecretAsync(match.Groups[1].Value, ct, ownerStack).ConfigureAwait(false)
                              ?? throw new InvalidOperationException($"Vault secret '{match.Groups[1].Value}' is missing.");
            }
        }
        return result;
    }

    // ── Deploy / recreate ─────────────────────────────────────────────────

    private sealed record DiscoveredContainer(string Id, string Name, string? ServiceName, string? ImageId, string? ImageRef, string? State);

    private static async Task<List<DiscoveredContainer>> ListStackContainersAsync(
        DockerSocketClient client, string stackName, CancellationToken ct)
    {
        var result = new List<DiscoveredContainer>();
        try
        {
            using var doc = await client.ListContainersAsync(all: true, ct).ConfigureAwait(false);
            if (doc.RootElement.ValueKind != JsonValueKind.Array) return result;
            foreach (var item in doc.RootElement.EnumerateArray())
            {
                var id = item.TryGetProperty("Id", out var idEl) ? idEl.GetString() ?? "" : "";
                var name = "";
                if (item.TryGetProperty("Names", out var namesEl) && namesEl.ValueKind == JsonValueKind.Array)
                    name = namesEl.EnumerateArray().FirstOrDefault().GetString()?.TrimStart('/') ?? "";
                string? projectLabel = null;
                string? serviceLabel = null;
                if (item.TryGetProperty("Labels", out var lblEl) && lblEl.ValueKind == JsonValueKind.Object)
                {
                    if (lblEl.TryGetProperty(EhConstants.ComposeProjectLabel, out var pEl))
                        projectLabel = pEl.GetString();
                    if (lblEl.TryGetProperty(EhConstants.ComposeServiceLabel, out var sEl))
                        serviceLabel = sEl.GetString();
                }
                if (string.Equals(projectLabel, stackName, StringComparison.OrdinalIgnoreCase)
                    || name.StartsWith(stackName + "-", StringComparison.OrdinalIgnoreCase))
                {
                    var imgId = item.TryGetProperty("ImageID", out var iidEl) ? iidEl.GetString() : null;
                    var imgRef = item.TryGetProperty("Image", out var irEl) ? irEl.GetString() : null;
                    var state = item.TryGetProperty("State", out var stEl) ? stEl.GetString() : null;
                    result.Add(new DiscoveredContainer(id, name, serviceLabel, imgId, imgRef, state));
                }
            }
        }
        catch { /* remote/list error handled by direct inspect */ }
        return result;
    }

    private static List<DiscoveredContainer> MatchServiceContainers(
        List<DiscoveredContainer> stackContainers, string stackName, ComposeService service)
    {
        var canonical = service.ContainerName ?? $"{stackName}-{service.Name}";
        var composeOne = $"{stackName}-{service.Name}-1";
        return stackContainers.Where(c =>
            string.Equals(c.Name, canonical, StringComparison.OrdinalIgnoreCase)
            || string.Equals(c.Name, composeOne, StringComparison.OrdinalIgnoreCase)
            || string.Equals(c.ServiceName, service.Name, StringComparison.OrdinalIgnoreCase))
            .DistinctBy(c => c.Id)
            .ToList();
    }

    private static async Task RemoveContainersCleanlyAsync(
        DockerSocketClient client, IEnumerable<DiscoveredContainer> containers, CancellationToken ct)
    {
        foreach (var c in containers)
        {
            if (string.Equals(c.State, "running", StringComparison.OrdinalIgnoreCase))
            {
                try { await client.StopContainerAsync(c.Id, 10, ct).ConfigureAwait(false); }
                catch { /* ignore already stopped */ }
            }
            try { await client.RemoveContainerAsync(c.Id, force: true, volumes: false, ct).ConfigureAwait(false); }
            catch (DockerApiException ex) when (ex.StatusCode == System.Net.HttpStatusCode.NotFound) { }
        }
    }

    private static async Task<HashSet<string>> GetInUseImageIdsAsync(DockerSocketClient client, CancellationToken ct)
    {
        var inUse = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var doc = await client.ListContainersAsync(all: true, ct).ConfigureAwait(false);
            if (doc.RootElement.ValueKind != JsonValueKind.Array) return inUse;
            foreach (var item in doc.RootElement.EnumerateArray())
            {
                if (item.TryGetProperty("ImageID", out var idEl) && idEl.GetString() is { Length: > 0 } iid)
                    inUse.Add(iid);
            }
        }
        catch { }
        return inUse;
    }

    internal static async Task<bool> RemoveImageIfUnusedAsync(
        DockerSocketClient client, string imageId, HashSet<string> inUseIds, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(imageId) || inUseIds.Contains(imageId)) return false;
        try
        {
            using var inspect = await client.InspectImageAsync(imageId, ct).ConfigureAwait(false);
            if (inspect.RootElement.ValueKind != JsonValueKind.Object) return false;

            if (inspect.RootElement.TryGetProperty("RepoTags", out var tagsEl) && tagsEl.ValueKind == JsonValueKind.Array)
            {
                var tags = tagsEl.EnumerateArray().Select(t => t.GetString()).Where(t => !string.IsNullOrWhiteSpace(t) && t != "<none>:<none>").ToList();
                if (tags.Count > 1)
                {
                    foreach (var tag in tags)
                    {
                        try { await client.RemoveImageAsync(tag!, force: false, ct).ConfigureAwait(false); }
                        catch { }
                    }
                }
            }
            await client.RemoveImageAsync(imageId, force: false, ct).ConfigureAwait(false);
            return true;
        }
        catch (DockerApiException ex) when (ex.StatusCode == System.Net.HttpStatusCode.NotFound)
        {
            return false;
        }
        catch
        {
            return false;
        }
    }

    public async Task<StackDeployResult> DeployAsync(string name, ActorKind actor, string? actorDetail,
        bool forceRecreate = false, long? hostId = null, CancellationToken ct = default, bool skipPull = false)
    {
        var doc = await LoadAsync(name, ct).ConfigureAwait(false);
        var client = hostId.HasValue
            ? await _docker.GetAsync(hostId.Value, ct).ConfigureAwait(false)
            : await _docker.GetDefaultAsync(ct).ConfigureAwait(false);

        var meta = await _store.GetStackAsync(name, ct).ConfigureAwait(false) ?? new StackMeta { Name = name };
        var configHash = doc.ComputeHash();
        var recreated = new List<string>();
        var started = new List<string>();
        var warnings = new List<string>();
        foreach (var svc in doc.Services.Values)
        {
            if (svc.UnsupportedKeys.Count > 0)
            {
                var msg = $"Service '{svc.Name}' ignores unsupported compose key(s): {string.Join(", ", svc.UnsupportedKeys)}";
                warnings.Add(msg);
                _log.LogWarning("Stack {Stack}: {Warning}", name, msg);
            }
        }

        try
        {
            var stackContainers = await ListStackContainersAsync(client, name, ct).ConfigureAwait(false);
            var handledIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var isRemoteAgent = client.Host.Kind == DockerHostKind.AgentMtls;

            foreach (var service in doc.Services.Values)
            {
                if (string.IsNullOrEmpty(service.Image) && string.IsNullOrEmpty(service.Build))
                    continue;

                var containerName = service.ContainerName ?? $"{name}-{service.Name}";

                string? imageId = null;
                List<string>? imageEntrypoint = null;
                List<string>? imageCmd = null;
                if (!string.IsNullOrEmpty(service.Image))
                {
                    var registry = await _store.GetRegistryForHostAsync(RegistryHost(service.Image), ct)
                        .ConfigureAwait(false);
                    JsonDocument? inspected = null;
                    if (skipPull)
                    {
                        inspected = await client.InspectImageAsync(service.Image, ct).ConfigureAwait(false);
                        if (inspected.RootElement.ValueKind != JsonValueKind.Object)
                        {
                            inspected.Dispose();
                            inspected = null;
                        }
                    }
                    if (inspected is null)
                    {
                        await PullImageAsync(client, service.Image, registry, ct).ConfigureAwait(false);
                        inspected = await client.InspectImageAsync(service.Image, ct).ConfigureAwait(false);
                    }
                    using (inspected)
                    {
                        if (inspected.RootElement.ValueKind == JsonValueKind.Object)
                        {
                            imageId = inspected.RootElement.TryGetProperty("Id", out var iidEl) ? iidEl.GetString() : null;
                            (imageEntrypoint, imageCmd) = ExtractImageDefaults(inspected.RootElement);
                        }
                    }
                }

                var matchingContainers = MatchServiceContainers(stackContainers, name, service);
                foreach (var mc in matchingContainers) handledIds.Add(mc.Id);

                using var existing = await client.InspectContainerAsync(containerName, ct).ConfigureAwait(false);
                var exists = existing.RootElement.ValueKind == JsonValueKind.Object;
                var hasExtraOrRenamed = matchingContainers.Count > (exists ? 1 : 0)
                    || (matchingContainers.Count == 1 && !string.Equals(matchingContainers[0].Name, containerName, StringComparison.OrdinalIgnoreCase));

                bool needsRecreate = forceRecreate || hasExtraOrRenamed;
                string? currentImageId = null;
                if (exists)
                {
                    var previousHash = existing.RootElement.TryGetProperty("Config", out var cfg)
                        && cfg.TryGetProperty("Labels", out var labels)
                        && labels.TryGetProperty(EhConstants.ConfigHashLabel, out var h)
                            ? h.GetString() : null;
                    if (previousHash != configHash) needsRecreate = true;

                    currentImageId = existing.RootElement.TryGetProperty("Image", out var img)
                        ? img.GetString() : null;
                    if (imageId is not null && currentImageId is not null && !string.Equals(currentImageId, imageId))
                        needsRecreate = true;

                    if (!needsRecreate)
                    {
                        var isAlreadyRunning = existing.RootElement.TryGetProperty("State", out var stEl)
                            && stEl.ValueKind == JsonValueKind.Object
                            && stEl.TryGetProperty("Running", out var runEl)
                            && runEl.ValueKind == JsonValueKind.True;
                        if (isAlreadyRunning && _vaultService is not null && _vaultService.IsSealed)
                        {
                            started.Add(containerName);
                            continue;
                        }

                        await PrepareServiceVaultSecretsAsync(doc, service, containerName, hostId,
                            imageEntrypoint, imageCmd, actor, actorDetail, issuePullCredentials: false, isRemoteAgent, ct).ConfigureAwait(false);
                        if (ExistingContainerMatchesVaultRuntime(existing.RootElement, service))
                        {
                            await client.StartContainerAsync(containerName, ct).ConfigureAwait(false);
                            started.Add(containerName);
                            continue;
                        }
                        _log.LogInformation(
                            "Recreating container {Container} because Vault secret mounts or entrypoint drifted from expected runtime config.",
                            containerName);
                        needsRecreate = true;
                    }
                }

                // Resolve environment and Vault runtime BEFORE stopping or removing any running container,
                // so a sealed Vault or missing secret never leaves a previously running service deleted/down.
                var environment = await ResolveEnvironmentAsync(service, ct, name).ConfigureAwait(false);
                await PrepareServiceVaultSecretsAsync(doc, service, containerName, hostId,
                    imageEntrypoint, imageCmd, actor, actorDetail, issuePullCredentials: true, isRemoteAgent, ct).ConfigureAwait(false);

                if (exists && needsRecreate)
                {
                    if (!string.IsNullOrWhiteSpace(currentImageId)
                        && (imageId is null || !string.Equals(currentImageId, imageId, StringComparison.OrdinalIgnoreCase)))
                    {
                        await _store.SaveSnapshotAsync(new ContainerImageSnapshot
                        {
                            StackName = name,
                            ContainerName = containerName,
                            Image = service.Image ?? "",
                            ImageId = imageId ?? currentImageId,
                            PreviousImageId = currentImageId,
                            ImageTag = service.Image,
                            CapturedAt = DateTimeOffset.UtcNow
                        }, ct).ConfigureAwait(false);
                    }
                    if (matchingContainers.Count > 0)
                        await RemoveContainersCleanlyAsync(client, matchingContainers, ct).ConfigureAwait(false);
                    else
                    {
                        await client.StopContainerAsync(containerName, 10, ct).ConfigureAwait(false);
                        await client.RemoveContainerAsync(containerName, true, false, ct).ConfigureAwait(false);
                    }
                    recreated.Add(containerName);
                }
                else if (!exists && matchingContainers.Count > 0)
                {
                    var prev = matchingContainers.FirstOrDefault(m => !string.IsNullOrWhiteSpace(m.ImageId));
                    if (prev?.ImageId is not null && !string.Equals(prev.ImageId, imageId, StringComparison.OrdinalIgnoreCase))
                    {
                        await _store.SaveSnapshotAsync(new ContainerImageSnapshot
                        {
                            StackName = name,
                            ContainerName = containerName,
                            Image = service.Image ?? "",
                            ImageId = imageId ?? prev.ImageId,
                            PreviousImageId = prev.ImageId,
                            ImageTag = service.Image,
                            CapturedAt = DateTimeOffset.UtcNow
                        }, ct).ConfigureAwait(false);
                    }
                    await RemoveContainersCleanlyAsync(client, matchingContainers, ct).ConfigureAwait(false);
                    recreated.Add(containerName);
                }

                var createConfig = BuildCreateConfig(name, service, environment, configHash, actor, actorDetail);
                await client.CreateContainerAsync(containerName, createConfig, ct).ConfigureAwait(false);
                await client.StartContainerAsync(containerName, ct).ConfigureAwait(false);
                started.Add(containerName);
                service.ImageId = imageId;
            }

            // Clean up any orphaned containers belonging to this compose project whose service was removed.
            var orphans = stackContainers
                .Where(c => !handledIds.Contains(c.Id) && !string.IsNullOrWhiteSpace(c.ServiceName) && !doc.Services.ContainsKey(c.ServiceName))
                .ToList();
            if (orphans.Count > 0)
                await RemoveContainersCleanlyAsync(client, orphans, ct).ConfigureAwait(false);

            meta.ConfigHash = configHash;
            meta.State = StackState.Running;
            meta.LastDeployedAt = DateTimeOffset.UtcNow;
            meta.LastError = null;
            await _store.UpsertStackAsync(meta, ct).ConfigureAwait(false);

            await _store.AddAuditAsync(new AuditLog
            {
                Actor = actor,
                ActorDetail = actorDetail,
                Action = "stack.deploy",
                Target = name,
                Detail = $"Recreated: [{string.Join(", ", recreated)}]; Started: [{string.Join(", ", started)}]",
                Timestamp = DateTimeOffset.UtcNow
            }, ct).ConfigureAwait(false);

            return new StackDeployResult(true, name, configHash, recreated, started, null, warnings.Count > 0 ? warnings : null);
        }
        catch (VaultSealedException ex)
        {
            if (recreated.Count > 0)
            {
                meta.State = StackState.Degraded;
                meta.LastError = ex.Message;
                await _store.UpsertStackAsync(meta, ct).ConfigureAwait(false);
            }
            _log.LogWarning("Deploying stack {Stack} blocked because Vault is sealed: {Message}", name, ex.Message);
            return new StackDeployResult(false, name, configHash, recreated, started, ex.Message, warnings.Count > 0 ? warnings : null);
        }
        catch (Exception ex)
        {
            meta.State = StackState.Degraded;
            meta.LastError = ex.Message;
            await _store.UpsertStackAsync(meta, ct).ConfigureAwait(false);
            _log.LogError(ex, "Deploying stack {Stack} failed.", name);
            return new StackDeployResult(false, name, configHash, recreated, started, ex.Message, warnings.Count > 0 ? warnings : null);
        }
    }

    private static string RegistryHost(string image)
    {
        var first = image.Split('/', 2)[0];
        return first.Contains('.') || first.Contains(':') ? first : "docker.io";
    }

    /// <summary>Splits an OCI/Docker image reference into (fromImage, tag), handling registry ports, multi-segment paths, and @digest refs.</summary>
    public static (string FromImage, string Tag) ParseImageReference(string image)
    {
        var trimmed = image.Trim();
        if (trimmed.Contains('@', StringComparison.Ordinal))
            return (trimmed, string.Empty);

        var lastSlash = trimmed.LastIndexOf('/');
        var lastColon = trimmed.LastIndexOf(':');
        if (lastColon > lastSlash && lastColon < trimmed.Length - 1)
            return (trimmed[..lastColon], trimmed[(lastColon + 1)..]);

        return (trimmed, "latest");
    }

    private async Task PullImageAsync(DockerSocketClient client, string image, Registry? registry,
        CancellationToken ct)
    {
        var (fromImage, tag) = ParseImageReference(image);
        await using var stream = await client.PullImageAsync(fromImage, tag, registry, ct).ConfigureAwait(false);
        using var reader = new StreamReader(stream);
        while (!reader.EndOfStream)
        {
            var line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
            if (line is null) break;
            if (line.Contains("\"error\"", StringComparison.OrdinalIgnoreCase))
                throw new DockerApiException(System.Net.HttpStatusCode.BadRequest, "images/create", line);
        }
    }

    public static string BuildCreateConfig(string stackName, ComposeService service,
        Dictionary<string, string> environment, string configHash, ActorKind actor, string? actorDetail)
    {
        var labels = new Dictionary<string, string>(service.Labels)
        {
            [EhConstants.ComposeProjectLabel] = stackName,
            [EhConstants.ComposeServiceLabel] = service.Name,
            [EhConstants.ActorLabel] = actor switch
            {
                ActorKind.Mcp => "mcp",
                ActorKind.Updater => "updater",
                ActorKind.Cli => "cli",
                _ => "webui"
            },
            [EhConstants.ConfigHashLabel] = configHash
        };
        if (!string.IsNullOrEmpty(actorDetail)) labels[EhConstants.ActorDetailLabel] = actorDetail;

        var exposedPorts = new Dictionary<string, object>();
        var portBindings = new Dictionary<string, object>();
        foreach (var port in service.Ports)
        {
            var (hostIp, hostPort, containerPort, protocol) = ParsePort(port);
            var key = containerPort + "/" + protocol;
            exposedPorts[key] = new Dictionary<string, object>();
            portBindings[key] = new[]
            {
                new Dictionary<string, object?>
                {
                    ["HostIp"] = hostIp,
                    ["HostPort"] = hostPort
                }
            };
        }

        var binds = new List<string>();
        var volumes = new Dictionary<string, object>();
        foreach (var volume in service.Volumes)
        {
            if (volume.StartsWith('.')) binds.Add(Path.GetFullPath(volume));
            else binds.Add(volume);
        }
        foreach (var secretBind in service.ExtraSecretBinds)
        {
            if (!binds.Contains(secretBind, StringComparer.Ordinal))
                binds.Add(secretBind);
        }

        var devices = new List<Dictionary<string, string>>();
        foreach (var devSpec in service.Devices)
        {
            var parsed = ParseDeviceMapping(devSpec);
            if (parsed is not null) devices.Add(parsed);
        }

        var hostConfig = new Dictionary<string, object?>
        {
            ["PortBindings"] = portBindings,
            ["Binds"] = binds,
            ["RestartPolicy"] = new Dictionary<string, object?>
            {
                ["Name"] = string.IsNullOrEmpty(service.Restart) ? "unless-stopped" : service.Restart,
                ["MaximumRetryCount"] = 0
            },
            ["Privileged"] = service.Privileged ?? false,
            ["NetworkMode"] = service.NetworkMode ?? "bridge",
            ["CapAdd"] = service.CapAdd,
            ["CapDrop"] = service.CapDrop
        };
        if (devices.Count > 0) hostConfig["Devices"] = devices;
        if (service.DeviceCgroupRules.Count > 0) hostConfig["DeviceCgroupRules"] = service.DeviceCgroupRules;
        if (service.ShmSize is > 0) hostConfig["ShmSize"] = service.ShmSize.Value;
        if (service.ReadOnly.HasValue) hostConfig["ReadonlyRootfs"] = service.ReadOnly.Value;
        if (service.Init.HasValue) hostConfig["Init"] = service.Init.Value;
        if (service.OomKillDisable.HasValue) hostConfig["OomKillDisable"] = service.OomKillDisable.Value;
        if (service.OomScoreAdj.HasValue) hostConfig["OomScoreAdj"] = service.OomScoreAdj.Value;
        if (service.PidsLimit.HasValue) hostConfig["PidsLimit"] = service.PidsLimit.Value;
        if (service.MemLimit is > 0) hostConfig["Memory"] = service.MemLimit.Value;
        if (service.NanoCpus is > 0) hostConfig["NanoCpus"] = service.NanoCpus.Value;
        if (!string.IsNullOrEmpty(service.IpcMode)) hostConfig["IpcMode"] = service.IpcMode;
        if (!string.IsNullOrEmpty(service.PidMode)) hostConfig["PidMode"] = service.PidMode;
        if (!string.IsNullOrEmpty(service.UsernsMode)) hostConfig["UsernsMode"] = service.UsernsMode;
        if (!string.IsNullOrEmpty(service.Runtime)) hostConfig["Runtime"] = service.Runtime;
        if (!string.IsNullOrEmpty(service.CgroupParent)) hostConfig["CgroupParent"] = service.CgroupParent;
        if (service.SecurityOpt.Count > 0) hostConfig["SecurityOpt"] = service.SecurityOpt;
        if (service.ExtraHosts.Count > 0) hostConfig["ExtraHosts"] = service.ExtraHosts;
        if (service.Dns.Count > 0) hostConfig["Dns"] = service.Dns;
        if (service.DnsSearch.Count > 0) hostConfig["DnsSearch"] = service.DnsSearch;
        if (service.Sysctls.Count > 0) hostConfig["Sysctls"] = service.Sysctls;
        if (service.Tmpfs.Count > 0)
        {
            var tmpfsMap = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var entry in service.Tmpfs)
            {
                var colon = entry.IndexOf(':');
                if (colon > 0) tmpfsMap[entry[..colon]] = entry[(colon + 1)..];
                else if (!string.IsNullOrWhiteSpace(entry)) tmpfsMap[entry] = string.Empty;
            }
            if (tmpfsMap.Count > 0) hostConfig["Tmpfs"] = tmpfsMap;
        }
        foreach (var exp in service.Expose)
        {
            var trimmedExp = exp.Trim();
            if (trimmedExp.Length == 0) continue;
            var expKey = trimmedExp.Contains('/') ? trimmedExp : trimmedExp + "/tcp";
            if (!exposedPorts.ContainsKey(expKey))
                exposedPorts[expKey] = new Dictionary<string, object>();
        }

        var mergedEnv = new Dictionary<string, string>(environment, StringComparer.Ordinal);
        if (service.ExtraEnv is not null)
        {
            foreach (var kv in service.ExtraEnv)
                mergedEnv[kv.Key] = kv.Value;
        }

        var config = new Dictionary<string, object?>
        {
            ["Image"] = service.Image,
            ["Env"] = mergedEnv.Select(kv => kv.Key + "=" + kv.Value).ToArray(),
            ["Labels"] = labels,
            ["ExposedPorts"] = exposedPorts,
            ["Volumes"] = volumes,
            ["HostConfig"] = hostConfig
        };
        if (!string.IsNullOrEmpty(service.Hostname)) config["Hostname"] = service.Hostname;
        if (!string.IsNullOrEmpty(service.Domainname)) config["Domainname"] = service.Domainname;
        if (!string.IsNullOrEmpty(service.MacAddress)) config["MacAddress"] = service.MacAddress;
        if (!string.IsNullOrEmpty(service.StopSignal)) config["StopSignal"] = service.StopSignal;
        if (service.StopGracePeriodSeconds is > 0) config["StopTimeout"] = service.StopGracePeriodSeconds.Value;
        if (service.StdinOpen.HasValue) config["OpenStdin"] = service.StdinOpen.Value;
        if (service.Tty.HasValue) config["Tty"] = service.Tty.Value;
        if (service.OverrideCommand is { Count: > 0 })
            config["Cmd"] = service.OverrideCommand.ToArray();
        else if (service.CommandArgs is { Count: > 0 })
            config["Cmd"] = service.CommandArgs.ToArray();
        else if (!string.IsNullOrEmpty(service.Command))
            config["Cmd"] = ShellSplit(service.Command).ToArray();

        if (service.OverrideEntrypoint is { Count: > 0 })
            config["Entrypoint"] = service.OverrideEntrypoint.ToArray();
        else if (service.EntrypointArgs is { Count: > 0 })
            config["Entrypoint"] = service.EntrypointArgs.ToArray();
        else if (!string.IsNullOrEmpty(service.Entrypoint))
            config["Entrypoint"] = ShellSplit(service.Entrypoint).ToArray();

        if (!string.IsNullOrEmpty(service.User)) config["User"] = service.User;
        if (!string.IsNullOrEmpty(service.WorkingDir)) config["WorkingDir"] = service.WorkingDir;
        if (!string.IsNullOrEmpty(service.ContainerName)) config["Hostname"] = service.ContainerName;
        if (service.Networks.Count > 0)
            config["NetworkingConfig"] = new Dictionary<string, object?>
            {
                ["EndpointsConfig"] = service.Networks.ToDictionary(net => net, net =>
                    (object)new Dictionary<string, object?>())
            };

        return JsonSerializer.Serialize(config);
    }

    private static Dictionary<string, string>? ParseDeviceMapping(string spec)
    {
        if (string.IsNullOrWhiteSpace(spec)) return null;
        var parts = spec.Trim().Split(':');
        if (parts.Length == 0 || string.IsNullOrWhiteSpace(parts[0])) return null;
        var hostPath = parts[0].Trim();
        var containerPath = parts.Length >= 2 && !string.IsNullOrWhiteSpace(parts[1]) ? parts[1].Trim() : hostPath;
        var perms = parts.Length >= 3 && !string.IsNullOrWhiteSpace(parts[2]) ? parts[2].Trim() : "rwm";
        return new Dictionary<string, string>
        {
            ["PathOnHost"] = hostPath,
            ["PathInContainer"] = containerPath,
            ["CgroupPermissions"] = perms
        };
    }

    private static (string HostIp, string HostPort, string ContainerPort, string Protocol) ParsePort(string port)
    {
        var protocol = "tcp";
        var body = port;
        var slash = port.LastIndexOf('/');
        if (slash > 0)
        {
            protocol = port[(slash + 1)..];
            body = port[..slash];
        }
        var segments = body.Split(':');
        string hostIp = "", hostPort = "", containerPort;
        switch (segments.Length)
        {
            case 1:
                containerPort = segments[0];
                break;
            case 2:
                hostPort = segments[0];
                containerPort = segments[1];
                break;
            default:
                hostIp = segments[0];
                hostPort = segments[1];
                containerPort = segments[2];
                break;
        }
        var range = containerPort.Split('-');
        containerPort = range[0];
        if (hostPort.Contains('-')) hostPort = hostPort.Split('-')[0];
        return (hostIp, hostPort, containerPort, protocol);
    }

    public static List<string> ShellSplit(string command)
    {
        var result = new List<string>();
        var current = new StringBuilder();
        bool inSingle = false, inDouble = false;
        foreach (var c in command)
        {
            if (c == '\'' && !inDouble) { inSingle = !inSingle; continue; }
            if (c == '"' && !inSingle) { inDouble = !inDouble; continue; }
            if (char.IsWhiteSpace(c) && !inSingle && !inDouble)
            {
                if (current.Length > 0) { result.Add(current.ToString()); current.Clear(); }
                continue;
            }
            current.Append(c);
        }
        if (current.Length > 0) result.Add(current.ToString());
        return result;
    }

    private static (List<string>? Entrypoint, List<string>? Cmd) ExtractImageDefaults(JsonElement imageRoot)
    {
        if (imageRoot.ValueKind != JsonValueKind.Object || !imageRoot.TryGetProperty("Config", out var cfg)
            || cfg.ValueKind != JsonValueKind.Object)
            return (null, null);

        List<string>? ReadArray(string prop)
        {
            if (!cfg.TryGetProperty(prop, out var el) || el.ValueKind != JsonValueKind.Array) return null;
            var items = new List<string>();
            foreach (var item in el.EnumerateArray())
            {
                var s = item.GetString();
                if (!string.IsNullOrEmpty(s)) items.Add(s);
            }
            return items.Count > 0 ? items : null;
        }
        return (ReadArray("Entrypoint"), ReadArray("Cmd"));
    }

    private static readonly Regex LegacyVaultEnvRegex = new(@"^\$\{VAULT:([A-Za-z0-9_\-.]+)\}$", RegexOptions.Compiled);

    internal bool ServiceUsesLegacyVaultEnv(ComposeService service, string stackName)
    {
        foreach (var value in service.Environment.Values)
        {
            if (LegacyVaultEnvRegex.IsMatch(value))
                return true;
        }
        if (service.EnvFiles.Count == 0) return false;
        var ownerStack = !string.IsNullOrWhiteSpace(stackName) ? stackName : service.Name;
        var dir = Path.TrimEndingDirectorySeparator(Path.GetFullPath(StackDirectory(ownerStack)));
        var dirPrefix = dir + Path.DirectorySeparatorChar;
        foreach (var file in service.EnvFiles)
        {
            if (string.IsNullOrWhiteSpace(file) || Path.IsPathRooted(file)) continue;
            var path = Path.GetFullPath(Path.Combine(dir, file));
            if (!path.StartsWith(dirPrefix, StringComparison.Ordinal) || !File.Exists(path)) continue;
            try
            {
                foreach (var line in File.ReadLines(path))
                {
                    var trimmed = line.Trim();
                    if (trimmed.Length == 0 || trimmed.StartsWith('#')) continue;
                    var idx = trimmed.IndexOf('=');
                    if (idx > 0 && LegacyVaultEnvRegex.IsMatch(trimmed[(idx + 1)..]))
                        return true;
                }
            }
            catch { }
        }
        return false;
    }

    private static bool IsPlainFileOnlySecret(ComposeDocument doc, ComposeServiceSecret sec)
    {
        return doc.Secrets.TryGetValue(sec.Source, out var topDef)
            && !string.IsNullOrWhiteSpace(topDef?.File)
            && string.IsNullOrWhiteSpace(topDef?.VaultRef)
            && string.IsNullOrWhiteSpace(topDef?.ExternalName);
    }

    private bool TryBuildSealedVaultRuntime(
        ComposeDocument doc,
        ComposeService service,
        bool isRemoteAgent,
        out List<string> secretBinds,
        out List<EnvBridgeMapping> envBridge,
        out bool usesVaultSecrets)
    {
        secretBinds = new List<string>();
        envBridge = new List<EnvBridgeMapping>();
        usesVaultSecrets = false;

        var bridgePairs = ParseEnvBridgeMappings(service.VaultEnvBridge, service.Secrets);
        var effectiveSecrets = service.Secrets.Select(s => s).ToList();
        foreach (var (_, secName) in bridgePairs)
        {
            if (!effectiveSecrets.Any(s => string.Equals(s.Source, secName, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(s.Target, secName, StringComparison.OrdinalIgnoreCase)))
            {
                effectiveSecrets.Add(new ComposeServiceSecret { Source = secName });
            }
        }

        var expectedFiles = new List<(string TargetFileName, string? CustomContainerPath)>();
        foreach (var sec in effectiveSecrets)
        {
            if (IsPlainFileOnlySecret(doc, sec))
            {
                doc.Secrets.TryGetValue(sec.Source, out var topDef);
                var stackRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(StackDirectory(doc.Name)));
                var hostFile = Path.GetFullPath(Path.Combine(stackRoot, topDef!.File!));
                if (hostFile.StartsWith(stackRoot + Path.DirectorySeparatorChar, StringComparison.Ordinal)
                    && File.Exists(hostFile))
                {
                    var tgt = string.IsNullOrWhiteSpace(sec.Target)
                        ? "/run/secrets/" + sec.Source
                        : sec.Target!.StartsWith('/') ? VaultTmpfsMaterializer.ValidateCustomContainerPath(sec.Target!)
                        : "/run/secrets/" + sec.Target!;
                    secretBinds.Add($"{hostFile}:{tgt}:ro");
                }
                continue;
            }

            usesVaultSecrets = true;
            doc.Secrets.TryGetValue(sec.Source, out var vaultDef);
            var lookupName = !string.IsNullOrWhiteSpace(vaultDef?.VaultRef) ? vaultDef!.VaultRef!
                : !string.IsNullOrWhiteSpace(vaultDef?.ExternalName) ? vaultDef!.ExternalName!
                : sec.Source;

            string targetPath;
            string? customContainerPath = null;
            if (string.IsNullOrWhiteSpace(sec.Target))
                targetPath = "/run/secrets/" + sec.Source;
            else if (sec.Target!.StartsWith('/'))
            {
                targetPath = VaultTmpfsMaterializer.ValidateCustomContainerPath(sec.Target!);
                if (!targetPath.StartsWith("/run/secrets/", StringComparison.Ordinal))
                    customContainerPath = targetPath;
            }
            else
                targetPath = "/run/secrets/" + sec.Target!;

            var targetFileName = targetPath.StartsWith("/run/secrets/", StringComparison.Ordinal)
                ? targetPath["/run/secrets/".Length..]
                : Path.GetFileName(targetPath);

            expectedFiles.Add((targetFileName, customContainerPath));

            var explicitBridgeEnv = !string.IsNullOrWhiteSpace(sec.EnvVarName)
                ? sec.EnvVarName
                : bridgePairs.FirstOrDefault(p =>
                    string.Equals(p.SecretName, sec.Source, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(p.SecretName, lookupName, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(p.SecretName, targetFileName, StringComparison.OrdinalIgnoreCase)).EnvVar;
            if (!string.IsNullOrWhiteSpace(explicitBridgeEnv))
                envBridge.Add(new EnvBridgeMapping(explicitBridgeEnv!, targetFileName));
        }

        if (!string.IsNullOrWhiteSpace(service.VaultPullAuth))
            usesVaultSecrets = true;

        if (!usesVaultSecrets)
            return true;

        // Tier-2 pull API requires issuing fresh wrapped tokens/leases and calling the unsealed pull endpoint.
        if (!string.IsNullOrWhiteSpace(service.VaultPullAuth))
            return false;

        // Remote agent tmpfs cannot be verified locally while sealed.
        if (isRemoteAgent || _vaultService is null)
            return false;

        var reused = _vaultService.Materializer.TryReuseExistingServiceMaterialization(
            doc.Name, service.Name, expectedFiles, envBridge);
        if (reused is null)
            return false;

        foreach (var b in reused.BindSpecs)
        {
            if (!secretBinds.Contains(b, StringComparer.Ordinal))
                secretBinds.Add(b);
        }
        return true;
    }

    internal bool CanServiceRecreateWhileSealed(ComposeDocument doc, ComposeService service, bool isRemoteAgent)
    {
        if (_vaultService is null || !_vaultService.IsSealed)
            return true;
        if (ServiceUsesLegacyVaultEnv(service, doc.Name))
            return false;
        return TryBuildSealedVaultRuntime(doc, service, isRemoteAgent, out _, out _, out _);
    }

    private static void ApplyEnvBridgeEntrypoint(ComposeService service, List<string>? imageEntrypoint, List<string>? imageCmd)
    {
        var hasExplicitEntrypoint = service.EntrypointArgs is { Count: > 0 }
            || !string.IsNullOrWhiteSpace(service.Entrypoint);
        var origEntry = service.EntrypointArgs is { Count: > 0 } ? service.EntrypointArgs
            : !string.IsNullOrWhiteSpace(service.Entrypoint) ? ShellSplit(service.Entrypoint!)
            : imageEntrypoint;
        var origCmd = service.CommandArgs is { Count: > 0 } ? service.CommandArgs
            : !string.IsNullOrWhiteSpace(service.Command) ? ShellSplit(service.Command!)
            : (!hasExplicitEntrypoint ? imageCmd : null);
        var combined = new List<string>();
        if (origEntry is not null) combined.AddRange(origEntry);
        if (origCmd is not null) combined.AddRange(origCmd);
        service.OverrideEntrypoint = new List<string> { "/bin/sh", "/run/secrets/.vault-exec.sh" };
        service.OverrideCommand = combined.Count > 0 ? combined : null;
    }

    private async Task PrepareServiceVaultSecretsAsync(
        ComposeDocument doc,
        ComposeService service,
        string containerName,
        long? hostId,
        List<string>? imageEntrypoint,
        List<string>? imageCmd,
        ActorKind actor,
        string? actorDetail,
        bool issuePullCredentials,
        bool isRemoteAgent,
        CancellationToken ct)
    {
        service.ExtraSecretBinds.Clear();
        service.ExtraEnv = null;
        service.OverrideEntrypoint = null;
        service.OverrideCommand = null;

        if (_vaultService is null) return;

        var bridgePairs = ParseEnvBridgeMappings(service.VaultEnvBridge, service.Secrets);
        if (service.Secrets.Count == 0 && bridgePairs.Count == 0 && string.IsNullOrWhiteSpace(service.VaultPullAuth))
        {
            await _store.DeleteVaultBindingsForServiceAsync(doc.Name, service.Name, ct).ConfigureAwait(false);
            _vaultService.Materializer.WipeService(doc.Name, service.Name);
            return;
        }

        if (_vaultService.IsSealed)
        {
            if (TryBuildSealedVaultRuntime(doc, service, isRemoteAgent, out var sealedBinds, out var sealedEnvBridge, out var usesVault))
            {
                foreach (var b in sealedBinds)
                {
                    if (!service.ExtraSecretBinds.Contains(b, StringComparer.Ordinal))
                        service.ExtraSecretBinds.Add(b);
                }
                if (sealedEnvBridge.Count > 0)
                    ApplyEnvBridgeEntrypoint(service, imageEntrypoint, imageCmd);
                if (usesVault)
                {
                    _log.LogInformation(
                        "Vault is sealed; reusing already-materialized secret files for {Stack}/{Service}.",
                        doc.Name, service.Name);
                }
                return;
            }

            throw new VaultSealedException("Vault is sealed. Unseal the Vault before deploying services that consume Vault secrets.");
        }

        var effectiveSecrets = service.Secrets.Select(s => s).ToList();
        foreach (var (_, secName) in bridgePairs)
        {
            if (!effectiveSecrets.Any(s => string.Equals(s.Source, secName, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(s.Target, secName, StringComparison.OrdinalIgnoreCase)))
            {
                effectiveSecrets.Add(new ComposeServiceSecret { Source = secName });
            }
        }

        var entries = new List<(VaultSecret Secret, VaultBinding Binding)>();
        var allowedSecretIds = new List<long>();
        var envBridge = new List<EnvBridgeMapping>();

        await _store.DeleteVaultBindingsForServiceAsync(doc.Name, service.Name, ct).ConfigureAwait(false);

        foreach (var sec in effectiveSecrets)
        {
            doc.Secrets.TryGetValue(sec.Source, out var topDef);
            var lookupName = !string.IsNullOrWhiteSpace(topDef?.VaultRef) ? topDef!.VaultRef!
                : !string.IsNullOrWhiteSpace(topDef?.ExternalName) ? topDef!.ExternalName!
                : sec.Source;

            var resolved = await _vaultService.ResolveSecretWithMetaAsync(lookupName, doc.Name, ct).ConfigureAwait(false);
            if (resolved is null)
            {
                if (!string.IsNullOrWhiteSpace(topDef?.File))
                {
                    var stackRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(StackDirectory(doc.Name)));
                    var hostFile = Path.GetFullPath(Path.Combine(stackRoot, topDef!.File!));
                    if (hostFile.StartsWith(stackRoot + Path.DirectorySeparatorChar, StringComparison.Ordinal)
                        && File.Exists(hostFile))
                    {
                        var tgt = string.IsNullOrWhiteSpace(sec.Target)
                            ? "/run/secrets/" + sec.Source
                            : sec.Target!.StartsWith('/') ? VaultTmpfsMaterializer.ValidateCustomContainerPath(sec.Target!)
                            : "/run/secrets/" + sec.Target!;
                        service.ExtraSecretBinds.Add($"{hostFile}:{tgt}:ro");
                        continue;
                    }
                }
                throw new InvalidOperationException(
                    $"Vault secret '{lookupName}' referenced by service '{service.Name}' in stack '{doc.Name}' was not found.");
            }

            var (secret, _, _) = resolved.Value;
            allowedSecretIds.Add(secret.Id);

            string targetPath;
            if (string.IsNullOrWhiteSpace(sec.Target))
                targetPath = "/run/secrets/" + sec.Source;
            else if (sec.Target!.StartsWith('/'))
                targetPath = VaultTmpfsMaterializer.ValidateCustomContainerPath(sec.Target!);
            else
                targetPath = "/run/secrets/" + sec.Target!;

            var targetFileName = targetPath.StartsWith("/run/secrets/", StringComparison.Ordinal)
                ? targetPath["/run/secrets/".Length..]
                : Path.GetFileName(targetPath);

            var explicitBridgeEnv = !string.IsNullOrWhiteSpace(sec.EnvVarName)
                ? sec.EnvVarName
                : bridgePairs.FirstOrDefault(p =>
                    string.Equals(p.SecretName, sec.Source, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(p.SecretName, lookupName, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(p.SecretName, targetFileName, StringComparison.OrdinalIgnoreCase)).EnvVar;

            var tier = !string.IsNullOrWhiteSpace(explicitBridgeEnv) ? VaultDeliveryTier.EnvBridge
                : !string.IsNullOrWhiteSpace(service.VaultPullAuth) ? VaultDeliveryTier.PullApi
                : VaultDeliveryTier.Mount;

            if (!string.IsNullOrWhiteSpace(explicitBridgeEnv))
                envBridge.Add(new EnvBridgeMapping(explicitBridgeEnv!, targetFileName));

            var binding = new VaultBinding
            {
                SecretId = secret.Id,
                StackName = doc.Name,
                ServiceName = service.Name,
                DeliveryTier = tier,
                TargetPath = targetPath,
                EnvVarName = explicitBridgeEnv,
                FileMode = string.IsNullOrWhiteSpace(sec.Mode) ? "0444" : sec.Mode!,
                Uid = sec.Uid,
                Gid = sec.Gid,
                RotationHook = secret.DefaultHook
            };
            binding.Id = await _store.UpsertVaultBindingAsync(binding, ct).ConfigureAwait(false);
            entries.Add((secret, binding));
        }

        MaterializedTlsBundle? tlsBundle = null;
        if (!string.IsNullOrWhiteSpace(service.VaultPullAuth))
        {
            var vaultPort = int.TryParse(Environment.GetEnvironmentVariable("EHDM_VAULT_PORT"), out var vp) ? vp : 8444;
            var vaultHost = Environment.GetEnvironmentVariable("EHDM_VAULT_HOST") is { Length: > 0 } vh
                ? vh.Trim() : "vault.ehdm.internal";
            var vaultUrl = $"https://{vaultHost}:{vaultPort}";

            var authMode = service.VaultPullAuth!.Trim();
            var useWrapped = authMode.Equals("wrapped-token", StringComparison.OrdinalIgnoreCase)
                || authMode.Equals("wrapped", StringComparison.OrdinalIgnoreCase)
                || authMode.Equals("token", StringComparison.OrdinalIgnoreCase);

            if (issuePullCredentials)
            {
                service.ExtraEnv ??= new Dictionary<string, string>(StringComparer.Ordinal);
                service.ExtraEnv["VAULT_URL"] = vaultUrl;
                service.ExtraEnv["VAULT_ADDR"] = vaultUrl;
                if (useWrapped)
                {
                    var (_, wrappedToken) = await _vaultService.IssueWrappedTokenAsync(
                        doc.Name, service.Name, containerName, allowedSecretIds, 30, ct).ConfigureAwait(false);
                    service.ExtraEnv["VAULT_WRAPPED_TOKEN"] = wrappedToken;
                }
                else
                {
                    var (_, certPem, keyPem, caBundlePem) = await _vaultService.IssueMtlsLeaseAsync(
                        doc.Name, service.Name, containerName, allowedSecretIds, 24, ct).ConfigureAwait(false);
                    tlsBundle = new MaterializedTlsBundle(caBundlePem, certPem, keyPem);
                    service.ExtraEnv["VAULT_CA_CERT"] = "/run/secrets/.tls/ca-bundle.pem";
                    service.ExtraEnv["VAULT_CLIENT_CERT"] = "/run/secrets/.tls/client.crt";
                    service.ExtraEnv["VAULT_CLIENT_KEY"] = "/run/secrets/.tls/client.key";
                }
            }
            else if (!useWrapped)
            {
                var leases = await _store.GetVaultLeasesAsync(includeInactive: false, ct: ct).ConfigureAwait(false);
                var activeMtls = leases.FirstOrDefault(l =>
                    l.AuthType == VaultLeaseAuthType.MtlsCert
                    && string.Equals(l.StackName, doc.Name, StringComparison.OrdinalIgnoreCase)
                    && string.Equals(l.ServiceName, service.Name, StringComparison.OrdinalIgnoreCase));
                if (activeMtls is not null)
                {
                    var (_, certPem, keyPem, caBundlePem) = await _vaultService.IssueMtlsLeaseAsync(
                        doc.Name, service.Name, containerName, allowedSecretIds, 24, ct).ConfigureAwait(false);
                    tlsBundle = new MaterializedTlsBundle(caBundlePem, certPem, keyPem);
                }
            }
        }

        if (entries.Count > 0 || envBridge.Count > 0 || tlsBundle is not null)
        {
            var mat = await _vaultService.MaterializeServiceForDeployAsync(
                doc.Name, service.Name, entries, envBridge, tlsBundle, hostId, actor, actorDetail, ct).ConfigureAwait(false);
            if (mat is not null)
            {
                foreach (var b in mat.BindSpecs)
                {
                    if (!service.ExtraSecretBinds.Contains(b, StringComparer.Ordinal))
                        service.ExtraSecretBinds.Add(b);
                }
            }
        }

        if (envBridge.Count > 0)
            ApplyEnvBridgeEntrypoint(service, imageEntrypoint, imageCmd);
    }

    internal static bool ExistingContainerMatchesVaultRuntime(JsonElement existingRoot, ComposeService service)
    {
        if (existingRoot.ValueKind != JsonValueKind.Object) return false;

        var existingBinds = new List<string>();
        var parsedBinds = new List<(string Source, string Destination)>();
        if (existingRoot.TryGetProperty("HostConfig", out var hostCfg)
            && hostCfg.ValueKind == JsonValueKind.Object
            && hostCfg.TryGetProperty("Binds", out var bindsEl)
            && bindsEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var b in bindsEl.EnumerateArray())
            {
                var raw = b.GetString();
                if (string.IsNullOrWhiteSpace(raw)) continue;
                existingBinds.Add(raw);
                var parsed = ParseBindSourceDest(raw);
                if (parsed is not null) parsedBinds.Add(parsed.Value);
            }
        }

        var existingMounts = new List<(string Source, string Destination)>();
        if (existingRoot.TryGetProperty("Mounts", out var mountsEl) && mountsEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var m in mountsEl.EnumerateArray())
            {
                if (m.ValueKind != JsonValueKind.Object) continue;
                var src = m.TryGetProperty("Source", out var sEl) ? sEl.GetString() : null;
                var dest = m.TryGetProperty("Destination", out var dEl) ? dEl.GetString() : null;
                if (!string.IsNullOrWhiteSpace(src) && !string.IsNullOrWhiteSpace(dest))
                    existingMounts.Add((NormalizeComparePath(src), NormalizeComparePath(dest)));
            }
        }

        foreach (var expected in service.ExtraSecretBinds)
        {
            var parsedExpected = ParseBindSourceDest(expected);
            if (parsedExpected is null)
            {
                if (!existingBinds.Contains(expected, StringComparer.Ordinal))
                    return false;
                continue;
            }

            var (expSrc, expDest) = parsedExpected.Value;
            var matched = existingBinds.Contains(expected, StringComparer.Ordinal)
                || existingMounts.Any(m => string.Equals(m.Source, expSrc, StringComparison.Ordinal)
                    && string.Equals(m.Destination, expDest, StringComparison.Ordinal))
                || parsedBinds.Any(b => string.Equals(b.Source, expSrc, StringComparison.Ordinal)
                    && string.Equals(b.Destination, expDest, StringComparison.Ordinal));
            if (!matched) return false;
        }

        if (service.ExtraSecretBinds.Count == 0)
        {
            var hasStaleSecretsMount = existingMounts.Any(m =>
                    string.Equals(m.Destination, "/run/secrets", StringComparison.Ordinal)
                    && (m.Source.Contains("ehdm-secrets", StringComparison.Ordinal)
                        || m.Source.Contains(".run-secrets", StringComparison.Ordinal)))
                || parsedBinds.Any(b =>
                    string.Equals(b.Destination, "/run/secrets", StringComparison.Ordinal)
                    && (b.Source.Contains("ehdm-secrets", StringComparison.Ordinal)
                        || b.Source.Contains(".run-secrets", StringComparison.Ordinal)));
            if (hasStaleSecretsMount) return false;
        }

        List<string>? existingEntrypoint = null;
        if (existingRoot.TryGetProperty("Config", out var cfgEl)
            && cfgEl.ValueKind == JsonValueKind.Object
            && cfgEl.TryGetProperty("Entrypoint", out var epEl)
            && epEl.ValueKind == JsonValueKind.Array)
        {
            existingEntrypoint = epEl.EnumerateArray()
                .Select(x => x.GetString() ?? string.Empty)
                .ToList();
        }

        if (service.OverrideEntrypoint is { Count: > 0 })
        {
            if (existingEntrypoint is null
                || !existingEntrypoint.SequenceEqual(service.OverrideEntrypoint, StringComparer.Ordinal))
                return false;
        }
        else if (existingEntrypoint is not null
                 && existingEntrypoint.Contains("/run/secrets/.vault-exec.sh", StringComparer.Ordinal))
        {
            return false;
        }

        return true;
    }

    private static string NormalizeComparePath(string path)
    {
        var p = path.Trim();
        return p.Length > 1 ? p.TrimEnd('/') : p;
    }

    private static (string Source, string Destination)? ParseBindSourceDest(string spec)
    {
        if (string.IsNullOrWhiteSpace(spec)) return null;
        var s = spec.Trim();
        var startIdx = s.Length >= 2 && s[1] == ':' ? 2 : 0;
        var firstColon = s.IndexOf(':', startIdx);
        if (firstColon <= 0 || firstColon >= s.Length - 1) return null;
        var src = NormalizeComparePath(s[..firstColon]);
        var rest = s[(firstColon + 1)..];
        var secondColon = rest.IndexOf(':');
        var dest = NormalizeComparePath(secondColon > 0 ? rest[..secondColon] : rest);
        if (src.Length == 0 || dest.Length == 0) return null;
        return (src, dest);
    }

    private static List<(string EnvVar, string SecretName)> ParseEnvBridgeMappings(
        string? spec, List<ComposeServiceSecret> secrets)
    {
        var result = new List<(string EnvVar, string SecretName)>();
        if (string.IsNullOrWhiteSpace(spec)) return result;
        var trimmed = spec.Trim();
        if (trimmed.Equals("true", StringComparison.OrdinalIgnoreCase)
            || trimmed.Equals("auto", StringComparison.OrdinalIgnoreCase)
            || trimmed.Equals("all", StringComparison.OrdinalIgnoreCase))
        {
            foreach (var s in secrets)
            {
                var baseName = string.IsNullOrWhiteSpace(s.Target) ? s.Source : Path.GetFileName(s.Target);
                var env = Regex.Replace(baseName, "[^A-Za-z0-9_]", "_").ToUpperInvariant();
                if (!string.IsNullOrEmpty(env))
                    result.Add((env, s.Source));
            }
            return result;
        }

        foreach (var rawToken in trimmed.Split(new[] { ',', ';', '\n' }, StringSplitOptions.RemoveEmptyEntries))
        {
            var token = rawToken.Trim();
            if (token.Length == 0) continue;
            var eq = token.IndexOf('=');
            if (eq > 0 && eq < token.Length - 1)
                result.Add((token[..eq].Trim(), token[(eq + 1)..].Trim()));
            else
                result.Add((Regex.Replace(token, "[^A-Za-z0-9_]", "_").ToUpperInvariant(), token));
        }
        return result;
    }

    // ── Stack lifecycle ───────────────────────────────────────────────────

    private Task<DockerSocketClient> ResolveDockerAsync(long? hostId, CancellationToken ct)
        => hostId.HasValue ? _docker.GetAsync(hostId.Value, ct) : _docker.GetDefaultAsync(ct);

    public async Task StartStackAsync(string name, ActorKind actor, CancellationToken ct = default, long? hostId = null)
    {
        var doc = await LoadAsync(name, ct).ConfigureAwait(false);
        if (await EnsureAndReconcileVaultBeforeStartAsync(name, doc, actor, "stack-start", hostId, ct).ConfigureAwait(false))
            return;

        var client = await ResolveDockerAsync(hostId, ct).ConfigureAwait(false);
        foreach (var service in doc.Services.Values)
        {
            var containerName = service.ContainerName ?? $"{name}-{service.Name}";
            try { await client.StartContainerAsync(containerName, ct).ConfigureAwait(false); }
            catch (DockerApiException ex) { _log.LogWarning(ex, "Could not start {Container}.", containerName); }
        }
        await UpdateStateAsync(name, StackState.Running, ct).ConfigureAwait(false);
    }

    public async Task StopStackAsync(string name, ActorKind actor, CancellationToken ct = default, long? hostId = null)
    {
        var doc = await LoadAsync(name, ct).ConfigureAwait(false);
        var client = await ResolveDockerAsync(hostId, ct).ConfigureAwait(false);
        foreach (var service in doc.Services.Values)
        {
            var containerName = service.ContainerName ?? $"{name}-{service.Name}";
            try { await client.StopContainerAsync(containerName, 15, ct).ConfigureAwait(false); }
            catch (DockerApiException ex) { _log.LogWarning(ex, "Could not stop {Container}.", containerName); }
        }
        await UpdateStateAsync(name, StackState.Stopped, ct).ConfigureAwait(false);
    }

    public async Task RestartStackAsync(string name, ActorKind actor, CancellationToken ct = default, long? hostId = null)
    {
        var doc = await LoadAsync(name, ct).ConfigureAwait(false);
        if (await EnsureAndReconcileVaultBeforeStartAsync(name, doc, actor, "stack-restart", hostId, ct).ConfigureAwait(false))
            return;

        var client = await ResolveDockerAsync(hostId, ct).ConfigureAwait(false);
        foreach (var service in doc.Services.Values)
        {
            var containerName = service.ContainerName ?? $"{name}-{service.Name}";
            try { await client.RestartContainerAsync(containerName, 15, ct).ConfigureAwait(false); }
            catch (DockerApiException ex) { _log.LogWarning(ex, "Could not restart {Container}.", containerName); }
        }
        await UpdateStateAsync(name, StackState.Running, ct).ConfigureAwait(false);
    }

    private async Task<bool> EnsureAndReconcileVaultBeforeStartAsync(
        string name, ComposeDocument doc, ActorKind actor, string actorDetail, long? hostId, CancellationToken ct)
    {
        if (_vaultService is null) return false;

        var client = await ResolveDockerAsync(hostId, ct).ConfigureAwait(false);
        var isAgentMtls = client.Host.Kind == DockerHostKind.AgentMtls;
        await _vaultService.EnsureStackMaterializedAsync(
            name, hostId, actor, actorDetail, ct, isRemoteAgent: isAgentMtls).ConfigureAwait(false);

        var vaultServices = doc.Services.Values
            .Where(s => !string.IsNullOrWhiteSpace(s.VaultEnvBridge)
                || !string.IsNullOrWhiteSpace(s.VaultPullAuth)
                || s.Secrets.Any(sec =>
                {
                    doc.Secrets.TryGetValue(sec.Source, out var topDef);
                    return string.IsNullOrWhiteSpace(topDef?.File)
                        || !string.IsNullOrWhiteSpace(topDef?.VaultRef)
                        || !string.IsNullOrWhiteSpace(topDef?.ExternalName);
                }))
            .ToList();
        if (vaultServices.Count == 0) return false;

        var needsReconcile = false;
        var activeHostRoot = isAgentMtls ? null : _vaultService.Materializer.HostSecretsRoot;

        foreach (var service in vaultServices)
        {
            var containerName = service.ContainerName ?? $"{name}-{service.Name}";
            using var existing = await client.InspectContainerAsync(containerName, ct).ConfigureAwait(false);
            if (existing.RootElement.ValueKind != JsonValueKind.Object)
            {
                needsReconcile = true;
                break;
            }

            if (!isAgentMtls && !string.IsNullOrWhiteSpace(activeHostRoot))
            {
                var expectedHostSvcDir = NormalizeComparePath(Path.Combine(activeHostRoot, name, service.Name));
                var hasMatchingSecretsMount = false;
                if (existing.RootElement.TryGetProperty("Mounts", out var mountsEl) && mountsEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (var m in mountsEl.EnumerateArray())
                    {
                        if (m.ValueKind != JsonValueKind.Object) continue;
                        var dest = m.TryGetProperty("Destination", out var dEl) ? dEl.GetString() : null;
                        var src = m.TryGetProperty("Source", out var sEl) ? sEl.GetString() : null;
                        if (!string.IsNullOrWhiteSpace(dest)
                            && string.Equals(NormalizeComparePath(dest), "/run/secrets", StringComparison.Ordinal)
                            && !string.IsNullOrWhiteSpace(src)
                            && string.Equals(NormalizeComparePath(src), expectedHostSvcDir, StringComparison.Ordinal))
                        {
                            hasMatchingSecretsMount = true;
                            break;
                        }
                    }
                }
                if (!hasMatchingSecretsMount
                    && existing.RootElement.TryGetProperty("HostConfig", out var hostCfg)
                    && hostCfg.ValueKind == JsonValueKind.Object
                    && hostCfg.TryGetProperty("Binds", out var bindsEl)
                    && bindsEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (var b in bindsEl.EnumerateArray())
                    {
                        var parsed = b.GetString() is { } raw ? ParseBindSourceDest(raw) : null;
                        if (parsed is not null
                            && string.Equals(parsed.Value.Destination, "/run/secrets", StringComparison.Ordinal)
                            && string.Equals(parsed.Value.Source, expectedHostSvcDir, StringComparison.Ordinal))
                        {
                            hasMatchingSecretsMount = true;
                            break;
                        }
                    }
                }
                if (!hasMatchingSecretsMount)
                {
                    needsReconcile = true;
                    break;
                }
            }

            var expectsEnvBridge = !string.IsNullOrWhiteSpace(service.VaultEnvBridge)
                || service.Secrets.Any(x => !string.IsNullOrWhiteSpace(x.EnvVarName));
            if (expectsEnvBridge)
            {
                var hasBridgeEntrypoint = existing.RootElement.TryGetProperty("Config", out var cfgEl)
                    && cfgEl.ValueKind == JsonValueKind.Object
                    && cfgEl.TryGetProperty("Entrypoint", out var epEl)
                    && epEl.ValueKind == JsonValueKind.Array
                    && epEl.EnumerateArray().Any(e => string.Equals(e.GetString(), "/run/secrets/.vault-exec.sh", StringComparison.Ordinal));
                if (!hasBridgeEntrypoint)
                {
                    needsReconcile = true;
                    break;
                }
            }
        }

        if (!needsReconcile) return false;

        _log.LogInformation("Reconciling stale Vault mounts or entrypoints for stack {Stack} before {Action}.", name, actorDetail);
        var deployRes = await DeployAsync(name, actor, "vault-mount-reconcile", forceRecreate: false, hostId: hostId, ct: ct, skipPull: true)
            .ConfigureAwait(false);
        if (!deployRes.Success)
            throw new InvalidOperationException(deployRes.Error ?? $"Failed to reconcile Vault runtime for stack '{name}'.");
        return true;
    }

    public async Task DownStackAsync(string name, ActorKind actor, CancellationToken ct = default, long? hostId = null)
    {
        var doc = await LoadAsync(name, ct).ConfigureAwait(false);
        var client = await ResolveDockerAsync(hostId, ct).ConfigureAwait(false);
        foreach (var service in doc.Services.Values)
        {
            var containerName = service.ContainerName ?? $"{name}-{service.Name}";
            try { await client.RemoveContainerAsync(containerName, true, true, ct).ConfigureAwait(false); }
            catch (DockerApiException ex) { _log.LogWarning(ex, "Could not remove {Container}.", containerName); }
        }
        if (_vaultService is not null)
            await _vaultService.CleanupStackRuntimeAsync(name, hostId, ct).ConfigureAwait(false);
        await UpdateStateAsync(name, StackState.Stopped, ct).ConfigureAwait(false);
    }

    private async Task UpdateStateAsync(string name, StackState state, CancellationToken ct)
    {
        var meta = await _store.GetStackAsync(name, ct).ConfigureAwait(false) ?? new StackMeta { Name = name };
        meta.State = state;
        await _store.UpsertStackAsync(meta, ct).ConfigureAwait(false);
    }

    /// <summary>Checks Docker registries for newer images without recreating containers, persisting exact check status.</summary>
    public async Task<StackUpdateCheckResult> CheckUpdatesAsync(
        string name, ActorKind actor, string? actorDetail, long? hostId = null, CancellationToken ct = default)
    {
        var checkedAt = DateTimeOffset.UtcNow;
        var doc = await LoadAsync(name, ct).ConfigureAwait(false);
        var client = await ResolveDockerAsync(hostId, ct).ConfigureAwait(false);
        var meta = await _store.GetStackAsync(name, ct).ConfigureAwait(false) ?? new StackMeta { Name = name };
        var stackContainers = await ListStackContainersAsync(client, name, ct).ConfigureAwait(false);

        var checks = new List<StackServiceUpdateCheck>();
        string? firstErr = null;
        foreach (var service in doc.Services.Values)
        {
            if (string.IsNullOrEmpty(service.Image)) continue;
            var containerName = service.ContainerName ?? $"{name}-{service.Name}";
            var matched = MatchServiceContainers(stackContainers, name, service);
            var currentImageId = matched.FirstOrDefault(m => !string.IsNullOrWhiteSpace(m.ImageId))?.ImageId;
            if (string.IsNullOrWhiteSpace(currentImageId))
            {
                try
                {
                    using var existing = await client.InspectContainerAsync(containerName, ct).ConfigureAwait(false);
                    if (existing.RootElement.ValueKind == JsonValueKind.Object
                        && existing.RootElement.TryGetProperty("Image", out var img))
                        currentImageId = img.GetString();
                }
                catch { }
            }

            try
            {
                var registry = await _store.GetRegistryForHostAsync(RegistryHost(service.Image), ct).ConfigureAwait(false);
                await PullImageAsync(client, service.Image, registry, ct).ConfigureAwait(false);
                using var inspected = await client.InspectImageAsync(service.Image, ct).ConfigureAwait(false);
                var latestImageId = inspected.RootElement.ValueKind == JsonValueKind.Object
                    ? inspected.RootElement.GetProperty("Id").GetString()
                    : null;
                var hasUpdate = !string.IsNullOrWhiteSpace(currentImageId)
                    && !string.IsNullOrWhiteSpace(latestImageId)
                    && !string.Equals(currentImageId, latestImageId, StringComparison.OrdinalIgnoreCase);
                checks.Add(new StackServiceUpdateCheck(service.Name, containerName, service.Image, currentImageId, latestImageId, hasUpdate));
            }
            catch (Exception ex)
            {
                firstErr ??= ex.Message;
                checks.Add(new StackServiceUpdateCheck(service.Name, containerName, service.Image, currentImageId, null, false, ex.Message));
            }
        }

        var anyUpdate = checks.Any(c => c.UpdateAvailable);
        meta.LastUpdateCheckAt = checkedAt;
        meta.LastUpdateFound = anyUpdate;
        if (firstErr is not null) meta.LastError = firstErr;
        else if (meta.LastError is not null && !anyUpdate) meta.LastError = null;
        await _store.UpsertStackAsync(meta, ct).ConfigureAwait(false);

        var changed = checks.Where(c => c.UpdateAvailable).ToList();
        var prevRefs = string.Join(", ", (changed.Count > 0 ? changed : checks).Select(c => c.Image).Where(x => !string.IsNullOrWhiteSpace(x)).Distinct());
        var prevIds = string.Join(", ", (changed.Count > 0 ? changed : checks).Select(c => ShortId(c.CurrentImageId)).Distinct());
        var newIds = string.Join(", ", (changed.Count > 0 ? changed : checks).Select(c => ShortId(c.LatestImageId)).Distinct());
        var detailMsg = firstErr is not null
            ? $"Update check failed: {firstErr}"
            : anyUpdate
                ? $"Update available for {string.Join(", ", changed.Select(c => $"{c.ServiceName} ({ShortId(c.CurrentImageId)} -> {ShortId(c.LatestImageId)})"))}"
                : $"Checked {checks.Count} service(s); all images up to date.";

        await _store.AddUpdateHistoryAsync(new UpdateHistoryEntry
        {
            TargetKind = "stack",
            TargetName = name,
            HostId = hostId,
            EventKind = "check",
            CheckedAt = checkedAt,
            UpdateAvailable = anyUpdate,
            PreviousImageRef = prevRefs,
            PreviousImageId = prevIds,
            NewImageRef = prevRefs,
            NewImageId = newIds,
            Success = firstErr is null,
            Outcome = firstErr is not null ? "failed" : (anyUpdate ? "update_available" : "no_update"),
            Detail = detailMsg,
            Actor = actor,
            ActorDetail = actorDetail,
            CreatedAt = checkedAt
        }, ct).ConfigureAwait(false);

        await _store.AddAuditAsync(new AuditLog
        {
            Actor = actor,
            ActorDetail = actorDetail,
            Action = "stack.update.check",
            Target = name,
            Detail = detailMsg,
            Success = firstErr is null,
            Timestamp = checkedAt
        }, ct).ConfigureAwait(false);

        return new StackUpdateCheckResult(name, checkedAt, anyUpdate, checks, firstErr);
    }

    /// <summary>Returns undeleted retained rollback images for a stack (newest first).</summary>
    public async Task<List<RetainedImageInfo>> GetRetainedRollbackImagesAsync(
        string name, long? hostId = null, CancellationToken ct = default)
    {
        var snapshots = await _store.GetRetainedSnapshotsAsync(name, includeDeleted: false, ct).ConfigureAwait(false);
        var currentIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            var client = await ResolveDockerAsync(hostId, ct).ConfigureAwait(false);
            var stackContainers = await ListStackContainersAsync(client, name, ct).ConfigureAwait(false);
            foreach (var c in stackContainers)
                if (!string.IsNullOrWhiteSpace(c.ImageId)) currentIds.Add(c.ImageId);
        }
        catch { }

        return snapshots
            .Where(s => !string.IsNullOrWhiteSpace(s.PreviousImageId))
            .GroupBy(s => $"{s.ContainerName}|{s.PreviousImageId}", StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .Select(s => new RetainedImageInfo(
                s.PreviousImageId!,
                s.Image,
                s.ContainerName,
                s.CapturedAt,
                currentIds.Contains(s.PreviousImageId!)))
            .ToList();
    }

    /// <summary>Pulls the latest images, recreates changed containers, verifies health for 25s, enforces rollback-image retention, and rolls back on failure.</summary>
    public async Task<StackDeployResult> AutoUpdateAsync(
        string name, CancellationToken ct = default, long? hostId = null,
        ActorKind actor = ActorKind.Updater, string? actorDetail = "auto-update")
    {
        var check = await CheckUpdatesAsync(name, actor, actorDetail, hostId, ct).ConfigureAwait(false);
        var meta = await _store.GetStackAsync(name, ct).ConfigureAwait(false) ?? new StackMeta { Name = name };
        if (check.Error is not null)
        {
            return new StackDeployResult(false, name, meta.ConfigHash, new List<string>(), new List<string>(),
                check.Error, CheckedAt: check.CheckedAt, UpdateAvailable: false);
        }

        if (!check.UpdateAvailable)
        {
            return new StackDeployResult(true, name, meta.ConfigHash, new List<string>(), new List<string>(),
                null, CheckedAt: check.CheckedAt, UpdateAvailable: false);
        }

        var changedServices = check.Services.Where(s => s.UpdateAvailable).ToList();
        var prevImgId = string.Join(", ", changedServices.Select(s => s.CurrentImageId).Where(x => !string.IsNullOrWhiteSpace(x)).Distinct());
        var newImgId = string.Join(", ", changedServices.Select(s => s.LatestImageId).Where(x => !string.IsNullOrWhiteSpace(x)).Distinct());
        var imgRefs = string.Join(", ", changedServices.Select(s => s.Image).Where(x => !string.IsNullOrWhiteSpace(x)).Distinct());

        if (_vaultService is not null && _vaultService.IsSealed)
        {
            var doc = await LoadAsync(name, ct).ConfigureAwait(false);
            var preflightClient = await ResolveDockerAsync(hostId, ct).ConfigureAwait(false);
            var isRemoteAgent = preflightClient.Host.Kind == DockerHostKind.AgentMtls;
            var blockedServices = changedServices
                .Where(cs => doc.Services.TryGetValue(cs.ServiceName, out var svc)
                    && !CanServiceRecreateWhileSealed(doc, svc, isRemoteAgent))
                .Select(cs => cs.ServiceName)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            if (blockedServices.Count > 0)
            {
                var blockedList = string.Join(", ", blockedServices);
                var nowUtc = DateTimeOffset.UtcNow;
                var isScheduled = actor == ActorKind.Updater;
                var detailMsg = isScheduled
                    ? $"Update deferred while Vault is sealed; service(s) [{blockedList}] require an unsealed Vault to recreate. Unseal the Vault to apply the pending update."
                    : $"Vault is sealed. Unseal the Vault before updating stack '{name}' (service(s) requiring unsealed Vault: {blockedList}).";

                meta.LastUpdateCheckAt = check.CheckedAt;
                meta.LastUpdateFound = true;
                await _store.UpsertStackAsync(meta, ct).ConfigureAwait(false);

                await _store.AddUpdateHistoryAsync(new UpdateHistoryEntry
                {
                    TargetKind = "stack",
                    TargetName = name,
                    HostId = hostId,
                    EventKind = "update",
                    CheckedAt = check.CheckedAt,
                    UpdateAvailable = true,
                    PreviousImageRef = imgRefs,
                    PreviousImageId = prevImgId,
                    NewImageRef = imgRefs,
                    NewImageId = newImgId,
                    Success = isScheduled,
                    Outcome = "deferred",
                    Detail = detailMsg,
                    Actor = actor,
                    ActorDetail = actorDetail,
                    CreatedAt = nowUtc
                }, ct).ConfigureAwait(false);

                await _store.AddAuditAsync(new AuditLog
                {
                    Actor = actor,
                    ActorDetail = actorDetail,
                    Action = "stack.update.deferred",
                    Target = name,
                    Detail = detailMsg,
                    Success = isScheduled,
                    Timestamp = nowUtc
                }, ct).ConfigureAwait(false);

                _log.LogWarning("Auto-update for stack {Stack} deferred while Vault is sealed (services: {Services}).",
                    name, blockedList);

                return new StackDeployResult(
                    Success: isScheduled,
                    StackName: name,
                    ConfigHash: meta.ConfigHash,
                    Recreated: new List<string>(),
                    Started: new List<string>(),
                    Error: isScheduled ? null : detailMsg,
                    CheckedAt: check.CheckedAt,
                    UpdateAvailable: true,
                    Deferred: true);
            }
        }

        var result = await DeployAsync(name, actor, actorDetail, forceRecreate: false, hostId: hostId, ct: ct)
            .ConfigureAwait(false);

        meta = await _store.GetStackAsync(name, ct).ConfigureAwait(false) ?? meta;
        meta.LastUpdateCheckAt = check.CheckedAt;
        meta.LastUpdateFound = true;
        if (!result.Success)
        {
            meta.LastError = result.Error;
            await _store.UpsertStackAsync(meta, ct).ConfigureAwait(false);
            await _store.AddUpdateHistoryAsync(new UpdateHistoryEntry
            {
                TargetKind = "stack",
                TargetName = name,
                HostId = hostId,
                EventKind = "update",
                CheckedAt = check.CheckedAt,
                UpdateAvailable = true,
                Success = false,
                Outcome = "failed",
                Detail = result.Error,
                Actor = actor,
                ActorDetail = actorDetail,
                CreatedAt = DateTimeOffset.UtcNow
            }, ct).ConfigureAwait(false);
            return result with { CheckedAt = check.CheckedAt, UpdateAvailable = true };
        }

        if (result.Recreated.Count == 0)
        {
            await _store.UpsertStackAsync(meta, ct).ConfigureAwait(false);
            return result with { CheckedAt = check.CheckedAt, UpdateAvailable = false };
        }

        var client = await ResolveDockerAsync(hostId, ct).ConfigureAwait(false);
        var healthy = await VerifyHealthyAsync(client, result.Recreated, TimeSpan.FromSeconds(25), ct)
            .ConfigureAwait(false);

        if (healthy)
        {
            var appliedAt = DateTimeOffset.UtcNow;
            var (prevDeleted, deletedAt, deletedImages, keptImages) =
                await PruneRetainedStackImagesAsync(client, name, meta, changedServices, ct).ConfigureAwait(false);

            meta.State = StackState.Running;
            meta.LastUpdatedAt = appliedAt;
            meta.UpdateCount++;
            meta.LastError = null;
            meta.LastPreviousImageDeleted = prevDeleted;
            meta.LastPreviousImageDeletedAt = deletedAt;
            meta.LastPreviousImageId = string.IsNullOrWhiteSpace(prevImgId) ? null : prevImgId;
            await _store.UpsertStackAsync(meta, ct).ConfigureAwait(false);

            var detailText = $"Updated {string.Join(", ", result.Recreated)} ({ShortId(prevImgId)} -> {ShortId(newImgId)}). " +
                             (prevDeleted
                                 ? $"Previous image deleted at {deletedAt?.ToString("u")}."
                                 : $"Previous image kept for rollback (retention={Math.Clamp(meta.KeepRollbackImages, 0, 10)}).");
            if (deletedImages.Count > 0)
                detailText += $" Pruned {deletedImages.Count} older image(s): {string.Join(", ", deletedImages.Select(ShortId))}.";

            await _store.AddUpdateHistoryAsync(new UpdateHistoryEntry
            {
                TargetKind = "stack",
                TargetName = name,
                HostId = hostId,
                EventKind = "update",
                CheckedAt = check.CheckedAt,
                UpdateAvailable = true,
                AppliedAt = appliedAt,
                PreviousImageRef = imgRefs,
                PreviousImageId = prevImgId,
                NewImageRef = imgRefs,
                NewImageId = newImgId,
                PreviousImageDeleted = prevDeleted,
                PreviousImageDeletedAt = deletedAt,
                DeletedImagesJson = JsonSerializer.Serialize(deletedImages),
                KeptRollbackImagesJson = JsonSerializer.Serialize(keptImages),
                Success = true,
                Outcome = "updated",
                Detail = detailText,
                Actor = actor,
                ActorDetail = actorDetail,
                CreatedAt = appliedAt
            }, ct).ConfigureAwait(false);

            await _store.AddAuditAsync(new AuditLog
            {
                Actor = actor,
                ActorDetail = actorDetail,
                Action = "stack.update.apply",
                Target = name,
                Detail = detailText,
                Success = true,
                Timestamp = appliedAt
            }, ct).ConfigureAwait(false);

            if (deletedImages.Count > 0 && deletedAt.HasValue)
            {
                var refSuffix = !string.IsNullOrWhiteSpace(imgRefs) ? $" ({imgRefs})" : string.Empty;
                await _store.AddAuditAsync(new AuditLog
                {
                    Actor = actor,
                    ActorDetail = actorDetail,
                    Action = "stack.image.prune",
                    Target = name,
                    Detail = $"Deleted {deletedImages.Count} old image(s){refSuffix} [{string.Join(", ", deletedImages.Select(ShortId))}] at {deletedAt.Value:u}; kept [{string.Join(", ", keptImages.Select(ShortId))}]",
                    Success = true,
                    Timestamp = deletedAt.Value
                }, ct).ConfigureAwait(false);
            }

            return result with
            {
                CheckedAt = check.CheckedAt,
                UpdateAvailable = true,
                PreviousImageDeleted = prevDeleted,
                PreviousImageDeletedAt = deletedAt,
                DeletedImages = deletedImages,
                KeptRollbackImages = keptImages
            };
        }

        if (meta.RollbackOnFailure)
        {
            _log.LogWarning("Stack {Stack} failed health check after update; rolling back.", name);
            var rolledBack = await RollbackAsync(name, ct, hostId, actor: actor, actorDetail: "auto-rollback",
                checkedAt: check.CheckedAt, failedNewImageId: newImgId).ConfigureAwait(false);
            meta = await _store.GetStackAsync(name, ct).ConfigureAwait(false) ?? meta;
            meta.State = rolledBack ? StackState.Running : StackState.Degraded;
            meta.LastError = rolledBack ? "Auto-update rolled back after failed health check." : "Auto-update and rollback both failed.";
            await _store.UpsertStackAsync(meta, ct).ConfigureAwait(false);
            return result with { Success = rolledBack, Error = meta.LastError, CheckedAt = check.CheckedAt, UpdateAvailable = true };
        }

        meta.State = StackState.Degraded;
        meta.LastError = "Containers unhealthy after auto-update.";
        await _store.UpsertStackAsync(meta, ct).ConfigureAwait(false);
        await _store.AddUpdateHistoryAsync(new UpdateHistoryEntry
        {
            TargetKind = "stack",
            TargetName = name,
            HostId = hostId,
            EventKind = "update",
            CheckedAt = check.CheckedAt,
            UpdateAvailable = true,
            PreviousImageRef = imgRefs,
            PreviousImageId = prevImgId,
            NewImageRef = imgRefs,
            NewImageId = newImgId,
            Success = false,
            Outcome = "failed",
            Detail = meta.LastError,
            Actor = actor,
            ActorDetail = actorDetail,
            CreatedAt = DateTimeOffset.UtcNow
        }, ct).ConfigureAwait(false);
        return result with { Success = false, Error = meta.LastError, CheckedAt = check.CheckedAt, UpdateAvailable = true };
    }

    private async Task<(bool PreviousDeleted, DateTimeOffset? DeletedAt, List<string> DeletedImages, List<string> KeptImages)>
        PruneRetainedStackImagesAsync(
            DockerSocketClient client, string stackName, StackMeta meta,
            List<StackServiceUpdateCheck> changedServices, CancellationToken ct)
    {
        var keep = Math.Clamp(meta.KeepRollbackImages, 0, 10);
        var snapshots = await _store.GetRetainedSnapshotsAsync(stackName, includeDeleted: false, ct).ConfigureAwait(false);
        var inUseIds = await GetInUseImageIdsAsync(client, ct).ConfigureAwait(false);

        var keptIds = new List<string>();
        var candidateDeleteIds = new List<string>();

        foreach (var group in snapshots.Where(s => !string.IsNullOrWhiteSpace(s.PreviousImageId))
                     .GroupBy(s => s.ContainerName, StringComparer.OrdinalIgnoreCase))
        {
            var distinctPrev = group
                .Select(s => s.PreviousImageId!)
                .Where(id => !inUseIds.Contains(id))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            keptIds.AddRange(distinctPrev.Take(keep));
            if (meta.PruneOldImages && distinctPrev.Count > keep)
                candidateDeleteIds.AddRange(distinctPrev.Skip(keep));
        }

        var keptSet = keptIds.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var deletedImages = new List<string>();
        DateTimeOffset? deletedAt = null;
        if (meta.PruneOldImages)
        {
            foreach (var imgId in candidateDeleteIds.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if (keptSet.Contains(imgId) || inUseIds.Contains(imgId)) continue;
                if (await RemoveImageIfUnusedAsync(client, imgId, inUseIds, ct).ConfigureAwait(false))
                {
                    deletedAt ??= DateTimeOffset.UtcNow;
                    deletedImages.Add(imgId);
                    await _store.MarkSnapshotsDeletedByImageAsync(stackName, imgId, deletedAt.Value, ct).ConfigureAwait(false);
                }
            }
        }

        var replacedPrevIds = changedServices.Select(s => s.CurrentImageId).Where(x => !string.IsNullOrWhiteSpace(x)).ToList();
        var immediatePrevDeleted = replacedPrevIds.Count > 0
            && replacedPrevIds.All(p => deletedImages.Contains(p!, StringComparer.OrdinalIgnoreCase));
        return (immediatePrevDeleted || (keep == 0 && deletedImages.Count > 0), deletedAt, deletedImages,
            keptIds.Distinct(StringComparer.OrdinalIgnoreCase).ToList());
    }

    /// <summary>Recreates containers from retained pre-update image snapshots (latest or explicit targetImageId).</summary>
    public async Task<bool> RollbackAsync(
        string name, CancellationToken ct = default, long? hostId = null,
        string? targetImageId = null, string? serviceName = null,
        ActorKind actor = ActorKind.Updater, string? actorDetail = "rollback",
        DateTimeOffset? checkedAt = null, string? failedNewImageId = null)
    {
        var snapshots = await _store.GetRetainedSnapshotsAsync(name, includeDeleted: false, ct).ConfigureAwait(false);
        if (snapshots.Count == 0) return false;
        var doc = await LoadAsync(name, ct).ConfigureAwait(false);
        var client = await ResolveDockerAsync(hostId, ct).ConfigureAwait(false);
        var stackContainers = await ListStackContainersAsync(client, name, ct).ConfigureAwait(false);

        IEnumerable<ContainerImageSnapshot> selected = snapshots
            .Where(s => !string.IsNullOrWhiteSpace(s.PreviousImageId));
        if (!string.IsNullOrWhiteSpace(targetImageId))
        {
            selected = selected.Where(s =>
                string.Equals(s.PreviousImageId, targetImageId, StringComparison.OrdinalIgnoreCase)
                || s.PreviousImageId!.Replace("sha256:", "").StartsWith(targetImageId.Replace("sha256:", ""), StringComparison.OrdinalIgnoreCase));
        }
        if (!string.IsNullOrWhiteSpace(serviceName))
        {
            var expectedContainer = doc.Services.TryGetValue(serviceName, out var svcMatch)
                ? (svcMatch.ContainerName ?? $"{name}-{svcMatch.Name}")
                : $"{name}-{serviceName}";
            selected = selected.Where(s => string.Equals(s.ContainerName, expectedContainer, StringComparison.OrdinalIgnoreCase));
        }

        var toApply = selected
            .GroupBy(s => s.ContainerName, StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .ToList();
        if (toApply.Count == 0) return false;

        var rolledContainers = new List<string>();
        var rolledImages = new List<string>();
        var isRemoteAgent = client.Host.Kind == DockerHostKind.AgentMtls;
        try
        {
            foreach (var snapshot in toApply)
            {
                var service = doc.Services.Values.FirstOrDefault(s =>
                    (s.ContainerName ?? $"{name}-{s.Name}") == snapshot.ContainerName);
                if (service is null) continue;

                service.Image = snapshot.PreviousImageId;
                List<string>? imageEntrypoint = null;
                List<string>? imageCmd = null;
                if (!string.IsNullOrEmpty(service.Image))
                {
                    try
                    {
                        using var inspected = await client.InspectImageAsync(service.Image, ct).ConfigureAwait(false);
                        (imageEntrypoint, imageCmd) = ExtractImageDefaults(inspected.RootElement);
                    }
                    catch { }
                }
                var environment = await ResolveEnvironmentAsync(service, ct, name).ConfigureAwait(false);
                await PrepareServiceVaultSecretsAsync(doc, service, snapshot.ContainerName, hostId,
                    imageEntrypoint, imageCmd, actor, actorDetail, issuePullCredentials: true, isRemoteAgent, ct).ConfigureAwait(false);

                var existingMatches = MatchServiceContainers(stackContainers, name, service);
                if (existingMatches.Count > 0)
                    await RemoveContainersCleanlyAsync(client, existingMatches, ct).ConfigureAwait(false);
                else
                {
                    try { await client.RemoveContainerAsync(snapshot.ContainerName, true, false, ct).ConfigureAwait(false); }
                    catch { }
                }

                var config = BuildCreateConfig(name, service, environment,
                    doc.ComputeHash() + "-rollback", actor, actorDetail);
                await client.CreateContainerAsync(snapshot.ContainerName, config, ct).ConfigureAwait(false);
                await client.StartContainerAsync(snapshot.ContainerName, ct).ConfigureAwait(false);
                rolledContainers.Add(snapshot.ContainerName);
                rolledImages.Add(snapshot.PreviousImageId!);
            }

            var healthy = await VerifyHealthyAsync(client, rolledContainers,
                TimeSpan.FromSeconds(25), ct).ConfigureAwait(false);
            var rolledAt = DateTimeOffset.UtcNow;
            var meta = await _store.GetStackAsync(name, ct).ConfigureAwait(false) ?? new StackMeta { Name = name };
            meta.LastRollbackAt = rolledAt;
            meta.RollbackCount++;
            meta.State = healthy ? StackState.Running : StackState.Degraded;
            if (healthy) meta.LastError = null;
            await _store.UpsertStackAsync(meta, ct).ConfigureAwait(false);

            var detail = $"Rolled back [{string.Join(", ", rolledContainers)}] to image(s) [{string.Join(", ", rolledImages.Select(ShortId))}]" +
                         (failedNewImageId is not null ? $" from {ShortId(failedNewImageId)}" : "");
            await _store.AddUpdateHistoryAsync(new UpdateHistoryEntry
            {
                TargetKind = "stack",
                TargetName = name,
                HostId = hostId,
                EventKind = "rollback",
                CheckedAt = checkedAt ?? rolledAt,
                UpdateAvailable = true,
                RolledBackAt = rolledAt,
                PreviousImageId = failedNewImageId,
                NewImageId = string.Join(", ", rolledImages),
                Success = healthy,
                Outcome = healthy ? "rolled_back" : "failed",
                Detail = detail,
                Actor = actor,
                ActorDetail = actorDetail,
                CreatedAt = rolledAt
            }, ct).ConfigureAwait(false);

            await _store.AddAuditAsync(new AuditLog
            {
                Actor = actor,
                ActorDetail = actorDetail,
                Action = "stack.update.rollback",
                Target = name,
                Detail = detail,
                Success = healthy,
                Timestamp = rolledAt
            }, ct).ConfigureAwait(false);
            return healthy;
        }
        catch (Exception ex)
        {
            _log.LogError(ex, "Rollback of stack {Stack} failed.", name);
            return false;
        }
    }

    private static string ShortId(string? id)
    {
        if (string.IsNullOrWhiteSpace(id)) return "unknown";
        var clean = id.Replace("sha256:", "");
        return clean.Length > 12 ? clean[..12] : clean;
    }

    private async Task<bool> VerifyHealthyAsync(DockerSocketClient client, IEnumerable<string> containerNames,
        TimeSpan window, CancellationToken ct)
    {
        var names = containerNames.ToList();
        if (names.Count == 0) return true;
        var deadline = DateTimeOffset.UtcNow + window;
        while (DateTimeOffset.UtcNow < deadline)
        {
            bool anyBad = false, allStarted = true;
            foreach (var name in names)
            {
                using var inspect = await client.InspectContainerAsync(name, ct).ConfigureAwait(false);
                if (inspect.RootElement.ValueKind != JsonValueKind.Object) { anyBad = true; continue; }
                if (!inspect.RootElement.TryGetProperty("State", out var state)) { allStarted = false; continue; }
                var running = state.TryGetProperty("Running", out var r) && r.GetBoolean();
                if (!running) { allStarted = false; continue; }
                if (state.TryGetProperty("Health", out var health)
                    && health.ValueKind == JsonValueKind.Object
                    && health.TryGetProperty("Status", out var status))
                {
                    if (status.GetString() == "unhealthy") anyBad = true;
                    else if (status.GetString() == "starting") allStarted = false;
                }
            }
            if (anyBad) return false;
            if (allStarted) return true;
            await Task.Delay(TimeSpan.FromSeconds(2), ct).ConfigureAwait(false);
        }
        return false;
    }
}

/// <summary>Converts a <c>docker run</c> command line into a compose document.</summary>
public sealed class DockerRunConverter
{
    private static readonly HashSet<string> BooleanFlags = new(StringComparer.Ordinal)
    {
        "-d", "--detach", "-i", "--interactive", "-t", "--tty", "-it", "-ti", "--rm",
        "--privileged", "--init", "--read-only"
    };

    public ComposeDocument Convert(string commandLine)
    {
        var tokens = ComposeStackService.ShellSplit(commandLine);
        if (tokens.Count == 0) throw new ArgumentException("Empty docker command.");

        int start = 0;
        if (tokens[0].EndsWith("docker", StringComparison.OrdinalIgnoreCase)) start = 1;
        if (start < tokens.Count && tokens[start] == "run") start++;
        else if (start < tokens.Count && tokens[start] == "container" && start + 1 < tokens.Count && tokens[start + 1] == "run")
            start += 2;

        var service = new ComposeService { Name = "app" };
        string? image = null;
        var command = new List<string>();

        for (int i = start; i < tokens.Count; i++)
        {
            var token = tokens[i];
            if (image is not null) { command.Add(token); continue; }
            if (!token.StartsWith('-')) { image = token; continue; }
            if (BooleanFlags.Contains(token)) continue;

            string NextValue()
            {
                var inline = token.Contains('=') ? token[(token.IndexOf('=') + 1)..] : null;
                if (inline is not null) return inline;
                return i + 1 < tokens.Count ? tokens[++i] : string.Empty;
            }

            var flag = token.Contains('=') ? token[..token.IndexOf('=')] : token;
            switch (flag)
            {
                case "-p": case "--publish": service.Ports.Add(NextValue()); break;
                case "-e": case "--env":
                    var env = NextValue();
                    var eq = env.IndexOf('=');
                    if (eq > 0) service.Environment[env[..eq]] = env[(eq + 1)..];
                    else service.Environment[env] = "";
                    break;
                case "-v": case "--volume": service.Volumes.Add(NextValue()); break;
                case "--name": service.ContainerName = NextValue(); break;
                case "--restart": service.Restart = NextValue(); break;
                case "--network": case "--net": service.NetworkMode = NextValue(); break;
                case "-l": case "--label":
                    var label = NextValue();
                    var lEq = label.IndexOf('=');
                    if (lEq > 0) service.Labels[label[..lEq]] = label[(lEq + 1)..];
                    break;
                case "--env-file": service.EnvFiles.Add(NextValue()); break;
                case "-w": case "--workdir": service.WorkingDir = NextValue(); break;
                case "-u": case "--user": service.User = NextValue(); break;
                case "--cap-add": service.CapAdd.Add(NextValue()); break;
                case "--cap-drop": service.CapDrop.Add(NextValue()); break;
                case "--platform": service.Platform = NextValue(); break;
                case "-h": case "--hostname": _ = NextValue(); break;
                case "--entrypoint": service.Entrypoint = NextValue(); break;
                case "--add-host": case "--dns": case "--health-cmd": case "--memory": case "-m":
                case "--cpus": case "--gpus": case "--device": case "--mount": case "--expose":
                case "--tmpfs": case "--ulimit": case "--sysctl": case "-a": case "--attach":
                    _ = NextValue();
                    break;
                default:
                    // Unknown flag: best-effort skip of a possible value.
                    if (i + 1 < tokens.Count && !tokens[i + 1].StartsWith('-')) i++;
                    break;
            }
        }

        if (image is null) throw new ArgumentException("No image specified in docker run command.");
        service.Image = image;
        if (command.Count > 0) service.Command = string.Join(' ', command.Select(QuoteIfNeeded));
        if (string.IsNullOrEmpty(service.ContainerName))
            service.Name = image.Split('/', ':')[^1].Replace('.', '-').Replace('_', '-');
        else
            service.Name = service.ContainerName;

        var doc = new ComposeDocument { Name = service.Name };
        doc.Services[service.Name] = service;
        return doc;
    }

    private static string QuoteIfNeeded(string value) =>
        value.Contains(' ') ? "\"" + value + "\"" : value;
}

/// <summary>Converts a compose document into Kubernetes Deployment + Service + Gateway API HTTPRoute manifests.</summary>
public sealed class K8sConverter
{
    public string ToYaml(ComposeDocument doc, string @namespace = "default")
    {
        var manifests = new List<Dictionary<string, object>>();
        var referencedSecrets = new HashSet<string>(doc.Secrets.Keys, StringComparer.OrdinalIgnoreCase);
        foreach (var service in doc.Services.Values)
        {
            foreach (var sec in service.Secrets)
                referencedSecrets.Add(sec.Source);
        }
        if (referencedSecrets.Count > 0)
        {
            var stringData = referencedSecrets
                .OrderBy(s => s, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(s => s, s => $"<VAULT:{s}>");
            manifests.Add(new Dictionary<string, object>
            {
                ["apiVersion"] = "v1",
                ["kind"] = "Secret",
                ["metadata"] = new Dictionary<string, object>
                {
                    ["name"] = $"{Sanitize(doc.Name)}-secrets",
                    ["namespace"] = @namespace
                },
                ["type"] = "Opaque",
                ["stringData"] = stringData
            });
        }
        foreach (var service in doc.Services.Values)
        {
            if (string.IsNullOrEmpty(service.Image)) continue;
            var name = Sanitize(service.Name);
            manifests.Add(Deployment(doc.Name, name, service, @namespace));
            var ports = ExtractPorts(service);
            if (ports.Count > 0)
            {
                manifests.Add(ServiceManifest(name, ports, @namespace));
                manifests.Add(HttpRoute(name, ports[0], @namespace));
            }
        }

        var serializer = new SerializerBuilder()
            .WithNamingConvention(NullNamingConvention.Instance)
            .Build();
        return string.Join("---\n", manifests.Select(m => serializer.Serialize(m)));
    }

    private static Dictionary<string, object> Deployment(string stack, string name, ComposeService service,
        string ns)
    {
        var ports = ExtractPorts(service);
        var container = new Dictionary<string, object>
        {
            ["name"] = name,
            ["image"] = service.Image!
        };
        if (ports.Count > 0)
            container["ports"] = ports.Select(p => new Dictionary<string, object> { ["containerPort"] = p }).ToList();
        var env = service.Environment.Select(kv => new Dictionary<string, object>
        {
            ["name"] = kv.Key,
            ["value"] = kv.Value
        }).ToList();
        if (env.Count > 0) container["env"] = env;
        if (!string.IsNullOrEmpty(service.Command))
            container["command"] = ComposeStackService.ShellSplit(service.Command);
        var volumeMounts = service.Volumes
            .Select((v, i) => new Dictionary<string, object>
            {
                ["name"] = $"vol-{i}",
                ["mountPath"] = v.Contains(':') ? v.Split(':')[1] : v
            }).ToList();
        if (service.Secrets.Count > 0)
        {
            volumeMounts.Add(new Dictionary<string, object>
            {
                ["name"] = "vault-secrets",
                ["mountPath"] = "/run/secrets",
                ["readOnly"] = true
            });
        }
        if (volumeMounts.Count > 0)
            container["volumeMounts"] = volumeMounts;

        var podSpec = new Dictionary<string, object>
        {
            ["containers"] = new List<object> { container }
        };
        var podVolumes = service.Volumes.Select((v, i) => new Dictionary<string, object>
        {
            ["name"] = $"vol-{i}",
            ["emptyDir"] = new Dictionary<string, object>()
        }).ToList();
        if (service.Secrets.Count > 0)
        {
            podVolumes.Add(new Dictionary<string, object>
            {
                ["name"] = "vault-secrets",
                ["secret"] = new Dictionary<string, object>
                {
                    ["secretName"] = $"{Sanitize(stack)}-secrets",
                    ["defaultMode"] = 256
                }
            });
        }
        if (podVolumes.Count > 0)
            podSpec["volumes"] = podVolumes;

        return new Dictionary<string, object>
        {
            ["apiVersion"] = "apps/v1",
            ["kind"] = "Deployment",
            ["metadata"] = new Dictionary<string, object>
            {
                ["name"] = name,
                ["namespace"] = ns,
                ["labels"] = new Dictionary<string, object>
                {
                    ["app"] = name,
                    ["app.kubernetes.io/part-of"] = stack
                }
            },
            ["spec"] = new Dictionary<string, object>
            {
                ["replicas"] = 1,
                ["selector"] = new Dictionary<string, object>
                {
                    ["matchLabels"] = new Dictionary<string, object> { ["app"] = name }
                },
                ["template"] = new Dictionary<string, object>
                {
                    ["metadata"] = new Dictionary<string, object>
                    {
                        ["labels"] = new Dictionary<string, object> { ["app"] = name }
                    },
                    ["spec"] = podSpec
                }
            }
        };
    }

    private static Dictionary<string, object> ServiceManifest(string name, List<int> ports, string ns)
        => new()
        {
            ["apiVersion"] = "v1",
            ["kind"] = "Service",
            ["metadata"] = new Dictionary<string, object> { ["name"] = name, ["namespace"] = ns },
            ["spec"] = new Dictionary<string, object>
            {
                ["selector"] = new Dictionary<string, object> { ["app"] = name },
                ["ports"] = ports.Select(p => new Dictionary<string, object>
                {
                    ["port"] = p,
                    ["targetPort"] = p,
                    ["protocol"] = "TCP"
                }).ToList()
            }
        };

    private static Dictionary<string, object> HttpRoute(string name, int port, string ns)
        => new()
        {
            ["apiVersion"] = "gateway.networking.k8s.io/v1",
            ["kind"] = "HTTPRoute",
            ["metadata"] = new Dictionary<string, object> { ["name"] = name, ["namespace"] = ns },
            ["spec"] = new Dictionary<string, object>
            {
                ["parentRefs"] = new List<object>
                {
                    new Dictionary<string, object> { ["name"] = "eh-gateway" }
                },
                ["rules"] = new List<object>
                {
                    new Dictionary<string, object>
                    {
                        ["matches"] = new List<object>
                        {
                            new Dictionary<string, object>
                            {
                                ["path"] = new Dictionary<string, object>
                                {
                                    ["type"] = "PathPrefix",
                                    ["value"] = "/"
                                }
                            }
                        },
                        ["backendRefs"] = new List<object>
                        {
                            new Dictionary<string, object>
                            {
                                ["name"] = name,
                                ["port"] = port
                            }
                        }
                    }
                }
            }
        };

    private static List<int> ExtractPorts(ComposeService service)
    {
        var ports = new List<int>();
        foreach (var port in service.Ports)
        {
            var body = port.Contains('/') ? port[..port.LastIndexOf('/')] : port;
            var segments = body.Split(':');
            var containerPort = segments[^1].Split('-')[0];
            if (int.TryParse(containerPort, out var parsed)) ports.Add(parsed);
        }
        return ports.Distinct().ToList();
    }

    private static string Sanitize(string name)
    {
        var sb = new StringBuilder(name.Length);
        foreach (var c in name.ToLowerInvariant())
            sb.Append(char.IsLetterOrDigit(c) ? c : '-');
        return sb.ToString().Trim('-');
    }
}

/// <summary>Exports a running container's configuration back into a compose document.</summary>
public sealed class ContainerToComposeExporter
{
    public ComposeService ToService(JsonElement container, string? stackName, string? serviceName)
    {
        var config = container.GetProperty("Config");
        var hostConfig = container.TryGetProperty("HostConfig", out var hc) ? hc : default;
        var name = container.GetProperty("Name").GetString()?.TrimStart('/') ?? "app";

        var service = new ComposeService
        {
            Name = serviceName ?? name,
            ContainerName = name,
            Image = config.TryGetProperty("Image", out var img) ? img.GetString() : null
        };

        if (config.TryGetProperty("Cmd", out var cmd) && cmd.ValueKind == JsonValueKind.Array)
            service.Command = string.Join(' ', cmd.EnumerateArray()
                .Select(c => c.GetString()).Where(x => x is not null));

        if (config.TryGetProperty("Env", out var env) && env.ValueKind == JsonValueKind.Array)
        {
            foreach (var entry in env.EnumerateArray())
            {
                var value = entry.GetString();
                if (value is null) continue;
                int idx = value.IndexOf('=');
                if (idx > 0) service.Environment[value[..idx]] = value[(idx + 1)..];
            }
        }

        if (config.TryGetProperty("Labels", out var labels) && labels.ValueKind == JsonValueKind.Object)
        {
            foreach (var label in labels.EnumerateObject())
            {
                if (label.Name.StartsWith("com.docker.compose", StringComparison.Ordinal) ||
                    label.Name.StartsWith("eh.dockmanager", StringComparison.Ordinal)) continue;
                service.Labels[label.Name] = label.Value.GetString() ?? "";
            }
        }

        if (hostConfig.ValueKind == JsonValueKind.Object)
        {
            if (hostConfig.TryGetProperty("PortBindings", out var pb) && pb.ValueKind == JsonValueKind.Object)
            {
                foreach (var binding in pb.EnumerateObject())
                {
                    if (binding.Value.ValueKind != JsonValueKind.Array) continue;
                    var first = binding.Value.EnumerateArray().FirstOrDefault();
                    var hostPort = first.ValueKind == JsonValueKind.Object
                        && first.TryGetProperty("HostPort", out var hp) ? hp.GetString() : null;
                    service.Ports.Add(string.IsNullOrEmpty(hostPort)
                        ? binding.Name
                        : hostPort + ":" + binding.Name);
                }
            }
            if (hostConfig.TryGetProperty("Binds", out var binds) && binds.ValueKind == JsonValueKind.Array)
                service.Volumes.AddRange(binds.EnumerateArray()
                    .Select(b => b.GetString()).Where(x => x is not null).Select(x => x!));
            if (hostConfig.TryGetProperty("RestartPolicy", out var rp) && rp.ValueKind == JsonValueKind.Object
                && rp.TryGetProperty("Name", out var rpn))
                service.Restart = rpn.GetString();
        }

        return service;
    }

    public ComposeDocument ToDocument(JsonElement container, string? stackName, string? serviceName)
    {
        var service = ToService(container, stackName, serviceName);
        var doc = new ComposeDocument { Name = stackName ?? service.Name };
        doc.Services[service.Name] = service;
        return doc;
    }
}

/// <summary>
/// Background worker that periodically pulls newer images for stacks with auto-update enabled,
/// recreates only the containers whose image digest changed, health-checks them for 25 seconds,
/// and rolls back automatically on failure. Emits webhook notifications throughout.
/// </summary>
public sealed class StackAutoUpdateWorker : BackgroundService
{
    private readonly SqliteWalStore _store;
    private readonly ComposeStackService _compose;
    private readonly IEventNotifier _notifier;
    private readonly ILogger<StackAutoUpdateWorker> _log;
    private readonly VaultService? _vaultService;
    private readonly ConcurrentDictionary<string, byte> _deferredWhileSealed = new(StringComparer.OrdinalIgnoreCase);

    public StackAutoUpdateWorker(SqliteWalStore store, ComposeStackService compose,
        IEventNotifier notifier, ILogger<StackAutoUpdateWorker> log, VaultService? vaultService = null)
    {
        _store = store;
        _compose = compose;
        _notifier = notifier;
        _log = log;
        _vaultService = vaultService;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Delay(TimeSpan.FromSeconds(20), stoppingToken).ConfigureAwait(false);
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RunCycleAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _log.LogError(ex, "Auto-update cycle failed.");
            }

            try { await Task.Delay(TimeSpan.FromMinutes(1), stoppingToken).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
        }
    }

    public static bool IsDue(StackMeta meta, DateTimeOffset nowLocal)
        => ScheduleEvaluator.IsDue(meta.AutoUpdateEnabled, meta.AutoUpdateIntervalMinutes,
            meta.AutoUpdateSchedule, null, meta.LastUpdateCheckAt ?? meta.ScheduleBaselineAt ?? meta.CreatedAt, nowLocal);

    private async Task RunCycleAsync(CancellationToken ct)
    {
        var stacks = await _store.GetStacksAsync(ct).ConfigureAwait(false);
        var now = DateTimeOffset.Now;
        var vaultUnsealed = _vaultService is null || !_vaultService.IsSealed;
        foreach (var meta in stacks.Where(s => s.AutoUpdateEnabled))
        {
            try
            {
                var retryAfterUnseal = vaultUnsealed && _deferredWhileSealed.ContainsKey(meta.Name);
                if (!retryAfterUnseal && !IsDue(meta, now)) continue;

                _log.LogInformation(
                    retryAfterUnseal
                        ? "Retrying previously deferred auto-update for stack {Stack} now that Vault is unsealed."
                        : "Auto-update check for stack {Stack}.",
                    meta.Name);
                var result = await _compose.AutoUpdateAsync(meta.Name, ct).ConfigureAwait(false);
                if (result.Deferred)
                {
                    _deferredWhileSealed[meta.Name] = 1;
                    continue;
                }
                _deferredWhileSealed.TryRemove(meta.Name, out _);
                var refreshed = await _store.GetStackAsync(meta.Name, ct).ConfigureAwait(false) ?? meta;

                if (result.Recreated.Count > 0)
                {
                    await _notifier.NotifyAsync("stack.update",
                        $"Stack '{meta.Name}' updated",
                        $"Recreated {result.Recreated.Count} container(s); update #{refreshed.UpdateCount}.",
                        new { stack = meta.Name, recreated = result.Recreated, success = result.Success }, ct)
                        .ConfigureAwait(false);
                }

                if (refreshed.RollbackCount > meta.RollbackCount)
                {
                    await _notifier.NotifyAsync("stack.rollback",
                        $"Stack '{meta.Name}' rolled back",
                        refreshed.LastError ?? "Rolled back after failed health check.",
                        new { stack = meta.Name }, ct).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                _log.LogWarning(ex, "Auto-update cycle failed for stack {Stack}; continuing with remaining stacks.", meta.Name);
            }
        }
    }
}

/// <summary>Shared schedule evaluator for interval, daily (at HH:mm), and weekly (day + HH:mm) jobs.</summary>
public static class ScheduleEvaluator
{
    public static bool IsDue(bool enabled, int intervalMinutes, List<WeeklyScheduleSlot>? weeklySchedule,
        string? dailyTime, DateTimeOffset? lastRunAt, DateTimeOffset nowLocal)
    {
        if (!enabled) return false;

        if (intervalMinutes == 1440 && !string.IsNullOrWhiteSpace(dailyTime))
        {
            var time = ParseTime(dailyTime);
            var todayLocal = new DateTime(nowLocal.Year, nowLocal.Month, nowLocal.Day,
                time.Hour, time.Minute, 0, DateTimeKind.Unspecified);
            var candidate = new DateTimeOffset(todayLocal, TimeZoneInfo.Local.GetUtcOffset(todayLocal));
            if (candidate > nowLocal)
            {
                var yday = todayLocal.AddDays(-1);
                candidate = new DateTimeOffset(yday, TimeZoneInfo.Local.GetUtcOffset(yday));
            }
            return lastRunAt is null || lastRunAt.Value < candidate;
        }

        if (intervalMinutes == 10080)
        {
            var slots = weeklySchedule is { Count: > 0 }
                ? weeklySchedule
                : new List<WeeklyScheduleSlot> { new() { Day = (int)DayOfWeek.Friday, Time = "04:00" } };

            DateTimeOffset? latestScheduled = null;
            foreach (var slot in slots)
            {
                if (slot.Day < 0 || slot.Day > 6) continue;
                var time = ParseTime(slot.Time);
                var targetDow = (DayOfWeek)slot.Day;
                var daysBack = ((int)nowLocal.DayOfWeek - (int)targetDow + 7) % 7;
                var candidateDate = nowLocal.Date.AddDays(-daysBack);
                var candidateLocal = new DateTime(candidateDate.Year, candidateDate.Month, candidateDate.Day,
                    time.Hour, time.Minute, 0, DateTimeKind.Unspecified);
                var candidate = new DateTimeOffset(candidateLocal, TimeZoneInfo.Local.GetUtcOffset(candidateLocal));
                if (candidate > nowLocal)
                {
                    candidateDate = candidateDate.AddDays(-7);
                    candidateLocal = new DateTime(candidateDate.Year, candidateDate.Month, candidateDate.Day,
                        time.Hour, time.Minute, 0, DateTimeKind.Unspecified);
                    candidate = new DateTimeOffset(candidateLocal, TimeZoneInfo.Local.GetUtcOffset(candidateLocal));
                }
                if (latestScheduled is null || candidate > latestScheduled.Value)
                    latestScheduled = candidate;
            }

            return latestScheduled is not null && (lastRunAt is null || lastRunAt.Value < latestScheduled.Value);
        }

        return lastRunAt is null
            || (nowLocal - lastRunAt.Value).TotalMinutes >= Math.Max(1, intervalMinutes);
    }

    private static TimeOnly ParseTime(string? value)
        => TimeOnly.TryParseExact(value, "HH:mm",
            System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.None, out var parsed)
            ? parsed
            : new TimeOnly(4, 0);
}

/// <summary>
/// Starts stacks configured with <see cref="StackMeta.StartDelayAfterRebootSeconds"/> after a host reboot.
/// </summary>
public sealed class StackRebootStartWorker : BackgroundService
{
    private readonly SqliteWalStore _store;
    private readonly ComposeStackService _compose;
    private readonly VaultService? _vaultService;
    private readonly ILogger<StackRebootStartWorker> _log;

    public StackRebootStartWorker(SqliteWalStore store, ComposeStackService compose, ILogger<StackRebootStartWorker> log,
        VaultService? vaultService = null)
    {
        _store = store;
        _compose = compose;
        _log = log;
        _vaultService = vaultService;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (_vaultService is not null && !_vaultService.IsSealed)
        {
            try
            {
                var synced = await _vaultService.RematerializeAllActiveStacksAsync(stoppingToken).ConfigureAwait(false);
                if (synced > 0)
                    _log.LogInformation("Boot-materialized RAM Vault secrets for {Count} stack(s).", synced);
            }
            catch (Exception ex) when (!stoppingToken.IsCancellationRequested)
            {
                _log.LogWarning(ex, "StackRebootStartWorker failed to boot-materialize Vault secrets.");
            }
        }

        List<StackMeta> stacks;
        try
        {
            stacks = await _store.GetStacksAsync(stoppingToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (!stoppingToken.IsCancellationRequested)
        {
            _log.LogWarning(ex, "StackRebootStartWorker failed to read stacks.");
            return;
        }

        var targets = stacks
            .Where(s => s.StartDelayAfterRebootSeconds > 0
                && s.State is StackState.Running or StackState.Degraded or StackState.Partial)
            .ToList();
        if (targets.Count == 0) return;

        var hostUptimeSeconds = ReadHostUptimeSeconds();
        var tasks = new List<Task>();
        foreach (var stack in targets)
        {
            // Only trigger delayed reboot start when the host booted recently (within delay + 5 min grace).
            if (hostUptimeSeconds > stack.StartDelayAfterRebootSeconds + 300) continue;
            var remainingSeconds = Math.Max(0, stack.StartDelayAfterRebootSeconds - hostUptimeSeconds);
            tasks.Add(StartAfterDelayAsync(stack.Name, stack.StartDelayAfterRebootSeconds,
                TimeSpan.FromSeconds(remainingSeconds), stoppingToken));
        }

        if (tasks.Count > 0)
            await Task.WhenAll(tasks).ConfigureAwait(false);
    }

    private async Task StartAfterDelayAsync(string stackName, int configuredDelaySeconds, TimeSpan wait, CancellationToken ct)
    {
        try
        {
            if (wait > TimeSpan.Zero)
            {
                _log.LogInformation("Waiting {DelaySeconds:0}s before starting stack {Stack} after host reboot.",
                    wait.TotalSeconds, stackName);
                await Task.Delay(wait, ct).ConfigureAwait(false);
            }
            await _compose.StartStackAsync(stackName, ActorKind.System, ct).ConfigureAwait(false);
            await _store.AddAuditAsync(new AuditLog
            {
                Actor = ActorKind.System,
                Action = "stack.reboot_start",
                Target = stackName,
                Detail = $"Started after {configuredDelaySeconds}s host reboot delay",
                Success = true
            }, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Delayed reboot start failed for stack {Stack}.", stackName);
        }
    }

    private static double ReadHostUptimeSeconds()
    {
        try
        {
            if (File.Exists("/proc/uptime"))
            {
                var text = File.ReadAllText("/proc/uptime").Trim();
                var space = text.IndexOf(' ');
                var first = space > 0 ? text[..space] : text;
                if (double.TryParse(first, System.Globalization.NumberStyles.Float,
                        System.Globalization.CultureInfo.InvariantCulture, out var secs))
                    return secs;
            }
        }
        catch { /* fall back to TickCount64 */ }
        return Environment.TickCount64 / 1000.0;
    }
}

