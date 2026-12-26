// File: src/eh.DockManager.Server/Kubernetes/KubeClusterService.cs
using System.Net.WebSockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using eh.DockManager.Server.Data;
using eh.DockManager.Server.Models;
using eh.DockManager.Server.Security;
using k8s;
using k8s.Models;
using YamlDotNet.Serialization;

namespace eh.DockManager.Server.Kubernetes;

/// <summary>
/// Manages multiple Kubernetes clusters imported as kubeconfig YAML or raw token/certificate material.
/// Uses <c>KubernetesClient</c> (>= 18.0.13, which carries the CVE-2025-9708 mTLS CA validation fix).
/// </summary>
public sealed class KubeClusterService
{
    private const int MaxManifestBytes = 2 * 1024 * 1024;
    private readonly SqliteWalStore _store;
    private readonly CryptoVault _vault;
    private readonly ILogger<KubeClusterService> _log;
    private readonly IDeserializer _yaml = new DeserializerBuilder().Build();

    public KubeClusterService(SqliteWalStore store, CryptoVault vault, ILogger<KubeClusterService> log)
    {
        _store = store;
        _vault = vault;
        _log = log;
    }

    public IKubernetes BuildClient(KubeCluster cluster)
    {
        var config = BuildConfiguration(cluster, _vault);
        return new k8s.Kubernetes(config);
    }

    public static KubernetesClientConfiguration BuildConfiguration(KubeCluster cluster, CryptoVault? vault = null)
    {
        var kubeYaml = vault is not null ? vault.UnprotectSecret(cluster.KubeConfigYaml) : cluster.KubeConfigYaml;
        if (!string.IsNullOrWhiteSpace(kubeYaml))
        {
            using var stream = new MemoryStream(Encoding.UTF8.GetBytes(kubeYaml));
            return KubernetesClientConfiguration.BuildConfigFromConfigFile(stream,
                string.IsNullOrWhiteSpace(cluster.Context) ? null! : cluster.Context, null!);
        }

        var config = new KubernetesClientConfiguration
        {
            Host = cluster.ServerUrl,
            SkipTlsVerify = false
        };
        var token = vault is not null ? vault.UnprotectSecret(cluster.Token) : cluster.Token;
        if (!string.IsNullOrWhiteSpace(token)) config.AccessToken = token;
        if (!string.IsNullOrWhiteSpace(cluster.CaCertPem))
        {
            var collection = new X509Certificate2Collection();
            foreach (var pem in SplitPem(cluster.CaCertPem))
                collection.Add(X509Certificate2.CreateFromPem(pem));
            config.SslCaCerts = collection;
        }
        if (!string.IsNullOrWhiteSpace(cluster.ClientCertPem)) config.ClientCertificateData = cluster.ClientCertPem;
        var keyPem = vault is not null ? vault.UnprotectSecret(cluster.ClientKeyPem) : cluster.ClientKeyPem;
        if (!string.IsNullOrWhiteSpace(keyPem)) config.ClientCertificateKeyData = keyPem;
        return config;
    }

    private static IEnumerable<string> SplitPem(string pem)
    {
        const string beginMarker = "-----BEGIN CERTIFICATE-----";
        const string endMarker = "-----END CERTIFICATE-----";
        int cursor = 0;
        bool yielded = false;
        while (true)
        {
            var start = pem.IndexOf(beginMarker, cursor, StringComparison.Ordinal);
            if (start < 0) break;
            var end = pem.IndexOf(endMarker, start, StringComparison.Ordinal);
            if (end < 0) break;
            var stop = end + endMarker.Length;
            yielded = true;
            yield return pem[start..stop];
            cursor = stop;
        }
        if (!yielded) yield return pem;
    }

    public async Task<bool> TestAsync(KubeCluster cluster, CancellationToken ct = default)
    {
        try
        {
            using var client = BuildClient(cluster);
            var response = await client.CoreV1.ListNamespaceWithHttpMessagesAsync(
                cancellationToken: ct).ConfigureAwait(false);
            cluster.LastSeenAt = DateTimeOffset.UtcNow;
            cluster.LastError = null;
            await _store.UpsertKubeClusterAsync(cluster, ct).ConfigureAwait(false);
            return response.Body is not null;
        }
        catch (Exception ex)
        {
            cluster.LastError = ex.Message;
            await _store.UpsertKubeClusterAsync(cluster, ct).ConfigureAwait(false);
            _log.LogWarning(ex, "Kubernetes cluster {Cluster} connectivity test failed.", cluster.Name);
            return false;
        }
    }

    public async Task<JsonNode> ListNamespacesAsync(KubeCluster cluster, CancellationToken ct = default)
    {
        using var client = BuildClient(cluster);
        var response = await client.CoreV1.ListNamespaceWithHttpMessagesAsync(cancellationToken: ct)
            .ConfigureAwait(false);
        return JsonNode.Parse(JsonSerializer.Serialize(response.Body)) ?? new JsonArray();
    }

    public async Task<JsonNode> ListPodsAsync(KubeCluster cluster, string? ns, CancellationToken ct = default)
    {
        using var client = BuildClient(cluster);
        JsonNode result;
        if (string.IsNullOrEmpty(ns) || ns == "*")
        {
            var response = await client.CoreV1.ListPodForAllNamespacesWithHttpMessagesAsync(cancellationToken: ct)
                .ConfigureAwait(false);
            result = JsonNode.Parse(JsonSerializer.Serialize(response.Body)) ?? new JsonArray();
        }
        else
        {
            var response = await client.CoreV1.ListNamespacedPodWithHttpMessagesAsync(ns, cancellationToken: ct)
                .ConfigureAwait(false);
            result = JsonNode.Parse(JsonSerializer.Serialize(response.Body)) ?? new JsonArray();
        }
        return result;
    }

    public async Task<JsonNode> ListDeploymentsAsync(KubeCluster cluster, string? ns, CancellationToken ct = default)
    {
        using var client = BuildClient(cluster);
        if (string.IsNullOrEmpty(ns) || ns == "*")
        {
            var response = await client.AppsV1.ListDeploymentForAllNamespacesWithHttpMessagesAsync(cancellationToken: ct)
                .ConfigureAwait(false);
            return JsonNode.Parse(JsonSerializer.Serialize(response.Body)) ?? new JsonArray();
        }
        else
        {
            var response = await client.AppsV1.ListNamespacedDeploymentWithHttpMessagesAsync(ns, cancellationToken: ct)
                .ConfigureAwait(false);
            return JsonNode.Parse(JsonSerializer.Serialize(response.Body)) ?? new JsonArray();
        }
    }

    public async Task<JsonNode> ListServicesAsync(KubeCluster cluster, string? ns, CancellationToken ct = default)
    {
        using var client = BuildClient(cluster);
        if (string.IsNullOrEmpty(ns) || ns == "*")
        {
            var response = await client.CoreV1.ListServiceForAllNamespacesWithHttpMessagesAsync(cancellationToken: ct)
                .ConfigureAwait(false);
            return JsonNode.Parse(JsonSerializer.Serialize(response.Body)) ?? new JsonArray();
        }
        else
        {
            var response = await client.CoreV1.ListNamespacedServiceWithHttpMessagesAsync(ns, cancellationToken: ct)
                .ConfigureAwait(false);
            return JsonNode.Parse(JsonSerializer.Serialize(response.Body)) ?? new JsonArray();
        }
    }

    /// <summary>Lists Gateway API HTTPRoutes through the custom-objects API.</summary>
    public async Task<JsonNode> ListHttpRoutesAsync(KubeCluster cluster, string? ns, CancellationToken ct = default)
    {
        using var client = BuildClient(cluster);
        var targetNs = string.IsNullOrEmpty(ns) || ns == "*" ? "default" : ns;
        var response = await client.CustomObjects.ListNamespacedCustomObjectWithHttpMessagesAsync(
            "gateway.networking.k8s.io", "v1", targetNs, "httproutes", cancellationToken: ct)
            .ConfigureAwait(false);
        return JsonNode.Parse(JsonSerializer.Serialize(response.Body)) ?? new JsonArray();
    }

    /// <summary>Lists Ingresses (networking.k8s.io/v1) across all namespaces, or one namespace.</summary>
    public async Task<JsonNode> ListIngressesAsync(KubeCluster cluster, string? ns, CancellationToken ct = default)
    {
        using var client = BuildClient(cluster);
        if (string.IsNullOrEmpty(ns) || ns == "*")
        {
            var all = await client.NetworkingV1.ListIngressForAllNamespacesWithHttpMessagesAsync(cancellationToken: ct)
                .ConfigureAwait(false);
            return JsonNode.Parse(JsonSerializer.Serialize(all.Body)) ?? new JsonArray();
        }
        var response = await client.NetworkingV1.ListNamespacedIngressWithHttpMessagesAsync(ns, cancellationToken: ct)
            .ConfigureAwait(false);
        return JsonNode.Parse(JsonSerializer.Serialize(response.Body)) ?? new JsonArray();
    }

    public async Task<string> GetPodLogsAsync(KubeCluster cluster, string pod, string ns, string? container,
        int tailLines = 500, CancellationToken ct = default, bool timestamps = true)
    {
        using var client = BuildClient(cluster);
        var response = await client.CoreV1.ReadNamespacedPodLogWithHttpMessagesAsync(
            pod, ns, container, follow: false, insecureSkipTLSVerifyBackend: null, limitBytes: null,
            pretty: null, previous: null, sinceSeconds: null, stream: null, tailLines: tailLines,
            timestamps: timestamps, cancellationToken: ct).ConfigureAwait(false);
        if (response.Body is null) return string.Empty;
        using var reader = new StreamReader(response.Body);
        return await reader.ReadToEndAsync(ct).ConfigureAwait(false);
    }

    public async Task StreamPodLogsAsync(KubeCluster cluster, string pod, string ns, string? container,
        Stream destination, CancellationToken ct = default)
    {
        using var client = BuildClient(cluster);
        using var response = await client.CoreV1.ReadNamespacedPodLogWithHttpMessagesAsync(
            pod, ns, container, follow: true, insecureSkipTLSVerifyBackend: null, limitBytes: null,
            pretty: null, previous: null, sinceSeconds: null, stream: null, tailLines: 200,
            timestamps: true, cancellationToken: ct).ConfigureAwait(false);
        if (response.Body is null) return;
        await using var body = response.Body;
        await body.CopyToAsync(destination, ct).ConfigureAwait(false);
    }

    public async Task<bool> RestartDeploymentAsync(KubeCluster cluster, string name, string ns,
        CancellationToken ct = default)
    {
        using var client = BuildClient(cluster);
        var get = await client.AppsV1.ReadNamespacedDeploymentWithHttpMessagesAsync(name, ns, cancellationToken: ct)
            .ConfigureAwait(false);
        var deployment = get.Body;
        if (deployment is null) return false;

        deployment.Spec ??= new V1DeploymentSpec();
        deployment.Spec.Template ??= new V1PodTemplateSpec();
        deployment.Spec.Template.Metadata ??= new V1ObjectMeta();
        deployment.Spec.Template.Metadata.Annotations ??= new Dictionary<string, string>();
        deployment.Spec.Template.Metadata.Annotations["kubectl.kubernetes.io/restartedAt"] =
            DateTimeOffset.UtcNow.ToString("O");

        await client.AppsV1.ReplaceNamespacedDeploymentWithHttpMessagesAsync(deployment, name, ns,
            cancellationToken: ct).ConfigureAwait(false);
        return true;
    }

    // ── P4.7 Kubernetes breadth ──────────────────────────────────────────────

    private static bool AllNs(string? ns) => string.IsNullOrEmpty(ns) || ns == "*";

    public async Task<JsonNode> ListStatefulSetsAsync(KubeCluster cluster, string? ns, CancellationToken ct = default)
    {
        using var client = BuildClient(cluster);
        var resp = AllNs(ns)
            ? await client.AppsV1.ListStatefulSetForAllNamespacesWithHttpMessagesAsync(cancellationToken: ct).ConfigureAwait(false)
            : await client.AppsV1.ListNamespacedStatefulSetWithHttpMessagesAsync(ns, cancellationToken: ct).ConfigureAwait(false);
        return JsonNode.Parse(JsonSerializer.Serialize(resp.Body)) ?? new JsonObject();
    }

    public async Task<JsonNode> ListDaemonSetsAsync(KubeCluster cluster, string? ns, CancellationToken ct = default)
    {
        using var client = BuildClient(cluster);
        var resp = AllNs(ns)
            ? await client.AppsV1.ListDaemonSetForAllNamespacesWithHttpMessagesAsync(cancellationToken: ct).ConfigureAwait(false)
            : await client.AppsV1.ListNamespacedDaemonSetWithHttpMessagesAsync(ns, cancellationToken: ct).ConfigureAwait(false);
        return JsonNode.Parse(JsonSerializer.Serialize(resp.Body)) ?? new JsonObject();
    }

    public async Task<JsonNode> ListJobsAsync(KubeCluster cluster, string? ns, CancellationToken ct = default)
    {
        using var client = BuildClient(cluster);
        var resp = AllNs(ns)
            ? await client.BatchV1.ListJobForAllNamespacesWithHttpMessagesAsync(cancellationToken: ct).ConfigureAwait(false)
            : await client.BatchV1.ListNamespacedJobWithHttpMessagesAsync(ns, cancellationToken: ct).ConfigureAwait(false);
        return JsonNode.Parse(JsonSerializer.Serialize(resp.Body)) ?? new JsonObject();
    }

    public async Task<JsonNode> ListCronJobsAsync(KubeCluster cluster, string? ns, CancellationToken ct = default)
    {
        using var client = BuildClient(cluster);
        var resp = AllNs(ns)
            ? await client.BatchV1.ListCronJobForAllNamespacesWithHttpMessagesAsync(cancellationToken: ct).ConfigureAwait(false)
            : await client.BatchV1.ListNamespacedCronJobWithHttpMessagesAsync(ns, cancellationToken: ct).ConfigureAwait(false);
        return JsonNode.Parse(JsonSerializer.Serialize(resp.Body)) ?? new JsonObject();
    }

    public async Task<JsonNode> ListConfigMapsAsync(KubeCluster cluster, string? ns, CancellationToken ct = default)
    {
        using var client = BuildClient(cluster);
        var resp = AllNs(ns)
            ? await client.CoreV1.ListConfigMapForAllNamespacesWithHttpMessagesAsync(cancellationToken: ct).ConfigureAwait(false)
            : await client.CoreV1.ListNamespacedConfigMapWithHttpMessagesAsync(ns, cancellationToken: ct).ConfigureAwait(false);
        return JsonNode.Parse(JsonSerializer.Serialize(resp.Body)) ?? new JsonObject();
    }

    /// <summary>Lists Secret metadata and key names only — never returns secret values.</summary>
    public async Task<JsonArray> ListSecretsMetadataAsync(KubeCluster cluster, string? ns, CancellationToken ct = default)
    {
        using var client = BuildClient(cluster);
        var resp = AllNs(ns)
            ? await client.CoreV1.ListSecretForAllNamespacesWithHttpMessagesAsync(cancellationToken: ct).ConfigureAwait(false)
            : await client.CoreV1.ListNamespacedSecretWithHttpMessagesAsync(ns, cancellationToken: ct).ConfigureAwait(false);
        var arr = new JsonArray();
        foreach (var s in resp.Body.Items ?? new List<V1Secret>())
        {
            arr.Add(new JsonObject
            {
                ["name"] = s.Metadata?.Name,
                ["namespace"] = s.Metadata?.NamespaceProperty,
                ["type"] = s.Type,
                ["createdAt"] = s.Metadata?.CreationTimestamp?.ToString("o"),
                ["keys"] = new JsonArray((s.Data?.Keys ?? Enumerable.Empty<string>()).Select(k => (JsonNode)JsonValue.Create(k)!).ToArray())
            });
        }
        return arr;
    }

    public async Task<JsonNode> ListNodesAsync(KubeCluster cluster, CancellationToken ct = default)
    {
        using var client = BuildClient(cluster);
        var resp = await client.CoreV1.ListNodeWithHttpMessagesAsync(cancellationToken: ct).ConfigureAwait(false);
        return JsonNode.Parse(JsonSerializer.Serialize(resp.Body)) ?? new JsonObject();
    }

    public async Task<JsonNode> ListPvcsAsync(KubeCluster cluster, string? ns, CancellationToken ct = default)
    {
        using var client = BuildClient(cluster);
        var resp = AllNs(ns)
            ? await client.CoreV1.ListPersistentVolumeClaimForAllNamespacesWithHttpMessagesAsync(cancellationToken: ct).ConfigureAwait(false)
            : await client.CoreV1.ListNamespacedPersistentVolumeClaimWithHttpMessagesAsync(ns, cancellationToken: ct).ConfigureAwait(false);
        return JsonNode.Parse(JsonSerializer.Serialize(resp.Body)) ?? new JsonObject();
    }

    public async Task<JsonNode> ListEventsAsync(KubeCluster cluster, string? ns, CancellationToken ct = default)
    {
        using var client = BuildClient(cluster);
        var resp = AllNs(ns)
            ? await client.CoreV1.ListEventForAllNamespacesWithHttpMessagesAsync(cancellationToken: ct).ConfigureAwait(false)
            : await client.CoreV1.ListNamespacedEventWithHttpMessagesAsync(ns, cancellationToken: ct).ConfigureAwait(false);
        return JsonNode.Parse(JsonSerializer.Serialize(resp.Body)) ?? new JsonObject();
    }

    public async Task<bool> CreateNamespaceAsync(KubeCluster cluster, string name, CancellationToken ct = default)
    {
        using var client = BuildClient(cluster);
        var nsObj = new V1Namespace { Metadata = new V1ObjectMeta { Name = name } };
        await client.CoreV1.CreateNamespaceWithHttpMessagesAsync(nsObj, cancellationToken: ct).ConfigureAwait(false);
        return true;
    }

    public async Task<bool> DeletePodAsync(KubeCluster cluster, string name, string ns, CancellationToken ct = default)
    {
        using var client = BuildClient(cluster);
        await client.CoreV1.DeleteNamespacedPodWithHttpMessagesAsync(name, ns, cancellationToken: ct).ConfigureAwait(false);
        return true;
    }

    public async Task<bool> DeleteDeploymentAsync(KubeCluster cluster, string name, string ns, CancellationToken ct = default)
    {
        using var client = BuildClient(cluster);
        await client.AppsV1.DeleteNamespacedDeploymentWithHttpMessagesAsync(name, ns, cancellationToken: ct).ConfigureAwait(false);
        return true;
    }

    public async Task<bool> RestartStatefulSetAsync(KubeCluster cluster, string name, string ns, CancellationToken ct = default)
    {
        using var client = BuildClient(cluster);
        var get = await client.AppsV1.ReadNamespacedStatefulSetWithHttpMessagesAsync(name, ns, cancellationToken: ct).ConfigureAwait(false);
        var sts = get.Body;
        if (sts is null) return false;
        sts.Spec ??= new V1StatefulSetSpec();
        sts.Spec.Template ??= new V1PodTemplateSpec();
        sts.Spec.Template.Metadata ??= new V1ObjectMeta();
        sts.Spec.Template.Metadata.Annotations ??= new Dictionary<string, string>();
        sts.Spec.Template.Metadata.Annotations["kubectl.kubernetes.io/restartedAt"] = DateTimeOffset.UtcNow.ToString("O");
        await client.AppsV1.ReplaceNamespacedStatefulSetWithHttpMessagesAsync(sts, name, ns, cancellationToken: ct).ConfigureAwait(false);
        return true;
    }

    public async Task<bool> SetDeploymentImageAsync(KubeCluster cluster, string name, string ns, string? containerName,
        string image, CancellationToken ct = default)
    {
        using var client = BuildClient(cluster);
        var get = await client.AppsV1.ReadNamespacedDeploymentWithHttpMessagesAsync(name, ns, cancellationToken: ct).ConfigureAwait(false);
        var dep = get.Body;
        var containers = dep?.Spec?.Template?.Spec?.Containers;
        if (dep is null || containers is null || containers.Count == 0) return false;
        var target = string.IsNullOrWhiteSpace(containerName)
            ? containers[0]
            : containers.FirstOrDefault(c => string.Equals(c.Name, containerName, StringComparison.Ordinal));
        if (target is null) return false;
        target.Image = image;
        await client.AppsV1.ReplaceNamespacedDeploymentWithHttpMessagesAsync(dep, name, ns, cancellationToken: ct).ConfigureAwait(false);
        return true;
    }

    public async Task<bool> ScaleDeploymentAsync(KubeCluster cluster, string name, string ns, int replicas,
        CancellationToken ct = default)
    {
        using var client = BuildClient(cluster);
        var get = await client.AppsV1.ReadNamespacedDeploymentWithHttpMessagesAsync(name, ns, cancellationToken: ct)
            .ConfigureAwait(false);
        var deployment = get.Body;
        if (deployment is null) return false;
        deployment.Spec ??= new V1DeploymentSpec();
        deployment.Spec.Replicas = replicas;
        await client.AppsV1.ReplaceNamespacedDeploymentWithHttpMessagesAsync(deployment, name, ns,
            cancellationToken: ct).ConfigureAwait(false);
        return true;
    }

    /// <summary>Opens an interactive exec WebSocket into a pod (v4 channel protocol).</summary>
    public async Task<WebSocket> ExecAsync(KubeCluster cluster, string pod, string ns, string? container,
        IEnumerable<string> command, CancellationToken ct = default)
    {
        using var client = BuildClient(cluster);
        return await client.WebSocketNamespacedPodExecAsync(
            pod,
            ns,
            command.ToList(),
            container!,
            true,
            true,
            true,
            true,
            "v4.channel.k8s.io",
            null!,
            ct).ConfigureAwait(false);
    }

    /// <summary>Applies a multi-document Kubernetes manifest (best-effort create-or-replace).</summary>
    public async Task<List<string>> ApplyManifestAsync(KubeCluster cluster, string yaml, string defaultNamespace = "default",
        CancellationToken ct = default)
    {
        using var client = BuildClient(cluster);
        var applied = new List<string>();
        foreach (var document in SplitDocuments(yaml))
        {
            var json = YamlToJson(document);
            if (json is not JsonObject obj) continue;
            var kind = obj["kind"]?.GetValue<string>();
            var meta = obj["metadata"] as JsonObject;
            var name = meta?["name"]?.GetValue<string>();
            var ns = meta?["namespace"]?.GetValue<string>() ?? defaultNamespace;
            if (string.IsNullOrEmpty(kind) || string.IsNullOrEmpty(name)) continue;
            var payload = obj.ToJsonString();

            switch (kind)
            {
                case "Deployment":
                    await ApplyDeploymentAsync(client, payload, name, ns, ct).ConfigureAwait(false);
                    break;
                case "Service":
                    await ApplyServiceAsync(client, payload, name, ns, ct).ConfigureAwait(false);
                    break;
                case "Namespace":
                    await client.CoreV1.CreateNamespaceWithHttpMessagesAsync(
                        JsonSerializer.Deserialize<V1Namespace>(payload)!, cancellationToken: ct)
                        .ConfigureAwait(false);
                    break;
                case "ConfigMap":
                    await client.CoreV1.CreateNamespacedConfigMapWithHttpMessagesAsync(
                        JsonSerializer.Deserialize<V1ConfigMap>(payload)!, ns, cancellationToken: ct)
                        .ConfigureAwait(false);
                    break;
                case "HTTPRoute":
                    await client.CustomObjects.CreateNamespacedCustomObjectWithHttpMessagesAsync(
                        obj, "gateway.networking.k8s.io", "v1", ns, "httproutes", cancellationToken: ct)
                        .ConfigureAwait(false);
                    break;
                default:
                    _log.LogInformation("Skipping unsupported manifest kind {Kind}.", kind);
                    continue;
            }
            applied.Add($"{kind}/{name}");
        }
        return applied;
    }

    /// <summary>Fetches a live Kubernetes object as formatted YAML for inspection or editing.</summary>
    public async Task<string> GetResourceYamlAsync(KubeCluster cluster, string kind, string ns, string name,
        CancellationToken ct = default)
    {
        using var client = BuildClient(cluster);
        var k = (kind ?? string.Empty).Trim().ToLowerInvariant();
        object obj = k switch
        {
            "pod" or "pods" => await client.CoreV1.ReadNamespacedPodAsync(name, ns, cancellationToken: ct).ConfigureAwait(false),
            "deployment" or "deployments" => await client.AppsV1.ReadNamespacedDeploymentAsync(name, ns, cancellationToken: ct).ConfigureAwait(false),
            "statefulset" or "statefulsets" => await client.AppsV1.ReadNamespacedStatefulSetAsync(name, ns, cancellationToken: ct).ConfigureAwait(false),
            "daemonset" or "daemonsets" => await client.AppsV1.ReadNamespacedDaemonSetAsync(name, ns, cancellationToken: ct).ConfigureAwait(false),
            "service" or "services" => await client.CoreV1.ReadNamespacedServiceAsync(name, ns, cancellationToken: ct).ConfigureAwait(false),
            "configmap" or "configmaps" => await client.CoreV1.ReadNamespacedConfigMapAsync(name, ns, cancellationToken: ct).ConfigureAwait(false),
            "ingress" or "ingresses" => await client.NetworkingV1.ReadNamespacedIngressAsync(name, ns, cancellationToken: ct).ConfigureAwait(false),
            "pvc" or "persistentvolumeclaim" => await client.CoreV1.ReadNamespacedPersistentVolumeClaimAsync(name, ns, cancellationToken: ct).ConfigureAwait(false),
            "job" or "jobs" => await client.BatchV1.ReadNamespacedJobAsync(name, ns, cancellationToken: ct).ConfigureAwait(false),
            "cronjob" or "cronjobs" => await client.BatchV1.ReadNamespacedCronJobAsync(name, ns, cancellationToken: ct).ConfigureAwait(false),
            _ => throw new ArgumentException($"Unsupported resource kind '{kind}'.")
        };
        return KubernetesYaml.Serialize(obj);
    }

    private async Task ApplyDeploymentAsync(IKubernetes client, string payload, string name, string ns,
        CancellationToken ct)
    {
        try
        {
            await client.AppsV1.CreateNamespacedDeploymentWithHttpMessagesAsync(
                JsonSerializer.Deserialize<V1Deployment>(payload)!, ns, cancellationToken: ct).ConfigureAwait(false);
        }
        catch
        {
            await client.AppsV1.ReplaceNamespacedDeploymentWithHttpMessagesAsync(
                JsonSerializer.Deserialize<V1Deployment>(payload)!, name, ns, cancellationToken: ct)
                .ConfigureAwait(false);
        }
    }

    private async Task ApplyServiceAsync(IKubernetes client, string payload, string name, string ns,
        CancellationToken ct)
    {
        try
        {
            await client.CoreV1.CreateNamespacedServiceWithHttpMessagesAsync(
                JsonSerializer.Deserialize<V1Service>(payload)!, ns, cancellationToken: ct).ConfigureAwait(false);
        }
        catch
        {
            await client.CoreV1.ReplaceNamespacedServiceWithHttpMessagesAsync(
                JsonSerializer.Deserialize<V1Service>(payload)!, name, ns, cancellationToken: ct)
                .ConfigureAwait(false);
        }
    }

    private IEnumerable<string> SplitDocuments(string yaml)
    {
        var docs = new List<string>();
        var current = new StringBuilder();
        foreach (var line in yaml.Split('\n'))
        {
            if (line.TrimEnd() == "---")
            {
                if (current.ToString().Trim().Length > 0) docs.Add(current.ToString());
                current.Clear();
                continue;
            }
            current.Append(line).Append('\n');
        }
        if (current.ToString().Trim().Length > 0) docs.Add(current.ToString());
        return docs;
    }

    /// <summary>Converts a YAML document into a <see cref="JsonNode"/> using YamlDotNet.</summary>
    public JsonNode YamlToJson(string yaml)
    {
        if (yaml is not null && Encoding.UTF8.GetByteCount(yaml) > MaxManifestBytes)
            throw new InvalidOperationException($"Kubernetes manifest exceeds the {MaxManifestBytes / 1024} KB limit.");
        var root = _yaml.Deserialize<object?>(yaml ?? string.Empty);
        return ToNode(root) ?? new JsonObject();
    }

    private static JsonNode? ToNode(object? value)
    {
        switch (value)
        {
            case null:
                return null;
            case IDictionary<object, object> map:
                var obj = new JsonObject();
                foreach (var kv in map)
                    obj[kv.Key?.ToString() ?? ""] = ToNode(kv.Value);
                return obj;
            case IEnumerable<object> list:
                var arr = new JsonArray();
                foreach (var item in list) arr.Add(ToNode(item));
                return arr;
            case bool b:
                return JsonValue.Create(b);
            case int i:
                return JsonValue.Create(i);
            case long l:
                return JsonValue.Create(l);
            case double d:
                return JsonValue.Create(d);
            case string s:
                return JsonValue.Create(s);
            default:
                return JsonValue.Create(value.ToString());
        }
    }
}
