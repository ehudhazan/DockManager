// File: src/eh.DockManager.Server/Docker/DockerSocketClient.cs
using System.Collections.Concurrent;
using System.Formats.Tar;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using eh.DockManager.Server.Data;
using eh.DockManager.Server.Models;
using eh.DockManager.Server.Security;

namespace eh.DockManager.Server.Docker;

/// <summary>An in-flight interactive exec session created on a Docker host.</summary>
public sealed record DockerExecSession(string Id, bool Tty);

/// <summary>
/// A raw, duplex connection to the Docker API obtained by hijacking the HTTP connection
/// (used for <c>exec</c> and <c>attach</c> where the Docker daemon takes over the socket).
/// </summary>
public sealed class DockerHijackStream : Stream
{
    private readonly Stream _inner;
    public DockerHijackStream(Stream inner, string statusLine, IReadOnlyDictionary<string, string> headers)
    {
        _inner = inner;
        StatusLine = statusLine;
        Headers = headers;
    }

    public string StatusLine { get; }
    public IReadOnlyDictionary<string, string> Headers { get; }
    public Stream Inner => _inner;

    public override bool CanRead => _inner.CanRead;
    public override bool CanSeek => false;
    public override bool CanWrite => _inner.CanWrite;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override void Flush() => _inner.Flush();
    public override Task FlushAsync(CancellationToken cancellationToken) => _inner.FlushAsync(cancellationToken);
    public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        => _inner.ReadAsync(buffer, cancellationToken);
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();

    /// <summary>Flushes and half-closes the write side so the container receives EOF on stdin.</summary>
    public async Task CloseInputAsync()
    {
        await _inner.FlushAsync().ConfigureAwait(false);
        if (_inner is NetworkStream ns)
            ns.Socket.Shutdown(SocketShutdown.Send);
        else if (_inner is SslStream ssl)
            await ssl.ShutdownAsync().ConfigureAwait(false);
    }
    public override void Write(byte[] buffer, int offset, int count) => _inner.Write(buffer, offset, count);
    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        => _inner.WriteAsync(buffer, cancellationToken);

    protected override void Dispose(bool disposing)
    {
        if (disposing) _inner.Dispose();
        base.Dispose(disposing);
    }
}

/// <summary>
/// Pure managed Docker Engine API client supporting the local Unix socket and remote mutual-TLS hosts.
/// No <c>Docker.DotNet</c> dependency is used.
/// </summary>
public sealed class DockerSocketClient : IDisposable
{
    private readonly HttpClient _http;
    private readonly SocketsHttpHandler _handler;
    private readonly ILogger _log;
    private readonly CryptoVault _vault;
    private readonly CertificateManager _certs;
    private readonly string _apiVersion;

    public DockerHost Host { get; }

    public DockerSocketClient(DockerHost host, CryptoVault vault, CertificateManager certs, ILogger log,
        string apiVersion = "v1.43")
    {
        Host = host;
        _vault = vault;
        _certs = certs;
        _log = log;
        _apiVersion = apiVersion;

        // `HttpClient` accepts a `tcp://` BaseAddress but rejects every send with
        // "The 'tcp' scheme is not supported", so normalise the Docker-style endpoint
        // to a scheme HttpClient understands before constructing the handler.
        if (host.Kind != DockerHostKind.UnixSocket)
            host.Endpoint = NormalizeEndpoint(host.Endpoint);

        _handler = BuildHandler(host);
        var baseAddress = host.Kind == DockerHostKind.UnixSocket
            ? new Uri("http://docker")
            : new Uri(host.Endpoint);
        _http = new HttpClient(_handler, disposeHandler: false)
        {
            BaseAddress = baseAddress,
            Timeout = Timeout.InfiniteTimeSpan
        };
        _http.DefaultRequestHeaders.Add("User-Agent", "eh.DockManager/1.0");
    }

    /// <summary>
    /// Normalises a remote Docker endpoint into a scheme <see cref="HttpClient"/> can use.
    /// The Docker CLI convention <c>tcp://host:2376</c> means TLS, so it maps to <c>https://</c>;
    /// a bare <c>host:port</c> defaults to <c>https://</c>. Unix sockets and explicit
    /// <c>http://</c>/<c>https://</c> endpoints are returned unchanged.
    /// </summary>
    public static string NormalizeEndpoint(string endpoint)
    {
        var value = (endpoint ?? string.Empty).Trim();
        if (value.Length == 0) return value;
        if (value.StartsWith("tcp://", StringComparison.OrdinalIgnoreCase))
            return "https://" + value["tcp://".Length..];
        if (value.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
            || value.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
            || value.StartsWith("unix://", StringComparison.OrdinalIgnoreCase)
            || value.StartsWith("npipe://", StringComparison.OrdinalIgnoreCase))
            return value;
        return value.Contains("://") ? value : "https://" + value;
    }

    private SocketsHttpHandler BuildHandler(DockerHost host)
    {
        var handler = new SocketsHttpHandler
        {
            PooledConnectionIdleTimeout = TimeSpan.FromMinutes(2),
            ConnectTimeout = TimeSpan.FromSeconds(10),
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.None
        };

        if (host.Kind == DockerHostKind.UnixSocket)
        {
            var socketPath = host.Endpoint.Replace("unix://", "", StringComparison.OrdinalIgnoreCase);
            handler.ConnectCallback = async (_, ct) =>
            {
                var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                await socket.ConnectAsync(new UnixDomainSocketEndPoint(socketPath), ct).ConfigureAwait(false);
                return new NetworkStream(socket, ownsSocket: true);
            };
        }
        else
        {
            var clientCert = LoadClientCertificate(host);
            var targetHost = Uri.TryCreate(host.Endpoint, UriKind.Absolute, out var ep) ? ep.Host : string.Empty;
            handler.SslOptions = new SslClientAuthenticationOptions
            {
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                ClientCertificates = clientCert is null ? null : new X509CertificateCollection { clientCert },
                RemoteCertificateValidationCallback = (_, cert, chain, errors) =>
                {
                    if (errors == SslPolicyErrors.None) return true;
                    if (cert is X509Certificate2 c2)
                    {
                        if (_certs.ValidateServerCertificate(c2, targetHost)) return true;
                        if (host.CaCertPem is { Length: > 0 })
                        {
                            using var pin = X509Certificate2.CreateFromPem(host.CaCertPem);
                            return c2.Thumbprint == pin.Thumbprint;
                        }
                    }
                    _log.LogWarning("Docker host {Host} TLS validation failed: {Errors}", host.Name, errors);
                    return false;
                }
            };
        }
        return handler;
    }

    private X509Certificate2? LoadClientCertificate(DockerHost host)
    {
        if (string.IsNullOrEmpty(host.ClientCertPem) || string.IsNullOrEmpty(host.ClientKeyPem)) return null;
        try
        {
            var keyPem = _vault.UnprotectSecret(host.ClientKeyPem) ?? host.ClientKeyPem;
            return X509Certificate2.CreateFromPem(host.ClientCertPem, keyPem);
        }
        catch (Exception ex)
        {
            _log.LogError(ex, "Failed to load client certificate for Docker host {Host}.", host.Name);
            return null;
        }
    }

    // ── Low-level helpers ─────────────────────────────────────────────────

    internal static string FormatApiUrl(string apiVersion, string path)
        => path.StartsWith("/agent/", StringComparison.OrdinalIgnoreCase) ? path : "/" + apiVersion + path;

    private string Url(string path) => FormatApiUrl(_apiVersion, path);

    public async Task<bool> PingAsync(CancellationToken ct = default)
    {
        try
        {
            using var resp = await _http.GetAsync("/_ping", ct).ConfigureAwait(false);
            return resp.IsSuccessStatusCode;
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Docker host {Host} ping failed.", Host.Name);
            return false;
        }
    }

    public async Task<JsonDocument> GetVersionAsync(CancellationToken ct = default)
        => await GetJsonAsync("/version", ct).ConfigureAwait(false);

    public async Task<JsonDocument> GetJsonAsync(string path, CancellationToken ct = default)
        => JsonDocument.Parse(await GetRawAsync(path, ct).ConfigureAwait(false));

    public async Task<string> GetRawAsync(string path, CancellationToken ct = default)
    {
        using var resp = await _http.GetAsync(Url(path), ct).ConfigureAwait(false);
        var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
            throw new DockerApiException(resp.StatusCode, path, body);
        return body;
    }

    public Task<string> PostRawAsync(string path, string? jsonBody, CancellationToken ct = default)
        => PostAsync(path, jsonBody, ct);

    public Task<string> DeleteRawAsync(string path, CancellationToken ct = default)
        => DeleteAsync(path, ct);

    private async Task<JsonDocument> GetJsonOrNullAsync(string path, CancellationToken ct)
    {
        using var resp = await _http.GetAsync(Url(path), ct).ConfigureAwait(false);
        var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (resp.StatusCode == HttpStatusCode.NotFound) return JsonDocument.Parse("null");
        if (!resp.IsSuccessStatusCode) throw new DockerApiException(resp.StatusCode, path, body);
        return JsonDocument.Parse(string.IsNullOrWhiteSpace(body) ? "null" : body);
    }

    private async Task<string> PostAsync(string path, string? jsonBody, CancellationToken ct,
        IReadOnlyDictionary<string, string>? headers = null)
    {
        using var content = new StringContent(jsonBody ?? "{}", Encoding.UTF8, "application/json");
        using var request = new HttpRequestMessage(HttpMethod.Post, Url(path)) { Content = content };
        if (headers is not null)
            foreach (var (k, v) in headers) request.Headers.TryAddWithoutValidation(k, v);
        using var resp = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct)
            .ConfigureAwait(false);
        var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode && resp.StatusCode != HttpStatusCode.NotModified)
            throw new DockerApiException(resp.StatusCode, path, body);
        return body;
    }

    private async Task<string> DeleteAsync(string path, CancellationToken ct)
    {
        using var resp = await _http.DeleteAsync(Url(path), ct).ConfigureAwait(false);
        var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
            throw new DockerApiException(resp.StatusCode, path, body);
        return body;
    }

    // ── Containers ────────────────────────────────────────────────────────

    /// <summary>Lists containers. Pass <paramref name="includeSize"/> = <c>true</c> only when
    /// <c>SizeRw</c>/<c>SizeRootFs</c> are displayed, because <c>size=1</c> forces <c>dockerd</c>
    /// to walk every container's overlayfs layer on disk.</summary>
    public async Task<JsonDocument> ListContainersAsync(bool all = true, CancellationToken ct = default, bool includeSize = false)
        => await GetJsonAsync($"/containers/json?all={(all ? "1" : "0")}{(includeSize ? "&size=1" : "")}", ct).ConfigureAwait(false);

    public async Task<JsonDocument> InspectContainerAsync(string id, CancellationToken ct = default)
        => await GetJsonOrNullAsync($"/containers/{Uri.EscapeDataString(id)}/json", ct).ConfigureAwait(false);

    public Task StartContainerAsync(string id, CancellationToken ct = default)
        => PostAsync($"/containers/{Uri.EscapeDataString(id)}/start", null, ct);

    public Task StopContainerAsync(string id, int timeoutSeconds = 10, CancellationToken ct = default)
        => PostAsync($"/containers/{Uri.EscapeDataString(id)}/stop?t={timeoutSeconds}", null, ct);

    public Task RestartContainerAsync(string id, int timeoutSeconds = 10, CancellationToken ct = default)
        => PostAsync($"/containers/{Uri.EscapeDataString(id)}/restart?t={timeoutSeconds}", null, ct);

    public Task KillContainerAsync(string id, string signal = "SIGKILL", CancellationToken ct = default)
        => PostAsync($"/containers/{Uri.EscapeDataString(id)}/kill?signal={Uri.EscapeDataString(signal)}", null, ct);

    public Task PauseContainerAsync(string id, CancellationToken ct = default)
        => PostAsync($"/containers/{Uri.EscapeDataString(id)}/pause", null, ct);

    public Task UnpauseContainerAsync(string id, CancellationToken ct = default)
        => PostAsync($"/containers/{Uri.EscapeDataString(id)}/unpause", null, ct);

    public Task RenameContainerAsync(string id, string newName, CancellationToken ct = default)
        => PostAsync($"/containers/{Uri.EscapeDataString(id)}/rename?name={Uri.EscapeDataString(newName)}", null, ct);

    /// <summary>Updates live cgroup resource limits on a running or stopped container without restarting it.</summary>
    public async Task UpdateContainerResourcesAsync(string id, long? memoryMb, double? cpus, long? pidsLimit, CancellationToken ct = default)
    {
        var payload = new JsonObject();
        if (memoryMb.HasValue && memoryMb.Value > 0)
        {
            var bytes = memoryMb.Value * 1024L * 1024L;
            payload["Memory"] = bytes;
            payload["MemorySwap"] = bytes * 2;
        }
        if (cpus.HasValue && cpus.Value > 0)
            payload["NanoCpus"] = (long)Math.Round(cpus.Value * 1_000_000_000.0);
        if (pidsLimit.HasValue && pidsLimit.Value > 0)
            payload["PidsLimit"] = pidsLimit.Value;
        if (payload.Count == 0)
            throw new ArgumentException("Specify at least one resource limit (memoryMb, cpus, or pidsLimit).");
        await PostRawAsync($"/containers/{Uri.EscapeDataString(id)}/update", payload.ToJsonString(), ct).ConfigureAwait(false);
    }

    public Task RemoveContainerAsync(string id, bool force = true, bool volumes = true, CancellationToken ct = default)
        => DeleteAsync($"/containers/{Uri.EscapeDataString(id)}?force={(force ? 1 : 0)}&v={(volumes ? 1 : 0)}", ct);

    /// <summary>Creates a container from an image with the supplied configuration JSON.</summary>
    public async Task<string> CreateContainerAsync(string name, string createConfigJson, CancellationToken ct = default)
    {
        var body = await PostAsync($"/containers/create?name={Uri.EscapeDataString(name)}", createConfigJson, ct)
            .ConfigureAwait(false);
        using var doc = JsonDocument.Parse(body);
        return doc.RootElement.GetProperty("Id").GetString() ?? string.Empty;
    }

    public async Task<bool> ContainerExistsAsync(string name, CancellationToken ct = default)
    {
        using var doc = await InspectContainerAsync(name, ct).ConfigureAwait(false);
        return doc.RootElement.ValueKind != JsonValueKind.Null;
    }

    public async Task<Stream> GetLogsStreamAsync(string id, bool follow, int tail, bool timestamps,
        CancellationToken ct = default, long? since = null, long? until = null)
    {
        var qs = $"/containers/{Uri.EscapeDataString(id)}/logs?stdout=1&stderr=1&follow={(follow ? 1 : 0)}" +
                 $"&tail={tail}&timestamps={(timestamps ? 1 : 0)}";
        if (since.HasValue) qs += $"&since={since.Value}";
        if (until.HasValue) qs += $"&until={until.Value}";
        return await GetStreamAsync(qs, ct).ConfigureAwait(false);
    }

    public async Task<Stream> GetStatsStreamAsync(string id, bool stream = true, CancellationToken ct = default)
        => await GetStreamAsync($"/containers/{Uri.EscapeDataString(id)}/stats?stream={(stream ? 1 : 0)}", ct)
            .ConfigureAwait(false);

    /// <summary>Lists live processes inside a running container using the host PID namespace.</summary>
    public async Task<(List<string> Titles, List<List<string>> Processes)> TopContainerAsync(string id, CancellationToken ct = default)
    {
        using var doc = await GetJsonAsync($"/containers/{Uri.EscapeDataString(id)}/top", ct).ConfigureAwait(false);
        var root = doc.RootElement;
        var titles = new List<string>();
        var processes = new List<List<string>>();
        if (root.TryGetProperty("Titles", out var tArr) && tArr.ValueKind == JsonValueKind.Array)
        {
            foreach (var t in tArr.EnumerateArray())
                titles.Add(t.GetString() ?? string.Empty);
        }
        if (root.TryGetProperty("Processes", out var pArr) && pArr.ValueKind == JsonValueKind.Array)
        {
            foreach (var row in pArr.EnumerateArray())
            {
                if (row.ValueKind != JsonValueKind.Array) continue;
                var cols = new List<string>();
                foreach (var cell in row.EnumerateArray())
                    cols.Add(cell.GetString() ?? string.Empty);
                processes.Add(cols);
            }
        }
        return (titles, processes);
    }

    private async Task<Stream> GetStreamAsync(string path, CancellationToken ct)
    {
        var resp = await _http.GetAsync(Url(path), HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
        {
            var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            resp.Dispose();
            throw new DockerApiException(resp.StatusCode, path, body);
        }
        var inner = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        return new ResponseOwningStream(inner, resp, null);
    }

    // ── Images ────────────────────────────────────────────────────────────

    public async Task<JsonDocument> ListImagesAsync(CancellationToken ct = default)
        => await GetJsonAsync("/images/json?all=1", ct).ConfigureAwait(false);

    public async Task<JsonDocument> SystemDfAsync(CancellationToken ct = default)
        => await GetJsonAsync("/system/df", ct).ConfigureAwait(false);

    /// <summary>Pulls an image, streaming progress frames from the daemon. Retries transient 429 rate-limit responses.</summary>
    public async Task<Stream> PullImageAsync(string fromImage, string tag, Registry? registry,
        CancellationToken ct = default)
    {
        var reference = string.IsNullOrEmpty(tag) ? fromImage : fromImage + ":" + tag;
        var auth = EncodeRegistryAuth(registry);
        var query = string.IsNullOrEmpty(tag)
            ? $"/images/create?fromImage={Uri.EscapeDataString(fromImage)}"
            : $"/images/create?fromImage={Uri.EscapeDataString(fromImage)}&tag={Uri.EscapeDataString(tag)}";

        const int maxAttempts = 3;
        for (int attempt = 1; ; attempt++)
        {
            var request = new HttpRequestMessage(HttpMethod.Post, Url(query));
            request.Content = new StringContent(string.Empty);
            if (auth is not null) request.Headers.TryAddWithoutValidation("X-Registry-Auth", auth);
            var resp = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            if (resp.IsSuccessStatusCode)
            {
                var inner = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
                return new ResponseOwningStream(inner, resp, request);
            }

            var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            var status = resp.StatusCode;
            var retryAfter = resp.Headers.RetryAfter?.Delta;
            resp.Dispose();
            request.Dispose();

            if (status == HttpStatusCode.TooManyRequests && attempt < maxAttempts)
            {
                var delay = ComputeRateLimitDelay(retryAfter, body, attempt);
                await Task.Delay(delay, ct).ConfigureAwait(false);
                continue;
            }

            throw new DockerApiException(status, $"images/create:{reference}", body);
        }
    }

    private static TimeSpan ComputeRateLimitDelay(TimeSpan? headerDelta, string body, int attempt)
    {
        var fallback = TimeSpan.FromSeconds(attempt);
        if (headerDelta is { } d && d > TimeSpan.Zero)
            return TimeSpan.FromMilliseconds(Math.Clamp(d.TotalMilliseconds, 250, 10_000));

        // Parse registry messages like "retry-after: 888.824µs" or "retry-after: 1.5s".
        var idx = body.IndexOf("retry-after:", StringComparison.OrdinalIgnoreCase);
        if (idx >= 0)
        {
            var slice = body[(idx + "retry-after:".Length)..].TrimStart();
            int end = 0;
            while (end < slice.Length && (char.IsDigit(slice[end]) || slice[end] == '.')) end++;
            if (end > 0 && double.TryParse(slice[..end], System.Globalization.NumberStyles.Float,
                System.Globalization.CultureInfo.InvariantCulture, out var val))
            {
                var unit = slice[end..];
                double ms = unit.StartsWith("ms", StringComparison.OrdinalIgnoreCase) ? val
                    : (unit.StartsWith("µs", StringComparison.OrdinalIgnoreCase) || unit.StartsWith("us", StringComparison.OrdinalIgnoreCase)) ? val / 1000.0
                    : unit.StartsWith("s", StringComparison.OrdinalIgnoreCase) ? val * 1000.0
                    : fallback.TotalMilliseconds;
                return TimeSpan.FromMilliseconds(Math.Clamp(ms + 150, 250, 10_000));
            }
        }
        return fallback;
    }

    public async Task<JsonDocument> PruneImagesAsync(bool danglingOnly, CancellationToken ct = default)
    {
        var filters = Uri.EscapeDataString("{\"dangling\":[\"" + (danglingOnly ? "true" : "false") + "\"]}");
        var body = await PostAsync($"/images/prune?filters={filters}", null, ct).ConfigureAwait(false);
        return JsonDocument.Parse(body);
    }

    public Task RemoveImageAsync(string id, bool force = true, CancellationToken ct = default)
        => DeleteAsync($"/images/{Uri.EscapeDataString(id)}?force={(force ? 1 : 0)}", ct);

    public async Task<JsonDocument> InspectImageAsync(string id, CancellationToken ct = default)
        => await GetJsonOrNullAsync($"/images/{Uri.EscapeDataString(id)}/json", ct).ConfigureAwait(false);

    public async Task<JsonDocument> PruneContainersAsync(CancellationToken ct = default)
    {
        var body = await PostAsync("/containers/prune", null, ct).ConfigureAwait(false);
        return JsonDocument.Parse(body);
    }

    public async Task<Stream> BuildImageAsync(Stream tarContext, string tag, string dockerfile = "Dockerfile",
        bool noCache = false, CancellationToken ct = default)
    {
        var path = $"/build?t={Uri.EscapeDataString(tag)}&dockerfile={Uri.EscapeDataString(dockerfile)}&nocache={(noCache ? 1 : 0)}";
        var request = new HttpRequestMessage(HttpMethod.Post, Url(path));
        var content = new StreamContent(tarContext);
        content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/x-tar");
        request.Content = content;
        var resp = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
        {
            var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            resp.Dispose();
            request.Dispose();
            throw new DockerApiException(resp.StatusCode, path, body);
        }
        var inner = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        return new ResponseOwningStream(inner, resp, request);
    }

    public Task TagImageAsync(string id, string repo, string tag, CancellationToken ct = default)
        => PostAsync($"/images/{Uri.EscapeDataString(id)}/tag?repo={Uri.EscapeDataString(repo)}&tag={Uri.EscapeDataString(tag)}", null, ct);

    public async Task<Stream> PushImageAsync(string image, string tag, Registry? registry, CancellationToken ct = default)
    {
        var path = $"/images/{Uri.EscapeDataString(image)}/push?tag={Uri.EscapeDataString(string.IsNullOrEmpty(tag) ? "latest" : tag)}";
        var auth = EncodeRegistryAuth(registry) ?? Convert.ToBase64String(Encoding.UTF8.GetBytes("{}"));
        var request = new HttpRequestMessage(HttpMethod.Post, Url(path));
        request.Content = new StringContent(string.Empty);
        request.Headers.TryAddWithoutValidation("X-Registry-Auth", auth);
        var resp = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
        {
            var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            resp.Dispose();
            request.Dispose();
            throw new DockerApiException(resp.StatusCode, path, body);
        }
        var inner = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        return new ResponseOwningStream(inner, resp, request);
    }

    // ── Volumes ───────────────────────────────────────────────────────────

    public async Task<JsonDocument> ListVolumesAsync(CancellationToken ct = default)
        => await GetJsonAsync("/volumes", ct).ConfigureAwait(false);

    public async Task<JsonDocument> InspectVolumeAsync(string name, CancellationToken ct = default)
        => await GetJsonOrNullAsync($"/volumes/{Uri.EscapeDataString(name)}", ct).ConfigureAwait(false);

    public async Task<JsonDocument> CreateVolumeAsync(string name, string? driver = null,
        IDictionary<string, string>? labels = null, IDictionary<string, string>? driverOpts = null,
        CancellationToken ct = default)
    {
        var payload = JsonSerializer.Serialize(new
        {
            Name = name,
            Driver = string.IsNullOrWhiteSpace(driver) ? "local" : driver,
            Labels = labels,
            DriverOpts = driverOpts
        });
        var body = await PostAsync("/volumes/create", payload, ct).ConfigureAwait(false);
        return JsonDocument.Parse(body);
    }

    public Task RemoveVolumeAsync(string name, bool force = false, CancellationToken ct = default)
        => DeleteAsync($"/volumes/{Uri.EscapeDataString(name)}?force={(force ? 1 : 0)}", ct);

    public async Task<JsonDocument> PruneVolumesAsync(bool danglingOnly = true, CancellationToken ct = default)
    {
        var qs = danglingOnly ? "?filters=" + Uri.EscapeDataString("{\"all\":[\"false\"]}") : "?filters=" + Uri.EscapeDataString("{\"all\":[\"true\"]}");
        var body = await PostAsync($"/volumes/prune{qs}", null, ct).ConfigureAwait(false);
        return JsonDocument.Parse(body);
    }

    // ── Networks ──────────────────────────────────────────────────────────

    public async Task<JsonDocument> ListNetworksAsync(CancellationToken ct = default)
        => await GetJsonAsync("/networks", ct).ConfigureAwait(false);

    public async Task<JsonDocument> InspectNetworkAsync(string id, CancellationToken ct = default)
        => await GetJsonOrNullAsync($"/networks/{Uri.EscapeDataString(id)}", ct).ConfigureAwait(false);

    public async Task<JsonDocument> CreateNetworkAsync(string name, string? driver = null, bool isInternal = false,
        bool attachable = true, string? subnet = null, string? gateway = null,
        IDictionary<string, string>? labels = null, CancellationToken ct = default)
    {
        object? ipam = null;
        if (!string.IsNullOrWhiteSpace(subnet))
        {
            ipam = new
            {
                Driver = "default",
                Config = new[] { new { Subnet = subnet.Trim(), Gateway = string.IsNullOrWhiteSpace(gateway) ? null : gateway.Trim() } }
            };
        }
        var payload = JsonSerializer.Serialize(new
        {
            Name = name,
            Driver = string.IsNullOrWhiteSpace(driver) ? "bridge" : driver,
            Internal = isInternal,
            Attachable = attachable,
            IPAM = ipam,
            Labels = labels is { Count: > 0 } ? labels : null
        });
        var body = await PostAsync("/networks/create", payload, ct).ConfigureAwait(false);
        return JsonDocument.Parse(body);
    }

    public Task ConnectNetworkAsync(string networkId, string containerId, string? ipv4Address = null,
        IEnumerable<string>? aliases = null, CancellationToken ct = default)
    {
        var aliasList = aliases?.Where(a => !string.IsNullOrWhiteSpace(a)).Select(a => a.Trim()).ToArray();
        object? endpointConfig = null;
        if (!string.IsNullOrWhiteSpace(ipv4Address) || aliasList is { Length: > 0 })
        {
            endpointConfig = new
            {
                IPAMConfig = string.IsNullOrWhiteSpace(ipv4Address) ? null : new { IPv4Address = ipv4Address.Trim() },
                Aliases = aliasList is { Length: > 0 } ? aliasList : null
            };
        }
        var payload = JsonSerializer.Serialize(new
        {
            Container = containerId,
            EndpointConfig = endpointConfig
        });
        return PostAsync($"/networks/{Uri.EscapeDataString(networkId)}/connect", payload, ct);
    }

    public Task DisconnectNetworkAsync(string networkId, string containerId, bool force = false, CancellationToken ct = default)
    {
        var payload = JsonSerializer.Serialize(new { Container = containerId, Force = force });
        return PostAsync($"/networks/{Uri.EscapeDataString(networkId)}/disconnect", payload, ct);
    }

    public Task RemoveNetworkAsync(string id, CancellationToken ct = default)
        => DeleteAsync($"/networks/{Uri.EscapeDataString(id)}", ct);

    /// <summary>Builds a tar archive in memory containing a single Dockerfile for <see cref="BuildImageAsync"/>.</summary>
    public static MemoryStream CreateDockerfileTar(string dockerfileContent)
    {
        var ms = new MemoryStream();
        using (var writer = new System.Formats.Tar.TarWriter(ms, System.Formats.Tar.TarEntryFormat.Ustar, leaveOpen: true))
        {
            var bytes = Encoding.UTF8.GetBytes(dockerfileContent);
            var entry = new System.Formats.Tar.UstarTarEntry(System.Formats.Tar.TarEntryType.RegularFile, "Dockerfile")
            {
                DataStream = new MemoryStream(bytes),
                Mode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead
            };
            writer.WriteEntry(entry);
        }
        ms.Position = 0;
        return ms;
    }

    /// <summary>
    /// Recreates a standalone container (stop -> rename-with-suffix -> create -> start/verify -> remove old),
    /// rolling back to the renamed original container if creation or startup fails.
    /// </summary>
    public async Task<(string NewId, string OldBackupName, bool WasRunning)> RecreateContainerAsync(
        string idOrName, string? newImage = null, IReadOnlyList<string>? newEnv = null,
        IReadOnlyList<string>? newPorts = null, string? newRestartPolicy = null,
        CancellationToken ct = default)
    {
        using var inspect = await InspectContainerAsync(idOrName, ct).ConfigureAwait(false);
        var root = inspect.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
            throw new DockerApiException(HttpStatusCode.NotFound, "inspect", $"Container '{idOrName}' not found.");

        var origId = root.GetProperty("Id").GetString() ?? idOrName;
        var origName = (root.TryGetProperty("Name", out var nEl) ? nEl.GetString() : null)?.TrimStart('/') ?? origId[..12];
        var wasRunning = root.TryGetProperty("State", out var stEl)
            && stEl.TryGetProperty("Running", out var runEl) && runEl.GetBoolean();

        var cfg = root.GetProperty("Config");
        var hostCfg = root.TryGetProperty("HostConfig", out var hcEl) ? hcEl : default;

        var image = !string.IsNullOrWhiteSpace(newImage) ? newImage.Trim()
            : (cfg.TryGetProperty("Image", out var imgEl) ? imgEl.GetString() ?? "" : "");
        if (string.IsNullOrWhiteSpace(image))
            throw new InvalidOperationException("Container image could not be determined.");

        var env = newEnv is { Count: > 0 }
            ? newEnv.ToArray()
            : (cfg.TryGetProperty("Env", out var envEl) && envEl.ValueKind == JsonValueKind.Array
                ? envEl.EnumerateArray().Select(x => x.GetString() ?? "").ToArray()
                : null);

        var cmd = cfg.TryGetProperty("Cmd", out var cmdEl) && cmdEl.ValueKind == JsonValueKind.Array
            ? cmdEl.EnumerateArray().Select(x => x.GetString() ?? "").ToArray()
            : null;
        var entrypoint = cfg.TryGetProperty("Entrypoint", out var epEl) && epEl.ValueKind == JsonValueKind.Array
            ? epEl.EnumerateArray().Select(x => x.GetString() ?? "").ToArray()
            : null;
        var labels = cfg.TryGetProperty("Labels", out var lblEl) && lblEl.ValueKind == JsonValueKind.Object
            ? lblEl.EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString() ?? "")
            : null;
        var workdir = cfg.TryGetProperty("WorkingDir", out var wdEl) ? wdEl.GetString() : null;
        var user = cfg.TryGetProperty("User", out var uEl) ? uEl.GetString() : null;

        object? portBindings = hostCfg.ValueKind == JsonValueKind.Object && hostCfg.TryGetProperty("PortBindings", out var pbEl) && pbEl.ValueKind == JsonValueKind.Object
            ? JsonSerializer.Deserialize<Dictionary<string, object>>(pbEl.GetRawText())
            : null;
        object? exposedPorts = cfg.TryGetProperty("ExposedPorts", out var expEl) && expEl.ValueKind == JsonValueKind.Object
            ? JsonSerializer.Deserialize<Dictionary<string, object>>(expEl.GetRawText())
            : null;

        if (newPorts is { Count: > 0 })
        {
            var pb = new Dictionary<string, object>();
            var exp = new Dictionary<string, object>();
            foreach (var p in newPorts)
            {
                var parts = p.Split(':', 2);
                if (parts.Length != 2) continue;
                var contPort = parts[1].Contains('/') ? parts[1] : parts[1] + "/tcp";
                exp[contPort] = new { };
                pb[contPort] = new[] { new { HostPort = parts[0] } };
            }
            portBindings = pb;
            exposedPorts = exp;
        }

        var binds = hostCfg.ValueKind == JsonValueKind.Object && hostCfg.TryGetProperty("Binds", out var bEl) && bEl.ValueKind == JsonValueKind.Array
            ? bEl.EnumerateArray().Select(x => x.GetString() ?? "").ToArray()
            : null;
        var networkMode = hostCfg.ValueKind == JsonValueKind.Object && hostCfg.TryGetProperty("NetworkMode", out var nmEl)
            ? nmEl.GetString()
            : null;
        object? restartPolicy = !string.IsNullOrWhiteSpace(newRestartPolicy)
            ? new { Name = newRestartPolicy.Trim() }
            : (hostCfg.ValueKind == JsonValueKind.Object && hostCfg.TryGetProperty("RestartPolicy", out var rpEl) && rpEl.ValueKind == JsonValueKind.Object
                ? JsonSerializer.Deserialize<Dictionary<string, object>>(rpEl.GetRawText())
                : null);

        var suffix = Guid.NewGuid().ToString("n")[..6];
        var backupName = $"{origName}__old_{suffix}";

        if (wasRunning)
            await StopContainerAsync(origId, 10, ct).ConfigureAwait(false);

        await RenameContainerAsync(origId, backupName, ct).ConfigureAwait(false);
        string? createdId = null;
        try
        {
            var createPayload = JsonSerializer.Serialize(new
            {
                Image = image,
                Env = env,
                Cmd = cmd,
                Entrypoint = entrypoint,
                Labels = labels,
                WorkingDir = string.IsNullOrWhiteSpace(workdir) ? null : workdir,
                User = string.IsNullOrWhiteSpace(user) ? null : user,
                ExposedPorts = exposedPorts,
                HostConfig = new
                {
                    Binds = binds,
                    PortBindings = portBindings,
                    RestartPolicy = restartPolicy,
                    NetworkMode = networkMode
                }
            });
            createdId = await CreateContainerAsync(origName, createPayload, ct).ConfigureAwait(false);
            if (wasRunning)
            {
                await StartContainerAsync(createdId, ct).ConfigureAwait(false);
                await Task.Delay(750, ct).ConfigureAwait(false);
                using var check = await InspectContainerAsync(createdId, ct).ConfigureAwait(false);
                var runningNow = check.RootElement.TryGetProperty("State", out var cst)
                    && cst.TryGetProperty("Running", out var crun) && crun.GetBoolean();
                if (!runningNow)
                    throw new InvalidOperationException("Recreated container exited immediately after start.");
            }
            for (var attempt = 0; attempt < 2; attempt++)
            {
                try
                {
                    await RemoveContainerAsync(origId, force: true, volumes: false, ct: ct).ConfigureAwait(false);
                    break;
                }
                catch (DockerApiException ex) when (ex.StatusCode == HttpStatusCode.NotFound) { break; }
                catch (Exception ex) when (attempt == 0)
                {
                    _log.LogWarning(ex, "Retrying removal of replaced container {BackupName} ({OrigId}).", backupName, origId);
                    await Task.Delay(300, ct).ConfigureAwait(false);
                }
            }
            return (createdId, backupName, wasRunning);
        }
        catch
        {
            if (!string.IsNullOrEmpty(createdId))
            {
                try { await RemoveContainerAsync(createdId, force: true, ct: CancellationToken.None).ConfigureAwait(false); }
                catch { }
            }
            try
            {
                await RenameContainerAsync(origId, origName, CancellationToken.None).ConfigureAwait(false);
                if (wasRunning)
                    await StartContainerAsync(origId, CancellationToken.None).ConfigureAwait(false);
            }
            catch { }
            throw;
        }
    }

    // ── Events ────────────────────────────────────────────────────────────

    public async Task<Stream> StreamEventsAsync(string? filtersJson, CancellationToken ct = default)
    {
        var path = "/events";
        if (!string.IsNullOrEmpty(filtersJson))
            path += "?filters=" + Uri.EscapeDataString(filtersJson);
        return await GetStreamAsync(path, ct).ConfigureAwait(false);
    }

    // ── Archive (Tar file browser) ────────────────────────────────────────

    /// <summary>Streams a tar archive of the given path. Works even on stopped/distroless containers.</summary>
    public async Task<Stream> GetArchiveAsync(string containerId, string path, CancellationToken ct = default)
        => await GetStreamAsync(
            $"/containers/{Uri.EscapeDataString(containerId)}/archive?path={Uri.EscapeDataString(path)}", ct)
            .ConfigureAwait(false);

    private const long MaxArchiveBytes = 64L * 1024 * 1024;

    /// <summary>Uploads a single file into a container at the destination directory (bounded to 64 MB).</summary>
    public async Task PutArchiveAsync(string containerId, string destinationDir, string fileName, Stream content,
        CancellationToken ct = default)
    {
        using var buffered = new MemoryStream();
        await CopyBoundedAsync(content, buffered, MaxArchiveBytes, ct).ConfigureAwait(false);
        buffered.Position = 0;

        using var tar = new MemoryStream();
        await using (var writer = new TarWriter(tar, TarEntryFormat.Pax, leaveOpen: true))
        {
            var entry = new PaxTarEntry(TarEntryType.RegularFile, fileName) { DataStream = buffered };
            await writer.WriteEntryAsync(entry, ct).ConfigureAwait(false);
        }
        tar.Position = 0;
        using var streamContent = new StreamContent(tar);
        streamContent.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/x-tar");
        using var request = new HttpRequestMessage(HttpMethod.Put,
            Url($"/containers/{Uri.EscapeDataString(containerId)}/archive?path={Uri.EscapeDataString(destinationDir)}"));
        request.Content = streamContent;
        using var resp = await _http.SendAsync(request, ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
        {
            var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            throw new DockerApiException(resp.StatusCode, "archive:put", body);
        }
    }

    /// <summary>Lists the immediate children of a directory inside a container by reading the tar stream.</summary>
    public async Task<List<TarEntryInfo>> ListArchiveAsync(string containerId, string path, CancellationToken ct = default)
    {
        await using var stream = await GetArchiveAsync(containerId, path, ct).ConfigureAwait(false);
        var entries = new List<TarEntryInfo>();
        var baseName = path.Trim('/');
        var prefix = baseName.Length == 0 ? string.Empty : baseName + "/";
        var visited = 0;
        await using var reader = new TarReader(stream, leaveOpen: false);
        while (await reader.GetNextEntryAsync(cancellationToken: ct).ConfigureAwait(false) is { } entry)
        {
            // Docker returns the directory and its whole subtree; a file browser only needs one level.
            if (++visited > 50_000) break;
            var name = entry.Name.Replace('\\', '/').Trim('/');
            if (name.StartsWith("./", StringComparison.Ordinal)) name = name[2..];
            string? relative = null;
            if (name.Length > 0)
            {
                if (prefix.Length == 0)
                {
                    if (!name.Contains('/')) relative = name;
                }
                else if (name.StartsWith(prefix, StringComparison.Ordinal))
                {
                    var rest = name[prefix.Length..];
                    if (rest.Length > 0 && !rest.Contains('/')) relative = rest;
                }
            }
            if (relative is not null)
            {
                var fullPath = "/" + (prefix.Length == 0 ? relative : prefix + relative);
                var isDirectory = entry.EntryType is TarEntryType.Directory or TarEntryType.DirectoryList;
                entries.Add(new TarEntryInfo(fullPath, isDirectory, entry.Length, entry.ModificationTime, entry.Mode.ToString()));
            }
            if (entry.DataStream is not null)
                await entry.DataStream.CopyToAsync(Stream.Null, ct).ConfigureAwait(false);
        }
        return entries;
    }

    /// <summary>
    /// Creates an unstarted ephemeral container mounting <paramref name="volumeName"/> at <c>/vol</c>, runs
    /// <paramref name="action"/> against Docker's <c>/archive</c> API, and always removes the helper container.
    /// Works completely offline with any locally present image (no shell or image pull needed).
    /// </summary>
    private async Task<T> WithVolumeHelperContainerAsync<T>(string volumeName, Func<string, Task<T>> action,
        CancellationToken ct)
    {
        using var imgs = await ListImagesAsync(ct).ConfigureAwait(false);
        string? imageRef = null;
        if (imgs.RootElement.ValueKind == JsonValueKind.Array)
        {
            foreach (var img in imgs.RootElement.EnumerateArray())
            {
                if (img.TryGetProperty("Id", out var idEl) && !string.IsNullOrWhiteSpace(idEl.GetString()))
                {
                    imageRef = idEl.GetString();
                    break;
                }
            }
        }
        if (string.IsNullOrWhiteSpace(imageRef))
            throw new InvalidOperationException("At least one local Docker image is required to mount the volume archive helper.");

        var helperName = $"eh-dockmanager-vol-{Guid.NewGuid():N}"[..32];
        var config = new JsonObject
        {
            ["Image"] = imageRef,
            ["Cmd"] = new JsonArray { "/bin/true" },
            ["Labels"] = new JsonObject
            {
                ["eh.portal.enable"] = "false",
                ["eh.dockmanager.internal"] = "volume-helper"
            },
            ["HostConfig"] = new JsonObject
            {
                ["Binds"] = new JsonArray { $"{volumeName}:/vol" }
            }
        };
        var helperId = await CreateContainerAsync(helperName, config.ToJsonString(), ct).ConfigureAwait(false);
        try
        {
            return await action(helperId).ConfigureAwait(false);
        }
        finally
        {
            try { await RemoveContainerAsync(helperId, force: true, volumes: false, CancellationToken.None).ConfigureAwait(false); }
            catch { /* best effort cleanup */ }
        }
    }

    /// <summary>Lists immediate children at <paramref name="subPath"/> inside a Docker named volume.</summary>
    public Task<List<TarEntryInfo>> ListVolumeFilesAsync(string volumeName, string subPath = "/", CancellationToken ct = default)
    {
        var clean = (subPath ?? "/").Trim().Trim('/');
        var containerPath = clean.Length == 0 ? "/vol" : "/vol/" + clean;
        return WithVolumeHelperContainerAsync(volumeName, async id =>
        {
            var raw = await ListArchiveAsync(id, containerPath, ct).ConfigureAwait(false);
            return raw.Select(e =>
            {
                var rel = e.Name.StartsWith("/vol", StringComparison.Ordinal) ? e.Name[4..] : e.Name;
                if (string.IsNullOrEmpty(rel)) rel = "/";
                return e with { Name = rel };
            }).ToList();
        }, ct);
    }

    /// <summary>Streams a gzip-compressed tar backup of a Docker named volume (bounded to 256 MB).</summary>
    public Task<byte[]> ExportVolumeTarGzAsync(string volumeName, CancellationToken ct = default,
        long maxBytes = 256L * 1024 * 1024)
        => WithVolumeHelperContainerAsync(volumeName, async id =>
        {
            await using var tarStream = await GetArchiveAsync(id, "/vol/.", ct).ConfigureAwait(false);
            using var ms = new MemoryStream();
            await using (var gz = new System.IO.Compression.GZipStream(ms, System.IO.Compression.CompressionLevel.Optimal, leaveOpen: true))
            {
                await CopyBoundedAsync(tarStream, gz, maxBytes, ct).ConfigureAwait(false);
            }
            return ms.ToArray();
        }, ct);

    /// <summary>Restores a <c>.tar</c> or <c>.tar.gz</c> archive into a Docker named volume.</summary>
    public Task ImportVolumeTarAsync(string volumeName, Stream archiveStream, bool isGzip, CancellationToken ct = default,
        long maxBytes = 256L * 1024 * 1024)
        => WithVolumeHelperContainerAsync(volumeName, async id =>
        {
            using var buffered = new MemoryStream();
            if (isGzip)
            {
                await using var gz = new System.IO.Compression.GZipStream(archiveStream, System.IO.Compression.CompressionMode.Decompress, leaveOpen: true);
                await CopyBoundedAsync(gz, buffered, maxBytes, ct).ConfigureAwait(false);
            }
            else
            {
                await CopyBoundedAsync(archiveStream, buffered, maxBytes, ct).ConfigureAwait(false);
            }
            buffered.Position = 0;
            using var content = new StreamContent(buffered);
            content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/x-tar");
            using var req = new HttpRequestMessage(HttpMethod.Put,
                Url($"/containers/{Uri.EscapeDataString(id)}/archive?path=%2Fvol"));
            req.Content = content;
            using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                throw new DockerApiException(resp.StatusCode, "volume:restore", body);
            }
            return true;
        }, ct);

    /// <summary>Reads a single file from inside a container (works on stopped containers, bounded to maxBytes).</summary>
    public async Task<byte[]> ReadArchiveFileAsync(string containerId, string filePath, CancellationToken ct = default,
        long maxBytes = MaxArchiveBytes)
    {
        await using var stream = await GetArchiveAsync(containerId, filePath, ct).ConfigureAwait(false);
        await using var reader = new TarReader(stream, leaveOpen: false);
        if (await reader.GetNextEntryAsync(cancellationToken: ct).ConfigureAwait(false) is { } entry
            && entry.DataStream is not null)
        {
            if (entry.Length > maxBytes)
                throw new InvalidOperationException($"Archive file exceeds maximum allowed size ({maxBytes} bytes).");
            using var ms = new MemoryStream();
            await CopyBoundedAsync(entry.DataStream, ms, maxBytes, ct).ConfigureAwait(false);
            return ms.ToArray();
        }
        return Array.Empty<byte>();
    }

    private static async Task CopyBoundedAsync(Stream source, Stream destination, long maxBytes, CancellationToken ct)
    {
        var buffer = new byte[16384];
        long total = 0;
        while (true)
        {
            var read = await source.ReadAsync(buffer, ct).ConfigureAwait(false);
            if (read <= 0) break;
            total += read;
            if (total > maxBytes)
                throw new InvalidOperationException($"Payload exceeds maximum allowed size ({maxBytes} bytes).");
            await destination.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
        }
    }

    // ── Exec (hijacked duplex stream) ─────────────────────────────────────

    public async Task<DockerExecSession> CreateExecAsync(string containerId, IEnumerable<string> command,
        bool tty = true, string? workingDir = null, IDictionary<string, string>? environment = null,
        CancellationToken ct = default, string? user = null, bool attachStdin = true, IReadOnlyList<string>? rawEnv = null)
    {
        var envArray = rawEnv is { Count: > 0 }
            ? rawEnv.ToArray()
            : environment?.Select(kv => kv.Key + "=" + kv.Value).ToArray();
        var payload = JsonSerializer.Serialize(new
        {
            AttachStdin = attachStdin,
            AttachStdout = true,
            AttachStderr = true,
            Tty = tty,
            Cmd = command.ToArray(),
            WorkingDir = string.IsNullOrWhiteSpace(workingDir) ? null : workingDir,
            User = string.IsNullOrWhiteSpace(user) ? null : user,
            Env = envArray
        });
        var body = await PostAsync($"/containers/{Uri.EscapeDataString(containerId)}/exec", payload, ct)
            .ConfigureAwait(false);
        using var doc = JsonDocument.Parse(body);
        var id = doc.RootElement.GetProperty("Id").GetString()
                 ?? throw new DockerApiException(HttpStatusCode.InternalServerError, "exec/create", body);
        return new DockerExecSession(id, tty);
    }

    /// <summary>Starts an exec session and returns a raw duplex stream (hijacked connection).</summary>
    public async Task<DockerHijackStream> StartExecAsync(DockerExecSession session, CancellationToken ct = default)
    {
        var body = session.Tty ? "{\"Detach\":false,\"Tty\":true}" : "{\"Detach\":false,\"Tty\":false}";
        return await HijackAsync("POST", Url($"/exec/{session.Id}/start"), body, ct).ConfigureAwait(false);
    }

    /// <summary>Performs a one-shot command, returning combined output. Convenient for the MCP tool.</summary>
    public async Task<(int ExitCode, string Output)> RunCommandAsync(string containerId, IEnumerable<string> command,
        CancellationToken ct = default)
    {
        var res = await RunCommandDetailedAsync(containerId, command, ct: ct).ConfigureAwait(false);
        return (res.ExitCode, res.Output);
    }

    /// <summary>
    /// Runs a command inside a container with optional env, workdir, user, stdin and timeout,
    /// separating stdout/stderr and capping output at 64 KB.
    /// </summary>
    public async Task<DockerExecResult> RunCommandDetailedAsync(string containerId, IEnumerable<string> command,
        IReadOnlyList<string>? env = null, string? workingDir = null, string? user = null,
        string? stdin = null, int? timeoutSeconds = null, CancellationToken ct = default)
    {
        const int maxOutputBytes = 64 * 1024;
        var hasStdin = stdin is not null;
        var session = await CreateExecAsync(containerId, command, tty: false, workingDir: workingDir,
            ct: ct, user: user, attachStdin: hasStdin, rawEnv: env).ConfigureAwait(false);

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var effectiveTimeout = timeoutSeconds.HasValue && timeoutSeconds.Value > 0
            ? Math.Clamp(timeoutSeconds.Value, 1, 300)
            : 30;
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(effectiveTimeout));

        var hijack = await StartExecAsync(session, timeoutCts.Token).ConfigureAwait(false);
        await using var _ = hijack.ConfigureAwait(false);

        if (hasStdin)
        {
            if (stdin!.Length > 0)
            {
                var stdinBytes = Encoding.UTF8.GetBytes(stdin);
                await hijack.WriteAsync(stdinBytes, timeoutCts.Token).ConfigureAwait(false);
            }
            await hijack.CloseInputAsync().ConfigureAwait(false);
        }

        var stdoutSb = new StringBuilder();
        var stderrSb = new StringBuilder();
        var combinedSb = new StringBuilder();
        var totalBytes = 0;
        var truncated = false;
        var timedOut = false;

        try
        {
            await foreach (var (streamType, data) in DockerStreamDemuxer.DemuxAsync(hijack, timeoutCts.Token).ConfigureAwait(false))
            {
                if (streamType is not (DockerStreamType.Stdout or DockerStreamType.Stderr)) continue;
                var text = Encoding.UTF8.GetString(data);
                if (totalBytes + data.Length > maxOutputBytes)
                {
                    var remaining = Math.Max(0, maxOutputBytes - totalBytes);
                    var slice = remaining > 0 ? Encoding.UTF8.GetString(data, 0, remaining) : string.Empty;
                    if (streamType == DockerStreamType.Stdout) stdoutSb.Append(slice);
                    else stderrSb.Append(slice);
                    combinedSb.Append(slice);
                    truncated = true;
                    break;
                }
                totalBytes += data.Length;
                if (streamType == DockerStreamType.Stdout) stdoutSb.Append(text);
                else stderrSb.Append(text);
                combinedSb.Append(text);
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            timedOut = true;
        }

        int exitCode = timedOut ? -1 : 0;
        if (!timedOut)
        {
            try
            {
                using var inspect = await GetJsonOrNullAsync($"/exec/{session.Id}/json", ct).ConfigureAwait(false);
                if (inspect.RootElement.ValueKind == JsonValueKind.Object
                    && inspect.RootElement.TryGetProperty("ExitCode", out var ec) && ec.ValueKind == JsonValueKind.Number)
                    exitCode = ec.GetInt32();
            }
            catch { /* best effort */ }
        }

        return new DockerExecResult(exitCode, stdoutSb.ToString(), stderrSb.ToString(), combinedSb.ToString(), timedOut, truncated);
    }

    // ── Raw hijack transport ──────────────────────────────────────────────

    private async Task<DockerHijackStream> HijackAsync(string method, string path, string body,
        CancellationToken ct)
    {
        Stream stream = await OpenRawConnectionAsync(ct).ConfigureAwait(false);
        var bodyBytes = Encoding.UTF8.GetBytes(body);
        var request = new StringBuilder();
        request.Append(method).Append(' ').Append(path).Append(" HTTP/1.1\r\n");
        request.Append("Host: docker\r\n");
        request.Append("Content-Type: application/json\r\n");
        request.Append("Content-Length: ").Append(bodyBytes.Length).Append("\r\n");
        request.Append("Connection: Upgrade\r\n");
        request.Append("Upgrade: tcp\r\n");
        request.Append("\r\n");
        var headerBytes = Encoding.ASCII.GetBytes(request.ToString());
        await stream.WriteAsync(headerBytes, ct).ConfigureAwait(false);
        await stream.WriteAsync(bodyBytes, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);

        var (statusLine, headers) = await ReadResponseHeadAsync(stream, ct).ConfigureAwait(false);
        return new DockerHijackStream(stream, statusLine, headers);
    }

    private async Task<Stream> OpenRawConnectionAsync(CancellationToken ct)
    {
        if (Host.Kind == DockerHostKind.UnixSocket)
        {
            var socketPath = Host.Endpoint.Replace("unix://", "", StringComparison.OrdinalIgnoreCase);
            var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            await socket.ConnectAsync(new UnixDomainSocketEndPoint(socketPath), ct).ConfigureAwait(false);
            return new NetworkStream(socket, ownsSocket: true);
        }

        var uri = new Uri(Host.Endpoint);
        var tcp = new TcpClient();
        await tcp.ConnectAsync(uri.Host, uri.Port, ct).ConfigureAwait(false);
        var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false, (_, cert, _, errors) =>
        {
            if (errors == SslPolicyErrors.None) return true;
            if (cert is X509Certificate2 c2)
            {
                if (_certs.ValidateServerCertificate(c2, uri.Host)) return true;
                if (Host.CaCertPem is { Length: > 0 })
                {
                    using var pin = X509Certificate2.CreateFromPem(Host.CaCertPem);
                    return c2.Thumbprint == pin.Thumbprint;
                }
            }
            return false;
        });
        var clientCert = LoadClientCertificate(Host);
        var options = new SslClientAuthenticationOptions
        {
            TargetHost = uri.Host,
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            ClientCertificates = clientCert is null ? null : new X509CertificateCollection { clientCert }
        };
        await ssl.AuthenticateAsClientAsync(options, ct).ConfigureAwait(false);
        return ssl;
    }

    private static async Task<(string StatusLine, Dictionary<string, string> Headers)> ReadResponseHeadAsync(
        Stream stream, CancellationToken ct)
    {
        var buffer = new byte[1];
        var sb = new StringBuilder();
        while (true)
        {
            int read = await stream.ReadAsync(buffer, ct).ConfigureAwait(false);
            if (read == 0) break;
            sb.Append((char)buffer[0]);
            if (sb.Length >= 4 && sb[^4] == '\r' && sb[^3] == '\n' && sb[^2] == '\r' && sb[^1] == '\n') break;
            if (sb.Length > 65536) throw new IOException("Docker response headers too large.");
        }

        var lines = sb.ToString().Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        var statusLine = lines.Length > 0 ? lines[0] : string.Empty;
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 1; i < lines.Length; i++)
        {
            int idx = lines[i].IndexOf(':');
            if (idx > 0) headers[lines[i][..idx].Trim()] = lines[i][(idx + 1)..].Trim();
        }
        return (statusLine, headers);
    }

    // ── Registry auth ─────────────────────────────────────────────────────

    public string? EncodeRegistryAuth(Registry? registry)
    {
        if (registry is null || (string.IsNullOrEmpty(registry.Username) && string.IsNullOrEmpty(registry.EncryptedPassword)))
            return null;
        var password = string.IsNullOrEmpty(registry.EncryptedPassword) ? null : _vault.DecryptOrNull(registry.EncryptedPassword);
        var payload = JsonSerializer.Serialize(new
        {
            username = registry.Username,
            password,
            serveraddress = registry.Url
        });
        return Base64Url(Encoding.UTF8.GetBytes(payload));
    }

    public static string Base64Url(byte[] data) =>
        Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public void Dispose()
    {
        _http.Dispose();
        _handler.Dispose();
    }
}

/// <summary>Raised when the Docker daemon returns a non-success status.</summary>
public sealed class DockerApiException : Exception
{
    public DockerApiException(HttpStatusCode statusCode, string path, string body)
        : base($"Docker API {path} failed with {(int)statusCode} {statusCode}: {Truncate(body)}")
    {
        StatusCode = statusCode;
        Path = path;
        ResponseBody = body;
    }

    public HttpStatusCode StatusCode { get; }
    public string Path { get; }
    public string ResponseBody { get; }

    private static string Truncate(string body) => body.Length <= 400 ? body : body[..400] + "…";
}

/// <summary>Creates and caches one <see cref="DockerSocketClient"/> per configured Docker host.</summary>
public sealed class DockerClientFactory : IDisposable
{
    private readonly SqliteWalStore _store;
    private readonly CryptoVault _vault;
    private readonly CertificateManager _certs;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<DockerClientFactory> _log;
    private readonly ConcurrentDictionary<long, DockerSocketClient> _cache = new();

    public DockerClientFactory(SqliteWalStore store, CryptoVault vault, CertificateManager certs,
        ILoggerFactory loggerFactory, ILogger<DockerClientFactory> log)
    {
        _store = store;
        _vault = vault;
        _certs = certs;
        _loggerFactory = loggerFactory;
        _log = log;
    }

    public async Task<DockerSocketClient> GetAsync(long hostId, CancellationToken ct = default)
    {
        if (_cache.TryGetValue(hostId, out var cached)) return cached;
        var host = await _store.GetDockerHostByIdAsync(hostId, ct).ConfigureAwait(false)
                   ?? throw new InvalidOperationException($"Unknown Docker host {hostId}.");
        return Cache(host);
    }

    public async Task<DockerSocketClient> GetDefaultAsync(CancellationToken ct = default)
    {
        var hosts = await _store.GetDockerHostsAsync(ct).ConfigureAwait(false);
        var host = hosts.FirstOrDefault(h => h.Enabled)
                   ?? throw new InvalidOperationException("No Docker host is configured.");
        return Cache(host);
    }

    private DockerSocketClient Cache(DockerHost host)
    {
        return _cache.GetOrAdd(host.Id, _ => new DockerSocketClient(host, _vault, _certs,
            _loggerFactory.CreateLogger<DockerSocketClient>()));
    }

    public void Invalidate(long hostId)
    {
        if (_cache.TryRemove(hostId, out var client)) client.Dispose();
    }

    public void Dispose()
    {
        foreach (var client in _cache.Values) client.Dispose();
        _cache.Clear();
    }
}

/// <summary>Honest result of an agentless CVE scan (distinguishes "0 findings" from "no package DB found").</summary>
public sealed record CveScanResult(
    bool InventoryFound,
    int PackagesScanned,
    string? Ecosystem,
    string? Reason,
    List<CveFinding> Findings);

/// <summary>
/// Agentless vulnerability scanner: reads the package inventory from inside a container
/// (Debian <c>dpkg</c> or Alpine <c>apk</c>) and batch-queries the OSV.dev API.
/// </summary>
public sealed class DockerCveScanner
{
    private readonly DockerClientFactory _factory;
    private readonly IHttpClientFactory _http;
    private readonly ILogger<DockerCveScanner> _log;

    public DockerCveScanner(DockerClientFactory factory, IHttpClientFactory http, ILogger<DockerCveScanner> log)
    {
        _factory = factory;
        _http = http;
        _log = log;
    }

    public async Task<List<CveFinding>> ScanAsync(string containerId, CancellationToken ct = default, long? hostId = null)
        => (await ScanDetailedAsync(containerId, ct, hostId).ConfigureAwait(false)).Findings;

    public async Task<CveScanResult> ScanDetailedAsync(string containerId, CancellationToken ct = default, long? hostId = null)
    {
        var client = hostId.HasValue
            ? await _factory.GetAsync(hostId.Value, ct).ConfigureAwait(false)
            : await _factory.GetDefaultAsync(ct).ConfigureAwait(false);
        var packages = new List<(string Name, string Version, string Ecosystem)>();
        string? ecosystem = null;

        try
        {
            var dpkg = await client.ReadArchiveFileAsync(containerId, "/var/lib/dpkg/status", ct).ConfigureAwait(false);
            packages.AddRange(ParseDpkg(Encoding.UTF8.GetString(dpkg)));
            if (packages.Count > 0) ecosystem = "Debian";
        }
        catch (Exception ex) { _log.LogDebug(ex, "dpkg inventory unavailable for {Id}.", containerId); }

        if (packages.Count == 0)
        {
            try
            {
                var apk = await client.ReadArchiveFileAsync(containerId, "/lib/apk/db/installed", ct).ConfigureAwait(false);
                packages.AddRange(ParseApk(Encoding.UTF8.GetString(apk)));
                if (packages.Count > 0) ecosystem = "Alpine";
            }
            catch (Exception ex) { _log.LogDebug(ex, "apk inventory unavailable for {Id}.", containerId); }
        }

        if (packages.Count == 0)
        {
            return new CveScanResult(
                InventoryFound: false,
                PackagesScanned: 0,
                Ecosystem: null,
                Reason: "No supported package database found (/var/lib/dpkg/status or /lib/apk/db/installed); image may be distroless or use an unsupported package manager.",
                Findings: new List<CveFinding>());
        }

        var queries = packages.Select(p => new
        {
            package = new { name = p.Name, ecosystem = p.Ecosystem },
            version = p.Version
        }).ToArray();

        var http = _http.CreateClient("osv");
        using var resp = await http.PostAsync("https://api.osv.dev/v1/querybatch",
            new StringContent(JsonSerializer.Serialize(new { queries }), Encoding.UTF8, "application/json"), ct)
            .ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
        {
            _log.LogWarning("OSV.dev batch query returned {Status}.", resp.StatusCode);
            return new CveScanResult(
                InventoryFound: true,
                PackagesScanned: packages.Count,
                Ecosystem: ecosystem,
                Reason: $"OSV.dev batch query failed (HTTP {(int)resp.StatusCode}).",
                Findings: new List<CveFinding>());
        }

        var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        using var doc = JsonDocument.Parse(body);
        var findings = new List<CveFinding>();
        if (doc.RootElement.TryGetProperty("results", out var results))
        {
            int i = 0;
            foreach (var result in results.EnumerateArray())
            {
                if (i >= packages.Count) break;
                var pkg = packages[i++];
                if (!result.TryGetProperty("vulns", out var vulns)) continue;
                foreach (var vuln in vulns.EnumerateArray())
                {
                    findings.Add(new CveFinding(
                        vuln.TryGetProperty("id", out var id) ? id.GetString() ?? "?" : "?",
                        pkg.Name,
                        pkg.Version,
                        vuln.TryGetProperty("summary", out var s) ? s.GetString() : null,
                        ExtractOsvSeverity(vuln)));
                }
            }
        }
        return new CveScanResult(
            InventoryFound: true,
            PackagesScanned: packages.Count,
            Ecosystem: ecosystem,
            Reason: null,
            Findings: findings);
    }

    private static string? ExtractOsvSeverity(JsonElement vuln)
    {
        if (vuln.TryGetProperty("database_specific", out var dbSpec) && dbSpec.ValueKind == JsonValueKind.Object
            && dbSpec.TryGetProperty("severity", out var dbSev) && dbSev.ValueKind == JsonValueKind.String)
        {
            var normalized = NormalizeSeverityLabel(dbSev.GetString());
            if (normalized is not null) return normalized;
        }
        if (vuln.TryGetProperty("severity", out var sev) && sev.ValueKind == JsonValueKind.Array)
        {
            foreach (var entry in sev.EnumerateArray())
            {
                if (!entry.TryGetProperty("score", out var sc) || sc.ValueKind != JsonValueKind.String) continue;
                var raw = sc.GetString();
                if (string.IsNullOrWhiteSpace(raw)) continue;
                if (double.TryParse(raw, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var numeric))
                    return numeric >= 9.0 ? "CRITICAL" : numeric >= 7.0 ? "HIGH" : numeric >= 4.0 ? "MEDIUM" : "LOW";
                var normalized = NormalizeSeverityLabel(raw);
                if (normalized is not null) return normalized;
                return raw;
            }
        }
        return null;
    }

    private static string? NormalizeSeverityLabel(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var upper = raw.Trim().ToUpperInvariant();
        if (upper is "CRITICAL" or "HIGH" or "MEDIUM" or "LOW") return upper;
        if (upper == "MODERATE") return "MEDIUM";
        return null;
    }

    private static IEnumerable<(string Name, string Version, string Ecosystem)> ParseDpkg(string status)
    {
        string? name = null, version = null;
        foreach (var raw in status.Split('\n'))
        {
            if (raw.Length == 0)
            {
                if (name is not null && version is not null) yield return (name, version, "Debian");
                name = version = null;
                continue;
            }
            if (raw.StartsWith("Package:", StringComparison.Ordinal)) name = raw[8..].Trim();
            else if (raw.StartsWith("Version:", StringComparison.Ordinal)) version = raw[8..].Trim();
        }
        if (name is not null && version is not null) yield return (name, version, "Debian");
    }

    private static IEnumerable<(string Name, string Version, string Ecosystem)> ParseApk(string installed)
    {
        string? name = null, version = null;
        foreach (var raw in installed.Split('\n'))
        {
            if (raw.Length == 0)
            {
                if (name is not null && version is not null) yield return (name, version, "Alpine");
                name = version = null;
                continue;
            }
            if (raw.StartsWith("P:", StringComparison.Ordinal)) name = raw[2..].Trim();
            else if (raw.StartsWith("V:", StringComparison.Ordinal)) version = raw[2..].Trim();
        }
        if (name is not null && version is not null) yield return (name, version, "Alpine");
    }
}

public sealed record CveFinding(string Id, string Package, string Version, string? Summary, string? Severity);

public sealed record DockerExecResult(int ExitCode, string Stdout, string Stderr, string Output, bool TimedOut, bool Truncated);

/// <summary>Wraps an HTTP response content stream and disposes the owning response/request when closed.</summary>
internal sealed class ResponseOwningStream : Stream
{
    private readonly Stream _inner;
    private readonly HttpResponseMessage _response;
    private readonly HttpRequestMessage? _request;
    private int _disposed;

    public ResponseOwningStream(Stream inner, HttpResponseMessage response, HttpRequestMessage? request)
    {
        _inner = inner;
        _response = response;
        _request = request;
    }

    public override bool CanRead => _inner.CanRead;
    public override bool CanSeek => _inner.CanSeek;
    public override bool CanWrite => _inner.CanWrite;
    public override long Length => _inner.Length;
    public override long Position { get => _inner.Position; set => _inner.Position = value; }
    public override void Flush() => _inner.Flush();
    public override Task FlushAsync(CancellationToken ct) => _inner.FlushAsync(ct);
    public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);
    public override int Read(Span<byte> buffer) => _inner.Read(buffer);
    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct) => _inner.ReadAsync(buffer, offset, count, ct);
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default) => _inner.ReadAsync(buffer, ct);
    public override long Seek(long offset, SeekOrigin origin) => _inner.Seek(offset, origin);
    public override void SetLength(long value) => _inner.SetLength(value);
    public override void Write(byte[] buffer, int offset, int count) => _inner.Write(buffer, offset, count);
    public override void Write(ReadOnlySpan<byte> buffer) => _inner.Write(buffer);
    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken ct) => _inner.WriteAsync(buffer, offset, count, ct);
    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default) => _inner.WriteAsync(buffer, ct);

    protected override void Dispose(bool disposing)
    {
        if (disposing && Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _inner.Dispose();
            _response.Dispose();
            _request?.Dispose();
        }
        base.Dispose(disposing);
    }

    public override async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            await _inner.DisposeAsync().ConfigureAwait(false);
            _response.Dispose();
            _request?.Dispose();
        }
        await base.DisposeAsync().ConfigureAwait(false);
    }
}
