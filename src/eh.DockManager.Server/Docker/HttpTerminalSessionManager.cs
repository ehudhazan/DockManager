// File: src/eh.DockManager.Server/Docker/HttpTerminalSessionManager.cs
using System.Collections.Concurrent;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using eh.DockManager.Server.Kubernetes;
using eh.DockManager.Server.Models;

namespace eh.DockManager.Server.Docker;

public sealed record TerminalOutputChunk(long Seq, string Base64Data);

/// <summary>
/// Manages interactive container and pod shell sessions bridged over HTTP-SSE or HTTP long-poll
/// when corporate firewalls/proxies block browser WebSocket upgrades.
/// </summary>
public sealed class HttpTerminalSessionManager : IDisposable
{
    private const int MaxConcurrentSessions = 32;
    private static readonly TimeSpan IdleTimeout = TimeSpan.FromMinutes(15);

    private readonly ConcurrentDictionary<string, HttpTerminalSession> _sessions = new();
    private readonly Timer _sweepTimer;

    public HttpTerminalSessionManager()
    {
        _sweepTimer = new Timer(_ => SweepIdle(), null, TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(1));
    }

    public async Task<HttpTerminalSession> CreateDockerSessionAsync(
        long ownerUserId,
        DockerSocketClient client,
        string containerId,
        string[] command,
        CancellationToken ct)
    {
        EnforceCapacity(ownerUserId);
        var session = await client.CreateExecAsync(containerId, command, tty: true, ct: ct).ConfigureAwait(false);
        var hijack = await client.StartExecAsync(session, ct).ConfigureAwait(false);
        var label = string.Join(' ', command);
        var id = NewSessionId();
        var termSession = new HttpTerminalSession(id, ownerUserId, label, hijack, upstreamWs: null, () => _sessions.TryRemove(id, out _));
        _sessions[id] = termSession;
        termSession.StartPump();
        return termSession;
    }

    public async Task<HttpTerminalSession> CreateK8sSessionAsync(
        long ownerUserId,
        KubeClusterService kube,
        KubeCluster cluster,
        string ns,
        string pod,
        string? container,
        string[] command,
        CancellationToken ct)
    {
        EnforceCapacity(ownerUserId);
        var upstream = await kube.ExecAsync(cluster, pod, ns, container, command, ct).ConfigureAwait(false);
        var label = $"{cluster.Name}/{ns}/{pod}";
        var id = NewSessionId();
        var termSession = new HttpTerminalSession(id, ownerUserId, label, dockerStream: null, upstreamWs: upstream, () => _sessions.TryRemove(id, out _));
        _sessions[id] = termSession;
        termSession.StartPump();
        return termSession;
    }

    public bool TryGetOwned(string sessionId, long ownerUserId, out HttpTerminalSession? session)
    {
        if (_sessions.TryGetValue(sessionId, out var found) && found.OwnerUserId == ownerUserId)
        {
            found.Touch();
            session = found;
            return true;
        }
        session = null;
        return false;
    }

    public async Task<bool> CloseAsync(string sessionId, long ownerUserId)
    {
        if (!_sessions.TryGetValue(sessionId, out var found) || found.OwnerUserId != ownerUserId)
            return false;
        _sessions.TryRemove(sessionId, out _);
        await found.DisposeAsync().ConfigureAwait(false);
        return true;
    }

    public int ActiveCount => _sessions.Count;

    private void EnforceCapacity(long ownerUserId)
    {
        if (_sessions.Count < MaxConcurrentSessions) return;
        // Reclaim oldest closed session, then oldest owned session, else fail cleanly.
        var candidate = _sessions.Values
            .OrderByDescending(s => s.IsClosed)
            .ThenBy(s => s.OwnerUserId == ownerUserId ? 0 : 1)
            .ThenBy(s => s.LastActivityAt)
            .FirstOrDefault();
        if (candidate is not null && (candidate.IsClosed || candidate.OwnerUserId == ownerUserId))
        {
            if (_sessions.TryRemove(candidate.SessionId, out var removed))
                _ = removed.DisposeAsync();
            return;
        }
        throw new InvalidOperationException("Maximum concurrent HTTP fallback terminal sessions reached. Close an existing tab first.");
    }

    private void SweepIdle()
    {
        var cutoff = DateTimeOffset.UtcNow - IdleTimeout;
        foreach (var kv in _sessions)
        {
            if (kv.Value.LastActivityAt < cutoff || (kv.Value.IsClosed && kv.Value.LastActivityAt < DateTimeOffset.UtcNow.AddMinutes(-2)))
            {
                if (_sessions.TryRemove(kv.Key, out var removed))
                    _ = removed.DisposeAsync();
            }
        }
    }

    private static string NewSessionId()
        => Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant();

    public void Dispose()
    {
        _sweepTimer.Dispose();
        foreach (var s in _sessions.Values)
            _ = s.DisposeAsync();
        _sessions.Clear();
    }
}

/// <summary>Buffered bi-directional terminal bridge backed by either a Docker exec stream or Kubernetes exec WebSocket.</summary>
public sealed class HttpTerminalSession : IAsyncDisposable
{
    private const int MaxBufferedChunks = 256;
    private readonly Stream? _dockerStream;
    private readonly WebSocket? _upstreamWs;
    private readonly Action _onCloseCallback;
    private readonly object _gate = new();
    private readonly LinkedList<(long Seq, byte[] Data)> _buffer = new();
    private readonly List<TaskCompletionSource<bool>> _waiters = new();
    private readonly CancellationTokenSource _cts = new();

    private long _nextSeq = 1;
    private bool _disposed;

    public string SessionId { get; }
    public long OwnerUserId { get; }
    public string Label { get; }
    public DateTimeOffset CreatedAt { get; } = DateTimeOffset.UtcNow;
    public DateTimeOffset LastActivityAt { get; private set; } = DateTimeOffset.UtcNow;
    public bool IsClosed { get; private set; }

    internal HttpTerminalSession(
        string sessionId,
        long ownerUserId,
        string label,
        Stream? dockerStream,
        WebSocket? upstreamWs,
        Action onCloseCallback)
    {
        SessionId = sessionId;
        OwnerUserId = ownerUserId;
        Label = label;
        _dockerStream = dockerStream;
        _upstreamWs = upstreamWs;
        _onCloseCallback = onCloseCallback;
    }

    public void Touch() => LastActivityAt = DateTimeOffset.UtcNow;

    internal void StartPump()
    {
        _ = Task.Run(PumpLoopAsync);
    }

    private readonly SemaphoreSlim _writeGate = new(1, 1);

    public async Task WriteInputAsync(ReadOnlyMemory<byte> bytes, CancellationToken ct)
    {
        if (IsClosed || _disposed) throw new InvalidOperationException("Terminal session is closed.");
        Touch();
        await _writeGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (IsClosed || _disposed) throw new InvalidOperationException("Terminal session is closed.");
            if (_dockerStream is not null)
            {
                await _dockerStream.WriteAsync(bytes, ct).ConfigureAwait(false);
                await _dockerStream.FlushAsync(ct).ConfigureAwait(false);
            }
            else if (_upstreamWs is not null && _upstreamWs.State == WebSocketState.Open)
            {
                var framed = new byte[bytes.Length + 1];
                framed[0] = 0; // K8s v4 stdin channel
                bytes.Span.CopyTo(framed.AsSpan(1));
                await _upstreamWs.SendAsync(framed, WebSocketMessageType.Binary, true, ct).ConfigureAwait(false);
            }
        }
        finally
        {
            _writeGate.Release();
        }
    }

    public async Task<(List<TerminalOutputChunk> Chunks, bool Closed)> ReadChunksAsync(
        long afterSeq, TimeSpan waitTimeout, CancellationToken ct)
    {
        Touch();
        TaskCompletionSource<bool>? waiter = null;

        lock (_gate)
        {
            var ready = CollectLocked(afterSeq);
            if (ready.Count > 0 || IsClosed)
                return (ready, IsClosed);

            waiter = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            _waiters.Add(waiter);
        }

        try
        {
            using var delayCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            delayCts.CancelAfter(waitTimeout);
            await waiter.Task.WaitAsync(delayCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            // Poll timeout elapsed naturally.
        }
        finally
        {
            lock (_gate) { _waiters.Remove(waiter); }
        }

        lock (_gate)
        {
            return (CollectLocked(afterSeq), IsClosed);
        }
    }

    private List<TerminalOutputChunk> CollectLocked(long afterSeq)
    {
        var list = new List<TerminalOutputChunk>();
        foreach (var item in _buffer)
        {
            if (item.Seq > afterSeq)
                list.Add(new TerminalOutputChunk(item.Seq, Convert.ToBase64String(item.Data)));
        }
        return list;
    }

    private void EnqueueChunk(byte[] data)
    {
        List<TaskCompletionSource<bool>> toWake;
        lock (_gate)
        {
            if (_disposed) return;
            _buffer.AddLast((_nextSeq++, data));
            while (_buffer.Count > MaxBufferedChunks)
                _buffer.RemoveFirst();
            toWake = _waiters.ToList();
            _waiters.Clear();
        }
        foreach (var w in toWake) w.TrySetResult(true);
    }

    private void MarkClosed()
    {
        List<TaskCompletionSource<bool>> toWake;
        lock (_gate)
        {
            IsClosed = true;
            toWake = _waiters.ToList();
            _waiters.Clear();
        }
        foreach (var w in toWake) w.TrySetResult(true);
    }

    private async Task PumpLoopAsync()
    {
        var buffer = new byte[16384];
        var first = true;
        try
        {
            if (_dockerStream is not null)
            {
                while (!_cts.IsCancellationRequested)
                {
                    var read = await _dockerStream.ReadAsync(buffer, _cts.Token).ConfigureAwait(false);
                    if (read <= 0) break;
                    if (first)
                    {
                        first = false;
                        var preview = Encoding.UTF8.GetString(buffer, 0, read);
                        if (LooksLikeExecError(preview))
                        {
                            EnqueueChunk(Encoding.UTF8.GetBytes(FormatNoShellError(preview, Label)));
                            break;
                        }
                    }
                    var copy = new byte[read];
                    Buffer.BlockCopy(buffer, 0, copy, 0, read);
                    EnqueueChunk(copy);
                }
            }
            else if (_upstreamWs is not null)
            {
                while (_upstreamWs.State == WebSocketState.Open && !_cts.IsCancellationRequested)
                {
                    var res = await _upstreamWs.ReceiveAsync(buffer, _cts.Token).ConfigureAwait(false);
                    if (res.MessageType == WebSocketMessageType.Close) break;
                    if (res.Count <= 1) continue;
                    var payload = new byte[res.Count - 1];
                    Buffer.BlockCopy(buffer, 1, payload, 0, res.Count - 1);
                    EnqueueChunk(payload);
                }
            }
        }
        catch (Exception)
        {
            // Stream/WebSocket ended or canceled.
        }
        finally
        {
            MarkClosed();
        }
    }

    private static bool LooksLikeExecError(string text)
        => text.Contains("exec failed", StringComparison.OrdinalIgnoreCase)
        || text.Contains("no such file or directory", StringComparison.OrdinalIgnoreCase)
        || text.Contains("executable file not found", StringComparison.OrdinalIgnoreCase)
        || text.Contains("stat /bin", StringComparison.OrdinalIgnoreCase);

    private static string FormatNoShellError(string raw, string label)
    {
        var noShell = raw.Contains("no such file or directory", StringComparison.OrdinalIgnoreCase)
            || raw.Contains("executable file not found", StringComparison.OrdinalIgnoreCase)
            || raw.Contains("stat /bin", StringComparison.OrdinalIgnoreCase);
        var trimmed = raw.Length > 500 ? raw[..500] + "\u2026" : raw;
        return $"\r\n\x1b[33m[exec] {(noShell ? "No usable shell was found in this container." : $"Could not start `{label}`.")}\x1b[0m\r\n" +
               (noShell ? "Try /bin/bash, /bin/ash, or /bin/busybox sh, or use Inspect -> Files.\r\n" : string.Empty) +
               $"\x1b[90m{trimmed.Replace("\r", string.Empty)}\x1b[0m\r\n";
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed) return;
        _disposed = true;
        MarkClosed();
        _onCloseCallback();
        _cts.Cancel();
        _cts.Dispose();
        if (_dockerStream is IAsyncDisposable asyncStream)
        {
            try { await asyncStream.DisposeAsync().ConfigureAwait(false); } catch { }
        }
        else if (_dockerStream is not null)
        {
            try { _dockerStream.Dispose(); } catch { }
        }
        if (_upstreamWs is not null)
        {
            try
            {
                if (_upstreamWs.State == WebSocketState.Open)
                    await _upstreamWs.CloseAsync(WebSocketCloseStatus.NormalClosure, "closed", CancellationToken.None).ConfigureAwait(false);
            }
            catch { }
            _upstreamWs.Dispose();
        }
    }
}
