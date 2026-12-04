// File: src/eh.DockManager.Server/Ai/LlmAssistantService.cs
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using eh.DockManager.Server.Data;
using eh.DockManager.Server.Docker;
using eh.DockManager.Server.McpAndWebhooks;
using eh.DockManager.Server.Models;
using eh.DockManager.Server.Security;
using eh.DockManager.Server.Stacks;

namespace eh.DockManager.Server.Ai;

public sealed record AiPageContext(
    string? View,
    long? HostId = null,
    long? ClusterId = null,
    string? SelectedStack = null,
    string? SelectedContainer = null,
    string? SelectedApp = null,
    string? MonitorTab = null,
    string? ClientSummary = null);

public sealed record AiInputMessage(string Role, string Content);

public sealed record AiToolTraceItem(
    string Name,
    string ArgumentsJson,
    bool IsError,
    bool ApprovedByUser,
    string OutputPreview);

public sealed record AiPendingToolCallDto(
    string Token,
    string ToolName,
    string Resource,
    string Action,
    bool IsDestructive,
    string ArgumentsJson,
    string Summary);

public sealed record AiTurnUsageDto(
    int PromptTokens,
    int CompletionTokens,
    int CachedTokens,
    int TotalTokens,
    bool IsEstimated,
    int LlmCalls,
    long LatencyMs);

public sealed record AiChatResponse(
    bool Ok,
    string? Reply,
    string? ProviderName,
    string? Model,
    List<AiToolTraceItem> ToolTrace,
    AiPendingToolCallDto? PendingToolCall = null,
    string? Error = null,
    AiTurnUsageDto? Usage = null);

public sealed record AiProviderTestResult(bool Ok, long LatencyMs, string? Model, string Message);

/// <summary>
/// Pure C# AWS Signature Version 4 request signer for Amazon Bedrock Runtime (<c>bedrock</c> service).
/// Requires zero external AWS SDK NuGet packages.
/// </summary>
public static class AwsSigV4Signer
{
    public static void SignRequest(
        HttpRequestMessage request,
        byte[] bodyBytes,
        string region,
        string service,
        string accessKeyId,
        string secretAccessKey,
        string? sessionToken = null,
        DateTimeOffset? utcNowOverride = null)
    {
        var now = (utcNowOverride ?? DateTimeOffset.UtcNow).ToUniversalTime();
        var amzDate = now.ToString("yyyyMMddTHHmmssZ", CultureInfo.InvariantCulture);
        var dateStamp = now.ToString("yyyyMMdd", CultureInfo.InvariantCulture);
        var uri = request.RequestUri ?? throw new InvalidOperationException("Request URI is required for AWS SigV4.");
        var hostHeader = uri.IsDefaultPort ? uri.Host : $"{uri.Host}:{uri.Port}";
        var payloadHash = Sha256Hex(bodyBytes);

        request.Headers.Host = hostHeader;
        request.Headers.Remove("x-amz-date");
        request.Headers.TryAddWithoutValidation("x-amz-date", amzDate);
        request.Headers.Remove("x-amz-content-sha256");
        request.Headers.TryAddWithoutValidation("x-amz-content-sha256", payloadHash);
        if (!string.IsNullOrWhiteSpace(sessionToken))
        {
            request.Headers.Remove("x-amz-security-token");
            request.Headers.TryAddWithoutValidation("x-amz-security-token", sessionToken.Trim());
        }

        var canonicalUri = CanonicalizePath(uri.AbsolutePath);
        var canonicalQuery = CanonicalizeQuery(uri.Query);

        var headers = new SortedDictionary<string, string>(StringComparer.Ordinal)
        {
            ["content-type"] = request.Content?.Headers.ContentType?.ToString() ?? "application/json",
            ["host"] = hostHeader,
            ["x-amz-content-sha256"] = payloadHash,
            ["x-amz-date"] = amzDate
        };
        if (!string.IsNullOrWhiteSpace(sessionToken))
            headers["x-amz-security-token"] = sessionToken.Trim();

        var canonicalHeaders = string.Concat(headers.Select(kv => $"{kv.Key}:{kv.Value}\n"));
        var signedHeaders = string.Join(';', headers.Keys);

        var canonicalRequest = string.Join('\n',
            request.Method.Method,
            canonicalUri,
            canonicalQuery,
            canonicalHeaders,
            signedHeaders,
            payloadHash);

        var credentialScope = $"{dateStamp}/{region}/{service}/aws4_request";
        var stringToSign = string.Join('\n',
            "AWS4-HMAC-SHA256",
            amzDate,
            credentialScope,
            Sha256Hex(Encoding.UTF8.GetBytes(canonicalRequest)));

        var kDate = HmacSha256(Encoding.UTF8.GetBytes("AWS4" + secretAccessKey), dateStamp);
        var kRegion = HmacSha256(kDate, region);
        var kService = HmacSha256(kRegion, service);
        var kSigning = HmacSha256(kService, "aws4_request");
        var signature = Convert.ToHexString(HmacSha256(kSigning, stringToSign)).ToLowerInvariant();

        request.Headers.Remove("Authorization");
        request.Headers.TryAddWithoutValidation(
            "Authorization",
            $"AWS4-HMAC-SHA256 Credential={accessKeyId}/{credentialScope}, SignedHeaders={signedHeaders}, Signature={signature}");
    }

    private static string CanonicalizePath(string absolutePath)
    {
        if (string.IsNullOrEmpty(absolutePath) || absolutePath == "/") return "/";
        var segments = absolutePath.Split('/');
        return string.Join('/', segments.Select(AwsUriEncode));
    }

    private static string CanonicalizeQuery(string rawQuery)
    {
        if (string.IsNullOrWhiteSpace(rawQuery) || rawQuery == "?") return string.Empty;
        var q = rawQuery.TrimStart('?');
        var pairs = q.Split('&', StringSplitOptions.RemoveEmptyEntries)
            .Select(p =>
            {
                var idx = p.IndexOf('=');
                var k = idx >= 0 ? Uri.UnescapeDataString(p[..idx]) : Uri.UnescapeDataString(p);
                var v = idx >= 0 ? Uri.UnescapeDataString(p[(idx + 1)..]) : string.Empty;
                return (Key: AwsUriEncode(k), Val: AwsUriEncode(v));
            })
            .OrderBy(x => x.Key, StringComparer.Ordinal)
            .ThenBy(x => x.Val, StringComparer.Ordinal);
        return string.Join('&', pairs.Select(p => $"{p.Key}={p.Val}"));
    }

    internal static string AwsUriEncode(string value)
    {
        var sb = new StringBuilder(value.Length);
        foreach (var b in Encoding.UTF8.GetBytes(value))
        {
            if ((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
                || b == '_' || b == '-' || b == '~' || b == '.')
                sb.Append((char)b);
            else
                sb.Append('%').Append(b.ToString("X2", CultureInfo.InvariantCulture));
        }
        return sb.ToString();
    }

    private static string Sha256Hex(byte[] bytes)
        => Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();

    private static byte[] HmacSha256(byte[] key, string data)
    {
        using var mac = new HMACSHA256(key);
        return mac.ComputeHash(Encoding.UTF8.GetBytes(data));
    }
}

/// <summary>
/// Contextual AI assistant backed by BYOK LLM providers (OpenAI, Anthropic, Gemini, OpenRouter,
/// LiteLLM, Ollama, Amazon Bedrock) with scoped MCP read/write bridging and human confirmation gates.
/// </summary>
public sealed class LlmAssistantService
{
    private readonly SqliteWalStore _store;
    private readonly CryptoVault _vault;
    private readonly IHttpClientFactory _httpFactory;
    private readonly McpServer _mcp;
    private readonly RbacService _rbac;
    private readonly RecommendationsEngine _recommendations;
    private readonly ComposeStackService _compose;
    private readonly HostMetricsCollector _hostMetrics;
    private readonly SelfUpdateService _selfUpdate;
    private readonly ILogger<LlmAssistantService> _log;

    private const string GuardrailsSettingKey = "ai.guardrails";
    private static readonly Regex SecretTokenRegex = new(
        @"(?<tok>ehdm_[A-Za-z0-9_\-]{12,}|sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{16,}|AKIA[0-9A-Z]{16})",
        RegexOptions.Compiled);
    private static readonly Regex BearerTokenRegex = new(
        @"Bearer\s+[A-Za-z0-9\._\-]{16,}",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);
    private static readonly Regex PemBlockRegex = new(
        @"-----BEGIN [A-Z0-9 ]+-----[\s\S]*?-----END [A-Z0-9 ]+-----",
        RegexOptions.Compiled);

    private readonly ConcurrentDictionary<string, PendingExecution> _pending = new();

    private sealed record NormalizedToolCall(string Id, string Name, JsonObject Arguments);
    private sealed record TokenCounts(int PromptTokens, int CompletionTokens, int CachedTokens, int TotalTokens, bool IsEstimated);
    private sealed record NormalizedTurn(string Text, List<NormalizedToolCall> ToolCalls, TokenCounts Usage);

    private sealed record ConversationTurn(
        string Role,
        string? Text = null,
        List<NormalizedToolCall>? ToolCalls = null,
        string? ToolCallId = null,
        string? ToolName = null,
        string? ToolResult = null);

    private sealed record PendingExecution(
        string Token,
        long UserId,
        string Username,
        long ProviderId,
        string ToolName,
        string Resource,
        string Action,
        bool IsDestructive,
        JsonObject Arguments,
        AiPageContext Context,
        string SystemPrompt,
        List<ConversationTurn> History,
        List<AiToolTraceItem> Trace,
        JsonArray PermittedTools,
        McpApiKey SyntheticKey,
        DateTimeOffset ExpiresAt);

    public LlmAssistantService(
        SqliteWalStore store,
        CryptoVault vault,
        IHttpClientFactory httpFactory,
        McpServer mcp,
        RbacService rbac,
        RecommendationsEngine recommendations,
        ComposeStackService compose,
        HostMetricsCollector hostMetrics,
        SelfUpdateService selfUpdate,
        ILogger<LlmAssistantService> log)
    {
        _store = store;
        _vault = vault;
        _httpFactory = httpFactory;
        _mcp = mcp;
        _rbac = rbac;
        _recommendations = recommendations;
        _compose = compose;
        _hostMetrics = hostMetrics;
        _selfUpdate = selfUpdate;
        _log = log;
    }

    public static async Task<(bool Allowed, string? Error)> ValidateProviderUrlAsync(string? rawUrl, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(rawUrl)) return (true, null);
        var (ok, err) = await UrlSecurity.ValidateOutboundUrlAsync(rawUrl, allowPrivateNetworks: true, ct).ConfigureAwait(false);
        if (!ok) return (false, err);

        var uri = new Uri(rawUrl.Trim());
        var host = uri.Host.Trim().ToLowerInvariant();
        if (host is "metadata.google.internal" or "metadata" or "169.254.169.254" or "fd00:ec2::254")
            return (false, "Cloud metadata endpoints are blocked for security.");

        if (IPAddress.TryParse(host, out var ip))
        {
            if (IsLinkLocalOrMetadata(ip))
                return (false, "Link-local / cloud metadata IP addresses are blocked.");
        }
        else
        {
            try
            {
                var addrs = await Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false);
                if (addrs.Any(IsLinkLocalOrMetadata))
                    return (false, "Provider URL resolves to a blocked link-local / metadata IP address.");
            }
            catch { }
        }
        return (true, null);
    }

    private static bool IsLinkLocalOrMetadata(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        if (ip.AddressFamily == AddressFamily.InterNetwork && b[0] == 169 && b[1] == 254) return true;
        if (ip.AddressFamily == AddressFamily.InterNetworkV6 && ip.IsIPv6LinkLocal) return true;
        if (ip.ToString().Equals("fd00:ec2::254", StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    public async Task<AiProviderTestResult> TestProviderAsync(
        long providerId,
        CancellationToken ct,
        long userId = 0,
        string? username = null)
    {
        var provider = await _store.GetLlmProviderByIdAsync(providerId, ct).ConfigureAwait(false);
        if (provider is null) return new AiProviderTestResult(false, 0, null, "Provider not found.");

        var sw = Stopwatch.StartNew();
        try
        {
            var history = new List<ConversationTurn>
            {
                new("user", "Reply with exactly: OK")
            };
            var turn = await InvokeLlmAsync(provider, "You are a connectivity test probe.", history, new JsonArray(), 256, ct)
                .ConfigureAwait(false);
            sw.Stop();
            await TryRecordUsageAsync(new AiTokenUsageRecord
            {
                UserId = userId,
                Username = string.IsNullOrWhiteSpace(username) ? "system" : username,
                ProviderId = provider.Id,
                ProviderName = provider.Name,
                ProviderKind = provider.Kind,
                Model = provider.Model,
                Operation = "test",
                View = "ai",
                PromptTokens = turn.Usage.PromptTokens,
                CompletionTokens = turn.Usage.CompletionTokens,
                CachedTokens = turn.Usage.CachedTokens,
                TotalTokens = turn.Usage.TotalTokens,
                IsEstimated = turn.Usage.IsEstimated,
                LlmCalls = 1,
                ToolCalls = 0,
                LatencyMs = sw.ElapsedMilliseconds,
                Success = true,
                Timestamp = DateTimeOffset.UtcNow
            }, ct).ConfigureAwait(false);
            var preview = turn.Text.Trim();
            if (preview.Length > 120) preview = preview[..120] + "...";
            return new AiProviderTestResult(true, sw.ElapsedMilliseconds, provider.Model,
                string.IsNullOrWhiteSpace(preview) ? "Connected successfully." : $"Connected ({preview})");
        }
        catch (Exception ex)
        {
            sw.Stop();
            await TryRecordUsageAsync(new AiTokenUsageRecord
            {
                UserId = userId,
                Username = string.IsNullOrWhiteSpace(username) ? "system" : username,
                ProviderId = provider.Id,
                ProviderName = provider.Name,
                ProviderKind = provider.Kind,
                Model = provider.Model,
                Operation = "test",
                View = "ai",
                LlmCalls = 1,
                LatencyMs = sw.ElapsedMilliseconds,
                Success = false,
                Error = Truncate(ex.Message, 300),
                Timestamp = DateTimeOffset.UtcNow
            }, ct).ConfigureAwait(false);
            return new AiProviderTestResult(false, sw.ElapsedMilliseconds, provider.Model, ex.Message);
        }
    }

    private async Task TryRecordUsageAsync(AiTokenUsageRecord rec, CancellationToken ct)
    {
        try
        {
            await _store.AddAiUsageAsync(rec, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Failed to persist AI token usage telemetry.");
        }
    }

    private async Task<AiChatResponse?> CheckTokenBudgetsAsync(
        User user,
        AiGuardrailsConfig guardrails,
        string view,
        string operation,
        LlmProviderConfig? provider,
        CancellationToken ct)
    {
        var nowUtc = DateTimeOffset.UtcNow;
        var utcDayStart = new DateTimeOffset(nowUtc.Year, nowUtc.Month, nowUtc.Day, 0, 0, 0, TimeSpan.Zero);
        var utcMonthStart = new DateTimeOffset(nowUtc.Year, nowUtc.Month, 1, 0, 0, 0, TimeSpan.Zero);

        string? limitReason = null;
        if (guardrails.DailyTokenBudgetOrg > 0)
        {
            var orgToday = await _store.GetAiTokenTotalsAsync(utcDayStart, null, ct).ConfigureAwait(false);
            if (orgToday >= guardrails.DailyTokenBudgetOrg)
                limitReason = $"Organization daily AI token budget exceeded ({orgToday:N0} / {guardrails.DailyTokenBudgetOrg:N0} tokens UTC today).";
        }
        if (limitReason is null && guardrails.DailyTokenBudgetPerUser > 0)
        {
            var userToday = await _store.GetAiTokenTotalsAsync(utcDayStart, user.Id, ct).ConfigureAwait(false);
            if (userToday >= guardrails.DailyTokenBudgetPerUser)
                limitReason = $"Your daily AI token budget exceeded ({userToday:N0} / {guardrails.DailyTokenBudgetPerUser:N0} tokens UTC today).";
        }
        if (limitReason is null && guardrails.MonthlyTokenBudgetOrg > 0)
        {
            var orgMonth = await _store.GetAiTokenTotalsAsync(utcMonthStart, null, ct).ConfigureAwait(false);
            if (orgMonth >= guardrails.MonthlyTokenBudgetOrg)
                limitReason = $"Organization monthly AI token budget exceeded ({orgMonth:N0} / {guardrails.MonthlyTokenBudgetOrg:N0} tokens UTC this month).";
        }

        if (limitReason is null) return null;

        await TryRecordUsageAsync(new AiTokenUsageRecord
        {
            UserId = user.Id,
            Username = user.Username,
            ProviderId = provider?.Id,
            ProviderName = provider?.Name ?? string.Empty,
            ProviderKind = provider?.Kind ?? LlmProviderKind.OpenAI,
            Model = provider?.Model ?? string.Empty,
            Operation = operation,
            View = string.IsNullOrWhiteSpace(view) ? "dashboard" : view,
            LlmCalls = 0,
            ToolCalls = 0,
            Success = false,
            Error = limitReason,
            Timestamp = DateTimeOffset.UtcNow
        }, ct).ConfigureAwait(false);

        await _store.AddAuditAsync(new AuditLog
        {
            Actor = ActorKind.WebUi,
            ActorDetail = user.Username,
            Action = "ai.budget_exceeded",
            Target = provider?.Name ?? "ai.guardrails",
            Detail = limitReason,
            Success = false,
            Timestamp = DateTimeOffset.UtcNow
        }, ct).ConfigureAwait(false);

        return new AiChatResponse(false, null, provider?.Name, provider?.Model, new List<AiToolTraceItem>(), Error: limitReason);
    }

    public async Task<AiGuardrailsConfig> GetGuardrailsAsync(CancellationToken ct = default)
    {
        var raw = await _store.GetConfigAsync(GuardrailsSettingKey, ct).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(raw)) return new AiGuardrailsConfig();
        try
        {
            var cfg = JsonSerializer.Deserialize<AiGuardrailsConfig>(raw);
            return (cfg ?? new AiGuardrailsConfig()).Normalize();
        }
        catch
        {
            return new AiGuardrailsConfig();
        }
    }

    public async Task<AiGuardrailsConfig> SaveGuardrailsAsync(AiGuardrailsConfig config, CancellationToken ct = default)
    {
        var normalized = config.Normalize();
        var json = JsonSerializer.Serialize(normalized);
        await _store.SetConfigAsync(GuardrailsSettingKey, json, ct).ConfigureAwait(false);
        return normalized;
    }

    public static string RedactSecrets(string input)
    {
        if (string.IsNullOrEmpty(input)) return input;
        var s = PemBlockRegex.Replace(input, "[REDACTED_PRIVATE_KEY]");
        s = BearerTokenRegex.Replace(s, "Bearer [REDACTED]");
        s = SecretTokenRegex.Replace(s, "[REDACTED]");
        return s;
    }

    private static bool IsDestructiveToolCall(string toolName, string action, JsonObject? arguments)
        => action == "delete"
           || toolName is "exec_command" or "rollback_stack" or "rollback_self_update"
               or "restore_backup" or "regenerate_certificate" or "signal_host_process"
           || (toolName == "stack_action" && arguments?["action"]?.ToString() == "down");

    public async Task<AiChatResponse> ChatAsync(
        User user,
        long? providerId,
        List<AiInputMessage> messages,
        AiPageContext pageContext,
        CancellationToken ct)
    {
        PrunePending();
        var guardrails = await GetGuardrailsAsync(ct).ConfigureAwait(false);
        if (!guardrails.Enabled)
        {
            return new AiChatResponse(false, null, null, null, new List<AiToolTraceItem>(),
                Error: "AI Copilot is currently disabled by administrator guardrails (AI & Guardrails -> Master Switch).");
        }
        if (!guardrails.AllowNonAdminUsers && user.Role != UserRole.Admin)
        {
            return new AiChatResponse(false, null, null, null, new List<AiToolTraceItem>(),
                Error: "AI Copilot access is restricted to Administrators by current guardrails.");
        }
        foreach (var msg in messages)
        {
            if ((msg.Content ?? string.Empty).Length > guardrails.MaxPromptChars)
            {
                return new AiChatResponse(false, null, null, null, new List<AiToolTraceItem>(),
                    Error: $"Message exceeds configured AI guardrail prompt limit of {guardrails.MaxPromptChars} characters.");
            }
        }

        if (await CheckTokenBudgetsAsync(user, guardrails, pageContext.View ?? "dashboard", "chat", null, ct).ConfigureAwait(false) is { } budgetBlocked)
            return budgetBlocked;

        var provider = await ResolveProviderAsync(providerId, ct).ConfigureAwait(false);
        if (provider is null)
            return new AiChatResponse(false, null, null, null, new List<AiToolTraceItem>(),
                Error: "No enabled AI/LLM provider is configured. Add one under AI & Guardrails -> Providers.");

        var rbacInfo = await _rbac.ResolveEffectiveAsync(user, ct).ConfigureAwait(false);
        var requestedCap = guardrails.ReadOnlyMode || !provider.AllowToolExecution ? "*:read" : provider.McpScopeCap;
        var capScopes = McpScopes.Parse(requestedCap);
        if (guardrails.ReadOnlyMode)
            capScopes = McpScopes.Parse(McpScopes.IntersectScopes(capScopes, McpScopes.Parse("*:read")));
        var effectiveScopeStr = McpScopes.IntersectScopes(rbacInfo.Scopes, capScopes);
        var syntheticKey = new McpApiKey
        {
            Id = 0,
            Name = $"{user.Username} (AI:{provider.Name})",
            Scopes = effectiveScopeStr,
            Enabled = true
        };

        var permittedTools = await GetContextToolsAsync(syntheticKey, pageContext, guardrails, ct).ConfigureAwait(false);
        var systemPrompt = await BuildSystemPromptAsync(user, rbacInfo, provider, pageContext, permittedTools, guardrails, ct).ConfigureAwait(false);

        var history = new List<ConversationTurn>();
        foreach (var msg in messages.TakeLast(guardrails.MaxMessagesPerConversation))
        {
            var role = string.Equals(msg.Role, "assistant", StringComparison.OrdinalIgnoreCase) ? "assistant" : "user";
            var content = (msg.Content ?? string.Empty).Trim();
            if (guardrails.RedactSecretsInPrompts && content.Length > 0)
                content = RedactSecrets(content);
            if (content.Length > 0) history.Add(new ConversationTurn(role, content));
        }
        if (history.Count == 0)
            return new AiChatResponse(false, null, provider.Name, provider.Model, new List<AiToolTraceItem>(), Error: "Message cannot be empty.");

        return await RunAgentLoopAsync(user, provider, syntheticKey, pageContext, systemPrompt, history,
            new List<AiToolTraceItem>(), permittedTools, guardrails, "chat", ct).ConfigureAwait(false);
    }

    public async Task<AiChatResponse> ConfirmToolCallAsync(
        User user,
        string token,
        bool approved,
        CancellationToken ct)
    {
        PrunePending();
        if (string.IsNullOrWhiteSpace(token) || !_pending.TryRemove(token.Trim(), out var pending) || pending.ExpiresAt < DateTimeOffset.UtcNow)
            return new AiChatResponse(false, null, null, null, new List<AiToolTraceItem>(), Error: "Tool confirmation token expired or not found.");

        if (pending.UserId != user.Id)
            return new AiChatResponse(false, null, null, null, new List<AiToolTraceItem>(), Error: "You cannot confirm another user's AI action.");

        var guardrails = await GetGuardrailsAsync(ct).ConfigureAwait(false);
        if (!guardrails.Enabled)
            return new AiChatResponse(false, null, null, null, pending.Trace, Error: "AI Copilot is currently disabled by guardrails.");

        var provider = await _store.GetLlmProviderByIdAsync(pending.ProviderId, ct).ConfigureAwait(false);
        if (provider is null || !provider.Enabled)
            return new AiChatResponse(false, null, null, null, pending.Trace, Error: "AI provider is no longer available.");

        if (approved && await CheckTokenBudgetsAsync(user, guardrails, pending.Context.View ?? "dashboard", "confirm", provider, ct).ConfigureAwait(false) is { } budgetBlocked)
            return budgetBlocked;

        string toolOutput;
        bool isErr;
        if (approved && (guardrails.ReadOnlyMode
                         || guardrails.BlockedTools.Contains(pending.ToolName, StringComparer.OrdinalIgnoreCase)
                         || (guardrails.BlockDestructiveTools && pending.IsDestructive)))
        {
            toolOutput = JsonSerializer.Serialize(new { blocked = true, message = $"Blocked by current AI guardrail policy ({pending.ToolName})." });
            isErr = true;
            pending.Trace.Add(new AiToolTraceItem(pending.ToolName, pending.Arguments.ToJsonString(), true, false, toolOutput));
        }
        else if (!approved)
        {
            toolOutput = JsonSerializer.Serialize(new { cancelled = true, message = "User denied execution of this action." });
            isErr = true;
            pending.Trace.Add(new AiToolTraceItem(pending.ToolName, pending.Arguments.ToJsonString(), true, false, toolOutput));
        }
        else
        {
            var callId = Guid.NewGuid().ToString("n")[..8];
            var reqDoc = JsonDocument.Parse(new JsonObject
            {
                ["jsonrpc"] = "2.0",
                ["id"] = callId,
                ["method"] = "tools/call",
                ["params"] = new JsonObject
                {
                    ["name"] = pending.ToolName,
                    ["arguments"] = JsonNode.Parse(pending.Arguments.ToJsonString())
                }
            }.ToJsonString());
            using (reqDoc)
            {
                var rpcResp = await _mcp.HandleAsync(reqDoc.RootElement, pending.SyntheticKey, ct).ConfigureAwait(false);
                (toolOutput, isErr) = ExtractRpcText(rpcResp);
            }
            if (guardrails.RedactSecretsInPrompts)
                toolOutput = RedactSecrets(toolOutput);

            await _store.AddAuditAsync(new AuditLog
            {
                Actor = ActorKind.WebUi,
                ActorDetail = $"{user.Username} (AI:{provider.Name})",
                Action = "ai.tool_call",
                Target = pending.ToolName,
                Detail = Truncate(pending.Arguments.ToJsonString(), 240),
                Success = !isErr,
                Timestamp = DateTimeOffset.UtcNow
            }, ct).ConfigureAwait(false);

            pending.Trace.Add(new AiToolTraceItem(pending.ToolName, pending.Arguments.ToJsonString(), isErr, true, Truncate(toolOutput, 500)));
        }

        var lastAssistantCallId = pending.History.LastOrDefault()?.ToolCalls?.FirstOrDefault()?.Id ?? ("call_" + Guid.NewGuid().ToString("n")[..8]);
        pending.History.Add(new ConversationTurn("tool", ToolCallId: lastAssistantCallId, ToolName: pending.ToolName, ToolResult: Truncate(toolOutput, 8000)));

        return await RunAgentLoopAsync(user, provider, pending.SyntheticKey, pending.Context,
            pending.SystemPrompt, pending.History, pending.Trace, pending.PermittedTools, guardrails, "confirm", ct).ConfigureAwait(false);
    }

    public bool TryGetPendingCall(string token, long userId, out bool isDestructive, out string toolLabel)
    {
        if (_pending.TryGetValue(token, out var p) && p.UserId == userId && p.ExpiresAt >= DateTimeOffset.UtcNow)
        {
            isDestructive = p.IsDestructive;
            toolLabel = $"{p.ToolName} ({p.Resource}:{p.Action})";
            return true;
        }
        isDestructive = false;
        toolLabel = string.Empty;
        return false;
    }

    private async Task<AiChatResponse> RunAgentLoopAsync(
        User user,
        LlmProviderConfig provider,
        McpApiKey syntheticKey,
        AiPageContext ctx,
        string systemPrompt,
        List<ConversationTurn> history,
        List<AiToolTraceItem> trace,
        JsonArray permittedTools,
        AiGuardrailsConfig guardrails,
        string operation,
        CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        var promptTok = 0;
        var completionTok = 0;
        var cachedTok = 0;
        var totalTok = 0;
        var llmCalls = 0;
        var newToolCalls = 0;
        var anyEstimated = false;

        async Task<AiTurnUsageDto> PersistUsageAsync(bool success, string? error)
        {
            sw.Stop();
            var elapsed = sw.ElapsedMilliseconds;
            await TryRecordUsageAsync(new AiTokenUsageRecord
            {
                UserId = user.Id,
                Username = user.Username,
                ProviderId = provider.Id,
                ProviderName = provider.Name,
                ProviderKind = provider.Kind,
                Model = provider.Model,
                Operation = operation,
                View = string.IsNullOrWhiteSpace(ctx.View) ? "dashboard" : ctx.View.Trim().ToLowerInvariant(),
                PromptTokens = promptTok,
                CompletionTokens = completionTok,
                CachedTokens = cachedTok,
                TotalTokens = totalTok,
                IsEstimated = anyEstimated,
                LlmCalls = llmCalls,
                ToolCalls = newToolCalls,
                LatencyMs = elapsed,
                Success = success,
                Error = error is null ? null : Truncate(error, 300),
                Timestamp = DateTimeOffset.UtcNow
            }, ct).ConfigureAwait(false);
            return new AiTurnUsageDto(promptTok, completionTok, cachedTok, totalTok, anyEstimated, llmCalls, elapsed);
        }

        void Accumulate(TokenCounts u)
        {
            llmCalls++;
            promptTok += u.PromptTokens;
            completionTok += u.CompletionTokens;
            cachedTok += u.CachedTokens;
            totalTok += u.TotalTokens;
            if (u.IsEstimated) anyEstimated = true;
        }

        var maxSteps = Math.Clamp(Math.Min(provider.MaxToolSteps, guardrails.MaxToolStepsCap), 1, 10);
        for (var step = 0; step < maxSteps; step++)
        {
            NormalizedTurn turn;
            try
            {
                turn = await InvokeLlmAsync(provider, systemPrompt, history, permittedTools, guardrails.MaxOutputTokensPerCall, ct).ConfigureAwait(false);
                Accumulate(turn.Usage);
            }
            catch (Exception ex)
            {
                _log.LogWarning(ex, "LLM invocation failed for provider {Provider}.", provider.Name);
                var usageDto = await PersistUsageAsync(false, ex.Message).ConfigureAwait(false);
                return new AiChatResponse(false, null, provider.Name, provider.Model, trace, Error: ex.Message, Usage: usageDto);
            }

            if (turn.ToolCalls.Count == 0)
            {
                var usageDto = await PersistUsageAsync(true, null).ConfigureAwait(false);
                return new AiChatResponse(true, turn.Text, provider.Name, provider.Model, trace, Usage: usageDto);
            }

            history.Add(new ConversationTurn("assistant", Text: turn.Text, ToolCalls: turn.ToolCalls));

            foreach (var call in turn.ToolCalls)
            {
                using var argsDoc = JsonDocument.Parse(call.Arguments.ToJsonString());
                var hasPolicy = McpServer.TryGetToolPolicy(call.Name, argsDoc.RootElement, out var resource, out var action);
                var isMutating = !hasPolicy || action is "write" or "delete";
                var isDestructive = IsDestructiveToolCall(call.Name, action, call.Arguments);

                if (guardrails.BlockedTools.Contains(call.Name, StringComparer.OrdinalIgnoreCase)
                    || (guardrails.ReadOnlyMode && isMutating)
                    || (guardrails.BlockDestructiveTools && isDestructive))
                {
                    var blockedMsg = JsonSerializer.Serialize(new
                    {
                        blocked = true,
                        tool = call.Name,
                        message = "Blocked by organization AI guardrails."
                    });
                    trace.Add(new AiToolTraceItem(call.Name, call.Arguments.ToJsonString(), true, false, blockedMsg));
                    history.Add(new ConversationTurn("tool", ToolCallId: call.Id, ToolName: call.Name, ToolResult: blockedMsg));
                    continue;
                }

                if (isMutating && (guardrails.RequireApprovalForWrites || isDestructive))
                {
                    var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
                    var pending = new PendingExecution(
                        token, user.Id, user.Username, provider.Id, call.Name, resource, action, isDestructive,
                        call.Arguments, ctx, systemPrompt, history, trace, permittedTools, syntheticKey,
                        DateTimeOffset.UtcNow.AddMinutes(5));
                    _pending[token] = pending;

                    var summary = $"{call.Name} ({resource}:{action}) with {Truncate(call.Arguments.ToJsonString(), 180)}";
                    var replyText = string.IsNullOrWhiteSpace(turn.Text)
                        ? $"I'd like to run `{call.Name}` ({resource}:{action}). Review the arguments and confirm to proceed."
                        : turn.Text;
                    var usageDto = await PersistUsageAsync(true, null).ConfigureAwait(false);
                    return new AiChatResponse(true, replyText, provider.Name, provider.Model, trace,
                        new AiPendingToolCallDto(token, call.Name, resource, action, isDestructive, call.Arguments.ToJsonString(), summary),
                        Usage: usageDto);
                }

                // Permitted auto tool call: execute via McpServer
                var reqDoc = JsonDocument.Parse(new JsonObject
                {
                    ["jsonrpc"] = "2.0",
                    ["id"] = call.Id,
                    ["method"] = "tools/call",
                    ["params"] = new JsonObject
                    {
                        ["name"] = call.Name,
                        ["arguments"] = JsonNode.Parse(call.Arguments.ToJsonString())
                    }
                }.ToJsonString());
                string output;
                bool isErr;
                using (reqDoc)
                {
                    var rpcResp = await _mcp.HandleAsync(reqDoc.RootElement, syntheticKey, ct).ConfigureAwait(false);
                    (output, isErr) = ExtractRpcText(rpcResp);
                }
                newToolCalls++;
                if (guardrails.RedactSecretsInPrompts)
                    output = RedactSecrets(output);

                if (isMutating)
                {
                    await _store.AddAuditAsync(new AuditLog
                    {
                        Actor = ActorKind.WebUi,
                        ActorDetail = $"{user.Username} (AI:{provider.Name})",
                        Action = "ai.tool_call",
                        Target = call.Name,
                        Detail = Truncate(call.Arguments.ToJsonString(), 240),
                        Success = !isErr,
                        Timestamp = DateTimeOffset.UtcNow
                    }, ct).ConfigureAwait(false);
                }

                trace.Add(new AiToolTraceItem(call.Name, call.Arguments.ToJsonString(), isErr, false, Truncate(output, 500)));
                history.Add(new ConversationTurn("tool", ToolCallId: call.Id, ToolName: call.Name, ToolResult: Truncate(output, 8000)));
            }
        }

        // Final turn without tools to summarize results if loop reached step cap
        try
        {
            var finalTurn = await InvokeLlmAsync(provider, systemPrompt, history, new JsonArray(), guardrails.MaxOutputTokensPerCall, ct).ConfigureAwait(false);
            Accumulate(finalTurn.Usage);
            var usageDto = await PersistUsageAsync(true, null).ConfigureAwait(false);
            return new AiChatResponse(true, finalTurn.Text, provider.Name, provider.Model, trace, Usage: usageDto);
        }
        catch (Exception ex)
        {
            var usageDto = await PersistUsageAsync(false, ex.Message).ConfigureAwait(false);
            return new AiChatResponse(false, null, provider.Name, provider.Model, trace, Error: ex.Message, Usage: usageDto);
        }
    }

    private async Task<LlmProviderConfig?> ResolveProviderAsync(long? providerId, CancellationToken ct)
    {
        var all = await _store.GetLlmProvidersAsync(ct).ConfigureAwait(false);
        var enabled = all.Where(p => p.Enabled).ToList();
        if (enabled.Count == 0) return null;
        if (providerId.HasValue)
            return enabled.FirstOrDefault(p => p.Id == providerId.Value) ?? enabled.FirstOrDefault(p => p.IsDefault) ?? enabled[0];
        return enabled.FirstOrDefault(p => p.IsDefault) ?? enabled[0];
    }

    private async Task<JsonArray> GetContextToolsAsync(
        McpApiKey syntheticKey,
        AiPageContext ctx,
        AiGuardrailsConfig guardrails,
        CancellationToken ct)
    {
        using var req = JsonDocument.Parse("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}");
        var resp = await _mcp.HandleAsync(req.RootElement, syntheticKey, ct).ConfigureAwait(false);
        var allTools = resp?["result"]?["tools"] as JsonArray ?? new JsonArray();

        var view = (ctx.View ?? "dashboard").Trim().ToLowerInvariant();
        var priorityPrefixes = view switch
        {
            "stacks" => new[] { "stack", "convert", "container", "image", "validate_stack", "check_stack", "rollback_stack", "get_stack" },
            "containers" => new[] { "container", "exec", "image", "network", "volume", "stack" },
            "monitor" => new[] { "host", "container", "system", "network" },
            "hosts" => new[] { "host", "cluster", "webhook" },
            "clusters" => new[] { "k8s", "cluster" },
            "images" or "volumes" or "networks" => new[] { "image", "volume", "network", "registry", "container" },
            "updates" => new[] { "self_update", "stack_update", "update_history", "rollback" },
            "audit" => new[] { "audit", "events", "update_history" },
            "security" or "users" or "ai" => new[] { "user", "rbac", "oidc", "saml", "audit", "certificate", "acme" },
            "portal" => new[] { "portal", "container" },
            "settings" => new[] { "system", "settings", "acme", "certificate", "self_update" },
            _ => new[] { "system", "host", "container", "stack", "portal", "audit", "update" }
        };
        var coreAlways = new HashSet<string>(StringComparer.Ordinal)
        {
            "get_recommendations", "get_system_health", "get_system_dashboard", "list_update_history",
            "list_audit", "get_events", "list_stacks", "list_containers", "get_host_metrics", "get_host_alerts"
        };

        var scored = new List<(int Score, JsonNode Def)>();
        foreach (var node in allTools)
        {
            if (node is not JsonObject obj) continue;
            var name = obj["name"]?.GetValue<string>() ?? "";
            if (guardrails.BlockedTools.Contains(name, StringComparer.OrdinalIgnoreCase)) continue;
            if (guardrails.ReadOnlyMode || guardrails.BlockDestructiveTools)
            {
                using var emptyArgs = JsonDocument.Parse("{}");
                var hasPolicy = McpServer.TryGetToolPolicy(name, emptyArgs.RootElement, out _, out var polAction);
                if (guardrails.ReadOnlyMode && (!hasPolicy || polAction is "write" or "delete"))
                    continue;
                if (guardrails.BlockDestructiveTools && IsDestructiveToolCall(name, polAction, null))
                    continue;
            }
            var score = coreAlways.Contains(name) ? 100 : 0;
            if (priorityPrefixes.Any(p => name.Contains(p, StringComparison.OrdinalIgnoreCase)))
                score += 50;
            scored.Add((score, node.DeepClone()));
        }

        var selected = new JsonArray();
        foreach (var item in scored.OrderByDescending(s => s.Score).Take(34))
            selected.Add(item.Def);
        return selected;
    }

    private async Task<string> BuildSystemPromptAsync(
        User user,
        EffectiveRbacInfo rbacInfo,
        LlmProviderConfig provider,
        AiPageContext ctx,
        JsonArray permittedTools,
        AiGuardrailsConfig guardrails,
        CancellationToken ct)
    {
        var sb = new StringBuilder();
        sb.AppendLine("You are the embedded enterprise operations & security assistant inside eh.DockManager.");
        sb.AppendLine("Give concise, actionable, accurate answers grounded in live DockManager telemetry and tools.");
        sb.AppendLine("Never fabricate container/image/host metrics or timestamps — call read-only tools when you need fresh details.");
        sb.AppendLine("Any mutating tool call will automatically pause for explicit operator confirmation.");
        sb.AppendLine($"Signed-in operator: {user.Username} (Role: {user.Role}, RBAC: {rbacInfo.ScopeString}).");
        sb.AppendLine($"Current UI location: view={ctx.View ?? "dashboard"}, hostId={ctx.HostId?.ToString() ?? "local"}" +
                      (ctx.ClusterId.HasValue ? $", clusterId={ctx.ClusterId}" : "") +
                      (!string.IsNullOrWhiteSpace(ctx.SelectedStack) ? $", selectedStack={ctx.SelectedStack}" : "") +
                      (!string.IsNullOrWhiteSpace(ctx.SelectedContainer) ? $", selectedContainer={ctx.SelectedContainer}" : "") +
                      (!string.IsNullOrWhiteSpace(ctx.SelectedApp) ? $", selectedApp={ctx.SelectedApp}" : "") +
                      (!string.IsNullOrWhiteSpace(ctx.MonitorTab) ? $", monitorTab={ctx.MonitorTab}" : ""));
        if (!string.IsNullOrWhiteSpace(ctx.ClientSummary))
            sb.AppendLine("Client view summary: " + Truncate(ctx.ClientSummary.Trim(), 600));

        try
        {
            var recs = await _recommendations.GetRecommendationsAsync(
                ctx.View, ctx.HostId, ctx.SelectedStack ?? ctx.SelectedContainer, ct).ConfigureAwait(false);
            if (recs.Count > 0)
            {
                sb.AppendLine("Active contextual recommendations:");
                foreach (var r in recs.Take(5))
                    sb.AppendLine($"- [{r.Severity}] {r.Title}: {r.Detail}");
            }

            if (!string.IsNullOrWhiteSpace(ctx.SelectedStack))
            {
                var meta = await _store.GetStackAsync(ctx.SelectedStack, ct).ConfigureAwait(false);
                if (meta is not null)
                {
                    sb.AppendLine($"Selected stack '{meta.Name}': state={meta.State}, autoUpdate={meta.AutoUpdateEnabled}, " +
                                  $"keepRollback={meta.KeepRollbackImages}, lastCheck={meta.LastUpdateCheckAt?.ToString("u") ?? "never"}, " +
                                  $"lastUpdateFound={meta.LastUpdateFound?.ToString() ?? "unknown"}, lastUpdated={meta.LastUpdatedAt?.ToString("u") ?? "never"}, " +
                                  $"lastRollback={meta.LastRollbackAt?.ToString("u") ?? "never"}, prevImgDeleted={meta.LastPreviousImageDeleted?.ToString() ?? "unknown"}.");
                }
            }
            else if (string.Equals(ctx.View, "monitor", StringComparison.OrdinalIgnoreCase))
            {
                var hid = await _hostMetrics.ResolveTargetHostIdAsync(ctx.HostId, ct).ConfigureAwait(false);
                var sample = _hostMetrics.GetLatest(hid);
                if (sample is not null)
                {
                    sb.AppendLine($"Host Monitor snapshot ({sample.Capabilities.SourceKind}): CPU={sample.Cpu?.Total:F1}%, " +
                                  $"Mem={sample.Mem?.UsedPercent:F1}%, Swap={sample.Mem?.SwapPercent:F1}%, " +
                                  $"Load={sample.Load?.Load1:F2}/{sample.Load?.Load5:F2}/{sample.Load?.Load15:F2}.");
                }
            }
            else if (string.Equals(ctx.View, "updates", StringComparison.OrdinalIgnoreCase))
            {
                var suCfg = await _selfUpdate.GetConfigAsync(ct).ConfigureAwait(false);
                sb.AppendLine($"DockManager self-update: enabled={suCfg.Enabled}, updateAvailable={suCfg.UpdateAvailable}, " +
                              $"keepRollback={suCfg.KeepRollbackImages}, lastCheck={suCfg.LastCheckedAt?.ToString("u") ?? "never"}, " +
                              $"lastUpdated={suCfg.LastUpdatedAt?.ToString("u") ?? "never"}, prevImgDeleted={suCfg.LastPreviousImageDeleted?.ToString() ?? "unknown"}.");
            }
        }
        catch { }

        if (permittedTools.Count == 0)
            sb.AppendLine("No MCP tools are available for this connection/permission set; answer using the context above.");
        if (guardrails.ReadOnlyMode)
            sb.AppendLine("GUARDRAIL: Organization Read-Only Mode is active. Never propose or attempt mutating tool calls.");
        if (!string.IsNullOrWhiteSpace(guardrails.CustomSystemInstructions))
            sb.AppendLine("Organization policy instructions: " + guardrails.CustomSystemInstructions);

        return Truncate(sb.ToString(), 5200);
    }

    private async Task<NormalizedTurn> InvokeLlmAsync(
        LlmProviderConfig provider,
        string systemPrompt,
        List<ConversationTurn> history,
        JsonArray tools,
        int maxOutputTokens,
        CancellationToken ct)
    {
        return provider.Kind switch
        {
            LlmProviderKind.Anthropic => await InvokeAnthropicAsync(provider, systemPrompt, history, tools, maxOutputTokens, ct).ConfigureAwait(false),
            LlmProviderKind.Gemini => await InvokeGeminiAsync(provider, systemPrompt, history, tools, maxOutputTokens, ct).ConfigureAwait(false),
            LlmProviderKind.Bedrock => await InvokeBedrockAsync(provider, systemPrompt, history, tools, maxOutputTokens, ct).ConfigureAwait(false),
            _ => await InvokeOpenAiCompatibleAsync(provider, systemPrompt, history, tools, maxOutputTokens, ct).ConfigureAwait(false)
        };
    }

    public static (int PromptTokens, int CompletionTokens, int CachedTokens, int TotalTokens, bool IsEstimated) ExtractTokenUsage(
        LlmProviderKind kind,
        JsonElement root,
        string fallbackInputText,
        string fallbackOutputText)
    {
        static int ReadInt(JsonElement obj, string prop)
        {
            if (obj.ValueKind != JsonValueKind.Object || !obj.TryGetProperty(prop, out var el) || el.ValueKind != JsonValueKind.Number)
                return 0;
            if (el.TryGetInt64(out var val))
                return (int)Math.Clamp(val, 0, int.MaxValue);
            return 0;
        }

        int prompt = 0, completion = 0, cached = 0, total = 0;

        if (kind == LlmProviderKind.Anthropic)
        {
            if (root.TryGetProperty("usage", out var u) && u.ValueKind == JsonValueKind.Object)
            {
                var input = ReadInt(u, "input_tokens");
                var cacheRead = ReadInt(u, "cache_read_input_tokens");
                var cacheCreate = ReadInt(u, "cache_creation_input_tokens");
                cached = cacheRead;
                prompt = input + cacheRead + cacheCreate;
                completion = ReadInt(u, "output_tokens");
                total = prompt + completion;
            }
        }
        else if (kind == LlmProviderKind.Gemini)
        {
            if (root.TryGetProperty("usageMetadata", out var u) && u.ValueKind == JsonValueKind.Object)
            {
                prompt = ReadInt(u, "promptTokenCount");
                completion = ReadInt(u, "candidatesTokenCount") + ReadInt(u, "thoughtsTokenCount");
                cached = ReadInt(u, "cachedContentTokenCount");
                total = ReadInt(u, "totalTokenCount");
                if (total <= 0) total = prompt + completion;
            }
        }
        else if (kind == LlmProviderKind.Bedrock)
        {
            if (root.TryGetProperty("usage", out var u) && u.ValueKind == JsonValueKind.Object)
            {
                prompt = ReadInt(u, "inputTokens");
                completion = ReadInt(u, "outputTokens");
                cached = ReadInt(u, "cacheReadInputTokens");
                total = ReadInt(u, "totalTokens");
                if (total <= 0) total = prompt + completion;
            }
        }
        else
        {
            // OpenAI / OpenRouter / LiteLLM / Ollama (OpenAI-compatible)
            if (root.TryGetProperty("usage", out var u) && u.ValueKind == JsonValueKind.Object)
            {
                prompt = ReadInt(u, "prompt_tokens");
                if (prompt == 0) prompt = ReadInt(u, "input_tokens");
                completion = ReadInt(u, "completion_tokens");
                if (completion == 0) completion = ReadInt(u, "output_tokens");
                cached = ReadInt(u, "cached_tokens");
                if (cached == 0 && u.TryGetProperty("prompt_tokens_details", out var ptd) && ptd.ValueKind == JsonValueKind.Object)
                    cached = ReadInt(ptd, "cached_tokens");
                total = ReadInt(u, "total_tokens");
                if (total <= 0) total = prompt + completion;
            }
            if (total == 0 && (root.TryGetProperty("prompt_eval_count", out _) || root.TryGetProperty("eval_count", out _)))
            {
                prompt = ReadInt(root, "prompt_eval_count");
                completion = ReadInt(root, "eval_count");
                total = prompt + completion;
            }
        }

        if (total > 0 || (string.IsNullOrEmpty(fallbackInputText) && string.IsNullOrEmpty(fallbackOutputText)))
            return (prompt, completion, cached, total > 0 ? total : prompt + completion, false);

        var estPrompt = string.IsNullOrEmpty(fallbackInputText) ? 0 : Math.Max(1, (int)Math.Ceiling(fallbackInputText.Length / 4.0));
        var estCompletion = string.IsNullOrEmpty(fallbackOutputText) ? 0 : Math.Max(1, (int)Math.Ceiling(fallbackOutputText.Length / 4.0));
        var estTotal = estPrompt + estCompletion;
        return (estPrompt, estCompletion, 0, estTotal, estTotal > 0);
    }

    private static string CombineFallbackInput(string systemPrompt, List<ConversationTurn> history)
    {
        var sb = new StringBuilder(systemPrompt ?? string.Empty);
        foreach (var h in history)
        {
            if (!string.IsNullOrEmpty(h.Text)) sb.Append('\n').Append(h.Text);
            if (!string.IsNullOrEmpty(h.ToolResult)) sb.Append('\n').Append(h.ToolResult);
        }
        return sb.ToString();
    }

    private static TokenCounts ExtractCounts(
        LlmProviderKind kind,
        JsonElement root,
        string systemPrompt,
        List<ConversationTurn> history,
        string outputText,
        List<NormalizedToolCall> calls)
    {
        var fallbackOut = calls.Count == 0
            ? outputText
            : outputText + "\n" + string.Join('\n', calls.Select(c => c.Name + c.Arguments.ToJsonString()));
        var (p, c, ca, t, est) = ExtractTokenUsage(kind, root, CombineFallbackInput(systemPrompt, history), fallbackOut);
        return new TokenCounts(p, c, ca, t, est);
    }

    private async Task<NormalizedTurn> InvokeOpenAiCompatibleAsync(
        LlmProviderConfig provider,
        string systemPrompt,
        List<ConversationTurn> history,
        JsonArray tools,
        int maxOutputTokens,
        CancellationToken ct)
    {
        var defaultBase = provider.Kind switch
        {
            LlmProviderKind.OpenRouter => "https://openrouter.ai/api/v1",
            LlmProviderKind.Ollama => "http://localhost:11434/v1",
            LlmProviderKind.LiteLLM => "http://localhost:4000/v1",
            _ => "https://api.openai.com/v1"
        };
        var baseUrl = string.IsNullOrWhiteSpace(provider.BaseUrl) ? defaultBase : provider.BaseUrl.Trim().TrimEnd('/');
        var (okUrl, urlErr) = await ValidateProviderUrlAsync(baseUrl, ct).ConfigureAwait(false);
        if (!okUrl) throw new InvalidOperationException(urlErr ?? "Invalid provider URL.");

        var endpoint = baseUrl.EndsWith("/chat/completions", StringComparison.OrdinalIgnoreCase)
            ? baseUrl
            : baseUrl + "/chat/completions";

        var msgs = new JsonArray
        {
            new JsonObject { ["role"] = "system", ["content"] = systemPrompt }
        };
        foreach (var h in history)
        {
            if (h.Role == "user")
            {
                msgs.Add(new JsonObject { ["role"] = "user", ["content"] = h.Text ?? "" });
            }
            else if (h.Role == "assistant")
            {
                var obj = new JsonObject { ["role"] = "assistant" };
                if (!string.IsNullOrEmpty(h.Text)) obj["content"] = h.Text;
                if (h.ToolCalls is { Count: > 0 })
                {
                    obj["tool_calls"] = new JsonArray(h.ToolCalls.Select(tc => (JsonNode)new JsonObject
                    {
                        ["id"] = tc.Id,
                        ["type"] = "function",
                        ["function"] = new JsonObject
                        {
                            ["name"] = tc.Name,
                            ["arguments"] = tc.Arguments.ToJsonString()
                        }
                    }).ToArray());
                }
                msgs.Add(obj);
            }
            else if (h.Role == "tool")
            {
                msgs.Add(new JsonObject
                {
                    ["role"] = "tool",
                    ["tool_call_id"] = h.ToolCallId ?? "call_1",
                    ["content"] = h.ToolResult ?? ""
                });
            }
        }

        var payload = new JsonObject
        {
            ["model"] = provider.Model,
            ["max_tokens"] = maxOutputTokens,
            ["messages"] = msgs
        };
        if (tools.Count > 0)
        {
            payload["tools"] = new JsonArray(tools.Select(t => (JsonNode)new JsonObject
            {
                ["type"] = "function",
                ["function"] = new JsonObject
                {
                    ["name"] = t!["name"]!.DeepClone(),
                    ["description"] = t["description"]!.DeepClone(),
                    ["parameters"] = t["inputSchema"]!.DeepClone()
                }
            }).ToArray());
        }

        var apiKey = _vault.UnprotectSecret(provider.EncryptedApiKey, tryLegacyCiphertext: true);
        var client = _httpFactory.CreateClient("llm");
        using var req = new HttpRequestMessage(HttpMethod.Post, endpoint)
        {
            Content = new StringContent(payload.ToJsonString(), Encoding.UTF8, "application/json")
        };
        if (!string.IsNullOrWhiteSpace(apiKey))
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiKey.Trim());
        if (provider.Kind == LlmProviderKind.OpenRouter)
        {
            req.Headers.TryAddWithoutValidation("HTTP-Referer", "https://dockmanager.local");
            req.Headers.TryAddWithoutValidation("X-Title", "eh.DockManager");
        }

        using var resp = await client.SendAsync(req, ct).ConfigureAwait(false);
        var raw = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
            throw new InvalidOperationException($"LLM HTTP {(int)resp.StatusCode}: {Truncate(raw, 400)}");

        using var doc = JsonDocument.Parse(raw);
        var choice = doc.RootElement.GetProperty("choices")[0].GetProperty("message");
        var text = choice.TryGetProperty("content", out var cEl) && cEl.ValueKind == JsonValueKind.String
            ? cEl.GetString() ?? ""
            : "";
        var calls = new List<NormalizedToolCall>();
        if (choice.TryGetProperty("tool_calls", out var tcEl) && tcEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var tc in tcEl.EnumerateArray())
            {
                var cid = tc.TryGetProperty("id", out var idEl) ? idEl.GetString() ?? Guid.NewGuid().ToString("n")[..8] : Guid.NewGuid().ToString("n")[..8];
                if (!tc.TryGetProperty("function", out var fn)) continue;
                var name = fn.GetProperty("name").GetString() ?? "";
                var argsRaw = fn.TryGetProperty("arguments", out var aEl) ? aEl.GetString() : "{}";
                calls.Add(new NormalizedToolCall(cid, name, ParseJsonObject(argsRaw)));
            }
        }
        var usage = ExtractCounts(provider.Kind, doc.RootElement, systemPrompt, history, text, calls);
        return new NormalizedTurn(text, calls, usage);
    }

    private async Task<NormalizedTurn> InvokeAnthropicAsync(
        LlmProviderConfig provider,
        string systemPrompt,
        List<ConversationTurn> history,
        JsonArray tools,
        int maxOutputTokens,
        CancellationToken ct)
    {
        var baseUrl = string.IsNullOrWhiteSpace(provider.BaseUrl) ? "https://api.anthropic.com" : provider.BaseUrl.Trim().TrimEnd('/');
        var (okUrl, urlErr) = await ValidateProviderUrlAsync(baseUrl, ct).ConfigureAwait(false);
        if (!okUrl) throw new InvalidOperationException(urlErr ?? "Invalid Anthropic URL.");

        var endpoint = baseUrl.EndsWith("/v1/messages", StringComparison.OrdinalIgnoreCase)
            ? baseUrl
            : baseUrl + "/v1/messages";

        var msgs = new JsonArray();
        foreach (var h in history)
        {
            if (h.Role == "user")
            {
                msgs.Add(new JsonObject { ["role"] = "user", ["content"] = h.Text ?? "" });
            }
            else if (h.Role == "assistant")
            {
                var blocks = new JsonArray();
                if (!string.IsNullOrWhiteSpace(h.Text))
                    blocks.Add(new JsonObject { ["type"] = "text", ["text"] = h.Text });
                if (h.ToolCalls is { Count: > 0 })
                {
                    foreach (var tc in h.ToolCalls)
                    {
                        blocks.Add(new JsonObject
                        {
                            ["type"] = "tool_use",
                            ["id"] = tc.Id,
                            ["name"] = tc.Name,
                            ["input"] = JsonNode.Parse(tc.Arguments.ToJsonString())
                        });
                    }
                }
                msgs.Add(new JsonObject { ["role"] = "assistant", ["content"] = blocks });
            }
            else if (h.Role == "tool")
            {
                msgs.Add(new JsonObject
                {
                    ["role"] = "user",
                    ["content"] = new JsonArray
                    {
                        new JsonObject
                        {
                            ["type"] = "tool_result",
                            ["tool_use_id"] = h.ToolCallId ?? "call_1",
                            ["content"] = h.ToolResult ?? ""
                        }
                    }
                });
            }
        }

        var payload = new JsonObject
        {
            ["model"] = provider.Model,
            ["max_tokens"] = maxOutputTokens,
            ["system"] = systemPrompt,
            ["messages"] = msgs
        };
        if (tools.Count > 0)
        {
            payload["tools"] = new JsonArray(tools.Select(t => (JsonNode)new JsonObject
            {
                ["name"] = t!["name"]!.DeepClone(),
                ["description"] = t["description"]!.DeepClone(),
                ["input_schema"] = t["inputSchema"]!.DeepClone()
            }).ToArray());
        }

        var apiKey = _vault.UnprotectSecret(provider.EncryptedApiKey, tryLegacyCiphertext: true) ?? "";
        var client = _httpFactory.CreateClient("llm");
        using var req = new HttpRequestMessage(HttpMethod.Post, endpoint)
        {
            Content = new StringContent(payload.ToJsonString(), Encoding.UTF8, "application/json")
        };
        req.Headers.TryAddWithoutValidation("x-api-key", apiKey.Trim());
        req.Headers.TryAddWithoutValidation("anthropic-version", "2023-06-01");

        using var resp = await client.SendAsync(req, ct).ConfigureAwait(false);
        var raw = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
            throw new InvalidOperationException($"Anthropic HTTP {(int)resp.StatusCode}: {Truncate(raw, 400)}");

        using var doc = JsonDocument.Parse(raw);
        var sb = new StringBuilder();
        var calls = new List<NormalizedToolCall>();
        if (doc.RootElement.TryGetProperty("content", out var content) && content.ValueKind == JsonValueKind.Array)
        {
            foreach (var block in content.EnumerateArray())
            {
                var type = block.TryGetProperty("type", out var tEl) ? tEl.GetString() : null;
                if (type == "text" && block.TryGetProperty("text", out var txt))
                    sb.Append(txt.GetString());
                else if (type == "tool_use")
                {
                    var cid = block.GetProperty("id").GetString() ?? Guid.NewGuid().ToString("n")[..8];
                    var name = block.GetProperty("name").GetString() ?? "";
                    var inputRaw = block.TryGetProperty("input", out var inEl) ? inEl.GetRawText() : "{}";
                    calls.Add(new NormalizedToolCall(cid, name, ParseJsonObject(inputRaw)));
                }
            }
        }
        var textOut = sb.ToString();
        var usage = ExtractCounts(provider.Kind, doc.RootElement, systemPrompt, history, textOut, calls);
        return new NormalizedTurn(textOut, calls, usage);
    }

    private async Task<NormalizedTurn> InvokeGeminiAsync(
        LlmProviderConfig provider,
        string systemPrompt,
        List<ConversationTurn> history,
        JsonArray tools,
        int maxOutputTokens,
        CancellationToken ct)
    {
        var baseUrl = string.IsNullOrWhiteSpace(provider.BaseUrl) ? "https://generativelanguage.googleapis.com" : provider.BaseUrl.Trim().TrimEnd('/');
        var (okUrl, urlErr) = await ValidateProviderUrlAsync(baseUrl, ct).ConfigureAwait(false);
        if (!okUrl) throw new InvalidOperationException(urlErr ?? "Invalid Gemini URL.");

        var model = provider.Model.Trim();
        var endpoint = $"{baseUrl}/v1beta/models/{Uri.EscapeDataString(model)}:generateContent";

        var contents = new JsonArray();
        foreach (var h in history)
        {
            if (h.Role == "user")
            {
                contents.Add(new JsonObject
                {
                    ["role"] = "user",
                    ["parts"] = new JsonArray { new JsonObject { ["text"] = h.Text ?? "" } }
                });
            }
            else if (h.Role == "assistant")
            {
                var parts = new JsonArray();
                if (!string.IsNullOrWhiteSpace(h.Text))
                    parts.Add(new JsonObject { ["text"] = h.Text });
                if (h.ToolCalls is { Count: > 0 })
                {
                    foreach (var tc in h.ToolCalls)
                    {
                        parts.Add(new JsonObject
                        {
                            ["functionCall"] = new JsonObject
                            {
                                ["name"] = tc.Name,
                                ["args"] = JsonNode.Parse(tc.Arguments.ToJsonString())
                            }
                        });
                    }
                }
                contents.Add(new JsonObject { ["role"] = "model", ["parts"] = parts });
            }
            else if (h.Role == "tool")
            {
                contents.Add(new JsonObject
                {
                    ["role"] = "user",
                    ["parts"] = new JsonArray
                    {
                        new JsonObject
                        {
                            ["functionResponse"] = new JsonObject
                            {
                                ["name"] = h.ToolName ?? "tool",
                                ["response"] = new JsonObject { ["result"] = h.ToolResult ?? "" }
                            }
                        }
                    }
                });
            }
        }

        var payload = new JsonObject
        {
            ["systemInstruction"] = new JsonObject
            {
                ["parts"] = new JsonArray { new JsonObject { ["text"] = systemPrompt } }
            },
            ["contents"] = contents,
            ["generationConfig"] = new JsonObject { ["maxOutputTokens"] = maxOutputTokens }
        };
        if (tools.Count > 0)
        {
            payload["tools"] = new JsonArray
            {
                new JsonObject
                {
                    ["functionDeclarations"] = new JsonArray(tools.Select(t => (JsonNode)new JsonObject
                    {
                        ["name"] = t!["name"]!.DeepClone(),
                        ["description"] = t["description"]!.DeepClone(),
                        ["parameters"] = CleanGeminiSchema(t["inputSchema"]!)
                    }).ToArray())
                }
            };
        }

        var apiKey = _vault.UnprotectSecret(provider.EncryptedApiKey, tryLegacyCiphertext: true) ?? "";
        var client = _httpFactory.CreateClient("llm");
        using var req = new HttpRequestMessage(HttpMethod.Post, endpoint)
        {
            Content = new StringContent(payload.ToJsonString(), Encoding.UTF8, "application/json")
        };
        req.Headers.TryAddWithoutValidation("x-goog-api-key", apiKey.Trim());

        using var resp = await client.SendAsync(req, ct).ConfigureAwait(false);
        var raw = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
            throw new InvalidOperationException($"Gemini HTTP {(int)resp.StatusCode}: {Truncate(raw, 400)}");

        using var doc = JsonDocument.Parse(raw);
        var partsArr = doc.RootElement.GetProperty("candidates")[0].GetProperty("content").GetProperty("parts");
        var sb = new StringBuilder();
        var calls = new List<NormalizedToolCall>();
        foreach (var part in partsArr.EnumerateArray())
        {
            if (part.TryGetProperty("text", out var txt))
                sb.Append(txt.GetString());
            if (part.TryGetProperty("functionCall", out var fc))
            {
                var name = fc.GetProperty("name").GetString() ?? "";
                var argsRaw = fc.TryGetProperty("args", out var aEl) ? aEl.GetRawText() : "{}";
                calls.Add(new NormalizedToolCall("call_" + Guid.NewGuid().ToString("n")[..8], name, ParseJsonObject(argsRaw)));
            }
        }
        var textOut = sb.ToString();
        var usage = ExtractCounts(provider.Kind, doc.RootElement, systemPrompt, history, textOut, calls);
        return new NormalizedTurn(textOut, calls, usage);
    }

    private async Task<NormalizedTurn> InvokeBedrockAsync(
        LlmProviderConfig provider,
        string systemPrompt,
        List<ConversationTurn> history,
        JsonArray tools,
        int maxOutputTokens,
        CancellationToken ct)
    {
        var region = string.IsNullOrWhiteSpace(provider.Region) ? "us-east-1" : provider.Region.Trim();
        var baseUrl = string.IsNullOrWhiteSpace(provider.BaseUrl)
            ? $"https://bedrock-runtime.{region}.amazonaws.com"
            : provider.BaseUrl.Trim().TrimEnd('/');
        var (okUrl, urlErr) = await ValidateProviderUrlAsync(baseUrl, ct).ConfigureAwait(false);
        if (!okUrl) throw new InvalidOperationException(urlErr ?? "Invalid Bedrock URL.");

        var endpoint = $"{baseUrl}/model/{Uri.EscapeDataString(provider.Model.Trim())}/converse";

        var msgs = new JsonArray();
        foreach (var h in history)
        {
            if (h.Role == "user")
            {
                msgs.Add(new JsonObject
                {
                    ["role"] = "user",
                    ["content"] = new JsonArray { new JsonObject { ["text"] = h.Text ?? "" } }
                });
            }
            else if (h.Role == "assistant")
            {
                var blocks = new JsonArray();
                if (!string.IsNullOrWhiteSpace(h.Text))
                    blocks.Add(new JsonObject { ["text"] = h.Text });
                if (h.ToolCalls is { Count: > 0 })
                {
                    foreach (var tc in h.ToolCalls)
                    {
                        blocks.Add(new JsonObject
                        {
                            ["toolUse"] = new JsonObject
                            {
                                ["toolUseId"] = tc.Id,
                                ["name"] = tc.Name,
                                ["input"] = JsonNode.Parse(tc.Arguments.ToJsonString())
                            }
                        });
                    }
                }
                msgs.Add(new JsonObject { ["role"] = "assistant", ["content"] = blocks });
            }
            else if (h.Role == "tool")
            {
                msgs.Add(new JsonObject
                {
                    ["role"] = "user",
                    ["content"] = new JsonArray
                    {
                        new JsonObject
                        {
                            ["toolResult"] = new JsonObject
                            {
                                ["toolUseId"] = h.ToolCallId ?? "call_1",
                                ["content"] = new JsonArray { new JsonObject { ["text"] = h.ToolResult ?? "" } }
                            }
                        }
                    }
                });
            }
        }

        var payload = new JsonObject
        {
            ["system"] = new JsonArray { new JsonObject { ["text"] = systemPrompt } },
            ["messages"] = msgs,
            ["inferenceConfig"] = new JsonObject { ["maxTokens"] = maxOutputTokens }
        };
        if (tools.Count > 0)
        {
            payload["toolConfig"] = new JsonObject
            {
                ["tools"] = new JsonArray(tools.Select(t => (JsonNode)new JsonObject
                {
                    ["toolSpec"] = new JsonObject
                    {
                        ["name"] = t!["name"]!.DeepClone(),
                        ["description"] = t["description"]!.DeepClone(),
                        ["inputSchema"] = new JsonObject { ["json"] = t["inputSchema"]!.DeepClone() }
                    }
                }).ToArray())
            };
        }

        var json = payload.ToJsonString();
        var bodyBytes = Encoding.UTF8.GetBytes(json);
        using var req = new HttpRequestMessage(HttpMethod.Post, endpoint)
        {
            Content = new ByteArrayContent(bodyBytes)
        };
        req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");

        var bearerApiKey = _vault.UnprotectSecret(provider.EncryptedApiKey, tryLegacyCiphertext: true);
        var secretKey = _vault.UnprotectSecret(provider.EncryptedSecretKey, tryLegacyCiphertext: true);
        var sessionToken = _vault.UnprotectSecret(provider.EncryptedSessionToken, tryLegacyCiphertext: true);

        if (!string.IsNullOrWhiteSpace(provider.AccessKeyId) && !string.IsNullOrWhiteSpace(secretKey))
        {
            AwsSigV4Signer.SignRequest(req, bodyBytes, region, "bedrock",
                provider.AccessKeyId.Trim(), secretKey.Trim(), sessionToken);
        }
        else if (!string.IsNullOrWhiteSpace(bearerApiKey))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearerApiKey.Trim());
        }
        else
        {
            throw new InvalidOperationException("Amazon Bedrock requires either AWS AccessKeyId + SecretAccessKey or a Bedrock API Key.");
        }

        var client = _httpFactory.CreateClient("llm");
        using var resp = await client.SendAsync(req, ct).ConfigureAwait(false);
        var raw = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
            throw new InvalidOperationException($"Bedrock HTTP {(int)resp.StatusCode}: {Truncate(raw, 400)}");

        using var doc = JsonDocument.Parse(raw);
        var content = doc.RootElement.GetProperty("output").GetProperty("message").GetProperty("content");
        var sb = new StringBuilder();
        var calls = new List<NormalizedToolCall>();
        foreach (var block in content.EnumerateArray())
        {
            if (block.TryGetProperty("text", out var txt))
                sb.Append(txt.GetString());
            if (block.TryGetProperty("toolUse", out var tu))
            {
                var cid = tu.GetProperty("toolUseId").GetString() ?? Guid.NewGuid().ToString("n")[..8];
                var name = tu.GetProperty("name").GetString() ?? "";
                var inputRaw = tu.TryGetProperty("input", out var inEl) ? inEl.GetRawText() : "{}";
                calls.Add(new NormalizedToolCall(cid, name, ParseJsonObject(inputRaw)));
            }
        }
        var textOut = sb.ToString();
        var usage = ExtractCounts(provider.Kind, doc.RootElement, systemPrompt, history, textOut, calls);
        return new NormalizedTurn(textOut, calls, usage);
    }

    private static JsonNode CleanGeminiSchema(JsonNode schema)
    {
        var copy = schema.DeepClone();
        if (copy is JsonObject obj && obj.TryGetPropertyValue("properties", out var props) && props is JsonObject pObj)
        {
            foreach (var kv in pObj)
            {
                if (kv.Value is JsonObject propObj && !propObj.ContainsKey("type"))
                    propObj["type"] = "string";
            }
        }
        return copy;
    }

    private static JsonObject ParseJsonObject(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return new JsonObject();
        try { return JsonNode.Parse(raw) as JsonObject ?? new JsonObject(); }
        catch { return new JsonObject(); }
    }

    private static (string Text, bool IsError) ExtractRpcText(JsonNode? rpcResp)
    {
        if (rpcResp is null) return ("No response.", true);
        if (rpcResp["error"] is { } err)
            return (err["message"]?.GetValue<string>() ?? err.ToJsonString(), true);
        var result = rpcResp["result"];
        var isErr = result?["isError"]?.GetValue<bool>() ?? false;
        var text = result?["content"]?[0]?["text"]?.GetValue<string>() ?? result?.ToJsonString() ?? "";
        return (text, isErr);
    }

    private static string Truncate(string s, int max)
        => s.Length <= max ? s : s[..max] + "…";

    private void PrunePending()
    {
        var now = DateTimeOffset.UtcNow;
        foreach (var kv in _pending)
            if (kv.Value.ExpiresAt < now) _pending.TryRemove(kv.Key, out _);
    }
}
