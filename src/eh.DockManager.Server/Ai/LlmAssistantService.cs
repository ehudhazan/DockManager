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

public sealed record AiPendingChangeFieldDto(
    string Label,
    string? Before,
    string? After,
    bool IsSecret = false);

public sealed record AiPendingChangePreviewDto(
    string? Target = null,
    string? ContentLabel = null,
    string? BeforeContent = null,
    string? AfterContent = null,
    List<AiPendingChangeFieldDto>? Fields = null);

public sealed record AiPendingToolCallDto(
    string Token,
    string ToolName,
    string Resource,
    string Action,
    bool IsDestructive,
    string ArgumentsJson,
    string Summary,
    AiPendingChangePreviewDto? ChangePreview = null);

public sealed record AiTurnUsageDto(
    int PromptTokens,
    int CompletionTokens,
    int CachedTokens,
    int TotalTokens,
    bool IsEstimated,
    int LlmCalls,
    long LatencyMs);

public sealed record ParsedInlineToolCall(string Name, JsonObject Arguments);

public sealed record AiChatResponse(
    bool Ok,
    string? Reply,
    string? ProviderName,
    string? Model,
    List<AiToolTraceItem> ToolTrace,
    AiPendingToolCallDto? PendingToolCall = null,
    string? Error = null,
    AiTurnUsageDto? Usage = null,
    bool StepLimitReached = false);

public sealed record AiProviderTestResult(bool Ok, long LatencyMs, string? Model, string Message);

public sealed record AiModelOption(
    string Id,
    string? DisplayName = null,
    string? OwnedBy = null,
    int? ContextLength = null,
    string? Details = null);

public sealed record AiModelListResult(
    bool Ok,
    List<AiModelOption> Models,
    string? Error = null,
    string? Source = null);

public sealed record AiProviderDraftSpec(
    long? ProviderId,
    LlmProviderKind Kind,
    string? BaseUrl,
    string? Model,
    string? Region,
    string? AccessKeyId,
    string? ApiKey,
    string? SecretKey,
    string? SessionToken);

public sealed record AiToolDescriptor(
    string Name,
    string Resource,
    string Action,
    bool IsDestructive,
    string Description);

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
            ["host"] = hostHeader,
            ["x-amz-content-sha256"] = payloadHash,
            ["x-amz-date"] = amzDate
        };
        var contentType = request.Content?.Headers.ContentType?.ToString();
        if (!string.IsNullOrWhiteSpace(contentType))
            headers["content-type"] = contentType;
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
        @"(?<tok>ehdm_[A-Za-z0-9_\-]{12,}|ehv_wrap_[A-Za-z0-9_\-]{12,}|ehv_lease_[A-Za-z0-9_\-]{12,}|sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{16,}|AKIA[0-9A-Z]{16})",
        RegexOptions.Compiled);
    private static readonly Regex BearerTokenRegex = new(
        @"Bearer\s+[A-Za-z0-9\._\-]{16,}",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);
    private static readonly Regex PemBlockRegex = new(
        @"-----BEGIN [A-Z0-9 ]+-----[\s\S]*?-----END [A-Z0-9 ]+-----",
        RegexOptions.Compiled);
    private static readonly Regex ThinkBlockRegex = new(
        @"<(think|thought|reasoning|antThinking|reflection)\b[^>]*>[\s\S]*?</\1>",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);
    private static readonly Regex UnclosedThinkRegex = new(
        @"<(think|thought|reasoning|antThinking|reflection)\b[^>]*>[\s\S]*$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);
    private static readonly Regex WrappedFunctionCallsRegex = new(
        @"<(?:function_calls|minimax:tool_call|｜DSML｜function_calls)\b[^>]*>[\s\S]*?</(?:function_calls|minimax:tool_call|｜DSML｜function_calls)>",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);
    private static readonly Regex ToolTagBlockRegex = new(
        @"<(tool_call|function_call|tool_use|tool_response|toolcall)\b[^>]*>([\s\S]*?)</\1>",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);
    private static readonly Regex InvokeBlockRegex = new(
        @"<invoke\b[^>]*\bname\s*=\s*[""']([A-Za-z0-9_.\-:]+)[""'][^>]*>([\s\S]*?)</invoke>",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);
    private static readonly Regex ArgPairRegex = new(
        @"<arg_key>([\s\S]*?)</arg_key>\s*<arg_value>([\s\S]*?)</arg_value>",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);
    private static readonly Regex ParamPairRegex = new(
        @"<parameter\b[^>]*\bname\s*=\s*[""']([^""']+)[""'][^>]*>([\s\S]*?)</parameter>",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);
    private static readonly Regex UnclosedToolTagRegex = new(
        @"<(?:tool_call|function_call|function_calls|tool_use|tool_response|toolcall|minimax:tool_call|invoke|｜DSML｜function_calls)\b[\s\S]*$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);
    private static readonly Regex OrphanProtocolTagRegex = new(
        @"</?(?:tool_call|arg_key|arg_value|function_call|function_calls|tool_use|tool_response|toolcall|minimax:tool_call|invoke|parameter|think|thought|reasoning|antThinking|reflection)(?:\s[^>]*)?>",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);
    private static readonly Regex ContainsToolMarkupRegex = new(
        @"<(?:tool_call|function_call|function_calls|tool_use|toolcall|minimax:tool_call|arg_key|arg_value|｜DSML｜function_calls)\b|<invoke\b[^>]*\bname\s*=",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);
    private static readonly Regex ValidToolNameRegex = new(
        @"^[A-Za-z_][A-Za-z0-9_.\-]*$",
        RegexOptions.Compiled);
    private static readonly Regex ExcessNewlinesRegex = new(
        @"\n{3,}",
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
        string ToolCallId,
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

    public static string NormalizeOpenAiBaseUrl(LlmProviderKind kind, string? rawBaseUrl)
    {
        var defaultBase = kind switch
        {
            LlmProviderKind.OpenRouter => "https://openrouter.ai/api/v1",
            LlmProviderKind.Ollama => "http://localhost:11434/v1",
            LlmProviderKind.LiteLLM => "http://localhost:4000/v1",
            _ => "https://api.openai.com/v1"
        };
        if (string.IsNullOrWhiteSpace(rawBaseUrl)) return defaultBase;
        var url = rawBaseUrl.Trim().TrimEnd('/');
        if (url.EndsWith("/chat/completions", StringComparison.OrdinalIgnoreCase))
            url = url[..^"/chat/completions".Length].TrimEnd('/');
        if (url.EndsWith("/models", StringComparison.OrdinalIgnoreCase))
            url = url[..^"/models".Length].TrimEnd('/');
        if (kind == LlmProviderKind.Ollama)
        {
            if (url.EndsWith("/api/tags", StringComparison.OrdinalIgnoreCase))
                url = url[..^"/api/tags".Length].TrimEnd('/');
            if (!url.EndsWith("/v1", StringComparison.OrdinalIgnoreCase) &&
                !url.Contains("/v1/", StringComparison.OrdinalIgnoreCase))
                url += "/v1";
        }
        return string.IsNullOrWhiteSpace(url) ? defaultBase : url;
    }

    public static string NormalizeOllamaRootUrl(string? rawBaseUrl)
    {
        if (string.IsNullOrWhiteSpace(rawBaseUrl)) return "http://localhost:11434";
        var url = rawBaseUrl.Trim().TrimEnd('/');
        foreach (var suffix in new[] { "/chat/completions", "/models", "/api/tags", "/v1" })
        {
            if (url.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
                url = url[..^suffix.Length].TrimEnd('/');
        }
        return string.IsNullOrWhiteSpace(url) ? "http://localhost:11434" : url;
    }

    public static string NormalizeAnthropicRootUrl(string? rawBaseUrl)
    {
        if (string.IsNullOrWhiteSpace(rawBaseUrl)) return "https://api.anthropic.com";
        var url = rawBaseUrl.Trim().TrimEnd('/');
        foreach (var suffix in new[] { "/v1/messages", "/v1/models", "/v1" })
        {
            if (url.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
                url = url[..^suffix.Length].TrimEnd('/');
        }
        return string.IsNullOrWhiteSpace(url) ? "https://api.anthropic.com" : url;
    }

    public static string NormalizeGeminiRootUrl(string? rawBaseUrl)
    {
        if (string.IsNullOrWhiteSpace(rawBaseUrl)) return "https://generativelanguage.googleapis.com";
        var url = rawBaseUrl.Trim().TrimEnd('/');
        foreach (var suffix in new[] { "/v1beta/models", "/v1beta", "/v1/models", "/v1" })
        {
            if (url.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
                url = url[..^suffix.Length].TrimEnd('/');
        }
        return string.IsNullOrWhiteSpace(url) ? "https://generativelanguage.googleapis.com" : url;
    }

    public static string NormalizeBedrockControlBaseUrl(string region, string? rawBaseUrl)
    {
        var cleanRegion = string.IsNullOrWhiteSpace(region) ? "us-east-1" : region.Trim();
        if (string.IsNullOrWhiteSpace(rawBaseUrl))
            return $"https://bedrock.{cleanRegion}.amazonaws.com";
        var url = rawBaseUrl.Trim().TrimEnd('/');
        if (url.Contains("bedrock-runtime.", StringComparison.OrdinalIgnoreCase))
            url = Regex.Replace(url, @"bedrock-runtime\.", "bedrock.", RegexOptions.IgnoreCase);
        return url;
    }

    private async Task<(LlmProviderConfig Config, string? PlainApiKey, string? PlainSecretKey, string? PlainSessionToken)> ResolveDraftProviderAsync(
        AiProviderDraftSpec spec,
        CancellationToken ct)
    {
        var existing = spec.ProviderId is > 0
            ? await _store.GetLlmProviderByIdAsync(spec.ProviderId.Value, ct).ConfigureAwait(false)
            : null;

        var plainApiKey = !string.IsNullOrWhiteSpace(spec.ApiKey)
            ? spec.ApiKey.Trim()
            : _vault.UnprotectSecret(existing?.EncryptedApiKey, tryLegacyCiphertext: true);
        var plainSecretKey = !string.IsNullOrWhiteSpace(spec.SecretKey)
            ? spec.SecretKey.Trim()
            : _vault.UnprotectSecret(existing?.EncryptedSecretKey, tryLegacyCiphertext: true);
        var plainSessionToken = !string.IsNullOrWhiteSpace(spec.SessionToken)
            ? spec.SessionToken.Trim()
            : _vault.UnprotectSecret(existing?.EncryptedSessionToken, tryLegacyCiphertext: true);
        var accessKeyId = !string.IsNullOrWhiteSpace(spec.AccessKeyId)
            ? spec.AccessKeyId.Trim()
            : existing?.AccessKeyId;
        var region = string.IsNullOrWhiteSpace(spec.Region)
            ? (existing?.Region ?? "us-east-1")
            : spec.Region.Trim();

        var cfg = new LlmProviderConfig
        {
            Id = existing?.Id ?? (spec.ProviderId ?? 0),
            Name = existing?.Name ?? spec.Kind.ToString(),
            Kind = spec.Kind,
            BaseUrl = string.IsNullOrWhiteSpace(spec.BaseUrl) ? null : spec.BaseUrl.Trim(),
            Model = spec.Model?.Trim() ?? existing?.Model ?? string.Empty,
            Region = spec.Kind == LlmProviderKind.Bedrock ? region : null,
            AccessKeyId = spec.Kind == LlmProviderKind.Bedrock ? accessKeyId : null,
            EncryptedApiKey = string.IsNullOrWhiteSpace(plainApiKey) ? null : _vault.ProtectSecret(plainApiKey),
            EncryptedSecretKey = string.IsNullOrWhiteSpace(plainSecretKey) ? null : _vault.ProtectSecret(plainSecretKey),
            EncryptedSessionToken = string.IsNullOrWhiteSpace(plainSessionToken) ? null : _vault.ProtectSecret(plainSessionToken),
            Enabled = true
        };

        return (cfg, plainApiKey, plainSecretKey, plainSessionToken);
    }

    public static List<AiModelOption> ParseModelList(
        LlmProviderKind kind,
        string rawJson,
        bool isBedrockInferenceProfiles = false)
    {
        var results = new List<AiModelOption>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(rawJson)) return results;

        using var doc = JsonDocument.Parse(rawJson);
        var root = doc.RootElement;

        static string? Str(JsonElement obj, string prop)
            => obj.ValueKind == JsonValueKind.Object
               && obj.TryGetProperty(prop, out var el)
               && el.ValueKind == JsonValueKind.String
                ? el.GetString()?.Trim()
                : null;

        static int? IntOpt(JsonElement obj, string prop)
        {
            if (obj.ValueKind != JsonValueKind.Object || !obj.TryGetProperty(prop, out var el) || el.ValueKind != JsonValueKind.Number)
                return null;
            return el.TryGetInt32(out var v) && v > 0 ? v : null;
        }

        void AddOption(AiModelOption opt)
        {
            if (string.IsNullOrWhiteSpace(opt.Id) || !seen.Add(opt.Id)) return;
            results.Add(opt);
        }

        if (kind == LlmProviderKind.Anthropic)
        {
            if (root.TryGetProperty("data", out var data) && data.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in data.EnumerateArray())
                {
                    var id = Str(item, "id");
                    if (string.IsNullOrWhiteSpace(id)) continue;
                    var display = Str(item, "display_name");
                    var created = Str(item, "created_at");
                    string? details = null;
                    if (!string.IsNullOrWhiteSpace(created) && DateTimeOffset.TryParse(created, out var dt))
                        details = dt.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
                    AddOption(new AiModelOption(id, string.IsNullOrWhiteSpace(display) ? null : display, "Anthropic", null, details));
                }
            }
            return results;
        }

        if (kind == LlmProviderKind.Gemini)
        {
            if (root.TryGetProperty("models", out var models) && models.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in models.EnumerateArray())
                {
                    if (item.TryGetProperty("supportedGenerationMethods", out var methods) && methods.ValueKind == JsonValueKind.Array)
                    {
                        var supportsGen = false;
                        foreach (var m in methods.EnumerateArray())
                        {
                            if (string.Equals(m.GetString(), "generateContent", StringComparison.OrdinalIgnoreCase))
                            {
                                supportsGen = true;
                                break;
                            }
                        }
                        if (!supportsGen) continue;
                    }
                    var name = Str(item, "name");
                    if (string.IsNullOrWhiteSpace(name)) continue;
                    var id = name.StartsWith("models/", StringComparison.OrdinalIgnoreCase) ? name["models/".Length..] : name;
                    var display = Str(item, "displayName");
                    var ctxLen = IntOpt(item, "inputTokenLimit");
                    var outLen = IntOpt(item, "outputTokenLimit");
                    var ver = Str(item, "version");
                    var detailParts = new List<string>();
                    if (!string.IsNullOrWhiteSpace(ver)) detailParts.Add($"v{ver}");
                    if (outLen.HasValue) detailParts.Add($"out {outLen.Value:N0}");
                    AddOption(new AiModelOption(
                        id,
                        string.IsNullOrWhiteSpace(display) ? null : display,
                        "Google",
                        ctxLen,
                        detailParts.Count > 0 ? string.Join(" · ", detailParts) : null));
                }
            }
            return results.OrderByDescending(m => m.Id, StringComparer.OrdinalIgnoreCase).ToList();
        }

        if (kind == LlmProviderKind.Ollama)
        {
            if (root.TryGetProperty("models", out var models) && models.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in models.EnumerateArray())
                {
                    var id = Str(item, "name") ?? Str(item, "model");
                    if (string.IsNullOrWhiteSpace(id)) continue;
                    string? family = null;
                    var detailParts = new List<string>();
                    if (item.TryGetProperty("details", out var det) && det.ValueKind == JsonValueKind.Object)
                    {
                        family = Str(det, "family");
                        var paramSize = Str(det, "parameter_size");
                        var quant = Str(det, "quantization_level");
                        if (!string.IsNullOrWhiteSpace(paramSize)) detailParts.Add(paramSize);
                        if (!string.IsNullOrWhiteSpace(quant)) detailParts.Add(quant);
                    }
                    AddOption(new AiModelOption(
                        id,
                        null,
                        string.IsNullOrWhiteSpace(family) ? "Ollama" : family,
                        null,
                        detailParts.Count > 0 ? string.Join(" · ", detailParts) : null));
                }
                return results.OrderBy(m => m.Id, StringComparer.OrdinalIgnoreCase).ToList();
            }
        }

        if (kind == LlmProviderKind.Bedrock)
        {
            if (isBedrockInferenceProfiles)
            {
                if (root.TryGetProperty("inferenceProfileSummaries", out var profiles) && profiles.ValueKind == JsonValueKind.Array)
                {
                    foreach (var item in profiles.EnumerateArray())
                    {
                        var status = Str(item, "status");
                        if (!string.IsNullOrWhiteSpace(status) && !string.Equals(status, "ACTIVE", StringComparison.OrdinalIgnoreCase))
                            continue;
                        var id = Str(item, "inferenceProfileId");
                        if (string.IsNullOrWhiteSpace(id)) continue;
                        var display = Str(item, "inferenceProfileName");
                        var type = Str(item, "type");
                        var detail = string.IsNullOrWhiteSpace(type) ? "Inference Profile" : $"Inference Profile · {type}";
                        AddOption(new AiModelOption(id, display, "Bedrock", null, detail));
                    }
                }
                return results.OrderBy(m => m.Id, StringComparer.OrdinalIgnoreCase).ToList();
            }

            if (root.TryGetProperty("modelSummaries", out var summaries) && summaries.ValueKind == JsonValueKind.Array)
            {
                var candidates = new List<(AiModelOption Opt, string? Status)>();
                foreach (var item in summaries.EnumerateArray())
                {
                    var id = Str(item, "modelId");
                    if (string.IsNullOrWhiteSpace(id)) continue;
                    var display = Str(item, "modelName");
                    var providerName = Str(item, "providerName");
                    string? status = null;
                    if (item.TryGetProperty("modelLifecycle", out var lc) && lc.ValueKind == JsonValueKind.Object)
                        status = Str(lc, "status");
                    var infTypes = new List<string>();
                    if (item.TryGetProperty("inferenceTypesSupported", out var inf) && inf.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var t in inf.EnumerateArray())
                        {
                            var s = t.GetString();
                            if (!string.IsNullOrWhiteSpace(s)) infTypes.Add(s);
                        }
                    }
                    candidates.Add((new AiModelOption(
                        id,
                        string.IsNullOrWhiteSpace(display) ? null : display,
                        string.IsNullOrWhiteSpace(providerName) ? "Bedrock" : providerName,
                        null,
                        infTypes.Count > 0 ? string.Join(", ", infTypes) : null), status));
                }
                var hasActive = candidates.Any(c => string.Equals(c.Status, "ACTIVE", StringComparison.OrdinalIgnoreCase));
                foreach (var c in candidates)
                {
                    if (hasActive && (string.Equals(c.Status, "LEGACY", StringComparison.OrdinalIgnoreCase)
                                      || string.Equals(c.Status, "EOL", StringComparison.OrdinalIgnoreCase)))
                        continue;
                    if (string.Equals(c.Status, "EOL", StringComparison.OrdinalIgnoreCase))
                        continue;
                    AddOption(c.Opt);
                }
            }
            return results.OrderBy(m => m.Id, StringComparer.OrdinalIgnoreCase).ToList();
        }

        // OpenAI / OpenRouter / LiteLLM / OpenAI-compatible Ollama fallback
        JsonElement listEl = default;
        if (root.ValueKind == JsonValueKind.Object && root.TryGetProperty("data", out var dArr) && dArr.ValueKind == JsonValueKind.Array)
            listEl = dArr;
        else if (root.ValueKind == JsonValueKind.Array)
            listEl = root;

        if (listEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in listEl.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object) continue;
                var id = Str(item, "id");
                if (string.IsNullOrWhiteSpace(id)) continue;
                var display = Str(item, "name");
                var ownedBy = Str(item, "owned_by");
                var ctxLen = IntOpt(item, "context_length") ?? IntOpt(item, "max_context_length");
                if (string.IsNullOrWhiteSpace(ownedBy) && id.Contains('/'))
                    ownedBy = id.Split('/', 2)[0];
                AddOption(new AiModelOption(
                    id,
                    string.IsNullOrWhiteSpace(display) || string.Equals(display, id, StringComparison.OrdinalIgnoreCase) ? null : display,
                    string.IsNullOrWhiteSpace(ownedBy) ? null : ownedBy,
                    ctxLen,
                    null));
            }
        }
        return results.OrderBy(m => m.Id, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public async Task<AiModelListResult> ListModelsAsync(AiProviderDraftSpec spec, CancellationToken ct)
    {
        var (cfg, plainApiKey, plainSecretKey, plainSessionToken) = await ResolveDraftProviderAsync(spec, ct).ConfigureAwait(false);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linkedCts.CancelAfter(TimeSpan.FromSeconds(25));
        var token = linkedCts.Token;

        try
        {
            var client = _httpFactory.CreateClient("llm");

            if (cfg.Kind == LlmProviderKind.Anthropic)
            {
                if (string.IsNullOrWhiteSpace(plainApiKey))
                    return new AiModelListResult(false, new List<AiModelOption>(),
                        "Enter your Anthropic API Key above first so DockManager can fetch live models.");
                var rootUrl = NormalizeAnthropicRootUrl(cfg.BaseUrl);
                var (okUrl, urlErr) = await ValidateProviderUrlAsync(rootUrl, token).ConfigureAwait(false);
                if (!okUrl) return new AiModelListResult(false, new List<AiModelOption>(), urlErr ?? "Blocked URL.");
                var endpoint = $"{rootUrl}/v1/models?limit=100";
                using var req = new HttpRequestMessage(HttpMethod.Get, endpoint);
                req.Headers.TryAddWithoutValidation("x-api-key", plainApiKey);
                req.Headers.TryAddWithoutValidation("anthropic-version", "2023-06-01");
                using var resp = await client.SendAsync(req, token).ConfigureAwait(false);
                var raw = await resp.Content.ReadAsStringAsync(token).ConfigureAwait(false);
                if (!resp.IsSuccessStatusCode)
                    return new AiModelListResult(false, new List<AiModelOption>(),
                        $"Anthropic HTTP {(int)resp.StatusCode}: {Truncate(raw, 300)}", endpoint);
                return new AiModelListResult(true, ParseModelList(cfg.Kind, raw), null, endpoint);
            }

            if (cfg.Kind == LlmProviderKind.Gemini)
            {
                if (string.IsNullOrWhiteSpace(plainApiKey))
                    return new AiModelListResult(false, new List<AiModelOption>(),
                        "Enter your Google Gemini API Key above first so DockManager can fetch live models.");
                var rootUrl = NormalizeGeminiRootUrl(cfg.BaseUrl);
                var (okUrl, urlErr) = await ValidateProviderUrlAsync(rootUrl, token).ConfigureAwait(false);
                if (!okUrl) return new AiModelListResult(false, new List<AiModelOption>(), urlErr ?? "Blocked URL.");
                var endpoint = $"{rootUrl}/v1beta/models?pageSize=1000";
                using var req = new HttpRequestMessage(HttpMethod.Get, endpoint);
                req.Headers.TryAddWithoutValidation("x-goog-api-key", plainApiKey);
                using var resp = await client.SendAsync(req, token).ConfigureAwait(false);
                var raw = await resp.Content.ReadAsStringAsync(token).ConfigureAwait(false);
                if (!resp.IsSuccessStatusCode)
                    return new AiModelListResult(false, new List<AiModelOption>(),
                        $"Gemini HTTP {(int)resp.StatusCode}: {Truncate(raw, 300)}", endpoint);
                return new AiModelListResult(true, ParseModelList(cfg.Kind, raw), null, endpoint);
            }

            if (cfg.Kind == LlmProviderKind.Ollama)
            {
                var rootUrl = NormalizeOllamaRootUrl(cfg.BaseUrl);
                var (okUrl, urlErr) = await ValidateProviderUrlAsync(rootUrl, token).ConfigureAwait(false);
                if (!okUrl) return new AiModelListResult(false, new List<AiModelOption>(), urlErr ?? "Blocked URL.");
                var tagsEndpoint = $"{rootUrl}/api/tags";
                using (var req = new HttpRequestMessage(HttpMethod.Get, tagsEndpoint))
                {
                    if (!string.IsNullOrWhiteSpace(plainApiKey))
                        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", plainApiKey);
                    using var resp = await client.SendAsync(req, token).ConfigureAwait(false);
                    var raw = await resp.Content.ReadAsStringAsync(token).ConfigureAwait(false);
                    if (resp.IsSuccessStatusCode)
                        return new AiModelListResult(true, ParseModelList(LlmProviderKind.Ollama, raw), null, tagsEndpoint);
                }

                var v1Endpoint = $"{NormalizeOpenAiBaseUrl(LlmProviderKind.Ollama, cfg.BaseUrl)}/models";
                using var v1Req = new HttpRequestMessage(HttpMethod.Get, v1Endpoint);
                if (!string.IsNullOrWhiteSpace(plainApiKey))
                    v1Req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", plainApiKey);
                using var v1Resp = await client.SendAsync(v1Req, token).ConfigureAwait(false);
                var v1Raw = await v1Resp.Content.ReadAsStringAsync(token).ConfigureAwait(false);
                if (!v1Resp.IsSuccessStatusCode)
                    return new AiModelListResult(false, new List<AiModelOption>(),
                        $"Ollama HTTP {(int)v1Resp.StatusCode}: {Truncate(v1Raw, 300)}", v1Endpoint);
                return new AiModelListResult(true, ParseModelList(LlmProviderKind.OpenAI, v1Raw), null, v1Endpoint);
            }

            if (cfg.Kind == LlmProviderKind.Bedrock)
            {
                var useSigV4 = !string.IsNullOrWhiteSpace(cfg.AccessKeyId) && !string.IsNullOrWhiteSpace(plainSecretKey);
                var useBearer = !string.IsNullOrWhiteSpace(plainApiKey);
                if (!useSigV4 && !useBearer)
                    return new AiModelListResult(false, new List<AiModelOption>(),
                        "Enter AWS Access Key + Secret Key (or a Bedrock API Key) above first to list Bedrock models.");

                var region = string.IsNullOrWhiteSpace(cfg.Region) ? "us-east-1" : cfg.Region.Trim();
                var controlBase = NormalizeBedrockControlBaseUrl(region, cfg.BaseUrl);
                var (okUrl, urlErr) = await ValidateProviderUrlAsync(controlBase, token).ConfigureAwait(false);
                if (!okUrl) return new AiModelListResult(false, new List<AiModelOption>(), urlErr ?? "Blocked URL.");

                var merged = new List<AiModelOption>();
                var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                string? lastError = null;
                var anySucceeded = false;

                async Task QueryBedrockAsync(string url, bool isProfiles)
                {
                    using var req = new HttpRequestMessage(HttpMethod.Get, url);
                    if (useSigV4)
                    {
                        AwsSigV4Signer.SignRequest(req, Array.Empty<byte>(), region, "bedrock",
                            cfg.AccessKeyId!.Trim(), plainSecretKey!.Trim(), plainSessionToken);
                    }
                    else
                    {
                        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", plainApiKey!.Trim());
                    }
                    using var resp = await client.SendAsync(req, token).ConfigureAwait(false);
                    var raw = await resp.Content.ReadAsStringAsync(token).ConfigureAwait(false);
                    if (resp.IsSuccessStatusCode)
                    {
                        anySucceeded = true;
                        foreach (var opt in ParseModelList(LlmProviderKind.Bedrock, raw, isProfiles))
                        {
                            if (seen.Add(opt.Id)) merged.Add(opt);
                        }
                    }
                    else
                    {
                        lastError = $"Bedrock HTTP {(int)resp.StatusCode} ({(isProfiles ? "inference-profiles" : "foundation-models")}): {Truncate(raw, 280)}";
                    }
                }

                await QueryBedrockAsync($"{controlBase}/inference-profiles?maxResults=200", isProfiles: true).ConfigureAwait(false);
                await QueryBedrockAsync($"{controlBase}/foundation-models?byOutputModality=TEXT", isProfiles: false).ConfigureAwait(false);

                if (!anySucceeded)
                    return new AiModelListResult(false, new List<AiModelOption>(),
                        lastError ?? "Failed to query Amazon Bedrock models.", controlBase);

                return new AiModelListResult(true, merged, null, controlBase);
            }

            // OpenAI / OpenRouter / LiteLLM
            var openAiBase = NormalizeOpenAiBaseUrl(cfg.Kind, cfg.BaseUrl);
            var (okOpenAiUrl, openAiErr) = await ValidateProviderUrlAsync(openAiBase, token).ConfigureAwait(false);
            if (!okOpenAiUrl) return new AiModelListResult(false, new List<AiModelOption>(), openAiErr ?? "Blocked URL.");
            var modelsEndpoint = $"{openAiBase}/models";
            using var openAiReq = new HttpRequestMessage(HttpMethod.Get, modelsEndpoint);
            if (!string.IsNullOrWhiteSpace(plainApiKey))
                openAiReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", plainApiKey);
            if (cfg.Kind == LlmProviderKind.OpenRouter)
            {
                openAiReq.Headers.TryAddWithoutValidation("HTTP-Referer", "https://dockmanager.local");
                openAiReq.Headers.TryAddWithoutValidation("X-Title", "eh.DockManager");
            }
            using var openAiResp = await client.SendAsync(openAiReq, token).ConfigureAwait(false);
            var openAiRaw = await openAiResp.Content.ReadAsStringAsync(token).ConfigureAwait(false);
            if (!openAiResp.IsSuccessStatusCode)
            {
                var hint = string.IsNullOrWhiteSpace(plainApiKey) && (int)openAiResp.StatusCode is 401 or 403
                    ? "Enter a valid API Key above first, then retry Load Models."
                    : $"{cfg.Kind} HTTP {(int)openAiResp.StatusCode}: {Truncate(openAiRaw, 300)}";
                return new AiModelListResult(false, new List<AiModelOption>(), hint, modelsEndpoint);
            }
            return new AiModelListResult(true, ParseModelList(cfg.Kind, openAiRaw), null, modelsEndpoint);
        }
        catch (Exception ex)
        {
            return new AiModelListResult(false, new List<AiModelOption>(), Truncate(ex.Message, 300));
        }
    }

    public async Task<AiProviderTestResult> TestDraftProviderAsync(
        AiProviderDraftSpec spec,
        CancellationToken ct,
        long userId = 0,
        string? username = null)
    {
        if (string.IsNullOrWhiteSpace(spec.Model))
            return new AiProviderTestResult(false, 0, null, "Select or enter a Model ID first.");

        var (cfg, _, _, _) = await ResolveDraftProviderAsync(spec, ct).ConfigureAwait(false);
        if (!string.IsNullOrWhiteSpace(cfg.BaseUrl))
        {
            var (okUrl, urlErr) = await ValidateProviderUrlAsync(cfg.BaseUrl, ct).ConfigureAwait(false);
            if (!okUrl) return new AiProviderTestResult(false, 0, cfg.Model, urlErr ?? "Blocked Base URL.");
        }

        var sw = Stopwatch.StartNew();
        try
        {
            var history = new List<ConversationTurn> { new("user", "Reply with exactly: OK") };
            var turn = await InvokeLlmAsync(cfg, "You are a connectivity test probe.", history, new JsonArray(), 256, ct)
                .ConfigureAwait(false);
            sw.Stop();
            await TryRecordUsageAsync(new AiTokenUsageRecord
            {
                UserId = userId,
                Username = string.IsNullOrWhiteSpace(username) ? "system" : username,
                ProviderId = cfg.Id > 0 ? cfg.Id : null,
                ProviderName = cfg.Name,
                ProviderKind = cfg.Kind,
                Model = cfg.Model,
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
            return new AiProviderTestResult(true, sw.ElapsedMilliseconds, cfg.Model,
                string.IsNullOrWhiteSpace(preview) ? "Connected successfully." : $"Connected ({preview})");
        }
        catch (Exception ex)
        {
            sw.Stop();
            return new AiProviderTestResult(false, sw.ElapsedMilliseconds, cfg.Model, ex.Message);
        }
    }

    public async Task<List<AiToolDescriptor>> ListAvailableToolsAsync(CancellationToken ct = default)
    {
        var allKey = new McpApiKey { Id = 0, Name = "guardrails-catalog", Scopes = "*:*", Enabled = true };
        using var req = JsonDocument.Parse("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}");
        var resp = await _mcp.HandleAsync(req.RootElement, allKey, ct).ConfigureAwait(false);
        var allTools = resp?["result"]?["tools"] as JsonArray ?? new JsonArray();
        var list = new List<AiToolDescriptor>();
        using var emptyArgs = JsonDocument.Parse("{}");
        foreach (var node in allTools)
        {
            if (node is not JsonObject obj) continue;
            var name = obj["name"]?.GetValue<string>() ?? "";
            if (string.IsNullOrWhiteSpace(name)) continue;
            var desc = obj["description"]?.GetValue<string>() ?? "";
            var hasPolicy = McpServer.TryGetToolPolicy(name, emptyArgs.RootElement, out var resource, out var action);
            var res = hasPolicy ? resource : "*";
            var act = hasPolicy ? action : "write";
            var destructive = IsDestructiveToolCall(name, act, null);
            list.Add(new AiToolDescriptor(name, res, act, destructive, Truncate(desc, 160)));
        }
        return list.OrderBy(t => t.Resource, StringComparer.OrdinalIgnoreCase)
            .ThenBy(t => t.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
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

    public static bool ContainsToolMarkup(string? raw)
        => !string.IsNullOrEmpty(raw) && ContainsToolMarkupRegex.IsMatch(raw);

    public static string SanitizeAssistantReply(string? raw)
    {
        if (string.IsNullOrEmpty(raw)) return string.Empty;
        var s = raw.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n');
        s = ThinkBlockRegex.Replace(s, string.Empty);
        s = UnclosedThinkRegex.Replace(s, string.Empty);
        s = WrappedFunctionCallsRegex.Replace(s, string.Empty);
        s = ToolTagBlockRegex.Replace(s, string.Empty);
        s = InvokeBlockRegex.Replace(s, string.Empty);
        s = UnclosedToolTagRegex.Replace(s, string.Empty);
        s = OrphanProtocolTagRegex.Replace(s, string.Empty);
        s = ExcessNewlinesRegex.Replace(s, "\n\n");
        return s.Trim();
    }

    public static List<ParsedInlineToolCall> ParseInlineToolCalls(string? raw, JsonArray? permittedTools = null)
    {
        var results = new List<ParsedInlineToolCall>();
        if (string.IsNullOrWhiteSpace(raw)) return results;

        var stripped = ThinkBlockRegex.Replace(raw, " ");
        stripped = UnclosedThinkRegex.Replace(stripped, " ");

        Dictionary<string, (string CanonicalName, JsonObject? Props)>? lookup = null;
        if (permittedTools is not null)
        {
            lookup = new Dictionary<string, (string, JsonObject?)>(StringComparer.OrdinalIgnoreCase);
            foreach (var node in permittedTools)
            {
                if (node is not JsonObject obj) continue;
                var toolName = obj["name"]?.GetValue<string>()?.Trim();
                if (string.IsNullOrWhiteSpace(toolName)) continue;
                var props = obj["inputSchema"]?["properties"] as JsonObject;
                lookup[toolName] = (toolName, props);
            }
        }

        JsonObject? GetToolProps(string candidateName)
            => lookup is not null && lookup.TryGetValue(candidateName, out var entry) ? entry.Props : null;

        void TryAddCall(string candidateName, JsonObject argsObj)
        {
            var trimmedName = candidateName.Trim();
            if (string.IsNullOrWhiteSpace(trimmedName)) return;
            if (lookup is not null)
            {
                if (!lookup.TryGetValue(trimmedName, out var entry)) return;
                results.Add(new ParsedInlineToolCall(entry.CanonicalName, argsObj));
            }
            else
            {
                results.Add(new ParsedInlineToolCall(trimmedName, argsObj));
            }
        }

        var remaining = ToolTagBlockRegex.Replace(stripped, m =>
        {
            var tag = m.Groups[1].Value;
            if (string.Equals(tag, "tool_response", StringComparison.OrdinalIgnoreCase))
                return " ";

            var inner = m.Groups[2].Value.Trim();
            if (string.IsNullOrWhiteSpace(inner)) return " ";

            if (inner.StartsWith("<invoke", StringComparison.OrdinalIgnoreCase))
                return inner;

            if (inner.StartsWith('{'))
            {
                try
                {
                    using var doc = JsonDocument.Parse(inner);
                    if (doc.RootElement.ValueKind == JsonValueKind.Object)
                    {
                        var callName = doc.RootElement.TryGetProperty("name", out var nEl) && nEl.ValueKind == JsonValueKind.String
                            ? nEl.GetString()?.Trim()
                            : null;
                        if (!string.IsNullOrWhiteSpace(callName))
                        {
                            JsonObject argsObj;
                            if (doc.RootElement.TryGetProperty("arguments", out var aEl)
                                || doc.RootElement.TryGetProperty("parameters", out aEl)
                                || doc.RootElement.TryGetProperty("input", out aEl))
                            {
                                argsObj = aEl.ValueKind switch
                                {
                                    JsonValueKind.Object => JsonNode.Parse(aEl.GetRawText()) as JsonObject ?? new JsonObject(),
                                    JsonValueKind.String => ParseJsonObject(aEl.GetString()),
                                    _ => new JsonObject()
                                };
                            }
                            else
                            {
                                argsObj = new JsonObject();
                            }
                            TryAddCall(callName, argsObj);
                        }
                    }
                }
                catch { /* ignore malformed JSON */ }
                return " ";
            }

            var argIdx = inner.IndexOf("<arg_key>", StringComparison.OrdinalIgnoreCase);
            var rawName = (argIdx >= 0 ? inner[..argIdx] : inner).Trim();
            if (ValidToolNameRegex.IsMatch(rawName))
            {
                var props = GetToolProps(rawName);
                var argsObj = new JsonObject();
                foreach (Match am in ArgPairRegex.Matches(inner))
                {
                    var key = DecodeXmlText(am.Groups[1].Value).Trim();
                    if (string.IsNullOrWhiteSpace(key)) continue;
                    argsObj[key] = CoerceXmlArgValue(am.Groups[2].Value, props, key);
                }
                TryAddCall(rawName, argsObj);
            }
            return " ";
        });

        foreach (Match im in InvokeBlockRegex.Matches(remaining))
        {
            var rawName = im.Groups[1].Value.Trim();
            if (!ValidToolNameRegex.IsMatch(rawName)) continue;
            var body = im.Groups[2].Value;
            var props = GetToolProps(rawName);
            var argsObj = new JsonObject();
            foreach (Match pm in ParamPairRegex.Matches(body))
            {
                var key = DecodeXmlText(pm.Groups[1].Value).Trim();
                if (string.IsNullOrWhiteSpace(key)) continue;
                argsObj[key] = CoerceXmlArgValue(pm.Groups[2].Value, props, key);
            }
            TryAddCall(rawName, argsObj);
        }

        return results;
    }

    private static string DecodeXmlText(string s)
        => s.Replace("&lt;", "<", StringComparison.OrdinalIgnoreCase)
            .Replace("&gt;", ">", StringComparison.OrdinalIgnoreCase)
            .Replace("&quot;", "\"", StringComparison.OrdinalIgnoreCase)
            .Replace("&apos;", "'", StringComparison.OrdinalIgnoreCase)
            .Replace("&#39;", "'", StringComparison.OrdinalIgnoreCase)
            .Replace("&amp;", "&", StringComparison.OrdinalIgnoreCase);

    private static JsonNode? CoerceXmlArgValue(string rawValue, JsonObject? props, string key)
    {
        var decoded = DecodeXmlText(rawValue).Trim();
        string? expectedType = null;
        if (props is not null && props.TryGetPropertyValue(key, out var propNode) && propNode is JsonObject propObj)
        {
            expectedType = propObj["type"]?.GetValue<string>()?.Trim().ToLowerInvariant();
        }

        if (string.Equals(expectedType, "string", StringComparison.Ordinal))
            return JsonValue.Create(decoded);

        if (decoded.Length > 0 && (decoded[0] is '{' or '[' or '"'))
        {
            try
            {
                var parsed = JsonNode.Parse(decoded);
                if (parsed is not null) return parsed;
            }
            catch { /* fall back to scalar parsing */ }
        }

        if (string.Equals(decoded, "true", StringComparison.OrdinalIgnoreCase))
            return JsonValue.Create(true);
        if (string.Equals(decoded, "false", StringComparison.OrdinalIgnoreCase))
            return JsonValue.Create(false);
        if (string.Equals(decoded, "null", StringComparison.OrdinalIgnoreCase))
            return null;

        if (expectedType is "number" or "integer" or null)
        {
            if (long.TryParse(decoded, NumberStyles.Integer, CultureInfo.InvariantCulture, out var lVal))
                return JsonValue.Create(lVal);
            if (double.TryParse(decoded, NumberStyles.Float, CultureInfo.InvariantCulture, out var dVal) && double.IsFinite(dVal))
                return JsonValue.Create(dVal);
        }

        return JsonValue.Create(decoded);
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
        CancellationToken ct,
        Func<string, Task>? onStatus = null)
    {
        if (onStatus is not null) await onStatus("Checking guardrails and permissions…").ConfigureAwait(false);
        PrunePending();
        var guardrails = await GetGuardrailsAsync(ct).ConfigureAwait(false);
        if (!guardrails.Enabled)
        {
            return new AiChatResponse(false, null, null, null, new List<AiToolTraceItem>(),
                Error: "AI Assistant is currently disabled by administrator guardrails (AI & Guardrails -> Master Switch).");
        }
        if (!guardrails.AllowNonAdminUsers && user.Role != UserRole.Admin)
        {
            return new AiChatResponse(false, null, null, null, new List<AiToolTraceItem>(),
                Error: "AI Assistant access is restricted to Administrators by current guardrails.");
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
        effectiveScopeStr = StripVaultPrivilegedActions(effectiveScopeStr);
        var syntheticKey = new McpApiKey
        {
            Id = 0,
            Name = $"{user.Username} (AI:{provider.Name})",
            Scopes = effectiveScopeStr,
            Enabled = true
        };

        var maxSteps = Math.Clamp(Math.Min(provider.MaxToolSteps, guardrails.MaxToolStepsCap), 1, 10);
        var permittedTools = await GetContextToolsAsync(syntheticKey, pageContext, guardrails, ct).ConfigureAwait(false);
        var systemPrompt = await BuildSystemPromptAsync(user, rbacInfo, provider, pageContext, permittedTools, guardrails, maxSteps, ct).ConfigureAwait(false);

        var history = new List<ConversationTurn>();
        foreach (var msg in messages.TakeLast(guardrails.MaxMessagesPerConversation))
        {
            var role = string.Equals(msg.Role, "assistant", StringComparison.OrdinalIgnoreCase) ? "assistant" : "user";
            var content = (msg.Content ?? string.Empty).Trim();
            if (role == "assistant")
                content = SanitizeAssistantReply(content);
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
            return new AiChatResponse(false, null, null, null, pending.Trace, Error: "AI Assistant is currently disabled by guardrails.");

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

        pending.History.Add(new ConversationTurn("tool", ToolCallId: pending.ToolCallId, ToolName: pending.ToolName, ToolResult: Truncate(toolOutput, 8000)));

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
        var needsFinalization = false;
        string? unexecutedToolNote = null;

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

            var calls = turn.ToolCalls;
            var hadRawToolMarkup = ContainsToolMarkup(turn.Text);
            if (calls.Count == 0 && permittedTools.Count > 0 && hadRawToolMarkup)
            {
                var recovered = ParseInlineToolCalls(turn.Text, permittedTools);
                if (recovered.Count > 0)
                {
                    calls = recovered
                        .Select(r => new NormalizedToolCall("call_" + Guid.NewGuid().ToString("n")[..8], r.Name, r.Arguments))
                        .ToList();
                }
            }

            var cleanText = SanitizeAssistantReply(turn.Text);
            if (calls.Count == 0)
            {
                if (!string.IsNullOrWhiteSpace(cleanText) && !hadRawToolMarkup)
                {
                    var usageDto = await PersistUsageAsync(true, null).ConfigureAwait(false);
                    return new AiChatResponse(true, cleanText, provider.Name, provider.Model, trace, Usage: usageDto);
                }

                if (hadRawToolMarkup)
                {
                    var attempted = ParseInlineToolCalls(turn.Text, null);
                    unexecutedToolNote = attempted.Count > 0
                        ? $"The assistant attempted to invoke inline tool(s) that are unavailable or not permitted in this context: {string.Join(", ", attempted.Select(a => a.Name).Distinct(StringComparer.OrdinalIgnoreCase))}."
                        : "The assistant emitted malformed inline tool markup that could not be executed.";
                }
                if (!string.IsNullOrWhiteSpace(cleanText))
                    history.Add(new ConversationTurn("assistant", Text: cleanText));
                needsFinalization = true;
                break;
            }

            var executedCalls = new List<NormalizedToolCall>();
            var batchToolTurns = new List<ConversationTurn>();

            foreach (var call in calls)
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
                    executedCalls.Add(call);
                    trace.Add(new AiToolTraceItem(call.Name, call.Arguments.ToJsonString(), true, false, blockedMsg));
                    batchToolTurns.Add(new ConversationTurn("tool", ToolCallId: call.Id, ToolName: call.Name, ToolResult: blockedMsg));
                    continue;
                }

                if (isMutating && (guardrails.RequireApprovalForWrites || isDestructive))
                {
                    history.Add(new ConversationTurn(
                        "assistant",
                        Text: string.IsNullOrWhiteSpace(cleanText) ? null : cleanText,
                        ToolCalls: executedCalls.Concat(new[] { call }).ToList()));
                    history.AddRange(batchToolTurns);

                    var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
                    var pending = new PendingExecution(
                        token, user.Id, user.Username, provider.Id, call.Id, call.Name, resource, action, isDestructive,
                        call.Arguments, ctx, systemPrompt, history, trace, permittedTools, syntheticKey,
                        DateTimeOffset.UtcNow.AddMinutes(5));
                    _pending[token] = pending;

                    var (summary, changePreview) = await BuildPendingPreviewAsync(
                        call.Name, resource, action, call.Arguments, ct).ConfigureAwait(false);
                    var replyText = string.IsNullOrWhiteSpace(cleanText) || cleanText.TrimEnd().EndsWith(':')
                        ? $"I'd like to run `{call.Name}` ({resource}:{action}). Review the proposed changes and confirm to proceed."
                        : cleanText;
                    var usageDto = await PersistUsageAsync(true, null).ConfigureAwait(false);
                    return new AiChatResponse(true, replyText, provider.Name, provider.Model, trace,
                        new AiPendingToolCallDto(token, call.Name, resource, action, isDestructive, call.Arguments.ToJsonString(), summary, changePreview),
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

                executedCalls.Add(call);
                trace.Add(new AiToolTraceItem(call.Name, call.Arguments.ToJsonString(), isErr, false, Truncate(output, 500)));
                batchToolTurns.Add(new ConversationTurn("tool", ToolCallId: call.Id, ToolName: call.Name, ToolResult: Truncate(output, 8000)));
            }

            history.Add(new ConversationTurn(
                "assistant",
                Text: string.IsNullOrWhiteSpace(cleanText) ? null : cleanText,
                ToolCalls: executedCalls));
            history.AddRange(batchToolTurns);
        }

        var stepLimitReached = !needsFinalization;
        var finalSystemPrompt = systemPrompt +
            "\n\nFINALIZATION MODE: Tool calling is disabled for this response. Never emit <tool_call>, <function_call>, <invoke>, <arg_key>, <arg_value>, or <think> tags. Provide a clear, actionable Markdown answer grounded strictly in the tool results already collected.";
        var summaryHistory = BuildFinalSummaryConversation(history, trace, stepLimitReached, unexecutedToolNote);

        // Final turn without tools (and without dangling tool_calls/tool history) to summarize results cleanly
        try
        {
            var finalTurn = await InvokeLlmAsync(provider, finalSystemPrompt, summaryHistory, new JsonArray(), guardrails.MaxOutputTokensPerCall, ct).ConfigureAwait(false);
            Accumulate(finalTurn.Usage);
            var finalText = SanitizeAssistantReply(finalTurn.Text);
            if (string.IsNullOrWhiteSpace(finalText)
                || (ContainsToolMarkup(finalTurn.Text) && finalText.Length < 80 && finalText.TrimEnd().EndsWith(':')))
            {
                finalText = BuildFallbackSummaryFromTrace(trace, stepLimitReached, unexecutedToolNote);
            }
            var usageDto = await PersistUsageAsync(true, null).ConfigureAwait(false);
            return new AiChatResponse(true, finalText, provider.Name, provider.Model, trace, Usage: usageDto, StepLimitReached: stepLimitReached);
        }
        catch (Exception ex)
        {
            var usageDto = await PersistUsageAsync(false, ex.Message).ConfigureAwait(false);
            return new AiChatResponse(false, null, provider.Name, provider.Model, trace, Error: ex.Message, Usage: usageDto, StepLimitReached: stepLimitReached);
        }
    }

    private static List<ConversationTurn> BuildFinalSummaryConversation(
        List<ConversationTurn> history,
        List<AiToolTraceItem> trace,
        bool stepLimitReached,
        string? unexecutedToolNote)
    {
        var argsByCallId = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var h in history)
        {
            if (h.ToolCalls is not { Count: > 0 }) continue;
            foreach (var tc in h.ToolCalls)
                argsByCallId[tc.Id] = tc.Arguments.ToJsonString();
        }

        var result = new List<ConversationTurn>();
        void AppendAlternating(string role, string text)
        {
            if (string.IsNullOrWhiteSpace(text)) return;
            if (result.Count > 0 && string.Equals(result[^1].Role, role, StringComparison.Ordinal))
            {
                var prev = result[^1];
                result[^1] = prev with { Text = (prev.Text ?? string.Empty) + "\n\n" + text };
            }
            else
            {
                result.Add(new ConversationTurn(role, Text: text));
            }
        }

        foreach (var h in history)
        {
            if (string.Equals(h.Role, "user", StringComparison.Ordinal))
            {
                if (!string.IsNullOrWhiteSpace(h.Text))
                    AppendAlternating("user", h.Text.Trim());
            }
            else if (string.Equals(h.Role, "assistant", StringComparison.Ordinal))
            {
                var cleaned = SanitizeAssistantReply(h.Text);
                if (!string.IsNullOrWhiteSpace(cleaned))
                    AppendAlternating("assistant", cleaned);
            }
        }

        var toolEntries = new List<string>();
        var idx = 0;
        foreach (var h in history)
        {
            if (!string.Equals(h.Role, "tool", StringComparison.Ordinal)) continue;
            idx++;
            var name = string.IsNullOrWhiteSpace(h.ToolName) ? "tool" : h.ToolName;
            var args = h.ToolCallId is not null && argsByCallId.TryGetValue(h.ToolCallId, out var a) ? a : "{}";
            var output = SanitizeAssistantReply(h.ToolResult);
            if (string.IsNullOrWhiteSpace(output)) output = h.ToolResult ?? string.Empty;
            toolEntries.Add($"[{idx}] {name}({Truncate(args, 240)}):\n{output}");
        }
        if (toolEntries.Count == 0 && trace.Count > 0)
        {
            foreach (var item in trace)
            {
                idx++;
                var status = item.IsError ? "error" : "ok";
                toolEntries.Add($"[{idx}] {item.Name}({Truncate(item.ArgumentsJson, 240)}) [{status}]:\n{item.OutputPreview}");
            }
        }

        // Keep most recent tool outputs intact within a ~20 KB budget
        const int maxToolChars = 20_000;
        var kept = new List<string>();
        var usedChars = 0;
        for (var i = toolEntries.Count - 1; i >= 0; i--)
        {
            var entry = toolEntries[i];
            if (entry.Length > 6000) entry = entry[..6000] + "\n…(truncated)";
            if (usedChars + entry.Length > maxToolChars && kept.Count > 0) break;
            kept.Add(entry);
            usedChars += entry.Length + 2;
        }
        kept.Reverse();
        var omitted = toolEntries.Count - kept.Count;

        var directive = new StringBuilder();
        if (stepLimitReached)
            directive.AppendLine("The maximum tool-calling step limit for this turn has been reached, and tool calling is now disabled.");
        else if (!string.IsNullOrWhiteSpace(unexecutedToolNote))
            directive.AppendLine(unexecutedToolNote + " Tool calling is now disabled.");
        else
            directive.AppendLine("Tool execution is complete and tool calling is now disabled.");

        if (kept.Count > 0)
        {
            directive.AppendLine();
            directive.AppendLine(omitted > 0
                ? $"Tool outputs collected (showing latest {kept.Count} of {toolEntries.Count}; {omitted} earlier outputs omitted):"
                : "Tool outputs collected:");
            directive.AppendLine(string.Join("\n\n", kept));
        }

        directive.AppendLine();
        directive.AppendLine("Write the final answer for the operator in concise, clear Markdown (for example: **Root Cause / Status**, **Key Evidence**, **Recommended Fix / Next Steps**).");
        directive.AppendLine("Explain clearly what was found and note anything that could not be verified yet.");
        directive.AppendLine("IMPORTANT: Do NOT output <tool_call>, <function_call>, <invoke>, <arg_key>, <arg_value>, or <think> tags.");

        if (result.Count > 0 && string.Equals(result[0].Role, "assistant", StringComparison.Ordinal))
            result.Insert(0, new ConversationTurn("user", Text: "Please review the active DockManager context."));

        AppendAlternating("user", directive.ToString().Trim());
        return result;
    }

    private static string BuildFallbackSummaryFromTrace(
        List<AiToolTraceItem> trace,
        bool stepLimitReached,
        string? unexecutedToolNote)
    {
        var sb = new StringBuilder();
        sb.AppendLine("### Investigation Summary");
        if (stepLimitReached)
            sb.AppendLine("The assistant reached the tool-step limit before producing a complete summary.");
        else if (!string.IsNullOrWhiteSpace(unexecutedToolNote))
            sb.AppendLine(unexecutedToolNote);
        else
            sb.AppendLine("The model did not return a complete text answer.");

        if (trace.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("**Checks completed:**");
            foreach (var item in trace.TakeLast(10))
            {
                var status = item.IsError ? "error" : "ok";
                var preview = SanitizeAssistantReply(item.OutputPreview).Replace('\n', ' ');
                if (preview.Length > 200) preview = preview[..200] + "…";
                sb.AppendLine($"- `{item.Name}` ({status}): {preview}");
            }
        }

        sb.AppendLine();
        sb.AppendLine("**Next steps:** Ask a focused follow-up question or raise **Max tool steps** under **AI & Guardrails**.");
        return sb.ToString().Trim();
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

    public static string StripVaultPrivilegedActions(string scopes)
    {
        if (string.IsNullOrWhiteSpace(scopes)) return scopes;
        var tokens = scopes.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var kept = new List<string>(tokens.Length);
        foreach (var tok in tokens)
        {
            var parts = tok.Split(':', 3);
            if (parts.Length >= 2 && string.Equals(parts[0], "vault", StringComparison.OrdinalIgnoreCase))
            {
                var acts = parts[1].Split('+', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .Where(a => !string.Equals(a, "reveal", StringComparison.OrdinalIgnoreCase)
                             && !string.Equals(a, "backup", StringComparison.OrdinalIgnoreCase))
                    .ToArray();
                if (acts.Length == 0) continue;
                kept.Add(parts.Length == 3 ? $"vault:{string.Join('+', acts)}:{parts[2]}" : $"vault:{string.Join('+', acts)}");
                continue;
            }
            kept.Add(tok);
        }
        return string.Join(';', kept);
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
            "stacks" => new[] { "stack", "vault", "secret", "convert", "container", "image", "validate_stack", "check_stack", "rollback_stack", "get_stack" },
            "containers" => new[] { "container", "exec", "image", "network", "volume", "stack", "vault", "secret" },
            "vault" => new[] { "vault", "secret", "stack", "container", "audit" },
            "monitor" => new[] { "host", "container", "system", "network" },
            "hosts" => new[] { "host", "cluster", "webhook" },
            "clusters" => new[] { "k8s", "cluster" },
            "images" or "volumes" or "networks" => new[] { "image", "volume", "network", "registry", "container" },
            "updates" => new[] { "self_update", "stack_update", "update_history", "rollback" },
            "audit" => new[] { "audit", "events", "update_history" },
            "security" or "users" or "ai" => new[] { "user", "rbac", "oidc", "saml", "audit", "certificate", "acme" },
            "portal" => new[] { "portal", "container" },
            "settings" => new[] { "system", "settings", "acme", "certificate", "self_update" },
            _ => new[] { "system", "host", "container", "stack", "vault", "portal", "audit", "update" }
        };
        var coreAlways = new HashSet<string>(StringComparer.Ordinal)
        {
            "get_recommendations", "get_system_health", "get_system_dashboard", "list_update_history",
            "list_audit", "get_events", "list_stacks", "list_containers", "get_host_metrics", "get_host_alerts"
        };
        var viewKeyTools = view is "stacks" or "containers" or "vault" or "dashboard"
            ? new HashSet<string>(StringComparer.Ordinal)
            {
                "list_vault_secrets", "sync_stack_secrets", "list_stack_secrets",
                "get_stack", "validate_stack", "deploy_stack", "stack_action",
                "list_app_templates", "render_app_template",
                "get_container", "get_container_logs", "list_container_files", "read_container_file"
            }
            : new HashSet<string>(StringComparer.Ordinal);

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
            if (viewKeyTools.Contains(name))
                score += 80;
            if (priorityPrefixes.Any(p => name.Contains(p, StringComparison.OrdinalIgnoreCase)))
                score += 50;
            scored.Add((score, node.DeepClone()));
        }

        var selected = new JsonArray();
        foreach (var item in scored.OrderByDescending(s => s.Score).Take(40))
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
        int maxSteps,
        CancellationToken ct)
    {
        var sb = new StringBuilder();
        sb.AppendLine("You are the embedded enterprise operations & security assistant inside eh.DockManager.");
        sb.AppendLine("Give concise, actionable, accurate answers grounded in live DockManager telemetry and tools.");
        sb.AppendLine("Never fabricate container/image/host metrics or timestamps — call read-only tools when you need fresh details.");
        sb.AppendLine("Any mutating tool call will automatically pause for explicit operator confirmation.");
        sb.AppendLine($"You have up to {maxSteps} tool-calling steps for this turn. Gather key facts efficiently (batch independent read-only tool calls in parallel when helpful) and finish with a clear, structured answer.");
        sb.AppendLine("Format your final reply in concise, readable Markdown (Diagnosis / Root Cause, Key Evidence, and Recommended Fix or Next Steps). Never output raw <tool_call>, <function_call>, <invoke>, <arg_key>, <arg_value>, or <think> tags in your response — use structured tool calling only.");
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
        var baseUrl = NormalizeOpenAiBaseUrl(provider.Kind, provider.BaseUrl);
        var (okUrl, urlErr) = await ValidateProviderUrlAsync(baseUrl, ct).ConfigureAwait(false);
        if (!okUrl) throw new InvalidOperationException(urlErr ?? "Invalid provider URL.");

        var endpoint = baseUrl + "/chat/completions";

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
        if (!doc.RootElement.TryGetProperty("choices", out var choicesEl)
            || choicesEl.ValueKind != JsonValueKind.Array
            || choicesEl.GetArrayLength() == 0)
        {
            throw new InvalidOperationException("LLM returned an empty choices array.");
        }
        var choice = choicesEl[0].GetProperty("message");
        var text = string.Empty;
        if (choice.TryGetProperty("content", out var cEl))
        {
            if (cEl.ValueKind == JsonValueKind.String)
            {
                text = cEl.GetString() ?? "";
            }
            else if (cEl.ValueKind == JsonValueKind.Array)
            {
                var contentSb = new StringBuilder();
                foreach (var part in cEl.EnumerateArray())
                {
                    if (part.ValueKind == JsonValueKind.String)
                        contentSb.Append(part.GetString());
                    else if (part.ValueKind == JsonValueKind.Object && part.TryGetProperty("text", out var tEl) && tEl.ValueKind == JsonValueKind.String)
                        contentSb.Append(tEl.GetString());
                }
                text = contentSb.ToString();
            }
        }
        var calls = new List<NormalizedToolCall>();
        if (choice.TryGetProperty("tool_calls", out var tcEl) && tcEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var tc in tcEl.EnumerateArray())
            {
                var rawId = tc.TryGetProperty("id", out var idEl) && idEl.ValueKind == JsonValueKind.String ? idEl.GetString() : null;
                var cid = !string.IsNullOrWhiteSpace(rawId) ? rawId : "call_" + Guid.NewGuid().ToString("n")[..8];
                if (!tc.TryGetProperty("function", out var fn)) continue;
                var name = fn.TryGetProperty("name", out var nEl) ? nEl.GetString() ?? "" : "";
                string? argsRaw = "{}";
                if (fn.TryGetProperty("arguments", out var aEl))
                {
                    argsRaw = aEl.ValueKind switch
                    {
                        JsonValueKind.String => aEl.GetString(),
                        JsonValueKind.Object => aEl.GetRawText(),
                        _ => "{}"
                    };
                }
                if (!string.IsNullOrWhiteSpace(name))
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
        var baseUrl = NormalizeAnthropicRootUrl(provider.BaseUrl);
        var (okUrl, urlErr) = await ValidateProviderUrlAsync(baseUrl, ct).ConfigureAwait(false);
        if (!okUrl) throw new InvalidOperationException(urlErr ?? "Invalid Anthropic URL.");

        var endpoint = baseUrl + "/v1/messages";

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
        var baseUrl = NormalizeGeminiRootUrl(provider.BaseUrl);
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

    internal async Task<(string Summary, AiPendingChangePreviewDto? Preview)> BuildPendingPreviewAsync(
        string toolName,
        string resource,
        string action,
        JsonObject args,
        CancellationToken ct)
    {
        static string? ReadStr(JsonObject o, params string[] keys)
        {
            foreach (var k in keys)
            {
                if (o.TryGetPropertyValue(k, out var n) && n is not null)
                {
                    var v = n is JsonValue jv && jv.TryGetValue<string>(out var s) ? s : n.ToJsonString();
                    if (!string.IsNullOrWhiteSpace(v)) return v;
                }
            }
            return null;
        }

        static bool? ReadBool(JsonObject o, string key)
        {
            if (o.TryGetPropertyValue(key, out var n) && n is JsonValue jv)
            {
                if (jv.TryGetValue<bool>(out var b)) return b;
                if (jv.TryGetValue<string>(out var s) && bool.TryParse(s, out var pb)) return pb;
            }
            return null;
        }

        static int? ReadInt(JsonObject o, string key)
        {
            if (o.TryGetPropertyValue(key, out var n) && n is JsonValue jv)
            {
                if (jv.TryGetValue<int>(out var i)) return i;
                if (jv.TryGetValue<long>(out var l) && l is >= int.MinValue and <= int.MaxValue) return (int)l;
                if (jv.TryGetValue<string>(out var s) && int.TryParse(s, out var pi)) return pi;
            }
            return null;
        }

        static string HumanizeToolName(string name)
        {
            var parts = name.Split('_', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 0) return name;
            parts[0] = char.ToUpperInvariant(parts[0][0]) + parts[0][1..];
            return string.Join(' ', parts);
        }

        var target = ReadStr(args, "name", "subdomain", "stack", "id", "cluster", "image", "username", "networkId");
        var defaultSummary = target is not null
            ? $"{HumanizeToolName(toolName)} \"{Truncate(target, 60)}\""
            : $"{HumanizeToolName(toolName)} ({resource}:{action})";

        try
        {
            switch (toolName)
            {
                case "save_stack":
                case "import_stack":
                {
                    var stackName = ReadStr(args, "name");
                    var newYaml = ReadStr(args, "yaml", "composeYaml");
                    string? currentYaml = null;
                    if (!string.IsNullOrWhiteSpace(stackName))
                    {
                        try
                        {
                            var doc = await _compose.LoadAsync(stackName, ct).ConfigureAwait(false);
                            currentYaml = doc.RawYaml;
                        }
                        catch
                        {
                            currentYaml = "";
                        }
                    }

                    var fields = new List<AiPendingChangeFieldDto>();
                    var hostId = ReadStr(args, "hostId");
                    if (hostId is not null) fields.Add(new AiPendingChangeFieldDto("Host ID", null, hostId));
                    var url = ReadStr(args, "url");
                    if (url is not null) fields.Add(new AiPendingChangeFieldDto("Import URL", null, url));

                    var summary = currentYaml is { Length: > 0 }
                        ? $"Update compose.yaml for stack \"{stackName}\""
                        : $"Create compose.yaml for stack \"{stackName}\"";
                    return (summary, new AiPendingChangePreviewDto(
                        Target: stackName,
                        ContentLabel: "compose.yaml",
                        BeforeContent: currentYaml,
                        AfterContent: newYaml,
                        Fields: fields.Count > 0 ? fields : null));
                }

                case "set_stack_autoupdate":
                {
                    var stackName = ReadStr(args, "name") ?? "";
                    var cur = !string.IsNullOrWhiteSpace(stackName)
                        ? await _store.GetStackAsync(stackName, ct).ConfigureAwait(false)
                        : null;
                    var fields = new List<AiPendingChangeFieldDto>();
                    if (ReadBool(args, "enabled") is { } en)
                        fields.Add(new("Auto-update", cur is null ? null : (cur.AutoUpdateEnabled ? "Enabled" : "Disabled"), en ? "Enabled" : "Disabled"));
                    if (ReadInt(args, "intervalMinutes") is { } iv)
                        fields.Add(new("Interval (minutes)", cur?.AutoUpdateIntervalMinutes.ToString(), iv.ToString()));
                    if (ReadBool(args, "pruneOldImages") is { } prune)
                        fields.Add(new("Prune old images", cur is null ? null : (cur.PruneOldImages ? "Yes" : "No"), prune ? "Yes" : "No"));
                    if (ReadBool(args, "rollbackOnFailure") is { } rb)
                        fields.Add(new("Rollback on failure", cur is null ? null : (cur.RollbackOnFailure ? "Yes" : "No"), rb ? "Yes" : "No"));
                    if (ReadInt(args, "keepRollbackImages") is { } keep)
                        fields.Add(new("Keep rollback images", cur?.KeepRollbackImages.ToString(), keep.ToString()));
                    return ($"Update auto-update policy for stack \"{stackName}\"",
                        new AiPendingChangePreviewDto(Target: stackName, Fields: fields.Count > 0 ? fields : null));
                }

                case "set_stack_settings":
                {
                    var stackName = ReadStr(args, "name") ?? "";
                    var cur = !string.IsNullOrWhiteSpace(stackName)
                        ? await _store.GetStackAsync(stackName, ct).ConfigureAwait(false)
                        : null;
                    var fields = new List<AiPendingChangeFieldDto>();
                    if (ReadInt(args, "startDelayAfterRebootSeconds") is { } delay)
                        fields.Add(new("Start delay after reboot (s)", cur?.StartDelayAfterRebootSeconds.ToString(), delay.ToString()));
                    return ($"Update settings for stack \"{stackName}\"",
                        new AiPendingChangePreviewDto(Target: stackName, Fields: fields.Count > 0 ? fields : null));
                }

                case "save_portal_app":
                {
                    var sub = ReadStr(args, "subdomain") ?? "";
                    var cur = !string.IsNullOrWhiteSpace(sub)
                        ? await _store.GetPortalAppBySubdomainAsync(sub, ct).ConfigureAwait(false)
                        : null;
                    var fields = new List<AiPendingChangeFieldDto>();
                    void AddDiff(string label, string? beforeVal, string? afterVal)
                    {
                        if (afterVal is not null)
                            fields.Add(new(label, beforeVal, afterVal));
                    }
                    AddDiff("Name", cur?.Name, ReadStr(args, "name"));
                    AddDiff("Category", cur?.Category, ReadStr(args, "category"));
                    AddDiff("Auth mode", cur?.Auth.ToString(), ReadStr(args, "auth"));
                    AddDiff("Autoscale", cur?.Autoscale.ToString(), ReadStr(args, "autoscale"));
                    if (ReadBool(args, "hidden") is { } hid)
                        AddDiff("Hidden", cur is null ? null : (cur.Hidden ? "Yes" : "No"), hid ? "Yes" : "No");
                    if (ReadBool(args, "disableOpen") is { } dis)
                        AddDiff("Disable open", cur is null ? null : (cur.DisableOpen ? "Yes" : "No"), dis ? "Yes" : "No");
                    AddDiff("Target port", cur?.TargetPort?.ToString(), ReadStr(args, "targetPort"));
                    AddDiff("External URL", cur?.ExternalUrl, ReadStr(args, "externalUrl"));
                    AddDiff("Notes", cur?.Notes, ReadStr(args, "notes"));

                    var summary = cur is null
                        ? $"Create portal app \"/{sub}\""
                        : $"Update portal app \"/{sub}\"";
                    return (summary, new AiPendingChangePreviewDto(Target: $"/{sub}", Fields: fields.Count > 0 ? fields : null));
                }

                case "update_settings":
                case "update_system_settings":
                {
                    var fields = new List<AiPendingChangeFieldDto>();
                    foreach (var kv in args)
                    {
                        var curVal = await _store.GetConfigAsync(kv.Key, ct).ConfigureAwait(false);
                        var nextVal = kv.Value is JsonValue jv && jv.TryGetValue<string>(out var s)
                            ? s
                            : kv.Value?.ToJsonString() ?? "";
                        var isSec = kv.Key.Contains("secret", StringComparison.OrdinalIgnoreCase)
                            || kv.Key.Contains("password", StringComparison.OrdinalIgnoreCase)
                            || kv.Key.Contains("token", StringComparison.OrdinalIgnoreCase)
                            || kv.Key.Contains("key", StringComparison.OrdinalIgnoreCase);
                        fields.Add(new(kv.Key, isSec && curVal is not null ? "••••••••" : curVal, isSec ? "••••••••" : nextVal, isSec));
                    }
                    return ("Update system settings",
                        new AiPendingChangePreviewDto(Target: "System settings", Fields: fields.Count > 0 ? fields : null));
                }

                case "write_container_file":
                {
                    var id = ReadStr(args, "id") ?? "";
                    var path = ReadStr(args, "path") ?? "file";
                    var content = ReadStr(args, "content");
                    return ($"Write file {path} in container \"{Truncate(id, 24)}\"",
                        new AiPendingChangePreviewDto(Target: id, ContentLabel: path, AfterContent: content));
                }

                case "apply_k8s_manifest":
                {
                    var cluster = ReadStr(args, "cluster") ?? "";
                    var yaml = ReadStr(args, "yaml", "manifest");
                    return ($"Apply Kubernetes manifest on cluster \"{cluster}\"",
                        new AiPendingChangePreviewDto(Target: cluster, ContentLabel: "manifest.yaml", AfterContent: yaml));
                }

                case "save_stack_secret":
                {
                    var stackName = ReadStr(args, "name") ?? "";
                    var secretName = ReadStr(args, "secretName") ?? "";
                    var fields = new List<AiPendingChangeFieldDto>
                    {
                        new("Stack", null, stackName),
                        new("Secret name", null, secretName),
                        new("Value", null, "••••••••", IsSecret: true)
                    };
                    return ($"Save secret \"{secretName}\" on stack \"{stackName}\"",
                        new AiPendingChangePreviewDto(Target: $"{stackName}/{secretName}", Fields: fields));
                }

                case "container_action":
                {
                    var id = ReadStr(args, "id") ?? "";
                    var act = ReadStr(args, "action") ?? action;
                    var fields = new List<AiPendingChangeFieldDto>
                    {
                        new("Container", null, id),
                        new("Action", null, act)
                    };
                    return ($"{HumanizeToolName(act)} container \"{Truncate(id, 32)}\"",
                        new AiPendingChangePreviewDto(Target: id, Fields: fields));
                }

                case "stack_action":
                {
                    var stackName = ReadStr(args, "name") ?? "";
                    var act = ReadStr(args, "action") ?? action;
                    var fields = new List<AiPendingChangeFieldDto>
                    {
                        new("Stack", null, stackName),
                        new("Action", null, act)
                    };
                    return ($"{HumanizeToolName(act)} stack \"{stackName}\"",
                        new AiPendingChangePreviewDto(Target: stackName, Fields: fields));
                }
            }
        }
        catch
        {
            // Never let preview enrichment block the confirmation workflow.
        }

        return (defaultSummary, target is not null ? new AiPendingChangePreviewDto(Target: target) : null);
    }

    private void PrunePending()
    {
        var now = DateTimeOffset.UtcNow;
        foreach (var kv in _pending)
            if (kv.Value.ExpiresAt < now) _pending.TryRemove(kv.Key, out _);
    }
}
