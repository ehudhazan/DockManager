---
type: Feature
title: Contextual AI assistant and smart recommendations
description: How the built-in contextual AI assistant connects to 7 BYOK LLM providers securely via CryptoVault and pure-C# AWS SigV4, generates contextual recommendations, and runs read-only or user-confirmed MCP tools.
tags: [ai, llm, bedrock, sigv4, recommendations, mcp, security, ssrf]
status: stable
generated: { by: opencode/antigravity, at: 2026-12-25T15:25:00Z }
sources:
  - id: llm-service
    resource: ../../src/eh.DockManager.Server/Ai/LlmAssistantService.cs
    title: LlmAssistantService and AwsSigV4Signer
  - id: recommendations-engine
    resource: ../../src/eh.DockManager.Server/Security/RecommendationsEngine.cs
    title: Contextual RecommendationsEngine
  - id: ai-drawer
    resource: ../../src/eh.DockManager.Client/src/components/AiAssistantDrawer.tsx
    title: Lazy-loaded AiAssistantDrawer UI
  - id: ai-format
    resource: ../../src/eh.DockManager.Client/src/components/aiMessageFormat.ts
    title: Client AI protocol-tag sanitizer and Markdown AST parser
---

# Supported BYOK LLM providers & storage security

`LlmAssistantService` supports 7 bring-your-own-key (BYOK) provider backends without adding any
external AI or AWS SDK NuGet packages:[^llm-service]

| `LlmProviderKind` | Auth & transport | Normalized endpoint & model discovery |
|-------------------|------------------|---------------------------------------|
| `OpenAI` | Bearer API key (`/v1/chat/completions`) | `GET /v1/models` live discovery |
| `Anthropic` | `x-api-key` (`/v1/messages`) | `NormalizeAnthropicRootUrl` strips trailing `/v1`; `GET /v1/models?limit=100` |
| `Gemini` | API key (`x-goog-api-key`, `/v1beta/...:generateContent`) | `NormalizeGeminiRootUrl` strips trailing `/v1beta`; `GET /v1beta/models?pageSize=1000` (`generateContent` filter) |
| `OpenRouter` | Bearer API key (`/api/v1/chat/completions`) | `GET /api/v1/models` live discovery (works unauthenticated in `+ Add Provider`) |
| `LiteLLM` | Bearer API key (configurable base URL) | `GET {base}/models` live discovery |
| `Ollama` | Local or remote HTTP endpoint | Key optional; `GET /api/tags` with `/v1/models` fallback |
| `Bedrock` | Pure-C# `AwsSigV4Signer` (`AWS4-HMAC-SHA256`) or Bedrock API key | `POST /model/.../converse`; `GET /inference-profiles` + `/foundation-models?byOutputModality=TEXT` via `NormalizeBedrockControlBaseUrl` (bodyless `GET` SigV4 omits `content-type` from `SignedHeaders`) |

* **Encrypted credentials & redaction:** `EncryptedApiKey`, `EncryptedSecretKey`, and
  `EncryptedSessionToken` are encrypted at rest in SQLite via `CryptoVault.ProtectSecret` and tagged
  `[JsonIgnore]` so API responses never expose secret material.
* **Live model discovery, pre-save probe & modal flow:** `LlmProvidersPanel.tsx` displays connected providers with a clean empty state and a `+ Add Provider` / `Edit` modal (`ProviderEditorModal`) with equal 7-provider cards and no pre-filled `OpenAI` default form or deprecated `claude-3-5-sonnet-*` suggestions. Step 2 (**Connection & Credentials**) precedes Step 3 (**Model Selection**), so **Load Models** (`POST /api/ai/providers/models`) and **Test Connection** (`POST /api/ai/providers/test`) execute using draft or stored encrypted credentials before saving, with searchable live model selection (multi-token search + keyboard navigation) and visual `ScopeMatrixEditor` (`mcpScopeCap`).
* **SSRF protection:** `LlmAssistantService.ValidateProviderUrlAsync` blocks `169.254.169.254`,
  `metadata.google.internal`, non-`http(s)` schemes, and disallowed metadata targets while allowing
  explicit private gateways (such as LAN Ollama or LiteLLM instances) on both chat calls and model discovery.
* **Route separation from `/mcp`:** `/api/ai/providers*`, `/api/ai/tools`, `/api/ai/guardrails`, `/api/ai/usage`, and `/api/ai/chat*`
  are excluded from the `/mcp` tool surface (`route-tool-allowlist.json`) so external MCP agents cannot
  alter configured LLM credentials, weaken organization safety guardrails, or drive nested model loops.

# Dedicated AI & Guardrails menu and safety limits (`AiGuardrailsConfig`)

A dedicated admin **AI & Guardrails** view (`#ai`, `Configure` group in `NAV`, rendered by
`AiSettingsView.tsx` with a top `+ Add Provider` CTA) exposes four tabs (**Guardrails & Limitations**, **Usage & Tokens**,
**LLM Providers (BYOK)**, and **External MCP & Audit**), persisted in SQLite (`ai.guardrails` via
`GET`/`PUT /api/ai/guardrails`) and enforced server-side inside `LlmAssistantService` (branded **AI Assistant** across UI and error messages):[^llm-service]

* **Master switch & RBAC gate:** `Enabled` toggles AI Assistant chat completions globally; `AllowNonAdminUsers`
  keeps non-admin accounts blocked unless explicitly permitted (bounded by `RbacService` scopes).
* **Execution boundaries:** `ReadOnlyMode` locks all tool calls to `list`/`read`, `BlockDestructiveTools`
  hides and refuses deletes/`exec_command`/rollbacks/`restore_backup`/`regenerate_certificate`/`signal_host_process`,
  `RequireApprovalForWrites` pauses mutating tools for explicit confirmation, and
  `RequireTotpForDestructive` triggers TOTP step-up verification when 2FA is active.
* **Searchable MCP tool blocklist:** `GET /api/ai/tools` (`ListAvailableToolsAsync`) supplies the live MCP tool catalog (`name`, `resource`, `action`, `isDestructive`, `description`) with **High-Impact** / **All Tools** / **Blocked** filters and search inside `AiSettingsView.tsx`.
* **Egress scrubbing, output cap & token budgets:** `RedactSecretsInPrompts` scrubs `ehdm_…`, API keys (`sk-…`), `AKIA…`,
  `Bearer` headers, and PEM private-key blocks before sending prompts or tool outputs to any model;
  `MaxToolStepsCap` (`1–10`), `MaxPromptChars` (`500–32,000`), `MaxMessagesPerConversation` (`4–40`),
  `MaxOutputTokensPerCall` (`256–16,384`, default `2048`), `DailyTokenBudgetOrg`, `DailyTokenBudgetPerUser`,
  `MonthlyTokenBudgetOrg`, `BlockedTools`, and `CustomSystemInstructions` enforce organization limits on every chat and confirmation request. Exceeded token budgets block before LLM calls, log an `ai.budget_exceeded` audit event, and record a failed entry in `AiUsageLogs`.
* **Drawer & per-reply token metrics:** `AiAssistantDrawer` displays active policy badges under its header, links
  directly to `#ai` via a **Guardrails** header button, and renders `AiTurnUsageDto` (`total`, `in` / `out` tokens, optional `est.` flag, and latency) below assistant replies.

# Token usage accounting & reporting (`AiUsageLogs` / `#ai` → Usage & Tokens)

* **Server-side extraction across all 7 providers:** `LlmAssistantService.ExtractTokenUsage` parses native token counters across OpenAI/OpenRouter/LiteLLM (`usage.prompt_tokens`/`completion_tokens`/`prompt_tokens_details.cached_tokens`/`total_tokens`), Ollama (`prompt_eval_count`/`eval_count` plus OpenAI-compatible usage), Anthropic (`input_tokens` + `cache_read_input_tokens` + `cache_creation_input_tokens` / `output_tokens`), Gemini (`usageMetadata.promptTokenCount`/`candidatesTokenCount`/`thoughtsTokenCount`/`cachedContentTokenCount`/`totalTokenCount`), and Bedrock (`usage.inputTokens`/`outputTokens`/`cacheReadInputTokens`/`totalTokens`). When a provider or gateway omits usage metadata, it falls back to character-based estimation (~4 chars/token) with `IsEstimated = true`.
* **SQLite persistence & retention pruning:** Every `chat`, `confirm`, and provider `test` invocation persists an `AiTokenUsageRecord` into `AiUsageLogs` (`SqliteWalStore`) with user, provider, model, operation, active view, input/output/cached/total tokens, call counts, latency, and status/error. Startup and `audit.retentionDays` updates prune aged `AiUsageLogs` rows alongside `AuditLogs` via `PruneOldAiUsageAsync`.
* **Report API, exports & UI:** Admin-only `GET /api/ai/usage` returns `AiUsageReportDto` (`?days`, `?user`, `?provider`, `?model`, `?limit`, `?offset`, `?format=csv|jsonl`) with continuous hourly (`<= 2d`) or daily (`> 2d`) zero-filled `TimeSeries`, UTC budget counters, `ByProvider`, `ByModel`, `ByUser`, `ByView`, filter `Facets`, paginated `Recent` records, and CSV (`dockmanager-ai-usage.csv`) / JSONL (`dockmanager-ai-usage.jsonl`) downloads rendered responsively across desktop tables and mobile stacked cards in `AiUsagePanel.tsx`.[^llm-service]

# Page-aware tool execution, protocol-tag resilience & Markdown UI

* **Lazy-loaded drawer (`Ctrl/⌘+J`) & safe Markdown rendering:** `AiAssistantDrawer.tsx` is code-split via `React.lazy` in
  `App.tsx` and sends the user's current view, active host ID, stack/container/cluster target, and
  tailored quick prompts (`CONTEXT_PROMPTS`). Assistant replies are rendered via the zero-dependency
  `aiMessageFormat.ts` parser (`parseMarkdownBlocks`/`parseMarkdownInlines`) into native React elements
  (headings, ordered/unordered lists, blockquotes, GFM tables, `http(s)`-only links, and copyable
  fenced code blocks) with word-wrap (`break-words` instead of `break-all` on inline code and links so
  normal words wrap cleanly to the next line without splitting mid-word) while preserving snake_case
  identifiers (`list_vault_secrets`,
  `eufy_security_ws`) and stripping any residual LLM protocol markup (`sanitizeAiDisplayText`). When
  `AiChatResponse.StepLimitReached` is true, the drawer shows a subtle amber notice below the reply.
  In-flight chat and tool-confirmation requests carry an `AbortController` signal (`api.aiChat` /
  `api.aiChatStream` / `api.aiConfirm`) backed by a **Stop** button both in the working status row and in place of the
  Send button (aborting cancels the server `HttpContext.RequestAborted` token immediately and appends
  `*Stopped by user.*` instead of an error). An optional **Stream live progress** toggle (persisted in
  `ehdm.ai.streaming`, default on with graceful fallback to `/api/ai/chat`) uses `POST /api/ai/chat/stream`
  to stream live step status updates and progressive reply deltas over SSE.[^ai-drawer][^ai-format]
* **Chat persistence \& History:** The active chat per view is kept in `localStorage` (`ehdm_ai_chat_history_v1`, 20 turns, 20 views). **Clear** now archives the chat into `ehdm_ai_chat_archive_v1` (max 10 sessions per view) instead of discarding it; the drawer's **History** button lists archived sessions and restoring one swaps it in (the current chat is archived first). Browser-local only, never sent to the server.[^ai-drawer]
* **Prioritized context tools (`GetContextToolsAsync`):** The per-turn tool window selects up to **40**
  scored MCP tools, including a dedicated `vault` view and boosted priority (`viewKeyTools`) for Vault
  and stack/container diagnostic tools (`list_vault_secrets`, `sync_stack_secrets`,
  `list_stack_secrets`, `list_container_files`, `read_container_file`, `get_container_logs`) on the
  `stacks`, `containers`, `vault`, and `dashboard` views.[^llm-service]
* **Inline XML tool-call recovery & protocol sanitization:** Models that fall back to inline tool or
  reasoning tags inside `message.content` (such as OpenRouter/GLM `<tool_call>fn<arg_key>...</arg_key><arg_value>...</arg_value></tool_call>`,
  Qwen/Hermes JSON-in-`<tool_call>`, `<function_calls><invoke name="..."><parameter name="...">`, and
  `<think>`/`<thought>` blocks) are handled safely: `ParseInlineToolCalls` ignores `<think>` blocks,
  coerces XML arguments strictly against the tool JSON schema while preserving `"string"` parameters,
  and executes only tools present in `permittedTools`. `SanitizeAssistantReply` and
  `ContainsToolMarkup` strip protocol tags from outgoing replies and incoming `assistant` history
  turns without touching legitimate angle-bracket placeholders such as `<VAULT:...>` or `<host>`.
  `InvokeOpenAiCompatibleAsync` also guards empty `choices` arrays and handles array `content` and
  object `arguments`.[^llm-service]
* **Tool-free step-cap finalization & deterministic fallback:** When `RunAgentLoopAsync` hits
  `maxSteps` (or encounters unexecutable inline markup), `BuildFinalSummaryConversation` flattens
  collected `tool` outputs into a strictly alternating `user`/`assistant` conversation with **zero**
  `tools` definitions, `tool_calls`, or `role: "tool"` turns and appends `FINALIZATION MODE` instructions
  so all 7 providers compose a clean Markdown diagnosis instead of emitting raw `<tool_call>` XML; if
  a model still omits narrative prose, `BuildFallbackSummaryFromTrace` returns a structured summary
  of completed tool checks and sets `StepLimitReached = true`.[^llm-service]
* **Scoped tool calls, rich change-preview confirmation & exact confirmation ID:** Read-only MCP tools within the provider's configured
  `mcpScopeCap` and `maxToolSteps` execute automatically so the assistant grounds answers in live
  state. Any write or destructive MCP tool invocation pauses execution, records the exact
  `PendingExecution.ToolCallId` (fixing multi-tool batch confirmations where earlier read-only calls
  ran in the same turn), and builds a human-readable summary plus optional `AiPendingChangePreviewDto`
  (`Target`, `ContentLabel`, `BeforeContent`/`AfterContent`, and structured before/after `Fields` for
  stacks, stack auto-update/settings, portal apps, system settings, container files, K8s manifests, and
  masked secrets) via `LlmAssistantService.BuildPendingPreviewAsync`. On the browser,
  `PendingToolCallCard` renders context-collapsed line diffs (`computeLineDiff` + `buildDiffHunks`
  with `+N`/`-M` counts and line numbers), before → after field rows, unescaped multiline blocks and
  pretty-printed `JSON` tabs (`parseToolArgumentsForDisplay`), and an **Expand** full-width `Modal`
  with responsive PC/mobile action buttons; `POST /api/ai/chat/confirm`
  requires explicit user approval (plus TOTP step-up when 2FA is active) and logs cleanly to `AuditLogs`.[^llm-service][^ai-drawer][^ai-format]

# Contextual recommendations (`RecommendationsEngine`)

`GET /api/system/recommendations` (`view`, `hostId`, `target`) and the matching `get_recommendations`
MCP tool inspect security settings, stack update/rollback configuration (including flagging active
auto-update stacks with `KeepRollbackImages: 0`), host metrics alerts, certificates, and backup
hygiene to render actionable suggestions in `RecommendationsBar.tsx` with direct navigation or
one-click **"Ask AI"** hand-off.[^recommendations-engine]

# Related

* [MCP server permissions & audit](/project/mcp.md) — MCP scope grammar and tool registry.
* [UI & UX conventions](/project/ui-ux.md) — TopBar/mobile AI triggers and `RecommendationsBar`.

[^llm-service]: LlmAssistantService.cs — LlmAssistantService and AwsSigV4Signer
[^recommendations-engine]: RecommendationsEngine.cs — Contextual RecommendationsEngine
[^ai-drawer]: AiAssistantDrawer.tsx — Lazy-loaded AiAssistantDrawer UI
[^ai-format]: aiMessageFormat.ts — Client AI protocol-tag sanitizer and Markdown AST parser
