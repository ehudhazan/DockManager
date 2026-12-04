---
type: Feature
title: Contextual AI assistant and smart recommendations
description: How the built-in contextual AI assistant connects to 7 BYOK LLM providers securely via CryptoVault and pure-C# AWS SigV4, generates contextual recommendations, and runs read-only or user-confirmed MCP tools.
tags: [ai, llm, bedrock, sigv4, recommendations, mcp, security, ssrf]
status: stable
generated: { by: opencode/antigravity, at: 2026-12-04T08:45:30Z }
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
---

# Supported BYOK LLM providers & storage security

`LlmAssistantService` supports 7 bring-your-own-key (BYOK) provider backends without adding any
external AI or AWS SDK NuGet packages:[^llm-service]

| `LlmProviderKind` | Auth & transport | Notes |
|-------------------|------------------|-------|
| `OpenAI` | Bearer API key (`/v1/chat/completions`) | Default model `gpt-4o-mini` |
| `Anthropic` | `x-api-key` (`/v1/messages`) | Default model `claude-3-5-sonnet-latest` |
| `Gemini` | API key (`/v1beta/...:generateContent`) | Default model `gemini-2.5-flash` |
| `OpenRouter` | Bearer API key (`/api/v1/chat/completions`) | Default model `openai/gpt-4o-mini` |
| `LiteLLM` | Bearer API key (configurable base URL) | OpenAI-compatible gateway |
| `Ollama` | Local or remote HTTP endpoint | Key optional for self-hosted Ollama |
| `Bedrock` | Pure-C# `AwsSigV4Signer` (`AWS4-HMAC-SHA256`) or Bedrock API key | Signs `bedrock-runtime.<region>.amazonaws.com/model/.../converse` with zero AWS SDK NuGets |

* **Encrypted credentials & redaction:** `EncryptedApiKey`, `EncryptedSecretKey`, and
  `EncryptedSessionToken` are encrypted at rest in SQLite via `CryptoVault.ProtectSecret` and tagged
  `[JsonIgnore]` so API responses never expose secret material.
* **SSRF protection:** `LlmAssistantService.ValidateProviderUrlAsync` blocks `169.254.169.254`,
  `metadata.google.internal`, non-`http(s)` schemes, and disallowed metadata targets while allowing
  explicit private gateways (such as LAN Ollama or LiteLLM instances).
* **Route separation from `/mcp`:** `/api/ai/providers*` and `/api/ai/chat*` are excluded from the
  `/mcp` tool surface (`route-tool-allowlist.json`) so external MCP agents cannot alter configured LLM
  credentials or drive nested model loops.

# Page-aware tool execution & confirmation safety

* **Lazy-loaded drawer (`Ctrl/⌘+J`):** `AiAssistantDrawer.tsx` is code-split via `React.lazy` in
  `App.tsx` and sends the user's current view, active host ID, stack/container/cluster target, and
  tailored quick prompts (`CONTEXT_PROMPTS`).[^ai-drawer]
* **Scoped tool calls:** Read-only MCP tools within the provider's configured `mcpScopeCap` and
  `maxToolSteps` execute automatically so the assistant grounds answers in live state.
* **Explicit write/delete approval:** Any write or destructive MCP tool invocation pauses execution
  and returns a pending tool card to the browser; `POST /api/ai/chat/confirm` requires explicit user
  approval (plus TOTP step-up when 2FA is active) and logs cleanly to `AuditLogs`.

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
