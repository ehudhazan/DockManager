---
okf_version: "0.2"
---

# OKF Bundle — eh.DockManager

Knowledge bundle for the `eh.DockManager` repository: what the system is, the constraints
that bind it, and the decisions behind it. Agents **must** read this bundle before starting
work and update it after every change — see [`/AGENTS.md`](../AGENTS.md) and the `okf` skill
at `.opencode/skills/okf/`.

## Project

* [Project overview](project/overview.md) - Home-server and enterprise container/cluster control plane, port 443 reverse proxy and app portal, auto-updater, and MCP server built on .NET 11 and React 19.
* [Stack constraints](project/stack-constraints.md) - Binding dependency, build, container, port, and storage constraints for eh.DockManager, including the audited NuGet allowlist and banned packages.
* [Delivered implementation](project/implementation-status.md) - What was actually built and verified for eh.DockManager, the generated file set, runtime behaviours exercised, and the deviations from PROMPT.md discovered during the build.
* [UI & UX conventions](project/ui-ux.md) - The design system, navigation model, and mobile behaviour of the eh.DockManager React client, including the icon set, info tooltips, clickable surfaces, and role-based views.
* [Server identity & hostname settings](project/server-identity.md) - How the portal hostname is configured and how it drives the TLS certificate and portal app URLs, including the settings and user-update API endpoints.
* [Let's Encrypt (ACME v2)](project/lets-encrypt.md) - How DockManager obtains and renews a publicly trusted TLS certificate from Let's Encrypt using a hand-built ACME v2 client with an http-01 challenge, and what the host and domain must provide.
* [Portal visibility & ordering](project/portal.md) - How a published app is hidden from, revealed on, deleted from, or added in bulk to the portal catalogue, and how the manual SortOrder drives the order of the tiles within each category.
* [Dashboard metrics & aggregation](project/dashboard.md) - What the Dashboard shows, where each metric comes from, and how the server keeps the per-container stats fan-out cheap for the host and the browser.
* [MCP server permissions & audit](project/mcp.md) - How the built-in MCP server authenticates scoped bearer keys, the resource:action[:target] scope grammar it enforces, the tool surface it exposes, and how every MCP action is attributed in the audit log.
* [Operation guards across UI, MCP and server](project/operation-guards.md) - The rule that an operation's allow/block decision is defined once server-side and applied on every surface — client UI, MCP and REST — in the same change.
* [Network metrics & traffic history](project/network-metrics.md) - How DockManager samples container and host network traffic into a 24-hour ring buffer, the 1h/24h totals, drops, errors and TCP connection-reset counters it exposes, and the endpoints that serve them.
* [Client/server version negotiation & asset freshness](project/client-server-versioning.md) - How the client detects a disconnected server, notices a redeploy through the health endpoint's appVersion/bootId, reloads the shell, refreshes the service worker, and why sw.js and index.html are never cached.
* [Stack YAML editor](project/stack-yaml-editor.md) - How the Stacks view YAML editor validates a compose document, offers keyboard-driven key and value completions, and indents lists and mappings intelligently, and the schema validator endpoint behind it.
* [Host preparation](project/deployment.md) - Host-side steps required before the compose stack starts: bind-mount ownership, the host docker group id, and the empty-password bootstrap fallback.
* [Remote Docker hosts](project/remote-docker-hosts.md) - How DockManager connects to a remote Docker engine — the Unix-socket, mTLS-daemon and single-binary-agent host kinds, the endpoint scheme rules, the certificate validation chain on each side, and the plain-TCP fallback when no certificate is usable.
* [SAML 2.0 SSO (SP & IdP)](project/saml-sso.md) - How DockManager acts as a SAML 2.0 Service Provider and Identity Provider, the dedicated signing certificate each side persists, why AuthnRequests need an explicit flag, and the trimming prerequisite for XML-DSig.
* [Update lifecycle, rollback retention & self-explained audit logging](project/update-audit-and-rollback.md) - How DockManager tracks exact update check, apply, rollback, and old-image deletion timestamps across Compose stacks and self-updates, retains rollback snapshots, and records self-explained searchable audit logs.
* [Contextual AI assistant & smart recommendations](project/ai-assistant.md) - How the built-in contextual AI assistant connects to 7 BYOK LLM providers securely via CryptoVault and pure-C# AWS SigV4, generates contextual recommendations, and runs read-only or user-confirmed MCP tools.
* [Enterprise RBAC & revocable user sessions](project/enterprise-rbac-and-sessions.md) - How DockManager manages revocable cookie-backed user sessions and resolves enterprise RBAC effective scopes from base roles, custom roles, and teams.
* [Built-in Secret Vault](project/vault.md) - How DockManager envelope-encrypts Vault secrets with per-version DEKs, delivers them via 3 container tiers (RAM tmpfs /run/secrets, isolated mTLS/wrapped-token pull API on port 8444, and --vault-exec), migrates env vars with zero plaintext exposure, enforces non-implied RBAC & full audit logging, and supports portable .ehvault and full-system cross-host backups.
* [WebSocket auto-downgrade & transport resilience](project/transport-resilience.md) - How interactive terminals and live telemetry feeds automatically downgrade across WebSocket, HTTP-SSE, and HTTP long-polling when enterprise proxies block WebSockets, and why the React 19 UI stack was retained over Blazor.

## Environment

* [Environment](environment/index.md) - Knowledge about the agent working environment: how tool output is sanitized by the PII and secret-key redaction guardrails, how agents must record knowledge safely, the OpenCode TUI quirk that pre-fills the prompt with a terminal reply, how OpenCode on the SSH host drives a Chrome window on the operator's laptop through a reverse SSH tunnel, and the repository's pinned default model in opencode.json.

## Meta

* [Update log](log.md) - Append-only, oldest-first history of knowledge changes in this bundle; new entries go at the end of the file.

> Structure note: add concepts under `project/`, or create a new group directory with its
> own `index.md` as the knowledge grows. Keep each entry above in sync with its concept's
> `description` field.
