---
type: Project Overview
title: eh.DockManager
description: Home-server and enterprise container/cluster control plane, port 443 reverse proxy and app portal, auto-updater, and MCP server built on .NET 11 and React 19.
tags: [project, dockmanager, architecture]
status: stable
generated: { by: opencode/antigravity, at: 2026-12-26T09:29:00Z }
sources:
  - id: prompt-md
    resource: ../../PROMPT.md
    title: PROMPT.md — build brief and requirements
    author: human:ehud
    last_modified: 2026-11-13T09:38:00Z
---

# Purpose

`eh.DockManager` is a control plane for home servers and enterprise container/cluster
hosts. It reverse-proxies every app behind port 443, presents a landing portal of
auto-discovered apps, manages Docker hosts and Kubernetes clusters, auto-updates Compose
stacks with health-guarded rollback, and exposes itself to agents through a built-in MCP
server.[^prompt-md]

# Requirements source of truth

All functional requirements live in [`PROMPT.md`](../../PROMPT.md) at the repository root.
That document is normative; this concept is a navigation aid, not a substitute. Read it
before planning work, and read
[Stack constraints](/project/stack-constraints.md) for the binding dependency and
build rules.[^prompt-md]

# Subsystems

| Subsystem | Responsibility |
|-----------|----------------|
| Reverse proxy & portal | Port 443 entry point, dynamic YARP routes, app auto-discovery from Docker events and K8s watches, landing index page |
| Scale-to-zero | `ServerlessWakeMiddleware`: stops idle containers, wakes them (Docker start or Wake-on-LAN) and holds the request until ready |
| Docker engine | Unix-socket and mTLS remote hosts, registries, container file browser over `/archive`, agentless CVE scanning via OSV.dev, single-binary `--agent` mode |
| Kubernetes engine | Multi-cluster kubeconfig/token import, pods, deployments, services, ingresses/`HTTPRoutes`, logs, pod exec |
| Compose stacks | Compose file storage on disk, selective recreate by image hash, `docker run` ↔ Compose ↔ Kubernetes conversion |
| Auto-updater | Per-stack & self-update image checks, 25-second health guard, immediate superseded-container cleanup, configurable `KeepRollbackImages` (0–10, default 2), `UpdateHistory` timestamps, and 1-click rollback |
| Auth, RBAC & sessions | Local password, passkeys/WebAuthn, TOTP, Google/Microsoft OIDC, SAML 2.0 SP and IdP, revocable `UserSession` ledger, and enterprise `CustomRole`/`Team` RBAC (`RbacService`, including seeded `Vault Auditor`/`Vault Viewer`/`Vault Editor`/`Vault Administrator` roles) |
| Built-in Secret Vault | DEK/KEK envelope-encrypted secrets, RAM `tmpfs` `/run/secrets` (`..v*`/`..data` atomic swap), isolated port `8444` / `vault.ehdm.internal` mTLS & 30s wrapped-token pull API, `--vault-exec` bridge, one-click Env-to-Vault migration, Dual-CA rollover, and portable `.ehvault` + full-system cross-host backups |
| AI assistant & recommendations | Contextual `RecommendationsEngine` and BYOK `LlmAssistantService` supporting 7 providers (including pure-C# AWS SigV4 for Bedrock) with read-only auto MCP calls and user-confirmed/TOTP-guarded write actions |
| MCP server, webhooks & audit | `/mcp` JSON-RPC 2.0 (159 tools, hard-blocking `vault:reveal`/`vault:backup`) over scoped bearer tokens, multi-provider webhooks, `AuditLogEnricher` plain-English explanations (`ActorKind.Container` + `"Vault & Secrets"`), and universal mutating-API audit coverage |
| Network metrics & transport | 24-hour in-memory traffic & host metrics history (`MonitorView`), automatic terminal downgrade (`WS → HTTP-SSE → HTTP-LongPoll`), and SSE-to-poll fallback |
| Frontend | Vite + React 19 + TypeScript + Tailwind; Dark/Light/System themes with a single tuned enterprise spacing scale, deep-linked 4-group IA + My Account (`routing.ts`), `lucide-react` icons, WCAG LIFO dialogs & `tablist` navigation, `ErrorBoundary`/`ToastStack`, clickable monitor KPIs & donut gauges, lazy AI drawer, PC and mobile UX |

# Repository layout

| Path | Contents |
|------|----------|
| `PROMPT.md` | Build brief and requirements (normative) |
| `README.md` | Project README: features, architecture, quick start, configuration, HTTPS/trust, auth, MCP, development and publishing |
| `LICENSE` | Repository MIT License (`Copyright (c) 2026 Ehud Hazan`) |
| `global.json` | .NET SDK pin (`11.0.100`, `rollForward: latestMajor`) |
| `opencode.json` | OpenCode configuration (default model `openrouter/deepseek/deepseek-v4.1-flash`; DebugMCP and Chrome DevTools MCP servers) |
| `src/eh.DockManager.Server/` | ASP.NET Core server: `Program.cs` (`--health-probe`, `--agent`, `--host-stat`, `--self-update`, `--vault-exec`), `Models/DomainModels.cs`, `Data/{SqliteWalStore,SystemBackupService,VaultBackupService}.cs`, `Ai/LlmAssistantService.cs`, `Security/{CryptoAndCertManager,VaultCryptoService,VaultService,AuthAndSsoEngine,QrCodeGenerator,AcmeClient,AuditLogEnricher,RbacService,RecommendationsEngine}.cs`, `Docker/{DockerSocketClient,DockerStreamDemuxer,HostMetricsService,HttpTerminalSessionManager,NetworkMetricsTracker,ScheduledCveScanner,SelfUpdateService}.cs`, `Stacks/{AppTemplateCatalog,ComposeAndConverters,ComposeSchemaValidator,StackGitOpsService,StackSecretMigration}.cs`, `Kubernetes/KubeClusterService.cs`, `Portal/{YarpPortalProxy,PortalAppCandidates,PortalSelf}.cs`, `McpAndWebhooks/McpAndWebhookEngine.cs`, `ILLink.Descriptors.xml` (see [SAML 2.0 SSO](/project/saml-sso.md)) |
| `src/eh.DockManager.Client/` | Vite + React 19 + Tailwind client: `index.html`, `package.json`, `vite.config.ts`, `tailwind.config.js`, `postcss.config.js`, `tsconfig.json`, `src/{main.tsx,App.tsx,routing.ts,ui.tsx,icons.tsx,theme.ts,yaml.ts,utils.ts,api.ts,types.ts,index.css}`, and `src/components/{ErrorBoundary,ToastStack,VaultView,MoveToVaultModal,vaultHelpers.ts,StackYamlHistoryPanel,stackHistoryUtils.ts,StackGitOpsPanel,StackLogsModal,AppTemplatesModal,ScheduledBackupPanel,ScheduledCvePanel,TopologyView,KeyboardShortcutsModal,AiAssistantDrawer,aiMessageFormat.ts,AiSettingsView,AiUsagePanel,LlmProvidersPanel,RecommendationsBar,ScopeMatrixEditor,SessionAndRbacPanels,UpdateTimeline,VolumesAndNetworksViews}.tsx` plus `scopeUtils.ts` (see [UI & UX conventions](/project/ui-ux.md)) |
| `tests/eh.DockManager.Server.Tests/` | Zero-dependency .NET 11 security & integration regression test suite (`dotnet run --project tests/eh.DockManager.Server.Tests/eh.DockManager.Server.Tests.csproj`, 54 checks covering PKI/mTLS/Dual-CA, Vault envelope crypto, 3-tier delivery & host-mount translation/stale-mount detection, Env-to-Vault migration, cross-host `.ehvault` & full backup restores, stack path/secret containment & YAML change history, SAML/OIDC/TOTP step-up, UpdateHistory/retention, UserSessions/RBAC, LLM/SigV4/SSRF/model-discovery/Recommendations, AI Guardrails, token accounting & inline tool-call recovery/sanitization, AuditLogEnricher/HttpTerminalSessionManager, and MCP tools) |
| `Dockerfile`, `docker-compose.yml`, `.dockerignore`, `.env.example` | Multi-stage build and deployment, published as the Docker Hub image `ehudhazan/dockmanager` (the compose file also keeps its `build:` section so `./build.sh` builds and tags `latest` + the date-based version and pushes both); `.env.example` is the host-local template (the real `.env` is gitignored) |
| `deploy/k8s/` | Kubernetes quick-start manifests: ConfigMap/Secret (`01-configmap.yaml`), PVC (`02-pvc.yaml`), Deployment (`03-deployment.yaml`), Service (`04-service.yaml`), Ingress (`05-ingress.yaml`), Kustomization (`kustomization.yaml`), and single-file `quickstart.yaml` |
| `build.sh` | Release helper: exports `BUILD_NUMBER` = `git rev-list --count HEAD`, runs `docker compose build`, tags the image `latest` + the date-based version, and pushes both to Docker Hub (`--no-push` to skip the push) |
| `AGENTS.md` | Binding knowledge-workflow rules for every agent |
| `okf/` | This knowledge bundle |
| `.opencode/skills/okf/` | The `okf` skill that defines the knowledge workflow |

`PROMPT.md` §9 fixes the file generation order; the delivered set follows it (see
[Delivered implementation](/project/implementation-status.md) for the exact files, the
runtime behaviours exercised, and the deviations discovered during the build).

# Knowledge and workflow

* Mandatory agent workflow (consult then update this bundle): [`/AGENTS.md`](../../AGENTS.md).
* Skill that implements it: `.opencode/skills/okf/SKILL.md`.
* Change history for this bundle: [Update log](/log.md).
* Binding dependency and build rules: [Stack constraints](/project/stack-constraints.md).
* Host-side compose prerequisites: [Host preparation](/project/deployment.md).
* Connecting a remote Docker engine: [Remote Docker hosts](/project/remote-docker-hosts.md).
* SAML 2.0 SSO, its dedicated signing certificates and the XML-DSig trimming rule:
  [SAML 2.0 SSO (SP & IdP)](/project/saml-sso.md).
* Update timestamps, rollback retention, and self-explained audit logs:
  [Update lifecycle, rollback retention, and self-explained audit logging](/project/update-audit-and-rollback.md).
* Contextual AI assistant and smart recommendations:
  [Contextual AI assistant and smart recommendations](/project/ai-assistant.md).
* Built-in Secret Vault (envelope crypto, 3-tier delivery, Env-to-Vault migration, `.ehvault` backup):
  [Built-in Secret Vault](/project/vault.md).
* Enterprise RBAC (`CustomRole`/`Team`) and revocable sessions:
  [Enterprise RBAC and revocable user sessions](/project/enterprise-rbac-and-sessions.md).
* WebSocket auto-downgrade (`WS → HTTP-SSE → HTTP-LongPoll`) and UI stack architecture:
  [WebSocket auto-downgrade and transport resilience](/project/transport-resilience.md).
* Working-environment guardrails (PII/secret redaction in tool output):
  [Agent environment guardrails](/environment/guardrails.md).
* Browser automation against a laptop Chrome from this host:
  [Chrome DevTools MCP over an SSH reverse tunnel](/environment/chrome-mcp-over-ssh.md).
* Default model for agent sessions in this repository:
  [OpenCode default model](/environment/opencode-default-model.md).

# Notes

Transcribed from `PROMPT.md` by an agent. No independent verification has been recorded
(the absence of a `verified` entry means the **unverified** trust tier, per OKF v0.2);
`PROMPT.md` remains the authority for every requirement stated here.

[^prompt-md]: PROMPT.md — build brief and requirements
