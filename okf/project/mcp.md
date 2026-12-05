---
type: Reference
title: MCP server permissions & audit
description: How the built-in MCP server authenticates scoped bearer keys, the resource:action[:target] scope grammar it enforces, the tool surface it exposes, and how every MCP action is attributed in the audit log.
tags: [mcp, security, permissions, audit, api, scopes]
status: stable
generated: { by: opencode/antigravity, at: 2026-12-05T11:50:00Z }
sources:
  - id: mcp-src
    resource: ../../src/eh.DockManager.Server/McpAndWebhooks/McpAndWebhookEngine.cs
    title: McpAndWebhookEngine.cs — McpApiKeyService, McpScopes and McpServer
  - id: program-cs
    resource: ../../src/eh.DockManager.Server/Program.cs
    title: Program.cs — /mcp endpoint and /api/mcp/keys management
  - id: prompt-md
    resource: ../../PROMPT.md
    title: PROMPT.md — build brief and requirements
    author: human:ehud
---

# Purpose

The MCP server (`POST /mcp`, JSON-RPC 2.0 Streamable HTTP) exposes the control plane to agents.
This concept records the **permission model** and the **audit attribution** that make a leaked
key safe and every action traceable.[^mcp-src]

# Authentication

* Bearer token `ehdm_…` in `Authorization`. Tokens are stored only as a SHA-256 hash; the
  plaintext is returned **once** when the key is created.
* `McpApiKeyService.ValidateAsync` rejects a token when the key is missing **or `Enabled` is
  false** — a disabled/revoked key never authenticates.
* Keys are managed through `GET`/`POST /api/mcp/keys` and `DELETE /api/mcp/keys/{id}`
  (admin only). The Security view drives these.

# Scope grammar

`Scopes` is a single string. Grants are separated by `;`; the actions inside a grant are joined
by `+`; an optional third part restricts the grant to named targets (globs allowed):

| Form | Meaning |
|------|---------|
| `*:*` | Every action on every resource. |
| `read` / `write` / `*` | Legacy single token ⇒ `*:read` / all read+write / everything. |
| `containers:read` | One action on one resource. |
| `stacks:list+read+write` | Several actions on one resource. |
| `containers:read; images:delete` | Several grants. |
| `stacks:write:nextcloud` | A grant limited to the target `nextcloud` (`*` globs allowed). |

**Action hierarchy:** `write` implies `read` implies `list`; `delete`, `reveal`, and `backup`
are **never implied** (`vault:reveal`, `vault:delete`, and `vault:backup` require an explicit grant or
full `*:*` Admin). Resources: `stack`, `container`, `exec`, `image`, `volume`, `network`, `registry`,
`host`, `cluster`, `webhook`, `portal`, `user`, `vault`, `system`, `audit`, `convert`.

# Enforcement

* `tools/list` returns only the tools the key's scopes allow, so an agent sees exactly what it
  may do. `initialize` and `tools/list` also return `_meta.key` (the key name) and the scopes.
* `tools/call` resolves the tool's `resource`+`action` (and, where applicable, the target
  argument) and, if not permitted, returns JSON-RPC error `-32003` naming the missing grant.
  `container_action` with `action=remove` requires the independent `delete` grant.
* A target-restricted grant also filters list results to the permitted names via
  `McpScopes.AllowsTarget`. For target-limited `container` and `exec` tools, the server resolves
  the container's canonical name and ID via Docker inspect before authorizing, so passing a hex ID
  cannot bypass a name-based scope.
* `save_stack_secret` delegates through `VaultService` (`ComposeStackService.SetStackSecretAsync`)
  in the stack-scoped namespace, so a key limited to one stack cannot overwrite another stack's or
  global vault secrets.
* `list_vault_secrets` returns only metadata, scopes, bindings, drift, and expiry; `sync_stack_secrets`
  re-materializes `/run/secrets` bindings. `McpServer.IsVaultActionBlockedForMcp` and
  `LlmAssistantService` **hard-block** `vault:reveal` and `vault:backup` (returning JSON-RPC `-32003`
  even on `*:*` MCP keys) so external agents never retrieve plaintext Vault secrets or `.ehvault` exports;
  all Vault write/reveal/backup/unseal/runtime routes in `/api/vault/*` are excluded from MCP by
  `route-tool-allowlist.json` (except `list_vault_secrets` and `sync_stack_secrets`).
* `POST /mcp` enforces strict `Authorization: Bearer ` prefix parsing and per-IP rate limiting
  (120 req/min). `save_webhook`, `save_host`, and `save_cluster` encrypt sensitive credentials via
  `CryptoVault`, and `save_portal_app` restricts `externalUrl`/`icon` to `http(s)` URLs.

# Key lifecycle

| Method | Path | Purpose |
|--------|------|---------|
| `GET` | `/api/mcp/keys` | List keys (name, prefix, scopes, enabled, created/last-used) |
| `POST` | `/api/mcp/keys` | Create a key; the plaintext token is returned **once** |
| `PUT` | `/api/mcp/keys/{id}` | Change **name**, `enabled` and/or `scopes` without revealing the secret |
| `POST` | `/api/mcp/keys/{id}/rotate` | Issue a new secret for the same key; the old one stops working immediately |
| `DELETE` | `/api/mcp/keys/{id}` | Revoke a key |

All are admin-only and audited as `mcp.key.create` / `update` / `rotate` / `revoke`, so the
provenance feed shows who changed which key. Because the key **name** is what appears in the audit log
(`ActorDetail`), `PUT` can rename it so the log stays meaningful.

# Tool surface

**157 tools** cover the control plane, grouped by resource. Every Docker-backed container, image, and
stack-runtime tool (`list_containers`, `get_container`, `container_action`, `get_container_logs`,
`exec_command`, `create_container`, `list_container_files`, `read_container_file`, `write_container_file`,
`download_container_file`, `get_container_stats`, `get_container_metrics`, `get_container_network`,
`scan_container_cves`, `export_container_compose`, `list_images`, `get_image`, `pull_image`,
`remove_image`, `prune_unused_images`, `get_stack`, `save_stack`, `delete_stack`, `deploy_stack`,
`stack_action`, `get_stack_stats`, `import_stack`, `save_stack_secret`, `delete_stack_secret`,
`get_system_dashboard`, `get_system_network`)
accepts an optional numeric `hostId` parameter to target any configured Docker host (defaulting to
the local host when omitted; unknown or non-positive IDs return JSON-RPC `-32602`, and target-limited
container/exec scope canonicalization inspects the container on the requested `hostId`).
Destructive tools (`delete_stack`, `delete_stack_secret`, `container_action(remove)`, `remove_image`,
`prune_unused_images`, `remove_volume`, `prune_volumes`, `remove_network`, `delete_registry`,
`delete_host`, `delete_cluster`, `delete_pod`, `delete_deployment`, `delete_webhook`,
`delete_portal_app`, `restore_backup`, `signal_host_process`) require
`confirm: true` and return a dry-run preview without writing an audit row when omitted or false.
Read/list tool calls and rejected calls (scope denials, errors) that have no bespoke audit row are
recorded centrally by `AuditUnloggedToolCallAsync` as `<resource>.<tool_name>` with `ActorDetail` = key name
(e.g. `container.list_containers`), so a read-only agent such as a key named `hermes` is visible in the
Activity log (filter `MCP` or search the key name).
`create_container` accepts compose-service-shaped options (`volumes`, `networks`, `networkMode`,
`labels`, `devices`, `privileged`, `capAdd`, `capDrop`, `memoryLimitMb`, `cpuLimit`, `workingDir`,
`user`, `entrypoint`, `command` string or argv array, `healthcheck`), `list_portal_apps` returns the
full read-modify-write row, and `scan_container_cves` reports `inventoryFound`, `packagesScanned`,
`ecosystem`, and `reason` so distroless/unscannable images are never reported as clean zeros.
`download_container_file` and `write_container_file` enforce a 1 MB cap (rejecting oversized payloads
with `-32602` instead of silently truncating), `get_container_logs` and `exec_command` cap output at 64 KB
with explicit truncation flags, and list tools (`list_containers`, `list_stacks`, `list_images`,
`list_portal_apps`, `list_k8s_*`, `list_audit`) support `filter`/`status`/`limit`/`cursor` and cap
responses at 500 items (200 for `list_audit`). `save_stack` uses last-write-wins unless `expectedRevision`
(from `get_stack`) is passed. `get_events` reads the 500-event in-memory `EventRingBuffer` (also
exposed at `GET /api/events/recent`). `list_stack_secrets` returns metadata only (never values),
`delete_stack_secret` requires the independent `delete` grant, and `get_oidc_provider`/`get_saml_sp`
never return stored secrets or signing passwords.

| Resource | Tools |
|----------|-------|
| `stack` | list, get, **`validate_stack`** (read-only schema check), save, delete, deploy, action, auto-update, `set_stack_settings`, `check_stack_updates`, `get_stack_update_history`, `rollback_stack`, `import_stack`, `get_stack_stats`, `list_stack_secrets`, `save_stack_secret`, `delete_stack_secret`, convert (`docker run` ↔ Compose ↔ K8s) |
| `vault` | `list_vault_secrets` (`vault:list`, metadata-only), `sync_stack_secrets` (`vault:write`); `reveal`/`delete`/`backup` are blocked/excluded from MCP |
| `container` | list, get, action (start/stop/restart/pause/unpause/remove), `create_container`, `recreate_container`, logs, `get_container_stats`, `get_container_metrics`, `get_container_network`, `scan_container_cves`, `export_container_compose`, `list_container_files`, `read_container_file`, `write_container_file`, `download_container_file` |
| `exec` | `exec_command` |
| `image` | list, `get_image`, pull, `build_image`, `tag_image`, `push_image`, remove, prune |
| `volume` | `list_volumes`, `inspect_volume`, `create_volume`, `remove_volume`, `prune_volumes` |
| `network` | `list_networks`, `inspect_network`, `create_network`, `connect_container`, `disconnect_container`, `remove_network` |
| `registry` | list, save, delete |
| `host` | list, test, wake, `save_host`, `delete_host` (dry-run without `confirm`; refuses local `UnixSocket` host with `-32003`), `enroll_host_agent`, `get_host_metrics` (with `includeAlerts`), `get_host_alerts`, `get_host_history`, `list_host_processes`, `list_host_sensors`, `get_host_disks`, `get_host_network`, `get_host_capabilities`, `signal_host_process`, `get_host_alert_rules`, `update_host_alert_rules` |
| `cluster` | list, `save_cluster`, `delete_cluster` (dry-run without `confirm`), `test_cluster`, namespaces, `create_k8s_namespace`, pods, `delete_pod`, deployments, `delete_deployment`, `set_deployment_image`, services, `list_k8s_httproutes`, `list_k8s_statefulsets`, `restart_statefulset`, `list_k8s_daemonsets`, `list_k8s_jobs`, `list_k8s_cronjobs`, `list_k8s_configmaps`, `list_k8s_secrets` (metadata only), `list_k8s_ingresses`, `list_k8s_nodes`, `list_k8s_pvcs`, `list_k8s_events`, `get_k8s_pod_logs`, restart, scale, apply manifest |
| `webhook` | list, save, delete, test |
| `portal` | list, save, delete, refresh, `list_portal_candidates`, `bulk_add_portal_apps`, `reorder_portal_apps`, `get_portal_app_logs` (read-only; log clearing/deletion is excluded from MCP), `get_portal_landing` |
| `user` | `list_users`, `list_pending_users`, `get_user`, `create_user`, `update_user` (disable-only; cannot activate/enable, approve, or delete users), **`list_rbac_roles`**, **`list_rbac_teams`** (read-only RBAC inspection; role/team writes & session routes are excluded from MCP) — **all non-admin users only** |
| `system` | `get_settings`, `update_settings` (deprecated flat aliases delegating to `get_system_settings`/`update_system_settings`), `get_system_settings`, `update_system_settings` (full `/api/system/settings` shape), **`get_recommendations`**, **`list_update_history`**, `create_backup` (writes to `EHDM_BACKUP_DIR`, returns `{path, bytes, sha256}`, auto-pruned after 1 h unless pinned), `restore_backup` (dry-run without `confirm`, pre-restore copy + restart), `get_system_info`, `get_system_health`, `get_system_dashboard`, `get_system_network`, `regenerate_certificate`, `get_certificate_download`, `get_acme_settings`, `update_acme_settings`, `issue_acme_certificate`, `get_self_update`, `update_self_update`, `check_self_update`, `apply_self_update`, **`get_self_update_history`**, **`rollback_self_update`**, `get_oidc_provider`, `save_oidc_provider`, `test_oidc_provider`, `get_saml_sp`, `save_saml_sp`, `test_saml_sp`, `get_saml_idp`, `save_saml_idp` |
| `audit` | `list_audit` (returns plain-English enriched items & supports SQLite search/filters), `get_events` |

## Portal: DockManager's own entry protected

`delete_portal_app` refuses DockManager's own catalogue entry — the container that serves the
management UI — with JSON-RPC `-32003`. The same shared rule (`Portal/PortalSelf.cs`) guards
`DELETE /api/portal/apps/{subdomain}` with `409`. See
[Portal visibility & ordering](/project/portal.md) and
[Operation guards across UI, MCP and server](/project/operation-guards.md).

## Users: non-admin disable/create only, Admin protected

MCP can list, inspect, create, and **disable** (`update_user` refuses activation/enable/approval or
role promotion) **any user whose role is not `Admin`**, and can read enterprise roles/teams via
`list_rbac_roles` and `list_rbac_teams` (role/team mutations, user deletion, user approval, session
revocation, and MCP key management routes are all excluded from MCP by security policy):

* `list_users` marks Admin rows with `"protected": true`.
* `get_user` and `update_user` return JSON-RPC `-32003` for an Admin account.
* `create_user` and `update_user` refuse to grant the `Admin` role, so a leaked key can never mint or
  promote an administrator.

`get_user` and `update_user` accept either `username` (case-insensitive) or `id`.

# Audit attribution

Every MCP action is written to `AuditLogs` with `Actor = Mcp` and **`ActorDetail = <key name>`**
(stack deploys pass the key name through to `ComposeStackService.DeployAsync`). The Dashboard
provenance feed renders `actorDetail`, so a WebUI action shows the **username** and an MCP action
shows the **key name**.

`GET /api/events/stream` requires the `eh-admin` policy (matching `GET /api/system/audit`) and emits
`AuditLogEnricher`-enriched JSON (`id`, `actor`, `actorDetail`, `action`, `target`, `detail`, `success`,
`timestamp`, `category`, `title`, `explanation`, `severity`). In addition, `AuditContext` and universal
mutating middleware in `Program.cs` guarantee every mutating `/api/*` call emits an audit record even
if a route handler did not log one explicitly. See
[Update lifecycle, rollback retention, and self-explained audit logging](/project/update-audit-and-rollback.md).[^program-cs]

# Related

* [Server identity & hostname settings](/project/server-identity.md) — the settings the MCP
  `system` resource reads and writes.
* [UI & UX conventions](/project/ui-ux.md) — the Security view's key list, enable toggle, rotate and scope chips.
* [UI & UX conventions](/project/ui-ux.md) — the Security view's MCP key editor.
* [Update lifecycle, rollback retention, and self-explained audit logging](/project/update-audit-and-rollback.md) — `AuditLogEnricher` and update/rollback tracking.
* [Contextual AI assistant and smart recommendations](/project/ai-assistant.md) — built-in LLM copilot invoking scoped MCP tools safely.
* [Enterprise RBAC and revocable user sessions](/project/enterprise-rbac-and-sessions.md) — `CustomRole` and `Team` scope inspection.

[^mcp-src]: McpAndWebhookEngine.cs — McpApiKeyService, McpScopes and McpServer
[^program-cs]: Program.cs — /mcp endpoint and /api/mcp/keys management
[^prompt-md]: PROMPT.md — build brief and requirements
