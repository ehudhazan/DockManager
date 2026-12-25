---
type: Architecture
title: Update lifecycle, rollback retention, and self-explained audit logging
description: How DockManager tracks exact update check, apply, rollback, and old-image deletion timestamps across Compose stacks and self-updates, retains rollback snapshots, and records self-explained searchable audit logs.
tags: [updates, rollback, audit, logging, stacks, self-update, compliance]
status: stable
generated: { by: opencode/antigravity, at: 2026-12-25T13:46:00Z }
sources:
  - id: domain-models
    resource: ../../src/eh.DockManager.Server/Models/DomainModels.cs
    title: UpdateHistoryEntry, StackMeta, SelfUpdateConfig, and AuditLog models
  - id: audit-enricher
    resource: ../../src/eh.DockManager.Server/Security/AuditLogEnricher.cs
    title: AuditLogEnricher, EnrichedAuditLog, and AuditContext
  - id: sqlite-store
    resource: ../../src/eh.DockManager.Server/Data/SqliteWalStore.cs
    title: UpdateHistory and searchable AuditLogs persistence in SQLite WAL
  - id: self-update
    resource: ../../src/eh.DockManager.Server/Docker/SelfUpdateService.cs
    title: DockManager self-update orchestration, rollback, and snapshot retention
  - id: compose-stacks
    resource: ../../src/eh.DockManager.Server/Stacks/ComposeAndConverters.cs
    title: Stack update check, apply, rollback, and image retention
---

# Exact update & rollback lifecycle visibility

Both Compose stacks (`StackMeta`) and DockManager self-updates (`SelfUpdateConfig`) persist
exact lifecycle metadata and append structured `UpdateHistoryEntry` records to SQLite:[^domain-models][^sqlite-store]

* **Check timestamp & finding:** `LastUpdateCheckAt` / `LastCheckedAt` (`CheckedAt` on each
  history row) and `LastUpdateFound` (`UpdateAvailable`) capture when a registry digest/version
  check ran and whether a newer image existed. Stack image pulls parse OCI references via
  `ComposeStackService.ParseImageReference` (supporting multi-segment registry paths such as
  `lscr.io/linuxserver/duckdns:latest`, port-qualified registries, and `@sha256:` digests), and
  `DockerSocketClient.PullImageAsync` retries transient `429 TooManyRequests` responses up to 3
  attempts using `Retry-After` / body `retry-after:` backoff (clamped `250ms..10s`).
* **Update & rollback timestamps:** `LastUpdatedAt` (`AppliedAt`) and `LastRollbackAt`
  (`RolledBackAt`) record exact UTC timestamps for image updates and 1-click rollbacks.
* **Previous image identity & deletion audit:** `PreviousImageRef`, `PreviousImageId`,
  `NewImageRef`, `NewImageId`, `LastPreviousImageDeleted` (`PreviousImageDeleted`),
  `LastPreviousImageDeletedAt` (`PreviousImageDeletedAt`), `DeletedImagesJson`, and
  `KeptRollbackImagesJson` show whether replaced images were deleted, when deletion happened,
  and which snapshots remain retained for rollback.

On the client, [`UpdateTimeline.tsx`](../../src/eh.DockManager.Client/src/components/UpdateTimeline.tsx)
surfaces these exact timestamps and outcomes (`Updated`, `Update available`, `Deferred (Vault sealed)`,
`Rolled back`, `Cleaned up`, `Up to date`, `Failed`) in Stacks (`#stacks`), Self-Update (`#updates`), and the
**Updates & Rollbacks** tab of Activity Logs (`#audit`). When the Secret Vault is sealed,
`ComposeStackService.AutoUpdateAsync` reuses already-materialized local Tier 1/3 secret mounts where
safe, and cleanly defers (`Outcome = "deferred"`, `stack.update.deferred`) stacks whose updated
services require an unsealed Vault without stopping running containers or flipping the stack to
`Degraded`; `StackAutoUpdateWorker` tracks deferred stacks and retries them automatically once the
Vault is unsealed.

# Superseded container cleanup & rollback snapshot retention

* **Container cleanup:** After a successful update passes DockManager's 25-second health guard,
  superseded DockManager clone/previous containers are removed immediately rather than left behind
  stopped; rollback relies on retained **images**, not lingering containers.[^self-update]
* **Configurable image retention:** Both `StackMeta.KeepRollbackImages` and
  `SelfUpdateConfig.KeepRollbackImages` default to **`2`** and clamp cleanly to **`0–10`** via
  system and stack/self-update settings (`0` deletes old images right away when `PruneOldImages`
  is enabled; `N > 0` keeps the most recent `N` previous images for 1-click rollback via
  `POST /api/stacks/{name}/rollback` or `POST /api/system/self-update/rollback`).[^compose-stacks][^self-update]

# 100% server-side, self-explained, searchable audit logging

All mutating operations execute and log server-side in SQLite (`AuditLogs`):[^audit-enricher][^sqlite-store]

* **Universal mutating audit middleware:** `AuditContext` (`AsyncLocal<bool[]?>`) tracks whether a
  request handler already wrote a domain-specific `AuditLogs` row via `SqliteWalStore.AddAuditAsync`;
  if an authenticated mutating `POST`/`PUT`/`DELETE`/`PATCH` request under `/api/*` finishes without
  emitting an explicit audit record (excluding read/validation/converter/interactive terminal input
  helpers), `Program.cs` synthesizes one from the HTTP route and status code.
* **Plain-English enrichment (`AuditLogEnricher`):** Enriches every row into `EnrichedAuditLog` with
  a stable `Category` (`Updates & Rollbacks`, `Vault & Secrets`, `Stacks`, `Containers`, `Images`,
  `Volumes & Networks`, `Security & Auth`, `Users & RBAC`, `Kubernetes`, `Portal & Proxy`,
  `Hosts & Registries`, `AI & MCP`, `System & Backup`), `Title`, `Severity`, and a self-contained
  plain-English `Explanation` naming actor, target, action, and detail, plus a human-readable
  `DisplayTarget` resolved via `AuditLogEnricher.FormatReadableTarget`. `ActorKind.Container = 5`
  tracks container-initiated Tier 2 Vault pulls/unwraps/denials, high-frequency `vault.container.fetch`
  reads coalesce over `FetchAuditCoalesceSeconds` (60 s default) while denials and mutations log
  immediately, and `vault.*` entries never contain plaintext secret bytes.
* **Human-readable image, container & network names:** Before deleting/mutating images, containers, or
  networks (`Program.cs`, `McpAndWebhookEngine.remove_image`, `SelfUpdateService`, `ComposeAndConverters`),
  the server inspects the target to record human `repo:tag`, container name, or network name instead of
  raw `sha256:` hashes. On read (`GET /api/system/audit`, `GET /api/events/recent`, and
  `StreamingEndpoints.AuditAndHostEventsAsync`), `BuildAuditNameLookupAsync` cross-references running
  Docker objects and `UpdateHistory` refs to populate `displayTarget` (or shorten unknown digests to
  `image <12-char-id>`), surfaced directly in `AuditLogsView` and `EventsDrawerModal`.
* **Server-side SQLite search, facets & exports:** `GET /api/system/audit` supports `filter`
  (searching `Action`, `Target`, `Detail`, `ActorDetail`), `actor` (fixing the legacy
  `'autoupdater'` mismatch so `'updater'` matches `ActorKind.Updater`), `category`, `success`,
  `from`/`to`, pagination, `?envelope=1` facet counts (`GetAuditFacetsAsync`), and `?format=csv` or
  `?format=jsonl` exports. `GET /api/updates/history` similarly supports SQLite `?filter` across
  target names, event kinds, outcomes, actors, and image refs/IDs.
* **Retention pruning:** On server startup, `audit.retentionDays` (clamped `7..3650`, default `90`)
  prunes aged audit records cleanly in SQLite.

# Related

* [MCP server permissions & audit](/project/mcp.md) — MCP audit attribution and new update/rollback tools.
* [Built-in Secret Vault](/project/vault.md) — `vault.*` audit catalog, `ActorKind.Container`, and coalescing.
* [UI & UX conventions](/project/ui-ux.md) — `UpdateTimeline`, Activity Logs search, and timestamps.

[^domain-models]: DomainModels.cs — UpdateHistoryEntry, StackMeta, SelfUpdateConfig, and AuditLog models
[^audit-enricher]: AuditLogEnricher.cs — AuditLogEnricher, EnrichedAuditLog, and AuditContext
[^sqlite-store]: SqliteWalStore.cs — UpdateHistory and searchable AuditLogs persistence in SQLite WAL
[^self-update]: SelfUpdateService.cs — DockManager self-update orchestration, rollback, and snapshot retention
[^compose-stacks]: ComposeAndConverters.cs — Stack update check, apply, rollback, and image retention
