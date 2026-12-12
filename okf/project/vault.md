---
type: Architecture
title: Built-in Secret Vault
description: How DockManager envelope-encrypts Vault secrets with per-version DEKs, delivers them via 3 container tiers (RAM tmpfs /run/secrets, isolated mTLS/wrapped-token pull API on port 8444, and --vault-exec), migrates env vars with zero plaintext exposure, enforces non-implied RBAC & full audit logging, and supports portable .ehvault and full-system cross-host backups.
tags: [vault, secrets, security, crypto, tls, rbac, backup, containers, migration]
status: stable
generated: { by: opencode/antigravity, at: 2026-12-12T16:57:44Z }
sources:
  - id: vault-plan
    resource: ../../VAULT_PLAN.md
    title: VAULT_PLAN.md — Built-in Secret Vault architecture and phased completion record
  - id: vault-crypto
    resource: ../../src/eh.DockManager.Server/Security/VaultCryptoService.cs
    title: VaultCryptoService — DEK/KEK envelope encryption, SealedMode, PBKDF2 wrapping, and generators
  - id: vault-service
    resource: ../../src/eh.DockManager.Server/Security/VaultService.cs
    title: VaultService & VaultTmpfsMaterializer — lifecycle, 3-tier delivery, coalescing, and workers
  - id: vault-backup
    resource: ../../src/eh.DockManager.Server/Data/VaultBackupService.cs
    title: VaultBackupService — portable .ehvault export, preview, and cross-host restore
  - id: stack-migration
    resource: ../../src/eh.DockManager.Server/Stacks/StackSecretMigration.cs
    title: StackSecretAnalyzer & StackSecretMigrator — Env-to-Vault scanning and YAML/.env rewriting
  - id: vault-ui
    resource: ../../src/eh.DockManager.Client/src/components/VaultView.tsx
    title: VaultView & MoveToVaultModal — dedicated #vault workspace and migration modal
  - id: program-cs
    resource: ../../src/eh.DockManager.Server/Program.cs
    title: Program.cs — Vault listener, REST/runtime endpoints, --vault-exec, and agent routes
---

# Envelope Cryptography & Seal Lifecycle (`VaultCryptoService`)

`VaultCryptoService` isolates SQLite secret ciphertexts from host master-key rotation and portable backups:[^vault-crypto][^vault-service]

* **Two-tier key hierarchy (`VaultKeyEnvelope`):** Every `VaultSecretVersion` generates a fresh random 256-bit data encryption key (`DEK`) to encrypt plaintext via `AES-256-GCM` (`EncryptedValue`), alongside a plaintext SHA-256 digest (`ValueSha256`) for drift/change checks without decrypting. Only the per-version `DEK` is encrypted (`WrappedDek`) under the 256-bit Vault `KEK` (`VaultKeyEnvelope.KekId`).
* **Atomic KEK rotation:** `POST /api/vault/keys/rotate-master` rotates `/data/.master.key`, mints a new `KEK`, re-wraps every `WrappedDek` row inside a single SQLite transaction (`RewrapAllVaultDeksAsync`), and leaves container secrets untouched without re-entry or container restarts.
* **AutoUnseal vs. RAM-only `SealedMode`:** By default (`AutoUnseal`), startup wraps/unwraps the `KEK` via `/data/.master.key` so stacks auto-start after power loss. When `SealedMode` is enabled (`POST /api/vault/seal-mode`), the `KEK` is passphrase-protected (`PBKDF2-HMAC-SHA512`, `600,000` iterations) and held strictly in RAM; `POST /api/vault/seal` zeroes the in-memory `KEK` and causes secret decrypts/rotations to throw `VaultSealedException` (HTTP `423` for UI routes, `503` for runtime pull) until `POST /api/vault/unseal`. While sealed, local Tier 1 (`/run/secrets`) and Tier 3 (`--vault-exec`) services whose `tmpfs` files and `.bridge-map.env`/`.vault-exec.sh` helpers are already materialized on disk (plus stack services with zero Vault bindings) can start, stop, restart, recreate, and roll back cleanly via `VaultTmpfsMaterializer.TryReuseExistingServiceMaterialization` (`EnsureStackMaterializedAsync` checks each service against `isRemoteAgent` & materialization reuse, and `ComposeStackService.EnsureAndReconcileVaultBeforeStartAsync` forwards `isRemoteAgent`) without touching the KEK; services that require decryption (`${VAULT:...}` env vars, Tier 2 `x-vault-pull`, remote `--agent` Vault hosts, or unmaterialized post-reboot `tmpfs`) are validated **before** stopping or removing any running container and rejected cleanly across UI, REST, MCP, and `ServerlessWakeMiddleware`, while scheduled auto-updates cleanly defer (`stack.update.deferred`) and retry automatically once unsealed.
* **Built-in generators & validators:** Server-side `POST /api/vault/generate` creates random passwords, URL-safe tokens, hex strings, Base64 keys, UUIDv7, and pure-.NET Ed25519 / ECDSA P-256 / RSA-4096 PEM keypairs. `POST /api/vault/validate` checks PEM/JSON/X.509 metadata (`VaultCertInspectionDto`) and detects circular or missing `{{ vault "..." }}` references in `Template` secrets.
* **Legacy migration:** On startup (`VaultService.InitializeAsync`), existing encrypted `Config` rows under `secret:<name>` and `secret:<stack>:<name>` are idempotently migrated into `VaultSecrets` / `VaultSecretVersions` while keeping `${VAULT:NAME}` resolution backwards compatible during transition.

# 3-Tier Container Delivery Architecture

Zero plaintext secret values are written to Docker `Config.Env`, `config.v2.json`, `compose.yaml`, or `.env`:[^vault-plan][^vault-service][^program-cs]

| Tier | Mechanism | Target Location / Endpoint | Strengths & Notes |
|---|---|---|---|
| **Tier 1 (Default)** | `VaultTmpfsMaterializer` RAM `tmpfs` bind mount | `/run/ehdm-secrets/<stack>/<service>/..v<seq>/` symlinked via `..data` -> `:ro` `/run/secrets/<name>` (or custom container path with traversal guard) | Live atomic swap via POSIX `rename` on `..data` without restarting containers; supports `Template` (`{{ vault "..." }}`), octal file modes (default `0444`, with `0755` service/version dirs & `0700` host stack isolation for non-root containers), self-container Docker mount translation when falling back to `/data/.run-secrets`, post-rotation hooks (`None`, `Sighup`, `Sigusr1`, `Restart`, `Recreate`), boot pre-materialization in `StackRebootStartWorker`, stack teardown wipe, and remote `--agent` unversioned `POST /agent/secrets/sync` + `DELETE /agent/secrets/{stack}` |
| **Tier 2 (Pull API)** | Isolated TLS / mTLS / Wrapped Token API | Dedicated port `8444` (`EHDM_VAULT_PORT`) or SNI `vault.ehdm.internal` on `8443` | Serves `POST /api/vault/v1/auth/unwrap` (30 s single-use `ehv_wrap_*` bootstrap token -> 24 h `ehv_lease_*`), `GET /api/vault/v1/secrets/{name}`, `GET /api/vault/v1/secrets/bundle` (alias `/api/vault/v1/bundle`), and optional HashiCorp Vault KV v2 shim `GET /v1/secret/data/{stack}/{name}`; supports per-service mTLS certs (`CN=stack.<stack>.svc.<service>`, renewed at 50% TTL by `VaultCertRenewalWorker`, `.tls/client.key` `0444` inside `:ro` mounts) and instant `VaultLease` revocation |
| **Tier 3 (Legacy Bridge)** | `--vault-exec` POSIX / binary bridge | `.bridge-map.env` / `.bridge-map.json` + `.vault-exec.sh` (`0444`/`0555`) in `/run/secrets` (`x-vault-env-bridge` / `x-vault-env`) | Wraps container entrypoint to load readable `/run/secrets/*` into child process memory (preserving `imageCmd` only without explicit compose `entrypoint:`) and `exec` the original entrypoint (`Docker inspect` stays clean; `/proc/1/environ` holds values in RAM while running) |

* **Container-to-host mount translation & self-healing:** When running inside Docker (`DetectRunningInContainer`), `VaultService.DiscoverHostMountMappingsAsync` (also run by `--agent`) inspects the own container's `.Mounts` so any fallback root such as `/data/.run-secrets` translates via the host's `/data` bind mount into the real host source (`BindSpecs`) instead of an empty container-local path, rejecting unmapped container storage with an explicit error and surfacing `secretsDirHostMapped` in `VaultStatusDto` / `#vault`. `DeployAsync` (`ExistingContainerMatchesVaultRuntime`), `StartStackAsync`, `RestartStackAsync`, container `start`/`restart` actions (UI + MCP), and `ServerlessWakeMiddleware` ensure Vault secrets are materialized pre-start and automatically recreate containers whose `/run/secrets` host bind or `.vault-exec.sh` entrypoint has drifted (skipping unnecessary image pulls during start/restart reconciliation).[^vault-service][^program-cs]

# Certificate & Key Resilience (Portal / ACME / Dual-CA Isolation)

* **Portal & Let's Encrypt decoupling:** Vault runtime TLS uses its own internal-CA-signed `/data/certs/vault-server.pfx`, bound to port `8444` and `vault.ehdm.internal` SNI. Regenerating the portal leaf certificate (`POST /api/system/ssl/regenerate`) or switching to/from Let's Encrypt ACME never modifies `vault-server.pfx` or interrupts running mTLS/container traffic.[^vault-service][^program-cs]
* **Dual-CA grace rollover:** `CertificateManager.RotateRootCa` (`POST /api/vault/ca/rotate`) writes `ca-bundle.pem` containing both the newly generated Root CA and `ca-prev.crt` during a configurable grace window (`ca-rotation.json`), allowing `ValidateClientCertificate`, `VaultCertRenewalWorker`, and `EhAgent` (`X509Certificate2Collection.ImportFromPemFile`) to accept both CAs until `POST /api/vault/ca/retire` retires the previous CA.

# One-Click Stack Env-to-Vault Migration & `#vault` UI

* **`StackSecretAnalyzer` & `StackSecretMigrator`:** `POST /api/vault/analyze-stack` and `POST /api/vault/migrate-stack` inspect saved stacks or unsaved drafts for secret variable names, token/PEM prefixes, credential URLs, high Shannon entropy, and legacy `${VAULT:...}` references. An image-aware convention table automatically proposes `*_FILE` / `__FILE` rewrites (PostgreSQL, MySQL, MariaDB, WordPress, Grafana `__FILE`, Authelia, MinIO, Nextcloud, RabbitMQ, Vaultwarden, Gitea, Forgejo, Ghost, n8n, Keycloak, Immich), `/run/secrets` mounts, or `--vault-exec` env bridges while preserving YAML comments and stripping migrated keys from `.env`.[^stack-migration]
* **`MoveToVaultModal` & `VaultView` (`#vault`):** Integrated into `StacksView` (toolbar, `.env & Vault secrets` tab, New Stack flow, 3-Way Converter, and pre-save plaintext warning banner via `detectPlaintextEnvHints`) and the top-level `#vault` view (prominent top-bar **Seal Vault** / **Unseal Vault** buttons plus a unified Lock Status Banner, secret list **Used By / Sync** stack & container attribution via `VaultSecretUsageDto` (`UsedBy` resolved from compose/running containers and searchable via `query`), scope/kind/drifted/expiring/unused filters, 30 s auto-mask secret reveal + copy telemetry, version history & 1-click rollback, live binding drift sync, Tier 2 leases, and Operations for `.ehvault`, Seal/Unseal, KEK rotation, Dual-CA rollover, and Vault policy). Compose `secrets:` autocomplete (`yaml.ts` + `ComposeSchemaValidator`) surfaces live secret names and blocks path-traversal targets.[^vault-ui]

# RBAC, Guardrails & Full Audit Coverage

* **Non-implied privileged actions (`McpScopes` & `RbacService`):** Resource `vault` supports `list`, `read`, `reveal`, `write`, `delete`, and `backup` with optional target globs (`global/...`, stack names). `vault:reveal`, `vault:delete`, and `vault:backup` are **never** implied by `read`, `write`, or `*:read` (requiring explicit action grant or full `*:*` Admin). Four built-in `CustomRole` rows are seeded unconditionally (`Vault Auditor`, `Vault Viewer`, `Vault Editor`, `Vault Administrator`), and `GET /api/auth/me` returns resolved flags (`canAccessVault`, `canReadVault`, `canRevealVault`, `canEditVault`, `canDeleteVault`, `canBackupVault`) so non-admin Vault roles see only permitted UI controls.[^vault-plan][^program-cs]
* **MCP & AI boundary:** `McpServer` and `LlmAssistantService` hard-block `vault:reveal` and `vault:backup` (JSON-RPC `-32003` even on `*:*` MCP keys, plus synthetic AI key stripping of `reveal`/`delete`/`backup` and redaction of `ehv_wrap_*`/`ehv_lease_*`). MCP exposes only metadata/sync tools (`list_vault_secrets`, `sync_stack_secrets`).
* **Auditing, coalescing & webhooks:** `ActorKind.Container = 5` and the `"Vault & Secrets"` `AuditLogEnricher` category trace every reveal, denial, migration, sync, wrap/unwrap, seal/unseal, KEK/CA rollover, and backup/restore with zero plaintext secret bytes logged anywhere in `AuditLogs`, SSE, or webhooks. Repeated identical `vault.container.fetch` calls coalesce over `FetchAuditCoalesceSeconds` (`60` s default) while denials and mutations log immediately; `VaultLifecycleWorker` checks expiry/rotation schedules every `60` s and fires optional `WebhookNotifier` events (`WebhookOnReveal`, `WebhookOnFetchDenied`, `WebhookOnBackupExport`, `WebhookOnDelete`, `WebhookOnExpiring`).

# Portable `.ehvault` & Full-System Cross-Host Backup/Restore

* **Vault-only (`.ehvault`):** `VaultBackupService` exports selected scopes/stacks (with optional history & bindings) using `PBKDF2-HMAC-SHA512` (`600,000` iterations, 32-byte salt) + `AES-256-GCM` without ever exporting `/data/.master.key`. `POST /api/vault/backup/preview` validates checksums and shows per-secret diffs in memory; `POST /api/vault/backup/restore` saves a pre-restore `.ehvault` snapshot, resolves conflicts (`SkipExisting`, `OverwriteAsNewVersion`, `ReplaceAll`), re-wraps fresh DEKs under the target host KEK, and re-syncs stacks.[^vault-backup]
* **Full System (`"all"` vs `"vault-only"`):** `SystemBackupService` optionally embeds `vault/master-key.enc`, `vault/vault-portable.ehvault`, public `certs/ca.crt`, and (when `IncludePki` is set) passphrase-sealed `vault/pki-bundle.enc` alongside `dockmanager.db` and `stacks/*`. Never embeds raw `.master.key`. Restores onto a fresh host re-initialize or re-wrap the target KEK/secrets transparently and re-materialize `/run/ehdm-secrets`.

# Related

* [Enterprise RBAC and revocable user sessions](/project/enterprise-rbac-and-sessions.md) — `CustomRole`, `Team`, and Vault role integration.
* [MCP server permissions & audit](/project/mcp.md) — `vault` scope rules and hard-blocks.
* [Remote Docker hosts](/project/remote-docker-hosts.md) — `EhAgent` Multi-CA trust and `/agent/secrets/*` sync/wipe.
* [Stack YAML editor](/project/stack-yaml-editor.md) — `secrets:` schema, validation, and live secret completions.
* [Update lifecycle, rollback retention, and self-explained audit logging](/project/update-audit-and-rollback.md) — `"Vault & Secrets"` audit category and `ActorKind.Container`.

[^vault-plan]: VAULT_PLAN.md — Built-in Secret Vault architecture and phased completion record
[^vault-crypto]: VaultCryptoService.cs — DEK/KEK envelope encryption, SealedMode, PBKDF2 wrapping, and generators
[^vault-service]: VaultService.cs & VaultTmpfsMaterializer — lifecycle, 3-tier delivery, coalescing, and workers
[^vault-backup]: VaultBackupService.cs — portable .ehvault export, preview, and cross-host restore
[^stack-migration]: StackSecretMigration.cs — Env-to-Vault scanning and YAML/.env rewriting
[^vault-ui]: VaultView.tsx & MoveToVaultModal.tsx — dedicated #vault workspace and migration modal
[^program-cs]: Program.cs — Vault listener, REST/runtime endpoints, --vault-exec, and agent routes
