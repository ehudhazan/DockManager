# DockManager — Built-in Secret Vault Implementation Plan

**Status:** completed — all 7 phases (`V1.1`–`V7.7`) implemented and verified  
**Scope:** Replace plaintext container environment-variable secret injection (`${VAULT:NAME}` and raw `.env` / `environment:` secrets) with a full-featured, built-in Secret Vault using RAM-backed file mounts (`/run/secrets`), an internal-CA-isolated mTLS/token pull API, a legacy `--vault-exec` bridge, one-click stack env-to-vault migration (new & existing stacks), a dedicated `#vault` management page, enterprise RBAC roles, comprehensive audit logging, full certificate/key-change resilience, and portable Vault-only + full-system backup/restore.  
**Constraint:** **Zero new NuGet packages** — strictly obeys [`okf/project/stack-constraints.md`](okf/project/stack-constraints.md). Reuses `CryptoVault` (AES-256-GCM), `CertificateManager` (ECDSA P-384 Root CA + P-256 leaf/client certs), Kestrel port `8443` + dedicated isolated Vault listener `8444`, `SqliteWalStore`, `RbacService`, `McpScopes`, `AuditLogEnricher`, `SystemBackupService`, `StackRebootStartWorker`, and `EhAgent` (`--agent`).

---

## Progress Summary

| Phase | Title | Status | Tasks | Effort |
|---|---|---|---|---|
| Phase 1 | Vault Core, Envelope Crypto & SQLite Schema | `[x]` done | `V1.1` – `V1.5` | M |
| Phase 2 | 3-Tier Container Delivery (`tmpfs` `/run/secrets`, Pull API, `--vault-exec`) & Compose/K8s | `[x]` done | `V2.1` – `V2.7` | L |
| Phase 3 | One-Click Stack Env-to-Vault Migration (New & Existing Stacks) | `[x]` done | `V3.1` – `V3.4` | M |
| Phase 4 | Dedicated `#vault` UI Page & Compose YAML Autocomplete | `[x]` done | `V4.1` – `V4.5` | M |
| Phase 5 | Enterprise RBAC Roles (`vault:*`), Scoped Reveal & Guardrails | `[x]` done | `V5.1` – `V5.4` | S |
| Phase 6 | Full Operation Audit Logging & Webhook Alerts | `[x]` done | `V6.1` – `V6.4` | S |
| Phase 7 | Certificate/Key Resilience, Portable Backup/Restore & Regression Tests | `[x]` done | `V7.1` – `V7.7` | M |

Status legend: `[ ]` pending · `[~]` in progress · `[x]` done · `[-]` skipped/blocked  
Effort bands: **S** ≤ 1 day · **M** 2–3 days · **L** 4–5 days

---

## 1. Ground Rules & Invariants

1. **No plaintext secrets in Docker metadata:** Secrets delivered through the Vault must never appear in container `Config.Env`, Docker's on-disk `config.v2.json`, `docker inspect`, Compose `compose.yaml`, or stack `.env` files.
2. **No plaintext secrets in logs or MCP/AI outputs:** Secret values are write-only or revealed only via explicit `vault:reveal` (+ optional TOTP step-up) HTTP requests. `AuditLogs`, `EventRingBuffer`, SSE streams, webhook payloads, MCP responses, and LLM prompts must never contain plaintext secret bytes.
3. **Zero breaking migration path:** Existing `${VAULT:NAME}` references (`ComposeStackService.ResolveEnvironmentAsync` in `src/eh.DockManager.Server/Stacks/ComposeAndConverters.cs`) remain functional during transition, while `RecommendationsEngine` and the Stacks UI offer one-click migration to native `secrets:` mounts or `--vault-exec`.
4. **One capability, three surfaces (with security boundaries):** New management actions expose REST endpoints and UI controls. MCP and AI tools remain **metadata-only** for Vault (`vault:list` / `vault:read` / `vault:write` bindings only — never `vault:reveal`, `vault:backup`, or plaintext export).
5. **Additive DB migrations:** All SQLite schema additions in `SqliteWalStore.cs` are idempotent (`CREATE TABLE IF NOT EXISTS` / column checks) and auto-migrate legacy `Config` rows (`secret:*`) on startup without data loss.

---

## 2. Architecture: 3-Tier Container Secret Delivery

Today, `ComposeStackService.ResolveEnvironmentAsync` and `BuildCreateConfig` (`src/eh.DockManager.Server/Stacks/ComposeAndConverters.cs`) decrypt `${VAULT:NAME}` from SQLite (`Config` key `secret:<name>` / `secret:<stack>:<name>`) and inject plaintext into Docker's `Env` array, exposing secrets in `docker inspect`, `config.v2.json`, and `/proc/<pid>/environ`, and preventing clean handling of multiline certificates/keys or live rotation.

The Vault uses a **single encrypted store** with **three container delivery tiers** so every image uses the safest mechanism it supports:

### Tier 1 (Primary / Default): RAM-Backed File Mounts (`/run/secrets/<name>`)
* **Compose syntax:** Support standard Docker Compose `secrets:` top-level and per-service declarations (already recognized as valid keys in `ComposeSchemaValidator.cs`, currently ignored by `ComposeParser.AppliedServiceKeys` and flagged as unsupported):
  ```yaml
  services:
    db:
      image: postgres:17
      environment:
        POSTGRES_PASSWORD_FILE: /run/secrets/db_password
      secrets:
        - db_password
        - source: app_tls_key
          target: /etc/app/server.key
          uid: "999"
          mode: "0400"

  secrets:
    db_password:
      x-vault: DB_PASSWORD          # explicit Vault secret link (or defaults to secret key name)
    app_tls_key:
      x-vault: global:APP_TLS_KEY   # optional explicit global/stack scope prefix
  ```
* **Host RAM `tmpfs` materialization (avoids Docker `tmpfs` & `/archive` pitfalls):**
  * Add a host-side RAM `tmpfs` mount in `docker-compose.yml` (e.g., `/run/ehdm-secrets:/run/ehdm-secrets:rw,rshared` or host-mounted tmpfs owned by uid `64198`, mode `0700`, `nosuid,nodev,noexec`).
  * Why **not** `PUT /containers/{id}/archive`? Writing via `/archive` writes into the container's overlayfs writable disk layer (and fails on `read_only: true` rootfs containers).
  * Why **not** Docker `local`-driver `tmpfs` named volumes? Docker unmounts and destroys the RAM filesystem as soon as the last referencing container stops.
  * **Per-service directory bind mount:** DockManager writes *only* the secrets granted to `<stack>/<service>` into `/run/ehdm-secrets/<stack>/<service>/..v<n>/` and symlinks `..data -> ..v<n>` + `<target> -> ..data/<target>` (Kubernetes atomic swap pattern), then bind-mounts `/run/ehdm-secrets/<stack>/<service>:/run/secrets:ro` (or specific target subpaths when a custom absolute `target` outside `/run/secrets` is declared).
* **Key capabilities:**
  * **Live zero-downtime rotation:** Updating a Vault secret writes `..v<n+1>/` in RAM and atomically flips the `..data` symlink via rename — running containers immediately read the updated bytes from `/run/secrets/<name>` without restarting.
  * **Config file templates (`kind = Template`):** Render templates containing `{{ vault "SECRET_NAME" }}` into `/run/ehdm-secrets/<stack>/<service>/<filename>` and mount `:ro` (ideal for Traefik, Authelia, Prometheus, Grafana configs that cannot read `*_FILE`).
  * **Reboot recovery:** Because RAM `tmpfs` clears on host reboot, `StackRebootStartWorker` (`ComposeAndConverters.cs`) re-materializes all active stack secrets *before* delayed/auto-restart stacks start containers.
  * **Teardown cleanup:** `down` / `delete` / container removal immediately wipes `/run/ehdm-secrets/<stack>/<service>/`.
  * **Remote Docker hosts (`--agent`):** `EhAgent` (`Program.cs`) gains mTLS endpoints `POST /agent/secrets/sync` and `DELETE /agent/secrets/{stack}` to materialize/wipe the remote host's own RAM `tmpfs` over the existing mutual-TLS channel.

### Tier 2 (Dynamic / Zero-Host-Path): Built-In mTLS & Token Pull Vault API
For custom services, microservices, remote containers without host bind mounts, or apps needing short-lived leases and per-read auditing:
* **Dedicated Vault TLS listener / route:** Served on port `8443` (or a dedicated Vault mTLS port e.g. `8444` / SNI selector on `8443` — see §7 for certificate decoupling) using an internal-CA-signed leaf (`/data/certs/vault-server.pfx`) independent of the portal's UI/ACME certificate.
* **Per-service identity (two auth options):**
  1. **Short-lived mTLS client certificate (recommended):** `CertificateManager` mints a per-service cert (`CN=stack.<stack>.svc.<service>`, EKU `1.3.6.1.5.5.7.3.2`, configurable TTL e.g. 24h) placed in the container's RAM mount alongside `ca-bundle.pem`. Kestrel validates the cert against the internal CA bundle and binds `(stack, service)` strictly to its authorized `VaultBindings`.
  2. **Wrapped Bootstrap Token → Leased Session Token:** At container create, DockManager injects a single-use, 30-second wrapped token (`ehv_wrap_...`). On startup the app exchanges `POST /api/vault/v1/auth/unwrap` for a short-lived leased token (`ehv_lease_...`) stored in `VaultLeases`. If the bootstrap token leaks from `docker inspect` after startup, it is already burned and rejected (`401` + critical audit alert).
* **API shape:**
  * Native: `GET /api/vault/v1/secrets/{name}` and `GET /api/vault/v1/bundle` → `{ name, version, kind, value, expiresAt }`.
  * **HashiCorp Vault KV v2 compatibility shim (optional toggle):** `GET /v1/secret/data/{stack}/{name}` accepting `X-Vault-Token` so existing SDKs (`hvac`, Go/Node/Spring Vault clients) work out of the box.
* **Instant kill switch:** Revoking a `VaultLease` or `VaultBinding` cuts off container access immediately without waiting for TTL expiry.

### Tier 3 (Legacy Escape Hatch): `--vault-exec` Entrypoint Bridge
For third-party images that hard-require environment variables (`API_KEY=...`) and do not support `*_FILE` or Vault HTTP APIs:
* Add a `--vault-exec` subcommand to the `eh-dockmanager` single-file binary (or mount a tiny static binary/script read-only into `/run/ehdm-bin/vault-exec`).
* When a service enables `x-vault-env-bridge: true` (or per-secret delivery = `EnvBridge`), `BuildCreateConfig` preserves the image's original `Entrypoint`/`Cmd`, sets `Entrypoint` to invoke `--vault-exec`, reads mapped files from `/run/secrets/*` (or fetches via Tier 2), populates child process environment memory, and `exec`s the original entrypoint.
* `docker inspect`, `config.v2.json`, and `compose.yaml` remain **100% free of secret values**. *(Note in UI tooltip: `/proc/1/environ` inside the running container still holds the injected env vars while running, so Tier 1 `*_FILE` / Tier 2 remain recommended whenever supported.)*

---

## 3. Requirement 1 — Stack Button: Move Env Vars to Vault (New & Existing Stacks)

Provide a one-click **"Move Env Vars to Vault"** button in `StacksView` (`src/eh.DockManager.Client/src/App.tsx`) for both:
1. **Existing stacks:** Button in the `StacksView` action bar AND inside the `.env & Vault secrets` tab.
2. **New stacks (pre-save):** Button inside the New Stack creation editor, URL Importer modal, and `docker run` → Compose converter output modal — operating on the unsaved YAML/`.env` draft in memory so raw plaintext secrets never touch `/data/stacks/{name}/compose.yaml` or `.env` on disk.

### Workflow & Backend Support
1. **Analyzer endpoint (`POST /api/vault/analyze-stack`):**
   * Accepts `{ stackName?, yaml, envContent? }` (works identically for saved stacks and unsaved drafts).
   * Scans `services.*.environment` and `.env` lines, classifying candidate secret variables via:
     * Key name patterns (`*PASSWORD*`, `*PASS*`, `*PWD*`, `*SECRET*`, `*TOKEN*`, `*KEY*`, `*API_KEY*`, `*PRIVATE*`, `*CREDENTIAL*`, `*AUTH*`, `*DSN*`, `*CONNECTION_STRING*`, `DATABASE_URL`, `REDIS_URL`, `JWT_*`, `AWS_*`, `STRIPE_*`, `SMTP_*`, `OAUTH_*`, `SAML_*`).
     * Value patterns (`-----BEGIN ... PRIVATE KEY-----`, JWTs `eyJ...`, bearer prefixes `ghp_`/`sk-`/`xoxb-`, URLs with embedded `user:pass@host`, high Shannon entropy).
     * Legacy `${VAULT:NAME}` references (flagged as "Legacy Vault Env Var — upgrade to `/run/secrets`").
   * Also returns existing Vault secrets (`stack` and `global`) so the user can link to an existing secret instead of duplicating it.
2. **Interactive Migration Modal (`MoveToVaultModal`):**
   * Checklist of all detected env vars (user can check/uncheck any item, plus toggle "Show non-secret env vars" to migrate custom vars too).
   * Per-row configuration:
     * **Vault Secret Name** (pre-filled cleanly, e.g., `DB_PASSWORD`, with collision check).
     * **Scope:** `Stack-scoped (<stack>)` or `Global (shared)` or `Link existing secret`.
     * **Delivery Mode (image-aware auto-detection):**
       * *Auto-detect `*_FILE` convention* for well-known images (`postgres`, `mysql`, `mariadb`, `redis`, `grafana`, `minio`, `wordpress`, `nextcloud`, `authelia`, `gitea`, `keycloak`, `rabbitmq`, `vaultwarden`, `traefik`, etc.): moves `POSTGRES_PASSWORD: secret` → adds `POSTGRES_PASSWORD_FILE: /run/secrets/postgres_password` + attaches `secrets: [postgres_password]`.
       * *Secret File Mount only* (`/run/secrets/<name>`): removes env var and attaches `secrets:` entry (custom target path optional).
       * *Env-Bridge (`--vault-exec`)*: removes literal value from `environment:` and maps via `x-vault-env-bridge` for env-only images.
       * *Template conversion*: optionally extract embedded credentials from DSN/config strings into a Vault `Template` or secret.
   * **Live Side-by-Side Diff Preview:** Shows exact `compose.yaml` and `.env` before/after diff prior to applying.
3. **Atomic Apply (`POST /api/vault/migrate-stack`):**
   * For **existing stacks:** creates a pre-migration snapshot/audit record, writes encrypted secrets + `VaultBindings` into SQLite in one transaction, updates `compose.yaml` + `.env` cleanly (preserving YAML comments/formatting where possible), and offers a checkbox **"Deploy / Recreate affected containers immediately"** (calling `ComposeStackService.DeployAsync`).
   * For **new stacks:** stores the encrypted secrets/bindings in Vault (or stages them with the new stack name on Save) and updates the editor's draft YAML/`.env` immediately before the first save/deploy.
4. **Pre-save Guardrail:** Non-blocking warning banner in the YAML editor when saving a stack that still contains likely plaintext secrets in `environment:` or `.env`, with a 1-click **"Move to Vault"** action.

---

## 4. Requirement 2 — Dedicated Vault Management Page (`#vault`)

Promote secrets out of the small sub-panel inside `StacksView` into a first-class top-level navigation view **`Vault`** (`#vault`, `VaultView.tsx` under `src/eh.DockManager.Client/src/components/`), placed in the **Manage** or **Security** sidebar group and mobile **More** sheet (and wired into the `Ctrl+K` Command Palette).

### Page Sections & Controls
1. **Vault Header & Summary Bar:**
   * Total secrets (Global vs Stack-scoped), active container bindings, **Drifted/Stale** count (containers running an older secret version), **Expiring Soon / Expired** count, **Vault Lock State** (`Unsealed` / `Sealed`), and quick action buttons (**New Secret**, **Backup / Restore**, **Generate Key/Password**).
2. **Search & Filter Toolbar:**
   * Text search (name, description, tags, stack), filter chips by **Scope** (`All`, `Global`, `Stack:<name>`), **Kind** (`Text`, `File/Key/Cert`, `KeyValue`, `Template`), and **Health** (`Drifted`, `Expiring`, `Unused`).
3. **Secret Inventory Table / Cards (Responsive PC & Mobile):**
   * Shows secret name, scope badge, kind icon, current version (`v3`), bound services count, drift badge (`Synced` / `Stale: v2 running`), expiry countdown, last rotated timestamp, and quick actions (**Inspect / Edit**, **Rotate**, **Bindings**, **Delete**).
4. **Create / Edit / Rotate Modal & Slide-Over Detail Drawer:**
   * **Masked-by-default:** Value is never fetched in list calls (`GET /api/vault/secrets` returns metadata only). Clicking **Reveal** triggers `POST /api/vault/secrets/{id}/reveal` (requires `vault:reveal` + optional TOTP step-up, writes an audit row, and auto-masks in UI after 30s).
   * **Kind-aware editors:**
     * `Text`: single-line masked input with copy & generate password/token/hex/base64/UUID buttons.
     * `File / Key / Cert`: multiline monospace editor + `.pem`/`.key`/`.crt`/`.json`/`.txt` file upload + built-in X.509 certificate metadata preview (CN, SANs, expiry) and Ed25519/ECDSA/RSA keypair generator.
     * `KeyValue`: structured `KEY=VALUE` table editor.
     * `Template`: config file editor (`{{ vault "KEY" }}`) with syntax/reference check verifying referenced Vault keys exist.
   * **Rotation policy & metadata:** Description, tags, `expiresAt`, `rotationIntervalDays`, and default post-rotation hook (`None`, `SIGHUP`, `Restart`, `Recreate`).
   * **Tabs inside the Detail Drawer:**
     * **Value & Metadata:** View/reveal, edit/rotate (creates `v+1`, never overwrites history unless pruned).
     * **Versions:** Timeline of `v1..vN` with author, timestamp, checksum prefix, note, and **1-click Rollback** (promotes prior version to new active `vN+1` and optionally re-syncs containers).
     * **Bindings ("Where Used"):** Lists every stack/service using the secret, target path/mode, delivery tier (`Mount`, `Pull API`, `Env-Bridge`), running version vs active version, and **Re-sync Now** button.
     * **Activity:** Filtered audit trail for this specific secret.
5. **Vault Operations Sub-Tab:**
   * **Backup & Restore** (Vault-only `.ehvault` export/import + link to Full System backup).
   * **Security & Keys:** Master Key (KEK) rotation, Vault Seal/Unseal control (if sealed mode enabled), Vault TLS & CA rotation status (`CertificateManager`).
6. **Compose YAML Editor Integration (`yaml.ts` & `ComposeSchemaValidator.cs`):**
   * Add top-level `secrets:` and service-level `secrets:` schema nodes + `x-vault`, `x-vault-env-bridge`, `uid`, `gid`, `mode`, `target`, `source` autocomplete in `src/eh.DockManager.Client/src/yaml.ts`, surfacing existing Vault secret names from metadata.
   * Update `ComposeSchemaValidator.cs` so valid `secrets:` blocks do not emit "ignored by deploy engine" warnings once Phase 2 ships.

---

## 5. Requirement 3 — User Roles for Vault View & Edit (Enterprise RBAC)

Integrate Vault permissions directly into `RbacService` (`src/eh.DockManager.Server/Security/RbacService.cs`), `McpScopes` (`src/eh.DockManager.Server/McpAndWebhooks/McpAndWebhookEngine.cs`), and `RbacManagementPanel` (`src/eh.DockManager.Client/src/components/SessionAndRbacPanels.tsx`).

### Granular `vault` Scope Grammar
Add `"vault"` to `McpScopes.CanonicalResources` with target globbing (`vault:<actions>[:<scope-or-stack-glob>]`, e.g., `vault:list+read+write:myapp/*` or `vault:*:global/*`):

| Scope | Implied? | Capabilities Granted |
|---|---|---|
| `vault:list` | Implied by `read` / `write` | View `#vault` page, list secret names, scopes, kinds, tags, bindings, drift, expiry (no plaintext) |
| `vault:read` | Implied by `write` | View secret metadata, version history, bindings, and per-secret audit log (no plaintext) |
| `vault:reveal` | **NEVER implied** (`*:*` Admin only, or explicit `vault:reveal`) | Call `POST /api/vault/secrets/{id}/reveal` to decrypt and display/download plaintext secret value |
| `vault:write` | Independent of `reveal` & `delete` | Create secrets, rotate to new version, rollback version, bind to stacks, run env-to-vault migration |
| `vault:delete` | **NEVER implied** (explicit + TOTP step-up) | Delete secrets, purge old versions, revoke container leases/bindings |
| `vault:backup` | **NEVER implied** (explicit + TOTP step-up) | Export `.ehvault` backup, restore `.ehvault`, rotate KEK / Vault CA |

> **Critical security fix in `McpScopes.MatchesAction`:** Update `MatchesAction` so `*:read` or `vault:read` or `vault:write` **never** grants `vault:reveal`, `vault:delete`, or `vault:backup` — `reveal`, `delete`, and `backup` require explicit grant matching (or full `Admin` `*:*`).

### Built-In & Custom User Roles
Seed four built-in `CustomRole` rows (`IsBuiltIn = true`) in `SqliteWalStore.cs` (alongside existing built-in roles) that admins can assign directly to users or `Team`s in `#users`:
1. **`Vault Auditor`** (`vault:list+read`): Can inspect inventory, bindings, drift, expiry, and audit logs; **cannot** reveal plaintext or edit secrets.
2. **`Vault Viewer`** (`vault:list+read+reveal`): Can inspect and reveal permitted secrets (subject to step-up TOTP if configured); **cannot** create, edit, rotate, or delete.
3. **`Vault Editor`** (`vault:list+read+reveal+write` — or `vault:list+read+write` variant without reveal): Can create, rotate, bind, and migrate stack env vars; **cannot** delete secrets or export backups.
4. **`Vault Administrator`** (`vault:list+read+reveal+write+delete+backup`): Full control of the Vault workspace without requiring full Docker host / user-admin `Admin` privileges.

### Auth & UI Wiring
* Replace hardcoded `"eh-admin"` gate on `/api/vault/*` and `/api/stacks/secrets*` with `"eh-authenticated"` + per-endpoint `RbacService.HasPermissionAsync(ctx.User, "vault", action, target)` checks.
* Return `effectiveScopes` and `canAccessVault` / `canEditVault` / `canRevealVault` / `canBackupVault` from `GET /api/auth/me` (`Program.cs`) so non-admin `Viewer` users assigned a Vault role or Team automatically see the `#vault` menu item and appropriate buttons.
* **MCP & AI hard guard:** `McpApiKeyService` / `McpServer` and `LlmAssistantService` **hard-block** `vault:reveal` and `vault:backup` even on `*:*` MCP keys (returning `-32003`), keeping external agents strictly metadata-only.

---

## 6. Requirement 4 — Full Operation Logging (Who / What / Outcome)

Every operation touching the Vault—across **Web UI**, **MCP**, **Auto-Updater**, **System/Boot**, and **Containers**—must leave an immutable, enriched, searchable audit trail.

### Attribution Model
* Extend `ActorKind` (`src/eh.DockManager.Server/Models/DomainModels.cs`) with `Container = 5`.
* Record full context on every `AuditLog` row:
  * **`Actor` + `ActorDetail`:**
    * Web UI user → `WebUi` + `<username>`
    * MCP agent → `Mcp` + `<mcp-key-name>`
    * Container pull/unwrap → `Container` + `<stack>/<service> (<short-container-id>)`
    * Auto-Updater / Stack Deploy / Reboot Worker → `Updater` / `System` + `<worker-or-user>`
  * **`Target`:** `<scope>:<secretName>@v<version>` (or stack/backup target).
  * **`Detail`:** Operation metadata — source IP, auth mechanism (`cookie`, `totp-stepup`, `mtls-cert-cn`, `lease-id`, `mcp-key`), delivery tier, version transition (`v2 -> v3`), affected bindings count, or denial reason (`403 missing vault:reveal`, `401 burned wrap token`). **Never logs secret values.**
  * **`Success`:** `true` or `false` (denials, invalid unwrap attempts, failed migrations, and failed restores are explicitly logged with `Severity = "critical"`).

### `AuditLogEnricher.cs` Category & Action Catalog
Add a `"Vault & Secrets"` category (`vault.`) in `AuditLogEnricher.CategoryDefinitions` before generic `stack.`/`system.` rules, with plain-English titles & summaries for:
* **Lifecycle:** `vault.secret.create`, `vault.secret.update`, `vault.secret.rotate`, `vault.secret.rollback`, `vault.secret.delete`, `vault.secret.version_prune`
* **Access & Reveal:** `vault.secret.reveal` *(UI/user plaintext view)*, `vault.secret.reveal_denied`, `vault.secret.copy` *(optional UI telemetry)*
* **Migration & Bindings:** `vault.stack.analyze`, `vault.stack.migrate`, `vault.binding.save`, `vault.binding.delete`, `vault.stack.sync`
* **Container Runtime:** `vault.container.materialize` *(Tier 1 RAM tmpfs write)*, `vault.container.fetch` *(Tier 2 API read)*, `vault.container.fetch_denied` *(invalid/revoked cert or token)*, `vault.lease.issue`, `vault.lease.unwrap`, `vault.lease.revoke`
* **Crypto, PKI & Backup:** `vault.seal`, `vault.unseal`, `vault.kek.rotate`, `vault.ca.rotate`, `vault.backup.export`, `vault.backup.restore`, `vault.backup.restore_denied`

### Log Volume & Alerting Controls
* **Coalescing option:** For noisy polling containers on Tier 2, optionally coalesce repeated identical `vault.container.fetch` events per `(container, secret, version)` within a configurable window (e.g., 60s) with `fetchCount`, while **always** logging first fetch, version changes, unwraps, reveals, mutations, and every denial immediately.
* **Webhook triggers (`WebhookNotifier`):** Optional toggles in Security/Vault settings to fire alerts on `vault.secret.reveal`, `vault.container.fetch_denied`, `vault.backup.export`, `vault.secret.delete`, and `vault.secret.expiring`.
* **UI integration:** Filter chip **"Vault & Secrets"** in `#audit` (`AuditLogsView`) plus per-secret **Activity** tab inside `#vault`.

---

## 7. Requirement 5 — How the Vault Stands Up to Certificate & Key Changes

Certificate regeneration, Let's Encrypt switches, Root CA rollovers, and master-key rotations are routine operations in DockManager. The architecture isolates each failure domain so routine cert changes **never break running containers**:

| Scenario | Impact Without Isolation | How the Vault Design Handles It |
|---|---|---|
| **1. Portal server TLS cert regenerated** (`POST /api/system/ssl/regenerate`) or portal hostname/SANs changed | Port `8443` shares `https.ServerCertificateSelector` with port `443` in `Program.cs` (`L421-437`), so Tier 2 containers trusting internal CA or pinning portal CN would break if SAN/issuer changed. | **Tier 1:** 100% unaffected (local RAM files, no TLS). **Tier 2:** Decouple Vault server TLS from the portal leaf cert — bind Vault API on dedicated port `8444` (or SNI-routed listener on `8443` for `vault.ehdm.internal`) using its own internal-CA-signed `/data/certs/vault-server.pfx` (`SAN=vault.ehdm.internal,eh-dockmanager,127.0.0.1`). Portal cert regeneration never touches `vault-server.pfx`. |
| **2. Switching to / renewing Let's Encrypt (ACME v2)** | ACME replaces `/data/certs/tls.pfx` with a publicly signed leaf cert and sets `IsAcmeActive = true`; containers trusting internal `ca.crt` for mTLS/HTTPS would fail validation against the ACME cert. | Because Vault TLS uses its own `/data/certs/vault-server.pfx` signed by `/data/certs/ca.pfx` (never overwritten by `CertificateManager.InstallExternalServerCertificate`), switching the portal to/from Let's Encrypt has **zero impact** on any container or `--agent`. |
| **3. Short-lived service mTLS client cert expiry** | Containers lose Tier 2 auth when their 24h client cert expires. | Background **`VaultCertRenewalWorker`** renews active service client certs at 50% lifetime (e.g. every 12h) and atomically swaps `client.crt` / `client.key` in the container's RAM `tmpfs` (`..data` symlink swap). Apps reload or re-read on next TLS handshake with zero container restart. |
| **4. Internal Root CA rotation (DR / security incident)** | Containers and remote `--agent` hosts trust the old CA and fail mTLS immediately upon CA swap. | **Dual-CA grace window:** `CertificateManager` maintains `ca-bundle.pem` containing `[New CA, Previous CA]` during a configurable rotation window (e.g., 7 days). Kestrel & containers trust the bundle while `VaultCertRenewalWorker` + `--agent` sync issue certs under the new CA. Once all active containers/agents report the new CA serial, the admin clicks **Retire Old CA** (or auto-retires after grace expiry). One-click **"Re-issue Vault Certs & Re-sync Stacks"** button handles emergency rollover. |
| **5. Master key (`/data/.master.key`) rotation** | Rotating `.master.key` currently corrupts decryption of all SQLite ciphertexts until every secret is re-entered. | **Envelope encryption:** Each secret version is encrypted with a random 256-bit **DEK** (`VaultSecretVersions.EncryptedValue`), and only the **DEK** (`WrappedDek`) is encrypted by the master **KEK** (`.master.key`). Rotating `.master.key` re-wraps all `WrappedDek` rows in a single atomic SQLite transaction (`POST /api/vault/keys/rotate-master`), leaving container secrets untouched and requiring zero re-entry or container restarts. |
| **6. App TLS certs/keys stored *inside* the Vault** | Updating a cert used by Nginx/Traefik/Postgres leaves stale files or requires manual container restarts. | Tier 1 updates the cert/key atomically in `/run/secrets/` via `..data` symlink swap. Each `VaultBinding` supports a configurable post-rotation hook (`None`, `Signal:SIGHUP` / `SIGUSR1` via Docker `/kill?signal=...`, `Restart`, or `Recreate`) so apps reload automatically. |

---

## 8. Requirement 6 — Backup & Restore (Vault-Only OR Full System "All")

Currently, `SystemBackupService` (`src/eh.DockManager.Server/Data/SystemBackupService.cs`) backs up `dockmanager.db`, `config/system.json`, and `stacks/*`, **excluding** `/data/.master.key`. Restoring onto a new host with a different `.master.key` leaves Vault secrets, LLM keys, registries, and OIDC/SAML secrets undecryptable.

The Vault introduces **two complementary, passphrase-protected modes** so backups are both **secure at rest** and **100% portable across hosts**:

### Mode A: Vault-Only Portable Backup (`.ehvault`)
* **Purpose:** Export/import Vault secrets independently of the host, stacks, users, or Docker config (e.g., migrating secrets dev → prod, sharing stack secrets, or selective recovery).
* **Format (`dockmanager-vault-<stamp>.ehvault`):**
  * Header + `manifest.json` (format version, timestamp, source instance ID, secret count, scope list, SHA-256 checksum).
  * Encrypted payload encrypted with an **ephemeral key derived from a user-supplied Backup Passphrase** via **PBKDF2-HMAC-SHA512** (`600,000` iterations, 32-byte random salt) + **AES-256-GCM** (never exports raw `/data/.master.key`).
  * Options: **All Vault secrets** OR filter by **scope/stack** (`global` or specific stack names); **Include version history** toggle (latest only vs all versions) + include `VaultBindings`.
* **Restore workflow (`POST /api/vault/backup/preview` → `POST /api/vault/backup/restore`):**
  1. Require `vault:backup` + TOTP step-up + Backup Passphrase.
  2. **Dry-run Preview:** Decrypts manifest in memory, validates checksums, and shows exact diff against current Vault (`New`, `Will add new version`, `Skipped`, `Unchanged`) without modifying DB.
  3. **Pre-restore safety snapshot:** Auto-saves a local pre-restore Vault backup before applying.
  4. **Conflict modes:** `SkipExisting` (safe merge), `OverwriteAsNewVersion` (keeps old versions, appends imported as `v+1`), or `ReplaceAll`.
  5. **Cross-host re-wrapping:** Plaintext/DEKs are unwrapped from the backup passphrase in memory and immediately re-wrapped under the target host's own `/data/.master.key`, followed by optional **"Re-sync running stacks"** action.

### Mode B: Full System Backup ("All") — `SystemBackupService.cs` Upgrade
* **Purpose:** Complete single-file disaster recovery of DockManager (`dockmanager.db` + `config/system.json` + `stacks/*` + **portable Vault/Crypto recovery**).
* **Backwards-compatible ZIP enhancement:**
  * Add optional `BackupPassphrase` parameter to `POST /api/system/backup` (and `SystemBackupService.CreateBackupZipAsync`).
  * When passphrase is provided (recommended default in UI): embeds `vault/master-key.enc` (the host KEK wrapped with PBKDF2-HMAC-SHA512 + AES-256-GCM using the backup passphrase) **and** `vault/vault-portable.ehvault` inside the `.zip`, alongside `dockmanager.db`, `config/system.json`, and `stacks/*`.
  * Also exports non-sensitive PKI public chain info (`certs/ca.crt`) or optional passphrase-wrapped PKI bundle (`IncludePki` toggle) so mTLS hosts/agents can survive a full host rebuild seamlessly.
* **Restore (`POST /api/system/restore`):**
  * UI presents a clear selector: **Restore All (System + Vault)** vs **Restore Vault Only**, prompting for the backup passphrase + TOTP step-up.
  * When restoring onto a brand-new machine with a fresh `.master.key`, DockManager unwraps the embedded key/vault using the backup passphrase, either restores the wrapped KEK or re-encrypts all SQLite secrets cleanly under the new host's `.master.key`, re-materializes `/run/ehdm-secrets` on restart, and creates a `.pre-restore-*` snapshot first.

---

## 9. Additional Features & Capabilities

1. **Optional Sealed / Unsealed Vault Mode:**
   * **Homelab default (`AutoUnseal`):** Automatically unlocks at boot using `/data/.master.key` so stacks auto-start unattended after power loss.
   * **High-security option (`SealedMode`):** Master key is additionally locked by an admin **Vault Passphrase** kept **in memory only** (`SecureBuffer` / cleared on stop). After a reboot or manual **Seal Vault**, secrets cannot be decrypted (and secret-consuming stacks pause/wait) until an authorized user unlocks the Vault via UI (`POST /api/vault/unseal`) or CLI.
2. **Built-In Secret & Keypair Generator + Format Validators:**
   * Generate strong random passwords, URL-safe tokens, hex strings, Base64 keys, UUIDv7, or **Ed25519 / ECDSA P-256 / RSA-4096** SSH/TLS keypairs purely with .NET `System.Security.Cryptography` (zero external deps).
   * Pre-save structural validation for `File/Key/Cert` (checks valid PEM block / JSON syntax / X.509 expiry) and `Template` (verifies all `{{ vault "..." }}` references exist and have no circular includes).
3. **Expiration, Rotation Reminders & Drift Detection:**
   * Optional `expiresAt` and `rotationDays` per secret.
   * `VaultLifecycleWorker` checks daily and emits `WebhookNotifier` warnings (e.g., 14d / 3d / expired) plus surfaced items in `RecommendationsEngine`.
   * **Drift badge** compares `VaultBindings.SyncedVersion` (what the running container actually mounted/fetched) against `VaultSecrets.CurrentVersion`.
4. **`RecommendationsEngine` Security Nudges:**
   * Scan Compose stacks (`ComposeStackService`) for literal secret env vars (`SecretEnvRegex` already exists in `RecommendationsEngine.cs:26`) and legacy `${VAULT:...}` env injection; surface actionable recommendations with deep links to `MoveToVaultModal` and `#vault`.
   * Flag unused secrets (zero bindings for 30+ days), expired secrets, and drifted containers.
5. **Compose → Kubernetes Converter Parity (`K8sConverter` in `ComposeAndConverters.cs`):**
   * Convert `secrets:` blocks cleanly into Kubernetes `Secret` manifests (`stringData` placeholders referencing `${VAULT:...}` or external-secret comments, never dumping plaintext) + Pod `volumes` / `volumeMounts` at `/run/secrets` (`readOnly: true`, `defaultMode: 0400`).
6. **Secret Usage & Reference Integrity Guards:**
   * Refuse hard-deleting a secret that has active container bindings unless `force` + typed-name confirmation + TOTP step-up are provided.
   * Prevent naming collisions (`[A-Za-z0-9_.-]{1,128}`), path traversal in custom `target` paths, and symlink escapes inside `/run/ehdm-secrets`.

---

## 10. Data Model & API Design

### 10.1 SQLite Tables (`SqliteWalStore.cs`)

| Table | Purpose & Key Columns |
|---|---|
| `VaultKeyEnvelope` | `Id`, `KekId`, `Algorithm` (`AES-256-GCM`), `SealedMode` (`bool`), `PassphraseSalt`, `PassphraseVerifier`, `CreatedAt`, `RotatedAt` |
| `VaultSecrets` | `Id`, `Scope` (`global` \| `stack`), `StackName` (`nullable`), `Name`, `Kind` (`Text` \| `File` \| `KeyValue` \| `Template`), `Description`, `TagsJson`, `CurrentVersion`, `ExpiresAt`, `RotationIntervalDays`, `LastRotatedAt`, `CreatedBy`, `CreatedAt`, `UpdatedAt`; `UNIQUE(Scope, COALESCE(StackName,''), Name)` |
| `VaultSecretVersions` | `Id`, `SecretId`, `Version`, `WrappedDek` *(KEK-encrypted)*, `EncryptedValue` *(DEK-encrypted)*, `ValueSha256` *(of plaintext, for drift/unchanged detection without decrypting)*, `ByteLength`, `ChangeNote`, `CreatedBy`, `CreatedAt` |
| `VaultBindings` | `Id`, `SecretId`, `StackName`, `ServiceName`, `DeliveryTier` (`Mount` \| `PullApi` \| `EnvBridge`), `TargetPath` (e.g. `/run/secrets/db_password`), `EnvVarName` *(for EnvBridge or `*_FILE` metadata)*, `FileMode` (`0400`), `Uid`, `Gid`, `RotationHook` (`None` \| `SIGHUP` \| `Restart` \| `Recreate`), `SyncedVersion`, `LastSyncedAt`, `LastHostId` |
| `VaultLeases` | `Id` (`lease_...`), `StackName`, `ServiceName`, `ContainerId`, `AuthType` (`MtlsCert` \| `WrappedToken` \| `LeaseToken`), `TokenHash` / `CertSerial`, `WrapConsumed` (`bool`), `AllowedSecretIdsJson`, `ExpiresAt`, `RevokedAt`, `CreatedAt`, `LastAccessedAt`, `AccessCount` |

### 10.2 REST Endpoints (`Program.cs`)

| Method & Path | Scope / Auth | Step-Up TOTP | Purpose |
|---|---|---|---|
| `GET /api/vault/secrets` | `vault:list` | No | List metadata, versions, bindings, drift, expiry (never values) |
| `GET /api/vault/secrets/{id}` | `vault:read` | No | Secret detail, version list, bindings, per-secret audit |
| `POST /api/vault/secrets` | `vault:write` | No | Create new secret (`v1`) |
| `PUT /api/vault/secrets/{id}` | `vault:write` | No | Update metadata or rotate value (`v+1`), optional `syncNow` |
| `POST /api/vault/secrets/{id}/reveal` | `vault:reveal` | Optional/Policy | Decrypt & return current (or specific) secret value; audited |
| `POST /api/vault/secrets/{id}/rollback` | `vault:write` | No | Promote prior version `vK` to new active `vN+1` |
| `DELETE /api/vault/secrets/{id}` | `vault:delete` | **Yes** | Delete secret (guards active bindings unless confirmed) |
| `POST /api/vault/generate` | `vault:write` | No | Generate random password/token/keypair server-side |
| `POST /api/vault/analyze-stack` | `vault:list` + `stack:read` | No | Scan new/existing Compose YAML + `.env` for env secrets |
| `POST /api/vault/migrate-stack` | `vault:write` + `stack:write` | No | Atomically create/link secrets, rewrite YAML/`.env`, optional deploy |
| `POST /api/vault/stacks/{name}/sync` | `vault:write` + `stack:write` | No | Re-materialize `/run/secrets` + run post-rotation hooks |
| `GET /api/vault/leases` | `vault:read` | No | List active Tier 2 container certs & token leases |
| `DELETE /api/vault/leases/{id}` | `vault:delete` | **Yes** | Immediately revoke a container lease or cert |
| `GET /api/vault/status` | `vault:list` | No | Seal status, CA/TLS cert expiry, KEK info, tmpfs mount health |
| `POST /api/vault/seal` / `unseal` | `vault:backup` | **Yes** (seal/config) | Lock/unlock RAM master key when Sealed Mode is enabled |
| `POST /api/vault/keys/rotate-master` | `vault:backup` | **Yes** | Re-wrap all DEKs under fresh `.master.key` atomically |
| `POST /api/vault/backup/export` | `vault:backup` | **Yes** | Download passphrase-encrypted `.ehvault` archive |
| `POST /api/vault/backup/preview` | `vault:backup` | **Yes** | Decrypt `.ehvault` manifest in memory and return diff preview |
| `POST /api/vault/backup/restore` | `vault:backup` | **Yes** | Restore `.ehvault` with chosen conflict mode + pre-restore snapshot |
| `POST /api/vault/v1/auth/unwrap` | Public + One-Time Token | No | Container exchanges 30s wrapped token for leased token |
| `GET /api/vault/v1/secrets/{name}` & `/bundle` | Container mTLS or Lease | No | Runtime Tier 2 fetch bound strictly to `(stack, service)` |
| `GET /v1/secret/data/{stack}/{name}` | Container `X-Vault-Token` | No | Optional HashiCorp Vault KV v2 compatibility shim |

### 10.3 Agent & System Backup Updates
* `EhAgent` (`Program.cs`): add `POST /agent/secrets/sync` and `DELETE /agent/secrets/{stack}` (strict mTLS client-cert required).
* `SystemBackupService.cs` & `/api/system/backup|restore`: accept optional `vaultPassphrase` to include portable encrypted Vault envelope inside full system `.zip` archives.
* `route-tool-allowlist.json` (`tests/eh.DockManager.Server.Tests/`): explicitly register `vault:*` management/reveal/backup routes in the security exclusion allowlist so Test 31 (route-vs-MCP guard) stays green while metadata-only MCP tools (`list_vault_secrets`, `sync_stack_secrets`) remain available.

---

## 11. Phased Implementation Plan (For Future Execution)

### Phase 1 — Vault Core, Envelope Crypto & SQLite Schema (`M`)
| ID | Task | Target Files |
|---|---|---|
| `V1.1` | Add `VaultSecret`, `VaultSecretVersion`, `VaultBinding`, `VaultLease`, `VaultKeyEnvelope`, `ActorKind.Container` domain models | `src/eh.DockManager.Server/Models/DomainModels.cs` |
| `V1.2` | Implement `VaultCryptoService` (DEK/KEK envelope encryption, PBKDF2 `.ehvault` portable cipher, optional Sealed Mode RAM key, server-side secret/keypair generator) | `src/eh.DockManager.Server/Security/CryptoAndCertManager.cs` (or new `Security/VaultCryptoService.cs`) |
| `V1.3` | Add SQLite tables (`VaultKeyEnvelope`, `VaultSecrets`, `VaultSecretVersions`, `VaultBindings`, `VaultLeases`), CRUD, and idempotent migration of legacy `secret:*` `Config` keys | `src/eh.DockManager.Server/Data/SqliteWalStore.cs` |
| `V1.4` | Implement `VaultService` core CRUD, versioning, rollback, SHA-256 drift detection, and expiry evaluation (`VaultLifecycleWorker`) | `src/eh.DockManager.Server/Security/VaultService.cs` (new) |
| `V1.5` | Update `ComposeStackService.GetSecretAsync`/`SetSecretAsync`/`ListSecretMetadataAsync` to delegate to `VaultService` for backwards compatibility with `${VAULT:NAME}` | `src/eh.DockManager.Server/Stacks/ComposeAndConverters.cs` |

### Phase 2 — 3-Tier Container Delivery, Compose `secrets:` & K8s Parity (`L`)
| ID | Task | Target Files |
|---|---|---|
| `V2.1` | Parse Compose top-level & service-level `secrets:` (`source`, `target`, `uid`, `gid`, `mode`, `x-vault`, `x-vault-env-bridge`) in `ComposeParser` and include secret version hashes in `ComposeDocument.ComputeHash()` | `src/eh.DockManager.Server/Stacks/ComposeAndConverters.cs`, `ComposeSchemaValidator.cs` |
| `V2.2` | Implement `VaultTmpfsMaterializer` (RAM `tmpfs` `/run/ehdm-secrets/<stack>/<service>/..v<n>` atomic symlink swap, `Template` `{{ vault "..." }}` rendering, teardown wipe, path-escape guards) + compose mount in `docker-compose.yml` | `src/eh.DockManager.Server/Security/VaultService.cs`, `docker-compose.yml`, `.env.example` |
| `V2.3` | Wire `BuildCreateConfig` & `DeployAsync` to attach `:ro` `/run/secrets` mounts, mint Tier 2 mTLS certs/wrapped tokens, and execute post-rotation hooks (`SIGHUP`/`Restart`/`Recreate`) | `src/eh.DockManager.Server/Stacks/ComposeAndConverters.cs`, `DockerSocketClient.cs` |
| `V2.4` | Hook `StackRebootStartWorker` to re-materialize RAM secrets before delayed stack boot; add `POST /agent/secrets/sync` & `DELETE /agent/secrets/{stack}` to `EhAgent` | `src/eh.DockManager.Server/Stacks/ComposeAndConverters.cs`, `Program.cs` |
| `V2.5` | Implement `--vault-exec` binary mode for Tier 3 legacy env-bridge (reads `/run/secrets/*` into child env memory and `exec`s original entrypoint) | `src/eh.DockManager.Server/Program.cs` |
| `V2.6` | Add Tier 2 runtime pull endpoints (`/api/vault/v1/auth/unwrap`, `/api/vault/v1/secrets/{name}`, `/bundle`, optional `/v1/secret/data/{stack}/{name}`) | `src/eh.DockManager.Server/Program.cs` |
| `V2.7` | Update `K8sConverter` (`ComposeAndConverters.cs`) so Compose `secrets:` emits K8s `Secret` + `volumeMounts` at `/run/secrets` (`0400`, `readOnly: true`) | `src/eh.DockManager.Server/Stacks/ComposeAndConverters.cs` |

### Phase 3 — One-Click Stack Env-to-Vault Migration (New & Existing) (`M`)
| ID | Task | Target Files |
|---|---|---|
| `V3.1` | Implement `StackSecretAnalyzer` (`POST /api/vault/analyze-stack`) with key/value heuristics, well-known image `*_FILE` mapping table, and legacy `${VAULT:...}` detection | `src/eh.DockManager.Server/Stacks/StackSecretMigration.cs` (new), `Program.cs` |
| `V3.2` | Implement `StackSecretMigrator` (`POST /api/vault/migrate-stack`) supporting existing stacks (atomic DB write + YAML/`.env` rewrite + optional deploy) and new unsaved drafts | `src/eh.DockManager.Server/Stacks/StackSecretMigration.cs`, `Program.cs` |
| `V3.3` | Build `MoveToVaultModal` (checklist, existing secret linker, `*_FILE` vs file mount vs `--vault-exec` selector, live YAML/`.env` diff preview) | `src/eh.DockManager.Client/src/components/MoveToVaultModal.tsx` (new) |
| `V3.4` | Wire **"Move Env Vars to Vault"** button into `StacksView` toolbar, `.env & Vault secrets` tab, New Stack editor, URL importer, `docker run` converter, and pre-save secret warning banner | `src/eh.DockManager.Client/src/App.tsx`, `api.ts`, `types.ts` |

### Phase 4 — Dedicated `#vault` UI Page & Compose YAML Autocomplete (`M`)
| ID | Task | Target Files |
|---|---|---|
| `V4.1` | Add `/api/vault/*` REST endpoints for CRUD, rotate, reveal, rollback, generate, bindings, sync, leases | `src/eh.DockManager.Server/Program.cs` |
| `V4.2` | Create `VaultView.tsx` (`#vault`) with inventory table/cards, search/scope/kind/drift/expiry filters, create/edit/generate modal, and slide-over drawer (Value/Reveal, Versions/Rollback, Bindings/Sync, Activity, Operations) | `src/eh.DockManager.Client/src/components/VaultView.tsx` (new) |
| `V4.3` | Wire `#vault` into sidebar navigation, mobile `MoreSheet`, `Ctrl+K` Command Palette, breadcrumbs, and `StacksView` binding links | `src/eh.DockManager.Client/src/App.tsx`, `icons.tsx`, `api.ts`, `types.ts` |
| `V4.4` | Add `secrets:` schema nodes + live Vault secret name completions to `yaml.ts` and update `yaml.test.mjs` | `src/eh.DockManager.Client/src/yaml.ts`, `tests/yaml.test.mjs` |
| `V4.5` | Add `RecommendationsEngine` checks for plaintext stack env secrets, legacy `${VAULT:...}` env vars, expired secrets, and drifted containers | `src/eh.DockManager.Server/Security/RecommendationsEngine.cs` |

### Phase 5 — Enterprise RBAC Roles (`vault:*`), Scoped Reveal & Guardrails (`S`)
| ID | Task | Target Files |
|---|---|---|
| `V5.1` | Update `McpScopes` so `vault:reveal`, `vault:delete`, and `vault:backup` are **never implied** by `read`/`write`, add `"vault"` canonical resource, and seed built-in `Vault Auditor`, `Vault Viewer`, `Vault Editor`, `Vault Administrator` `CustomRole`s | `src/eh.DockManager.Server/McpAndWebhooks/McpAndWebhookEngine.cs`, `SqliteWalStore.cs` |
| `V5.2` | Enforce `RbacService.HasPermissionAsync` across `/api/vault/*` and `/api/stacks/secrets*`; expose resolved Vault UI capability flags in `GET /api/auth/me` | `src/eh.DockManager.Server/Program.cs`, `RbacService.cs` |
| `V5.3` | Add Vault scope chips to `RbacManagementPanel`, gate `#vault` sidebar/actions by resolved user permissions, and allow non-admin Vault roles to access `#vault` | `src/eh.DockManager.Client/src/components/SessionAndRbacPanels.tsx`, `App.tsx`, `VaultView.tsx` |
| `V5.4` | Hard-block `vault:reveal` & `vault:backup` on MCP & AI assistant; add metadata-only MCP tools (`list_vault_secrets`, `sync_stack_secrets`) and update `route-tool-allowlist.json` | `src/eh.DockManager.Server/McpAndWebhooks/McpAndWebhookEngine.cs`, `tests/eh.DockManager.Server.Tests/route-tool-allowlist.json` |

### Phase 6 — Full Operation Audit Logging & Webhook Alerts (`S`)
| ID | Task | Target Files |
|---|---|---|
| `V6.1` | Add `"Vault & Secrets"` category + full `vault.*` action catalog to `AuditLogEnricher` + `ActorKind.Container` formatting | `src/eh.DockManager.Server/Security/AuditLogEnricher.cs` |
| `V6.2` | Emit audit records from every Vault service path (UI, MCP, container unwrap/fetch/denial, sync, seal/unseal, KEK/CA rotation, backup/restore) with zero plaintext leakage | `src/eh.DockManager.Server/Security/VaultService.cs`, `Program.cs` |
| `V6.3` | Implement high-frequency `vault.container.fetch` coalescing window & optional Webhook notifications on sensitive Vault events | `src/eh.DockManager.Server/Security/VaultService.cs`, `McpAndWebhooks/McpAndWebhookEngine.cs` |
| `V6.4` | Add `"Vault & Secrets"` filter chip in `#audit` (`AuditLogsView`) and per-secret Activity tab in `VaultView` | `src/eh.DockManager.Client/src/App.tsx`, `VaultView.tsx` |

### Phase 7 — Certificate/Key Resilience, Portable Backup/Restore & Tests (`M`)
| ID | Task | Target Files |
|---|---|---|
| `V7.1` | Decouple Vault TLS listener onto internal-CA-signed `/data/certs/vault-server.pfx` (isolated from portal SSL regeneration and ACME Let's Encrypt) | `src/eh.DockManager.Server/Security/CryptoAndCertManager.cs`, `Program.cs` |
| `V7.2` | Implement dual-CA trust bundle (`ca-bundle.pem`), `VaultCertRenewalWorker` (50%-TTL mTLS client cert rotation), and 1-click CA rollover workflow | `src/eh.DockManager.Server/Security/CryptoAndCertManager.cs`, `VaultService.cs` |
| `V7.3` | Implement `POST /api/vault/keys/rotate-master` (atomic KEK rotation re-wrapping DEKs) and Seal/Unseal endpoints | `src/eh.DockManager.Server/Security/VaultService.cs`, `Program.cs` |
| `V7.4` | Implement Vault-only portable `.ehvault` export, dry-run preview, and cross-host restore (`PBKDF2-HMAC-SHA512` 600k + `AES-256-GCM`) | `src/eh.DockManager.Server/Data/VaultBackupService.cs` (new), `Program.cs` |
| `V7.5` | Extend `SystemBackupService` ("All" mode) to embed passphrase-protected Vault/KEK envelope inside system `.zip` backups and restore seamlessly on a fresh host | `src/eh.DockManager.Server/Data/SystemBackupService.cs`, `Program.cs`, `App.tsx` |
| `V7.6` | Add server security/integration tests (envelope crypto, `vault:read` ≠ `vault:reveal`, zero-leak audit check, env-to-vault analyzer/migrator, ACME switch isolation, cross-host `.ehvault` & full backup restore, route-vs-MCP allowlist guard) | `tests/eh.DockManager.Server.Tests/Program.cs`, `route-tool-allowlist.json` |
| `V7.7` | Add client tests (YAML `secrets:` completions, migration diff helpers) & update `okf/` documentation concepts (`vault.md`, `enterprise-rbac-and-sessions.md`, `backup`, `okf/index.md`, `okf/log.md`) | `src/eh.DockManager.Client/tests/`, `okf/` |

---

## 12. Verification Checklist (When Executing)

```bash
dotnet build src/eh.DockManager.Server/eh.DockManager.Server.csproj
dotnet run --project tests/eh.DockManager.Server.Tests/eh.DockManager.Server.csproj
npm --prefix src/eh.DockManager.Client run typecheck
npm --prefix src/eh.DockManager.Client test
npm --prefix src/eh.DockManager.Client run build
./build.sh --no-push
```

End-to-end live verification criteria:
1. Deploy a Postgres/App stack migrated via **Move Env Vars to Vault** → `docker inspect` shows **zero** secret values in `Config.Env`, while `/run/secrets/*` inside the container resolves the secret with mode `0400`.
2. Rotate a secret in `#vault` → running container reads the updated value in `/run/secrets/*` without container recreation (or triggers configured hook), and the drift badge clears.
3. Switch portal TLS between internal CA regeneration and ACME staging → Tier 2 container mTLS/lease fetch continues returning `200` with zero errors.
4. Export `.ehvault` and full system `.zip`, spin up a fresh instance with a brand-new `/data/.master.key`, restore with passphrase + TOTP → all Vault secrets decrypt cleanly and re-materialize into `/run/ehdm-secrets`.
5. Sign in as `Vault Auditor`, `Vault Viewer`, and `Vault Editor` → verify `Vault Auditor` cannot call `/reveal` or `/write`, `Vault Viewer` cannot call `/write` or `/delete`, and every operation appears in `#audit` with exact actor, target, and zero plaintext leaks.
