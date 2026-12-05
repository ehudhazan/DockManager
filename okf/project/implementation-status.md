---
type: Status
title: Delivered implementation
description: What was actually built and verified for eh.DockManager, the generated file set, runtime behaviours exercised, and the deviations from PROMPT.md discovered during the build.
tags: [status, implementation, build, deviations]
status: stable
generated: { by: opencode/antigravity, at: 2026-12-05T11:45:00Z }
sources:
  - id: prompt-md
    resource: ../../PROMPT.md
    title: PROMPT.md — build brief and requirements
    author: human:ehud
    last_modified: 2026-11-13T09:38:00Z
---

# Purpose

This concept records the **implementation state** of `eh.DockManager` as of the first
complete build, distinct from the requirements summarized in
[Project overview](/project/overview.md). It exists so a later agent knows what already
exists before regenerating or changing it, and which PROMPT.md rules could not be followed
literally.[^prompt-md]

# Generated file set

The order in PROMPT.md §9 was followed. Every generated file carries a
`// File: relative/path/to/file` header.

| Module | File |
|--------|------|
| Server entry | `src/eh.DockManager.Server/Program.cs` |
| Domain models | `Models/DomainModels.cs` |
| Persistence | `Data/SqliteWalStore.cs` |
| PKI & vault | `Security/CryptoAndCertManager.cs` |
| Auth & SSO | `Security/AuthAndSsoEngine.cs` |
| Trimmer descriptor (supporting) | `src/eh.DockManager.Server/ILLink.Descriptors.xml` (XML-DSig roots for SAML signing; see [SAML 2.0 SSO](/project/saml-sso.md)) |
| QR encoder (supporting) | `Security/QrCodeGenerator.cs` |
| Docker client | `Docker/DockerSocketClient.cs`, `Docker/DockerStreamDemuxer.cs` |
| Network metrics | `Docker/NetworkMetricsTracker.cs` |
| Compose & converters | `Stacks/ComposeAndConverters.cs` |
| Kubernetes | `Kubernetes/KubeClusterService.cs` |
| Portal & proxy | `Portal/YarpPortalProxy.cs` |
| MCP & webhooks | `McpAndWebhooks/McpAndWebhookEngine.cs` |
| Client | `src/eh.DockManager.Client/{index.html,package.json,vite.config.ts,tailwind.config.js,postcss.config.js,tsconfig.json,src/{main.tsx,App.tsx,ui.tsx,icons.tsx,api.ts,types.ts,index.css}}` |
| Let's Encrypt | `Security/AcmeClient.cs` (`AcmeChallengeStore`, `AcmeClient`, `AcmeRenewalWorker`) |
| PWA assets | `src/eh.DockManager.Client/public/{manifest.webmanifest,sw.js,icon.svg,icon-maskable.svg}` |
| Container | `Dockerfile`, `docker-compose.yml`, `.dockerignore` |
| Host config | `.env.example` (host-local `.env` is gitignored) |

`Security/QrCodeGenerator.cs` is an intentional **addition** to the §9 list: PROMPT.md bans
third-party TOTP packages and requires an SVG QR generator, so a self-contained QR Code
Model 2 encoder (ported from the public-domain/MIT Nayuki reference algorithm) is vendored
rather than taken from NuGet.[^prompt-md]

# Behaviours exercised

End-to-end smoke tests were run against the built binary (framework-dependent `dotnet run`
and the trimmed single-file Release publish):

* Local login via PBKDF2-HMAC-SHA512; admin bootstrap from `EHDM_ADMIN_USER`/`EHDM_ADMIN_PASSWORD`.
* TOTP enrolment returning `otpauth://` URI plus SVG QR.
* Passkey registration/assertion option generation (Fido2 4.3.2 `RequestNewCredentialParams`
  / `GetAssertionOptionsParams` API).
* `POST /api/system/ssl/regenerate` hot-swapping the leaf certificate (SAN regeneration).
* `docker run` → Compose conversion via YamlDotNet; Compose → Kubernetes manifest generation.
* MCP `initialize` and `tools/list` over `POST /mcp` with a scoped `ehdm_…` bearer token
  (11 tools).
* SPA served from `wwwroot`, with `.zst` and `.br` precompressed siblings returned with the
  matching `Content-Encoding`; HTTP→HTTPS 307 redirect.
* `--health-probe` returning exit 0 while the app listens and exit 1 when it does not.
* The distroless image booting as uid `64198` with a read-only rootfs and all capabilities
  dropped.
* The compose stack starting on a host whose `./data` directory is owned by `64198:64198`
  and whose `DOCKER_GID` matches the host's docker group; `GET /api/system/health` returns
  200 and `GET /api/containers` reaches the Docker socket.

Verification was performed by the building agent (deterministic build/run commands); no
independent `process:`/`human:` verifier has been recorded, so this concept remains in the
**unverified** trust tier.

# Fixes applied during the first compose run

* **Bind-mount permission:** `docker compose up` failed with
  `UnauthorizedAccessException` at `/data/stacks` because Docker created the host
  `./data` directory as `root:root` and the image runs as uid `64198`. Fixed by
  chowning the host directory to `64198:64198`; the host preparation steps are in
  [Host preparation](/project/deployment.md).
* **Empty bootstrap password:** `Program.cs` read `EHDM_ADMIN_PASSWORD` with `??`, which
  only catches `null`, so the compose file's empty-string export bootstrapped the admin
  with an empty password. The fix treats empty values as unset and falls back to a
  random 16-byte password. The `docker-compose.yml` `DOCKER_GID` default was also
  documented as host-specific; `.env.example` records the host's gid.

# Deviations from PROMPT.md

| PROMPT.md rule | Reality | Resolution |
|----------------|---------|------------|
| Runtime base `mcr.microsoft.com/dotnet/runtime-deps:11.0-noble-chiseled` and SDK `…:11.0-noble` | MCR publishes no `11.0-noble` / `11.0-noble-chiseled` tags (Noble exists only through 10.x; .NET 11 ships on Azure Linux and Alpine) | `Dockerfile` exposes overridable `ARG SDK_IMAGE` / `ARG RUNTIME_IMAGE` defaulting to the available distroless images; see [Stack constraints](/project/stack-constraints.md) |
| Trimmed + reflection-based `System.Text.Json` | With `PublishTrimmed`, STJ reflection is disabled by default and the app throws at startup | Set `JsonSerializerIsReflectionEnabledByDefault=true` and added `TrimmerRootAssembly` entries; see [Stack constraints](/project/stack-constraints.md) |
| Fixed ports 80/443/8443 | Binding privileged ports blocks local, non-root runs and smoke tests | Ports are now read from `EHDM_HTTP_PORT` / `EHDM_PORTAL_PORT` / `EHDM_ADMIN_PORT` with the PROMPT.md values as defaults |

# Second pass — UX/UI and operational fixes

A follow-up pass reworked the client and closed several runtime gaps; see
[UI & UX conventions](/project/ui-ux.md) and
[Server identity & hostname settings](/project/server-identity.md).

* **Client** — new `ui.tsx` (InfoTip, StatusPill, RoleBadge, PageHeader, Section,
  StatTile, EmptyState, Tabs, Toggle, Field, ConfirmButton, Modal, Callout,
  `formatBytes`, `formatRelative`) and `icons.tsx` (SVG icon set). Ten views; grouped
  sidebar; mobile bottom nav + More sheet; role-aware navigation; clickable dashboard
  tiles; portal cards with always-visible actions and outline hover.
* **New endpoints** — `GET`/`PUT /api/system/settings` (portal domain, LAN IP, certificate
  SANs), `POST /api/users` (create a local user) and `POST /api/containers` (create and start a
  container from an image with command, env, ports and restart policy). `PUT /api/users/{id}`
  updates role and disabled state. API responses carry `Cache-Control: no-store`.
* **Hostname & certificate** — the leaf certificate CN/default SANs follow the configured
  portal domain, `PUT /api/system/settings` regenerates on request, and startup re-issues
  the leaf if it does not cover the portal domain. The self app's portal URL is the base
  domain (`https://<portalDomain>`), not a subdomain.
* **Exec** — the Docker exec WebSocket accepts before create/start and reports failures
  (both thrown and in-stream OCI errors) as an actionable terminal message; Inspect has a
  shell picker. Verified with Alpine and the distroless DockManager image.
* **Images & files** — clearer repository/untagged/unused labels, short ID, relative age and
  human sizes; image usage derived from containers; multi-select with a bulk delete bar and a
  **Run image** dialog (command, env, ports, restart policy); the file browser lists immediate
  children with human sizes.

# Third pass — portal, dashboard, MCP and audit

* **New endpoints** — `GET /api/system/dashboard` (overall + per-container + per-host aggregate),
  `POST /api/portal/apps/reorder`, `GET /api/clusters/{id}/namespaces`, and `?includeHidden=true`
  on `GET /api/portal/landing`.
* **Portal** — `Hidden` no longer drops the YARP route (it only leaves the landing list); admins can
  reveal hidden apps and reorder cards with persistent `SortOrder`. See
  [Portal visibility & ordering](/project/portal.md).
* **Dashboard** — CPU, memory, disk, traffic and port tiles, a sortable per-container table and one
  panel per Docker host, served by one cached aggregate. See
  [Dashboard metrics & aggregation](/project/dashboard.md).
* **MCP** — keys carry a `resource:action[:target]` scope set enforced on every `tools/call` (JSON-RPC
  `-32003`) and filtered in `tools/list`; the surface grew to **55 tools** (container create/files,
  image inspect, host and cluster CRUD, HTTPRoutes, pod logs, stack secrets) while **users stay
  read-only**; a disabled key no longer authenticates; every action records `ActorDetail = <key name>`.
  Keys can be enabled/disabled, re-scoped and **rotated** (`PUT /api/mcp/keys/{id}`,
  `POST /api/mcp/keys/{id}/rotate`), all audited as `mcp.key.*`. See
  [MCP server permissions & audit](/project/mcp.md).
* **Bugs fixed** — `PortalDiscoveryService` was registered only as a hosted service, so
  `GET /api/portal/refresh` (and the new MCP dependency) threw `Unable to resolve service`; the live
  SSE feed emitted a different envelope than `GET /api/system/audit`, so live rows lost their action
  and key; `McpApiKeyService` ignored `Enabled`; the Containers view omitted ports, size and age; the
  Kubernetes namespace field was free text.
* **Tested** — a scripted end-to-end MCP test (login → create scoped keys → `initialize` /
  `tools/list` / `tools/call`) verified scope-filtered tool lists, allow/deny per resource and per
  target, `-32003` on a denied call, the absence of any user-mutation tool, and
  `actorDetail = <key name>` in both the audit list and the SSE stream. A second suite (25 checks)
  covers the added tools, `host:read`/`container:write` gating, disable → `401`, scope change
  narrowing `tools/list`, and rotate invalidating the old token. `dotnet build`,
  `npm run typecheck`, `npm run build` and `docker compose build` all pass.

# Fourth pass — PWA, Let's Encrypt and on-page guidance

* **PWA** — added `public/manifest.webmanifest` (standalone, SVG + maskable icons), a pass-through
  `public/sw.js` registered from `main.tsx`, `apple-*` meta tags, and an **Install** affordance in
  the top bar (shown when the browser fires `beforeinstallprompt`) and the More sheet. The worker
  caches nothing on purpose, so a deploy never serves a stale shell. `.webmanifest` is served as
  `application/manifest+json` (the static middleware's content-type map gained the entry).
* **Let's Encrypt** — added `Security/AcmeClient.cs`: a hand-built ACME v2 client (ES256 JWS,
  PKCS#10 CSR, http-01) plus an in-memory `AcmeChallengeStore`, a challenge responder registered
  before the HTTPS redirect, `GET`/`PUT /api/system/acme` and `POST /api/system/acme/issue`, and a
  six-hourly `AcmeRenewalWorker` (renews within 30 days of expiry). No new NuGet package — the
  allowlist forbids ACME libraries. New concept
  [Let's Encrypt (ACME v2)](/project/lets-encrypt.md). `Security/AcmeClient.cs` is a supporting
  addition to the PROMPT.md §9 file list, like `QrCodeGenerator.cs`.
* **On-page guidance** — Settings now lists concise per-platform steps for trusting `ca.crt`
  (Windows / macOS / Linux / iOS / Android) with the “use the hostname, not the IP” warning, and a
  **Let's Encrypt** section with domain, email, staging toggle and status.
* **Bug fixed while testing** — `StringContent` appends `; charset=utf-8`, and the ACME CA rejects
  any `Content-Type` other than exactly `application/jose+json`; the client now sets the header
  explicitly.
* **Tested** — against the **staging** directory the flow reached directory/nonce/account/order, the
  registered http-01 challenge and the authorization poll, then returned the expected
  “authorization ended 'invalid'” (the test domain does not serve the token); the challenge path over
  plain HTTP returned `404` while a normal path returned the `307` redirect. `dotnet build`,
  `npm run typecheck`, `npm run build` and `docker compose build` all pass and the live container
  serves the PWA assets and the new endpoints.

# Fifth pass — operational depth, network metrics and client/server freshness

* **Network metrics** — new `Docker/NetworkMetricsTracker.cs`: a hosted+singleton background sampler
  (30 s cadence, 24 h in-memory ring buffer, bounded 6-way fan-out) parsing the full Docker `/stats`
  payload (CPU throttle, memory peak/failcnt, PIDs, block IO, per-direction packets/errors/drops and
  per-interface counters) plus host `/proc/net/snmp` (connection resets, retransmits) and `/proc/net/dev`.
  New endpoints `GET /api/system/network`, `GET /api/containers/{id}/metrics`,
  `GET /api/containers/{id}/network`; the dashboard aggregate now embeds a `network` summary. See
  [Network metrics & traffic history](/project/network-metrics.md).
* **Richer dashboard** — per-container rows gained cores, throttle, memory peak/failcnt, PIDs, block IO,
  packets/errors/drops; `overall` gained paused/stopped counts; the client shows a dense expandable
  `ContainerMetricGrid` and a dual-series traffic chart in a `NetworkSection`.
* **MCP users** — `list_users` now flags Admin rows as `protected`, and four tools were added:
  `get_user`, `create_user`, `update_user`, `delete_user`. They operate on **all non-admin users** and
  refuse to read, modify, delete or create an **Admin** account (JSON-RPC `-32003`). Tool surface: **59**.
  See [MCP server permissions & audit](/project/mcp.md).
* **MCP key rename** — `PUT /api/mcp/keys/{id}` now accepts `name`, and the Security view has a per-row
  **Edit** dialog (rename, re-scope, enable/disable) so the audit log's key name stays meaningful.
* **Client/server freshness** — `/api/system/health` returns `appVersion` (a hash of the built
  `index.html`) and `bootId`; the client polls it every 15 s, shows a "Server disconnected" banner when
  the server is unreachable, and reloads (after refreshing the service worker) when `appVersion` changes.
  `sw.js`, `manifest.webmanifest` and `index.html` are served `no-cache`. See
  [Client/server version negotiation & asset freshness](/project/client-server-versioning.md).
* **Stack stats** — `GET /api/stacks/{name}/stats` returns per-service container state/health/CPU/memory/
  PIDs/disk/network plus stack totals and the auto-update counters; the Stacks view renders it in an
  expandable panel and the auto-update interval is now a preset dropdown (15 m … month) with a custom
  minutes field.
* **UI fixes** — a reusable `RefreshControl` (Off/1s/5s/10s/30s/1m/5m/10m/30m, persisted) replaced the
  per-view timers; an `Expand` disclosure carries hidden-until-opened operational info on portal cards,
  dashboard rows, the inspector, network panels and stacks; ports are sorted by container port; navigation
  scrolls to the top; the container log view has a persisted **timestamps** checkbox; Settings gained a
  grouped **Display settings** section; and several mobile issues were fixed (terminal close button, TOTP
  modal, hosts layout, agent-enrollment dialog, username/email input types).
* **Bug fixed** — `Compose → K8s` rendered blank because `api.convertToK8s` parsed the YAML response as
  JSON; a raw-text request helper (`reqText`) now reads it correctly.
* **Tested** — server and client build, `npm run typecheck`, `npm run build` and `docker compose build`
  pass. Live checks against the running container: `/api/system/health` returns `appVersion`/`bootId`;
  the dashboard embeds `network` with 1h/24h totals, TCP counters (including `estabResets`) and host
  interfaces; `/api/stacks/smoketest/stats` returned the expected shape (stack created and deleted in the
  test); and a scripted MCP run with `user:list+read+write+delete` confirmed `create_user`/`update_user`/
  `delete_user` work while every Admin-targeted call is rejected with `-32003`. No `verified` entry was
  added (self-run tests are not independent verification).

# Sixth pass — schema-aware stack editor

* **Validator** — new `Stacks/ComposeSchemaValidator.cs` behind `POST /api/stacks/validate`: YAML parse
  errors carry the parser's line/column, and schema checks warn on unknown keys and error on bad enum
  values (`restart`, `network_mode`, `pull_policy`, `depends_on` conditions, logging/network drivers,
  volume `type`/`consistency`, `healthcheck.test`) and invalid port mappings. A locating pass re-attaches a
  **source line** to findings that name a property or literal (including list items), so the editor can jump
  to them. Warnings never block a save.
* **Editor** — new `src/yaml.ts` (compose schema tree, completion engine, smart Enter/Tab, local enum lint)
  and a `YamlEditor` component: schema-driven key/value completions with keyboard navigation and the
  resolved path, Enter that continues lists and opens mappings, `Tab`/`Shift+Tab` selection indentation, and
  a clickable, de-duplicated issue list. The Stacks view blocks **Save** while errors exist and adds a
  **Validate** action. See [Stack YAML editor](/project/stack-yaml-editor.md).
* **Tested** — the validator returned `valid: true` for a good compose file and located `restart: sometimes`
  (L4:14), `- "not-a-port"` (L6:10), `volumes[1].type: bork` (L8:15) and an unknown `portz` key (L7:1) on
  the expected lines, and reported a YAML syntax error at its parser position. `dotnet build`,
  `npm run typecheck`, `npm run build` and `docker compose build` pass. No `verified` entry was added.

# Seventh pass — editor fix, validate_stack MCP tool, richer charts

* **Stack editor bug fixed** — `suggest()` returned a **line-relative** `replaceFrom` while `YamlEditor`
  applied it as an **absolute** document offset, so choosing a completion on any line but the first wiped
  everything before it (the reported "keyboard menu deleted all"). `suggest()` now returns an absolute
  offset and the editor splices up to the caret. Also fixed: completing an empty value opens a mapping
  child or list item on the next line (`ports:` → `- "8080:80"`) and gives a scalar its separating space
  (`restart:` → `restart: always`); a bare `- ` completes the item schema instead of doubling the dash;
  `Enter` inside a `- key: value` list item continues its properties (not a new dash); `Enter` with a
  selection no longer duplicates the tail; and auto-open fires only at key positions and closed enums. The
  completion list is anchored to the caret line and the editor area is a bounded flex region, so the hint
  and issue labels below it are no longer overlapped. See [Stack YAML editor](/project/stack-yaml-editor.md).
* **`validate_stack` MCP tool** — the editor's validator is reachable over MCP (`stack:read`), taking `yaml`
  or a saved stack `name` and returning `{ valid, name, serviceCount, issues[] }` with located line/column
  findings. Tool surface: **60**. See [MCP server permissions & audit](/project/mcp.md).
* **Richer charts** — the stats SSE (`GET /api/containers/{id}/stats`) now emits the full
  `ParseExtendedMetric` sample (cores, memory peak, PIDs, block read/written, network bytes/packets); the
  Portal card's **More info** shows live network and disk sparklines plus process/thread, core, memory-peak
  and block-dotnet counters, the container inspector adds a **Disk throughput** chart, and the Dashboard's
  Network traffic panel adds host load/process counters and a **Host load & processes** disclosure
  (`HostSystemCounters` from `/proc/loadavg`, `/proc/stat`, `/proc/meminfo`). New `MiniMetric`/`counterRate`
  atoms; see [UI & UX conventions](/project/ui-ux.md) and
  [Network metrics & traffic history](/project/network-metrics.md).
* **Tests** — a dependency-free client suite (`src/eh.DockManager.Client/tests/yaml.test.mjs`, run with
  `npm test`) holds 38 checks over the engine and the editor's key handling. Verified live against the
  rebuilt container through the browser MCP: the completion applies without deleting text, the menu and
  labels render correctly, the portal and inspector charts populate, and an end-to-end MCP run showed the
  scope-filtered `tools/list` (`list_stacks`, `get_stack`, `validate_stack`), `validate_stack` returning
  `valid:false` with located issues, and `save_stack` denied with `-32003`. `dotnet build`,
  `npm run typecheck`, `npm run build`, `npm test` and `docker compose build` pass. No `verified` entry was
  added (self-run tests are not independent verification).

# Eighth pass — mobile UI audit (balloons, side scroll, squeezed titles)

Driven by the operator's request to walk every page, menu and info balloon on a phone and make sure
the UI is correct: no balloon outside the viewport, no side scroll. Checked on the live portal at a
390×844 mobile viewport (all ten views, every `Expand` disclosure open, thirteen dialogs, the bottom
sheet, the command palette, the user menu, the terminal drawer and the sign-in screen).

* **Info balloons all stayed inside the viewport** (was 38 of 51 outside). `InfoTip` now renders the
  balloon through a portal on `document.body` as a `position: fixed` box placed from the trigger's
  viewport rect — clamped horizontally, flipped above the trigger at the bottom edge, re-placed on
  resize/scroll, `z-[65]`, and hover-open only for `hover: hover` pointers. A balloon left in place
  enlarged `main`'s scroll area (the blank side-scroll) and, inside a `backdrop-blur` card, was
  positioned against the card because `backdrop-filter` makes it a containing block for fixed
  descendants.
* **No side scroll anywhere**: `main` gained `overflow-x: hidden` as a backstop (the `body`
  `overflow-x: clip` alone did not help, because the overflow lived inside `main`). The only
  containers that scroll sideways are deliberate ones (table wrappers, tab strips, the terminal log
  block and `MobileTouchBar`).
* **Two cards drew outside the phone viewport and were fixed**: the Dashboard **Provenance event
  feed** card (a grid item's `min-width: auto` let its 417 px `min-content` beat the 390 px track —
  `min-w-0` on the grid children plus a shrinkable actor-detail chip) and the Hosts card, where a
  wide actions row squeezed the title to ~119 px so the info tip landed on top of the kind badge
  (`Section`'s title column now keeps `min-w-[10rem]`, the title row is `min-w-0`, the `h2` is
  `min-w-0 break-words`, and the host name truncates).
* **Placeholders clipped mid-word on a phone were shortened**: Portal search → “Search apps…”,
  command palette → “Type a command…” (`portal` 292 px of text in 141 px of field).
* **Desktop regression found while verifying**: the Portal card's action row drew outside the card in
  a 3–4 column grid; the row now wraps. See [UI & UX conventions](/project/ui-ux.md) for the mobile
  invariants.

`npm run typecheck`, `npm run build`, `dotnet build` (0 errors) and `docker compose build` pass, and
the deployed bundle's asset hash matches the local build (`index-DYHSMK9s.js`). No `verified` entry
was added — a self-run audit is not independent verification.

# Ninth pass — remote Docker host transport fixes

Driven by the operator's report that adding a remote Docker host fails when the certificates are
not valid and there is no CA to trust. The mTLS agent path could not complete a handshake; see
[Remote Docker hosts](/project/remote-docker-hosts.md) for the model and the runbook.

* **The enrollment endpoint was unusable.** `POST /api/hosts/agent/enroll` returned
  `tcp://host:2376`; `HttpClient` accepts a `tcp://` `BaseAddress` but every send throws
  `NotSupportedException: The 'tcp' scheme is not supported.` `DockerSocketClient.NormalizeEndpoint`
  now maps `tcp://` (and a bare `host:port`) to `https://`, applied on save (`POST /api/hosts`, MCP
  `save_host`) and again in the client constructor, so legacy rows are repaired on connect.
* **The agent presented a certificate DockManager could not validate.** It served a per-start
  self-signed certificate. Enrollment now also issues a **server** certificate signed by the internal
  root CA (SANs = the remote host address + `localhost`) with `CertificateManager.IssueAgentServerCertificate`,
  and the generated compose mounts it as `/certs/server.crt` with `--tls-cert`/`--tls-key`; DockManager
  trusts it through the existing internal-CA chain (validation rule 2).
* **The agent never loaded the CA**, so it rejected the enrolled client certificate (its compose
  mounted `./agent-certs` but the code read only `--port`/`--socket`). `EhAgent` now loads
  `/certs/ca.crt` and validates client certificates against it with a custom-root-trust chain;
  without the files it still falls back to a self-signed certificate.
* **Editing a host wiped its certificates.** The UI cannot receive the PEMs (`[JsonIgnore]`), so
  `POST /api/hosts` now keeps the stored `ClientCertPem`/`ClientKeyPem`/`CaCertPem` when the incoming
  value is empty. The UI states this and the host form/runbook now describe the `https://` endpoint
  and the `./agent-certs` files.
* **`X509Certificate2.CreateFromPemFile(path)` (cert-only) throws in .NET 11**; the agent uses
  `X509CertificateLoader.LoadCertificateFromFile` instead.

Verified end-to-end against a local instance (temp `EHDM_DATA_DIR`, ports 18443/12376): enrollment
returns `https://127.0.0.1:12376`; `curl` with the enrolled client certificate against the running
agent returns `OK` (HTTP 200) and without a certificate the handshake fails; `POST /api/hosts` with a
`tcp://` endpoint stores `https://…` and `POST /api/hosts/{id}/test` returns `{"online":true}`; a
second save with blank certificate fields keeps the stored certs (lengths 724/226/785) and the host
stays online. `dotnet build` (0 errors), `npm run typecheck`, `npm run build` and `docker compose build`
pass. No `verified` entry was added — self-run checks are not independent verification.

# Tenth pass — date-based version with a git build number

The displayed version changed from `1.0.0+<index.html hash>` to a date-based `yyyy.M.d.<buildNumber>`
(e.g. `2026.11.14.8`), per the operator's request, and the client now shows it.

* `eh.DockManager.Server.csproj` gained a `ResolveBuildVersion` MSBuild target that sets the assembly
  `Version`/`InformationalVersion` to `yyyy.M.d.<buildNumber>`; `Program.cs` reads it back from the assembly
  version and exposes it as `version` on `GET /api/system/health` and `/api/system/info` (the hardcoded
  `1.0.0` in `/info` is gone). The asset hash stays as `appVersion` — the token the client watches for a
  redeploy.
* The build number is the git commit count, read by MSBuild when a checkout is present; otherwise the
  `BUILD_NUMBER` Docker build arg (`docker-compose.yml` passes `${BUILD_NUMBER:-}`, the `Dockerfile` forwards
  it as `-p:BuildNumber`), otherwise an `HHmm` clock fallback. The MSBuild git step is guarded on a `.git`
  checkout, which Docker's context excludes.
* New root `build.sh` (a supporting addition to the PROMPT.md §9 file list, like `QrCodeGenerator.cs` and
  `AcmeClient.cs`) exports `BUILD_NUMBER=git rev-list --count HEAD` and runs `docker compose build`, so
  `./build.sh` stamps the commit count while a plain `docker compose build` uses the fallback.
* Client: `HealthInfo.version` added; the sidebar footer and Settings → System information show the date
  version (plus a `Build token` row for `appVersion` and the `bootId`); the reload watcher still keys on
  `appVersion`.

Verified: `dotnet build` stamps `2026.11.14.8` (commit count 8) and `-p:BuildNumber=999` stamps
`2026.11.14.999`; `./build.sh` builds the image and the running container's `/api/system/health` returns
`{"version":"2026.11.14.8","appVersion":"1.0.0+fa1547e93fa9",…}`. `npm run typecheck` and `npm run build`
pass. No `verified` entry was added — self-run checks are not independent verification.

# Eleventh pass — toast polish

The PWA **Install app** toast was narrow, short-lived and static. Fixed in the client:

* **Width.** `Toast` used `left-1/2` with no `right`/width, so a `position: fixed` element's
  shrink-to-fit width was capped at ~50vw — very narrow on a phone. Phones now use `left-3 right-3`
  (full width between margins); `md`+ keeps the centred, content-sized (max 28rem) layout.
* **Lifetime.** The on-screen time moved into `Toast` and is overridable per
  `notify(message, tone, durationMs)`; the install instructions pass `0` for a **sticky** toast that
  stays until dismissed (defaults: 3.6 s, 5.2 s for errors). A new monotonic `id` remounts the toast
  so the entrance animation replays every time.
* **Animation.** `tailwind.config.js` gained `toastIn`/`toastOut` keyframes (opacity plus the
  independent `translate`/`scale` properties, so the centring `-translate-x-1/2` survives) and
  animations; `Toast` animates in, and on dismiss or timeout switches to the exit animation and
  unmounts when it ends (220 ms), with a `motion-reduce` opt-out.

Verified in the build: `npm run typecheck` and `npm run build` pass, and the emitted CSS contains
`@keyframes toastIn`/`toastOut`. No `verified` entry was added — self-run checks are not independent
verification.

# Twelfth pass — mobile version visibility

The date-based version was only visible in the desktop sidebar footer (which is `hidden md:flex`) and in
Settings → System information, which is admin-only — so a phone (or a Viewer) had nowhere to read it. The
bottom **More** sheet now carries a footer line `eh.DockManager · v2026.11.14.8`, fed by the same
`serverVersion` the health poll sets and shown for every role; `BottomNav`/`MoreSheet` take an `appVersion`
prop from `App`.

Verified in the build: `npm run typecheck` and `npm run build` pass. No `verified` entry was added —
self-run checks are not independent verification.

# Thirteenth pass — portal app delete UI

The Portal exposed no way to delete an app: `DELETE /api/portal/apps/{subdomain}` and the MCP
`delete_portal_app` tool existed, but the only UI affordance was inside the Edit dialog and gated
on `manual`, so an auto-discovered app could not be deleted at all.

* Each Portal card gained a two-step **Delete** button (admins) in its action row, and the editor's
  Delete button is now offered for every app (the `manual`-only guard is gone). Both call
  `api.deletePortalApp(subdomain)` and reload the landing list.
* While tracing it, two behaviours were confirmed and recorded in
  [Portal visibility & ordering](/project/portal.md): a delete of an **auto-discovered** app is not
  durable — `PortalDiscoveryService` reconciles every 30 s and re-creates any container that still
  exposes a portal — so only hiding it, or removing the `eh.portal.*` labels, removes it for good;
  and the card's hide button silently flips an auto-discovered app to `Manual`, because
  `PUT /api/portal/apps` forces `manual = true`.
* DockManager's **own** catalogue entry is flagged `self` on `GET /api/portal/landing` (one shared
  rule, `Portal/PortalSelf.cs`), and the Portal hides its Delete button on both the card and the
  editor, which instead reads "DockManager's own entry — it can't be deleted from here." The guard
  is also enforced server-side: `DELETE /api/portal/apps/{subdomain}` returns `409` and the MCP
  `delete_portal_app` tool returns `-32003` for the self entry.

Verified in the build: `npm run typecheck` and `npm run build` pass (no live browser walk). No
`verified` entry was added — self-run checks are not independent verification.

# Fourteenth pass — add available apps in bulk

The Portal could only add apps one at a time through the editor, with the subdomain typed by hand.
It now has an **Add available** button (admins) that opens a dialog over one connected host.

* **New server surface** — `src/eh.DockManager.Server/Portal/PortalAppCandidates.cs` (a supporting
  addition to the PROMPT.md §9 file list, like `QrCodeGenerator.cs` and `AcmeClient.cs`): a
  `PortalCandidateService` plus `GET /api/portal/available?hostId=<id>` / `?clusterId=<id>` and
  `POST /api/portal/apps/bulk`. Docker candidates come from the host's containers; Kubernetes
  candidates from public Services (LoadBalancer, or NodePort with an external address), Ingresses
  and Gateway API HTTPRoutes — `KubeClusterService` gained `ListIngressesAsync`. A candidate is
  flagged `present` when its container/URL/subdomain is already in the catalogue, and the bulk
  endpoint rejects the whole batch (`409` + `conflicts`) on empty or duplicate subdomains.
* **Discovery helpers reused** — `ResolveSubdomain`/`ResolvePort`/`Slug` on `PortalDiscoveryService`
  became `internal static` so a hand-picked candidate gets the same name/subdomain/port a discovered
  one would.
* **Client** — the Portal header gained **Add available**; the new `PortalAvailableDialog` picks a
  Docker host or Kubernetes cluster, searches, multi-selects with a checkbox per row, and edits each
  chosen app inline (name, subdomain, category, target port / external URL, access, scale-to-zero)
  before `api.bulkAddPortalApps` writes them. `types.ts`/`api.ts` gained `PortalCandidate`,
  `PortalCandidatesResponse`, `PortalAppInput`, `api.portalCandidates` and `api.bulkAddPortalApps`.

Verified live against a throwaway instance (temp `EHDM_DATA_DIR`, ports 18080/18443/18444, admin
login): `/api/portal/available` → `400` without a host/cluster id and `404` for an unknown cluster;
`?hostId=1` returned the local host's container with `present: true`; `?clusterId=1` on an
unreachable cluster degraded to an empty list (`200`); `POST /api/portal/apps/bulk` added one
external app (`{"added":1}`), rejected a repeat and an empty subdomain with `409` + `conflicts`,
and rejected an empty batch with `400`; `GET /api/portal/apps` showed the new `manual` row, and the
audit list recorded `portal.bulk_add` (actor `admin`). `dotnet build` (0 errors),
`npm run typecheck`, `npm run build` and `npm test` (38 checks) pass. No `verified` entry was added —
self-run checks are not independent verification.

# Fifteenth pass — comprehensive security hardening

Audited the full server and client codebase and remediated 17 security issues across transport/mTLS,
authentication/SSO, authorization, path containment, secret storage, SSRF/DoS, and browser protections:

* **Remote Docker agent & client mTLS** — `EhAgent` (`Program.cs`) no longer accepts arbitrary
  system-CA certificates (`SslPolicyErrors.None`), fails closed without `--tls-ca`, and requires the
  `clientAuth` EKU (`1.3.6.1.5.5.7.3.2`). `DockerSocketClient` (`BuildHandler` and
  `OpenRawConnectionAsync`) now uses `CertificateManager.ValidateServerCertificate`, enforcing the
  internal root CA, `serverAuth` EKU (`1.3.6.1.5.5.7.3.1`), and target host/IP SAN match.
* **Compose stack path containment & `env_file` isolation** — `ComposeStackService.StackDirectory`
  validates stack names against `^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$` and enforces canonical prefix
  containment under `/data/stacks/` (closing arbitrary directory deletion/read via `..` or rooted
  paths across REST and MCP). `ResolveEnvironmentAsync` confines `env_file` paths inside the stack's
  own directory, and `ComposeParser` caps YAML size (1 MB) and merge-key recursion depth (32).
* **SAML 2.0 SP & IdP** — `SamlIdpConfig` gained `AllowedSps` (exact `https://` ACS allowlist);
  `/api/saml/idp/sso` parses `AuthnRequest`, rejects unregistered ACS URLs, enforces
  `<AudienceRestriction>`, and uses a per-request CSP nonce script. `/api/auth/saml2/login` derives
  the ACS URL from `PortalDomain` and DataProtection-encrypts `__Host-eh_saml_req`; `/api/auth/saml2/acs`
  enforces `InResponseTo` matching, bounded deflate/base64 decoding (512 KB), and fail-closed durable
  replay checks backed by SQLite (`HasSamlAssertionAsync`).
* **OIDC & external identity linking** — `AddOidcProvider` decrypts `ClientSecret`, supports
  Microsoft `TenantId`, requires `email_verified`, and replaces `ctx.Principal` with
  `AuthService.BuildPrincipal(user, scheme)`. `ExternalIdentityService.ResolveAsync` blocks
  automatic external linking into local `Admin` accounts and requires verified email before linking.
* **CSRF, CSWSH & CSP** — added same-origin `Origin` / `Sec-Fetch-Site` enforcement for `/ws/*` and
  state-changing `/api/*` routes (blocking same-site subdomain attacks from `*.<portalDomain>`),
  audited `/ws/exec` and `/ws/k8s-exec`, added `Content-Security-Policy` on control-plane responses,
  validated `http(s)` schemes for `PortalApp.ExternalUrl`/`Icon` (with `noopener,noreferrer` in
  `App.tsx`), and sent `X-Requested-With: eh-dockmanager` from `api.ts`.
* **Auth & access control** — added per-IP rate limiting (`auth`: 20/min, `mcp`: 120/min); staged
  TOTP setup in memory so initiating setup never disables active 2FA; added TOTP replay step tracking
  and current-code confirmation on `/api/auth/totp/disable` (with a confirmation modal in
  `SecurityAndSsoView`); enforced `UserId`/`UserHandle` checks in `PasskeyService`; restricted
  `/api/events/stream` to `eh-admin` and `/api/system/info` to `eh-authenticated`; fixed
  `/api/portal/landing` SSO visibility and non-admin metadata redaction; moved
  `ServerlessWakeMiddleware` after authentication/authorization with `app.Auth` enforcement.
* **Secrets, registries, SSRF & DoS** — encrypted `TotpSecret`, `DockerHost.ClientKeyPem`,
  `KubeCluster` credentials, `Webhook.Secret`, `OidcProviderConfig.ClientSecret`, and `SamlSpConfig`
  PFX/password via `CryptoVault.ProtectSecret`/`UnprotectSecret` (`enc:v1:` prefix with legacy
  fallback), redacted `GET /api/security/saml/sp`, fixed `WebhookNotifier` secret decryption,
  created key/PFX files atomically with mode `0600` and master-key-derived PFX passwords, encrypted
  ASP.NET Core DataProtection keys at rest via `VaultXmlRepository`, removed cross-registry fallback
  in `GetRegistryForHostAsync`, bounded `MaxRequestBodySize` (10 MB default, 64 MB archive upload)
  and archive read/write streams, added `UrlSecurity.ValidateOutboundUrlAsync` on `/api/stacks/import`
  and webhooks, and fixed `PrecompressedStaticMiddleware` trailing-separator prefix checking.
* **MCP scoping** — `save_stack_secret` now writes to stack-scoped `secret:<stack>:<key>` keys;
  target-limited container/exec tools resolve canonical container names/IDs before authorizing.

Verified: `dotnet build` (0 errors), `npm run typecheck`, `npm run build`, `npm test` (38 checks),
`./build.sh --no-push` (`2026.11.27.11`), and live checks against the running container via `curl`
and Chrome DevTools MCP (`https://10.10.1.94/#portal`, `#security`, `#dashboard` — zero console/CSP
errors, same-origin WebSocket exec audited, TOTP disable modal verified, anonymous/CSRF/CSWSH/SSRF/
SAML-IdP/SAML-SP/path-traversal controls all returning the expected 400/401/403/-32603 responses).
No `verified` entry was added (self-run checks are not independent verification).

# Sixteenth pass — SSO management UI, password rotation, and server security test suite

* **Self-service password rotation** — added rate-limited `POST /api/auth/password` (`Program.cs`,
  requiring current password + current TOTP code when 2FA is active, minimum 8 chars, audited as
  `auth.password.change`) and a **Change password** card in Security & SSO (`App.tsx`/`api.ts`).
* **SSO UI** — extended **Google / Microsoft OIDC** in Security & SSO with provider tabs and a
  Microsoft **Tenant ID** field (`tenantId`, pinning Entra ID to a single tenant instead of
  `/common`), added an `Enabled` toggle to **SAML 2.0 Service Provider**, and added a full
  **SAML 2.0 Identity Provider** card with an editable **Allowed Service Providers (`allowedSps`)**
  list (`Entity ID` + `https://` `ACS URL`).
* **Server security regression test suite** — new zero-dependency .NET 11 console runner at
  `tests/eh.DockManager.Server.Tests/` (13 automated checks covering `CryptoVault`,
  `VaultXmlRepository`, `CertificateManager` EKU/SAN/foreign-CA checks, `ComposeStackService` path
  containment + `env_file` + stack secret isolation, `ComposeParser` size limits, `SamlIdpService`
  SP allowlist & `AudienceRestriction`, `SamlSpService` deflate-bomb/XXE + durable SQLite replay
  protection, `ExternalIdentityService` local-Admin protection, `AuthService` TOTP staging/replay,
  `GetRegistryForHostAsync` host isolation, `UrlSecurity` SSRF/scheme validation, and `McpScopes`).
  Added `<InternalsVisibleTo>` in `eh.DockManager.Server.csproj` and excluded `tests` from
  `.dockerignore`.

Verified: `dotnet build` (0 errors), `dotnet run --project tests/eh.DockManager.Server.Tests` (13/13
passed), `npm run typecheck`, `npm run build`, and `npm test` (38/38 passed). No `verified` entry
was added (self-run checks are not independent verification).

# Seventeenth pass — step-up TOTP, MCP multi-host parity, mobile swipeable container cards, and OKF housekeeping

* **Step-up TOTP confirmation for destructive actions** — `AuthService` (`Security/AuthAndSsoEngine.cs`)
  gained `RequireStepUpAsync`, `VerifyStepUpAsync`, `ClearStepUp`, and `GetStepUpExpiry` with a
  2-minute bulk-friendly window; `Program.cs` added `POST /api/auth/totp/step-up`, exposed
  `totpEnabled`/`stepUpExpiresAt` on `/api/auth/me`, cleared step-up on logout and TOTP disable, and
  guarded all destructive REST endpoints (`DELETE` on users, passkeys, MCP keys, stacks, images,
  registries, hosts, clusters, portal apps, webhooks; `POST` on MCP key rotate, SSL regenerate, image
  prune, stack `down`, and container `remove`/`kill`) with `X-EHDM-Totp` / `403 { requiresStepUp: true }`.
  Client `api.ts` intercepts `requiresStepUp` and opens a global `StepUpTotpModal` in `App.tsx`,
  retrying the original call automatically. See [Operation guards across UI, MCP and server](/project/operation-guards.md).
* **Multi-host (`hostId`) parity across MCP, stacks, and inspector** — `McpServer` (`McpAndWebhooks/McpAndWebhookEngine.cs`)
  added `ResolveDockerAsync` and optional `hostId` support across all 15 container, image, and stack
  tools (including target-scope canonicalization on the requested host and `-32602` on unknown/invalid
  IDs). `ComposeStackService` (`StartStackAsync`, `StopStackAsync`, `RestartStackAsync`,
  `DownStackAsync`, `AutoUpdateAsync`, `RollbackAsync`) and `DockerCveScanner.ScanAsync` now accept
  optional `hostId`, wired through `Program.cs`, `api.ts`, and `ContainerInspector`. See
  [MCP server permissions & audit](/project/mcp.md).
* **Mobile swipeable container cards & Remove action** — `ContainersView` (`App.tsx`) added a two-step
  `ConfirmButton` **Remove** action and wrapped mobile cards in `SwipeableContainerCard` (swipe right
  for Start/Stop & Restart, swipe left for Exec & two-step Remove, axis-locked so vertical scroll is
  uninterrupted, `overflow-hidden` clipped so mobile never side-scrolls). See
  [UI & UX conventions](/project/ui-ux.md).
* **OKF bundle housekeeping** — quoted the colon-bearing `description:` in
  [Host preparation](/project/deployment.md) so the OKF scanner parses all concepts with zero skips,
  and synced [Project overview](/project/overview.md) and [UI & UX conventions](/project/ui-ux.md)
  with 15th–17th pass files and UI additions.

Verified: `dotnet build` (0 errors), `dotnet run --project tests/eh.DockManager.Server.Tests` (15/15
passed, adding step-up TOTP and MCP `hostId` checks), `npm run typecheck`, `npm run build`, and
`npm test` (38/38 passed). No `verified` entry was added (self-run checks are not independent
verification).

# Eighteenth pass — four-pass usability upgrade (Passes A–D)

Comprehensive usability upgrade across desktop and mobile without adding new NuGet or npm packages:

* **Pass A (core UX fixes & keyboard navigation):** Fixed UI image pull to stream `POST /api/images/pull` via `fetch().body.getReader()` + new `src/utils.ts` (`parseSseLines`, `formatPullEvent`) with a Registry selector and Cancel button; wired `activeHost` across Images (`pull`, `prune`, `remove`, `RunImageModal`), Stacks (`stats`/`deploy`/`action`, plus server `GET /api/stacks/{name}/stats` reading `?hostId=`), and Dashboard CVE scans; fixed `TerminalDrawer` to keep all open tabs mounted (preserving WebSocket sessions across tab switches and drawer hide), added a TopBar **Terminals (N)** reopen pill, compact/expand height toggle, Reconnect button, and direct WebSocket writer for `MobileTouchBar`; added `↑`/`↓`/`Enter`/`Esc` keyboard navigation + dynamic fleet search (hosts, portal apps, stacks, containers) to `CommandPalette` and global `/` search focus.
* **Pass B (Container Inspector upgrade):** Added human container name + status pill + **Export Compose** modal (Copy YAML + Save & open in Stacks), **Overview** tab (`GET /api/containers/{id}` with sensitive env masking + reveal/copy, networks, mounts, labels), upgraded **Logs** tab (tail selector `100`–`2000`, Pause/Resume with buffered count, Auto-scroll, Clear, Copy, `.log` download, ANSI SGR colors via `parseAnsiSegments`), and upgraded **Files** tab (auto-load `/`, clickable breadcrumbs, upload via `PUT /api/containers/{id}/archive`, inline UTF-8 text preview/editor up to 512 KB).
* **Pass C (Stacks & Kubernetes depth):** Added `ReadEnvAsync`/`SaveEnvAsync` and `ListSecretMetadataAsync`/`DeleteSecretAsync` (`ComposeAndConverters.cs`, `SqliteWalStore.cs`), extended `GET`/`PUT /api/stacks/{name}` with `.env`, added `GET /api/stacks/secrets` (names/scopes only, never plaintext) and step-up-guarded `DELETE /api/stacks/secrets/{name}` (`Program.cs`); upgraded `StacksView` with `.env & Vault secrets` tab, unsaved-change confirmation guard, action busy/error states + `down` confirm, Inspect/Exec links in `StackStatsPanel`, and Copy/Save-as-stack in the 3-way converter; upgraded `KubernetesView` with `RefreshControl`, search filter, **Workloads** + **Networking** (`Services`/`HTTPRoutes`) tabs, `PodLogsModal` (`GET /api/clusters/{id}/pods/{ns}/{name}/logs`), and per-deployment `metadata.namespace` for Rollout/Scale under `*`.
* **Pass D (Fleet & Portal polish):** Added cached `containerState` to `GET /api/portal/landing`, Portal status badges (`running`/`sleeping`), category filter chips, HTML5 drag-and-drop card reordering, explicit manual-conversion toast on hide, and copy-URL/copy-endpoint buttons; added status filter pills (`All`/`Running`/`Stopped`/`Paused`), multi-select bulk bar (`Start`/`Stop`/`Restart`/`Remove`), and clickable container names to `ContainersView`; added clickable container rows, CVE container picker + `Scan all`, and Provenance actor filters to `DashboardView`.
* **Live bug caught & fixed during verification:** Playwright verification caught React error `#310` in `TerminalDrawer` (two `useCallback` hooks placed after an early `if (tabs.length === 0) return null;`). Moved the hooks above the guard, rebuilt (`2026.11.28.14`, `appVersion: 1.0.0+6c3384112e35`), redeployed, and re-verified.

Verified: `dotnet build` (0 errors), `dotnet run --project tests/eh.DockManager.Server.Tests` (17/17 passed), `npm run typecheck`, `npm run build`, `npm test` (43/43 passed: 38 yaml + 5 utils checks), `./build.sh --no-push`, live API smoke suite (6/6 checks), and live Playwright desktop (`1280×820`) + mobile (`390×844`, `0px` horizontal overflow across all 7 touched views, zero React errors). No `verified` entry was added (self-run checks are not independent verification).

# Nineteenth pass — Kubernetes quickstart manifests & deployment bundle

Driven by the operator's request for out-of-the-box Docker Compose and Kubernetes quickstart manifests (`Deployment`, `Service`, `Ingress`, `ConfigMap`):

* Verified `docker-compose.yml` and `.env.example` at repository root are complete and operational.
* Added dedicated Kubernetes quickstart directory under `deploy/k8s/`:
  * `01-configmap.yaml`: `ConfigMap` (`dockmanager-config`) and `Secret` (`dockmanager-secret`).
  * `02-pvc.yaml`: `PersistentVolumeClaim` (`dockmanager-data`, 10Gi RWO) for `/data` persistence.
  * `03-deployment.yaml`: `Deployment` (`dockmanager`, 1 replica, `Recreate` strategy, distroless non-root `64198:64198`, `fsGroup: 64198`, read-only rootfs, 32Mi tmpfs `/tmp`, exec health probes).
  * `04-service.yaml`: `Service` (`dockmanager`, ClusterIP, ports 80, 443, 8443).
  * `05-ingress.yaml`: `Ingress` (`dockmanager`, `dock.lan` rule to port 443 with HTTPS backend).
  * `kustomization.yaml`: Kustomize composition file.
  * `quickstart.yaml`: All-in-one concatenated manifest for single-command `kubectl apply -f deploy/k8s/quickstart.yaml`.
* Updated `README.md` and [Host preparation](/project/deployment.md) with the Kubernetes quickstart documentation.
* Updated [Project overview](/project/overview.md) repository layout table.

# Twentieth pass — enterprise UI/UX, full update/audit visibility, BYOK AI, RBAC & transport resilience

Delivered across backend (`eh.DockManager.Server`) and frontend (`eh.DockManager.Client`):

* **New backend modules:**
  * [`Ai/LlmAssistantService.cs`](../../src/eh.DockManager.Server/Ai/LlmAssistantService.cs): 7 BYOK LLM providers (`OpenAI`, `Anthropic`, `Gemini`, `OpenRouter`, `LiteLLM`, `Ollama`, Amazon `Bedrock` with pure-C# `AwsSigV4Signer`), `CryptoVault` encryption, cloud-metadata SSRF blocking, automatic read-only MCP tool execution, and explicit confirmation + TOTP step-up for write actions.
  * [`Security/AuditLogEnricher.cs`](../../src/eh.DockManager.Server/Security/AuditLogEnricher.cs): `AuditContext` (`AsyncLocal`), `EnrichedAuditLog`, and `AuditLogEnricher` producing plain-English categories, titles, severity, and explanations across all `AuditLogs` queries/exports/SSE events; paired with universal mutating-API audit middleware and startup `audit.retentionDays` (default 90) pruning in `Program.cs`.
  * [`Security/RbacService.cs`](../../src/eh.DockManager.Server/Security/RbacService.cs) & `UserSessions`: revocable SQLite `UserSession` ledger (`GET`/`DELETE /api/auth/sessions*`, `/api/users/{id}/sessions*`) and `CustomRole` / `Team` effective scope resolution (`/api/rbac/*`).
  * [`Security/RecommendationsEngine.cs`](../../src/eh.DockManager.Server/Security/RecommendationsEngine.cs): contextual security, update-retention, monitoring, certificate, and backup recommendations (`GET /api/system/recommendations`).
  * [`Docker/HttpTerminalSessionManager.cs`](../../src/eh.DockManager.Server/Docker/HttpTerminalSessionManager.cs): owner-bound `WebSocket → HTTP-SSE → HTTP-LongPoll` bridge (`/api/terminal/sessions*`, max 32 sessions, 15 m idle sweep) supporting Docker hijack and Kubernetes exec streams.
* **Updates, cleanups & rollback visibility:** `UpdateHistoryEntry`, `StackMeta`, and `SelfUpdateConfig` persist check timestamps, `UpdateAvailable`, applied timestamps, rollback timestamps, superseded image IDs/refs, and `PreviousImageDeleted` / `PreviousImageDeletedAt`; `KeepRollbackImages` (clamped `0–10`, default `2`) retains rollback snapshots while cleaning superseded containers immediately after the 25-second health guard (`SelfUpdateService.cs`, `ComposeAndConverters.cs`, `SqliteWalStore.cs`, plus `'updater'` audit filter fix).
* **MCP & route-guard parity:** Added 9 MCP tools (`check_stack_updates`, `get_stack_update_history`, `rollback_stack`, `get_self_update_history`, `rollback_self_update`, `list_update_history`, `get_recommendations`, `list_rbac_roles`, `list_rbac_teams`) bringing the total to **155 tools**, with 22 UI-only AI/RBAC/session/terminal routes documented in `route-tool-allowlist.json`.
* **Enterprise React 19 UI/UX:** Installed `lucide-react` (`^1.87.0`, 0 vulnerabilities), added `src/theme.ts` (Dark/Light/System theme + Compact/Comfortable density), `DonutGauge` and `thresholds` in `src/ui.tsx`, clickable Monitor KPI tiles (`cpu`/`memory`/`disk`/`network`/`sensors`) + SSE-to-poll fallback badge, terminal auto-downgrade (`WS` / `HTTP-SSE` / `HTTP-Poll`), and 5 new components (`UpdateTimeline.tsx`, `RecommendationsBar.tsx`, lazy `AiAssistantDrawer.tsx`, `LlmProvidersPanel.tsx`, `SessionAndRbacPanels.tsx`), preserving `React 19 + Vite` over Blazor.
* **Image optimization & verification:** Added Release `DebugType=none`, `DebugSymbols=false`, `DebuggerSupport=false`, `MetadataUpdaterSupport=false` (retaining runtime exception strings without `UseSystemResourceKeys`) and Stage 2 symbol/doc stripping in `Dockerfile`. Verified `dotnet build` (0 errors), **41/41** server tests (`Tests/Program.cs` including Tests 37–41), `dotnet list package --vulnerable --include-transitive` (0 vulnerabilities), client `npm audit` (0 vulnerabilities) + `typecheck` + `npm test` (58 checks: 38 yaml + 11 utils + 5 portal-card + 4 theme/helpers) + `vite build`, `./build.sh --no-push` (`2026.12.4.47`, **93.2 MB** vs prior `94.3 MB`), `./build.sh` Docker Hub publish (`2026.12.4.48`, `93.2 MB`), and live distroless read-only `--cap-drop=ALL` container health/SPA smoke check (`HTTP 200`, `--health-probe` exit 0).

# Twenty-first pass — UI polish, separated Volumes/Networks, AI Guardrails menu & readable event targets

* **AI & Guardrails menu & enforcement:** Added `AiGuardrailsConfig` (`DomainModels.cs`), `GetGuardrailsAsync` / `SaveGuardrailsAsync` / `RedactSecrets` and runtime limits/restrictions in `LlmAssistantService.cs`, `GET`/`PUT /api/ai/guardrails` (`Program.cs`, documented in `route-tool-allowlist.json`), `ai.guardrails.update` audit catalog entry, dedicated `AiSettingsView.tsx` (`#ai` view in `Configure`, 3 tabs: **Guardrails & Limitations**, **LLM Providers (BYOK)**, **External MCP & Audit**), live policy pills + **Guardrails** link inside `AiAssistantDrawer.tsx`, and labeled toggles in `LlmProvidersPanel.tsx`.
* **Human-readable targets in events & audit logs:** Added pre-action name resolution helpers in `Program.cs` (`ResolveImageAuditLabelAsync`, `ResolveContainerAuditLabelAsync`, `ResolveNetworkAuditLabelAsync`, `BuildAuditNameLookupAsync`), `AuditLogEnricher.FormatReadableTarget` / `DisplayTarget`, pre-delete inspect in `McpAndWebhookEngine.remove_image`, image ref labels in prune logs (`SelfUpdateService.cs`, `ComposeAndConverters.cs`), enriched `GET /api/events/recent` responses, and readable target/explanation cards in `EventsDrawerModal` and `AuditLogsView`.
* **Icons, system-wide density, separated views & shell polish:** Added distinct `scrollText` (Activity logs), `bell` (Events), and `ban` icons (`icons.tsx`); wired `--density-*` CSS variables across `.dense-card`, `.dense-stat`, `.btn`, `.input`, `.dm-main`, tables, and `.dm-sidebar nav button` (`index.css`, `ui.tsx`); split Docker Volumes and Networks out of `ImagesAndRegistriesView` into dedicated views (`VolumesAndNetworksViews.tsx`, `#volumes`, `#networks`); and polished `Sidebar`, `TopBar` (breadcrumb + `⌘K` search pill + AI menu item), `DashboardView` (`RecommendationsBar` + Quick Jump bar), `PageHeader`, `StatTile`, and `Tabs`.
* **Verification:** `dotnet build` (`0` errors), **42/42** server tests (including new Test 42 + Test 31 route guard), and client `typecheck` + `npm test` (58 checks) + `vite build` all passed cleanly. No `verified` entry was added.

# Twenty-second pass — mobile responsiveness hardening & CSP pre-paint script fix

* **Mobile responsiveness across all 16 views (`390×844` and `360×800`):** Added `.dm-main .grid > * { min-width: 0 }` (`index.css`), `min-w-0 max-w-full` on `Section` and mobile-wrapping `Tabs` (`ui.tsx`), responsive mobile `TopBar` layout + in-menu Theme & Density toggles (`App.tsx`), stacked/wrapping layouts in `UsersView`, `AuditLogsView`, `SessionAndRbacPanels.tsx` (including `max-w-full min-w-0` + `break-all` team member checkboxes and wrapped scope chips), `UpdateTimeline.tsx`, `LlmProvidersPanel.tsx`, `AiSettingsView.tsx`, and `RecommendationsBar.tsx`.
* **Pre-paint CSP fix:** Externalized the synchronous theme/density bootstrap script out of [`index.html`](../../src/eh.DockManager.Client/index.html) into [`public/theme-init.js`](../../src/eh.DockManager.Client/public/theme-init.js) (`<script src="/theme-init.js"></script>`) and added `theme-init.js` to the `no-cache` static asset revalidation check in [`Program.cs`](../../src/eh.DockManager.Server/Program.cs), removing the `script-src 'self'` inline-script violation.
* **Verification:** Client `typecheck` + `npm test` (58 checks: 38 yaml + 11 utils + 5 portal-card + 4 theme/helpers) + `vite build`, `dotnet build` (`0` errors), **42/42** server tests (`Tests/Program.cs`), and live Playwright inspection at `390×844` and `360×800` across all 16 views (confirming `0px` horizontal overflow and `0` out-of-viewport elements even with long seeded usernames/RBAC roles, `/theme-init.js` `HTTP 200` `no-cache` with `0` CSP console errors, and live Compact → Airy density transitions `10.4px -> 21.6px` `.dense-card` padding and `30.4px -> 41.6px` `.btn`/`.input` min-height). No `verified` entry was added.

# Twenty-third pass — AI token usage accounting, budgets & reporting UI

* **Backend token tracking & budgets:** Extended `AiGuardrailsConfig` (`MaxOutputTokensPerCall`, `DailyTokenBudgetOrg`, `DailyTokenBudgetPerUser`, `MonthlyTokenBudgetOrg`) and added `AiTokenUsageRecord` + report DTOs (`DomainModels.cs`); created SQLite `AiUsageLogs` table/indexes plus `AddAiUsageAsync`, `GetAiTokenTotalsAsync`, `QueryAiUsageAsync`, `GetAiUsageReportAsync`, and `PruneOldAiUsageAsync` (`SqliteWalStore.cs`); added 7-provider `ExtractTokenUsage` parsing with character-based fallback estimation (`IsEstimated`), `CheckTokenBudgetsAsync`, `ai.budget_exceeded` audit cataloging (`AuditLogEnricher.cs`), per-turn/confirm/test accounting in `LlmAssistantService.cs`, admin `GET /api/ai/usage` (`json`/`csv`/`jsonl` export) + startup/retention cleanup in `Program.cs`, and route allowlisting in `route-tool-allowlist.json`.
* **Frontend Usage & Tokens UI & per-reply metrics:** Added `'barChart'` (`BarChart3` in `icons.tsx`), typed report/usage DTOs & budget fields (`types.ts`), `aiUsage` / `aiUsageExportUrl` (`api.ts`), responsive `AiUsagePanel.tsx` (`24h`/`7d`/`30d`/`90d` filters, user/provider/model facets, KPI tiles, budget bars, `InteractiveChart` time series, breakdowns by provider/model/user/view, desktop table + mobile stacked cards, and CSV/JSONL exports), integrated the **Usage & Tokens** tab, 30-day usage KPI tile, and budget inputs into `AiSettingsView.tsx`, and displayed per-reply token counts & latency in `AiAssistantDrawer.tsx`.
* **Verification:** Client `typecheck` + `npm test` (`58` checks) + `vite build`, `dotnet build` (`0 Error(s)`), **43/43** server regression tests (`Tests/Program.cs` including new Test 43 + Test 31 route guard), and live Playwright verification against an ephemeral HTTPS server on port `18443` confirming `PUT /api/ai/guardrails`, `GET /api/ai/usage` JSON/CSV/JSONL (`200`), zero CSP/JS console errors, and `0px` horizontal overflow + `0` out-of-viewport element bounds across `#ai` **Guardrails & Limitations** and **Usage & Tokens** at `390×844` and `360×800`. No `verified` entry was added.

# Twenty-fourth pass — Enterprise AI Provider Discovery, Modal UX & Tabbed RBAC Overhaul

* **Backend AI live model discovery, pre-save probe & URL/SigV4 fixes (`LlmAssistantService.cs`, `Program.cs`, `McpAndWebhookEngine.cs`, `AuditLogEnricher.cs`, `route-tool-allowlist.json`):** Added `POST /api/ai/providers/models` (`ListModelsAsync` + `ParseModelList` supporting OpenAI, Anthropic `/v1/models`, Gemini `/v1beta/models` `generateContent` filtering, OpenRouter, LiteLLM, Ollama `/api/tags` + `/v1/models`, and Bedrock `/inference-profiles` + `/foundation-models`), `POST /api/ai/providers/test` (`TestDraftProviderAsync` before saving), and `GET /api/ai/tools` (`ListAvailableToolsAsync` returning the full MCP tool catalog); fixed `AwsSigV4Signer` to omit `content-type` on bodyless `GET` requests; added `NormalizeOpenAiBaseUrl`, `NormalizeOllamaRootUrl`, `NormalizeAnthropicRootUrl`, `NormalizeGeminiRootUrl`, and `NormalizeBedrockControlBaseUrl`; added `"vault"` and `reveal`/`backup` actions to `McpScopes.IntersectScopes`; and renamed `"AI Copilot"` strings to `"AI Assistant"`.
* **Frontend AI Settings & Users/RBAC enterprise redesign (`LlmProvidersPanel.tsx`, `AiSettingsView.tsx`, `ScopeMatrixEditor.tsx`, `scopeUtils.ts`, `SessionAndRbacPanels.tsx`, `App.tsx`):** Removed the permanently open pre-filled `OpenAI`/`gpt-4o-mini` form and deprecated `claude-3-5-sonnet-*` defaults in favor of a clean empty state, `+ Add Provider` / `Edit` modal (`ProviderEditorModal`) with connection/credentials strictly before live searchable model selection, pre-save test button, and `ScopeMatrixEditor` (`mcpScopeCap`), plus a searchable Guardrails MCP tool blocklist in `AiSettingsView.tsx`; fixed pluralized/comma-joined RBAC scope chips via canonical singular `scopeUtils.ts` + `ScopeMatrixEditor.tsx`; and rebuilt `UsersView` & `SessionAndRbacPanels.tsx` into a tabbed interface (**Users**, **Roles (RBAC)**, **Teams**, **Active Sessions**) with `+ Create Role` / `+ Create Team` / `Edit` / `Clone` modals, Team `Description`, and `AddUserModal` / `EditUserAccessModal` RBAC/team assignment with effective permission preview.
* **Verification:** Client `typecheck` (`0` errors), `npm test` (`63` checks including 5 new `scopes.test.mjs` checks), and `vite build` passed; `dotnet build` (`0 Error(s)`) passed; `dotnet run --project tests/eh.DockManager.Server.Tests` passed **41/44** (including Test 31 route guard and new Test 44 covering model parsing, URL normalization, `GET` SigV4, SSRF, tool catalog, and `vault` scope intersection — Tests 26, 30, and 34 failed only on `Expected 155 MCP tools, got 157` due to concurrent uncommitted Vault WIP adding `list_vault_secrets` and `sync_stack_secrets` in `McpAndWebhookEngine.cs`). No `verified` entry was added.

# Twenty-fifth pass — Built-in Secret Vault (Phases 1–7)

* **Envelope crypto, SQLite schema & 3-tier delivery (`DomainModels.cs`, `VaultCryptoService.cs`, `VaultService.cs`, `SqliteWalStore.cs`, `DockerSocketClient.cs`, `ComposeAndConverters.cs`, `ComposeSchemaValidator.cs`, `Program.cs`, `docker-compose.yml`, `.env.example`):** Added per-version 256-bit DEK wrapped under a 256-bit `KEK` (`VaultKeyEnvelope`), `AutoUnseal` vs. RAM-only `SealedMode`, atomic KEK rotation (`RewrapAllVaultDeksAsync`), pure-.NET secret/keypair generators and PEM/X.509/`Template` validators, idempotent `secret:*` migration, Compose `secrets:` parsing/validation/K8s `Secret` parity, Tier 1 RAM `tmpfs` `/run/ehdm-secrets` (`..v*`/`..data` atomic swap, `StackRebootStartWorker` boot re-materialization, `--agent` `/agent/secrets/sync` + `/agent/secrets/{stack}`), Tier 2 isolated TLS port `8444` (`EHDM_VAULT_PORT`, `vault.ehdm.internal` SNI, `/data/certs/vault-server.pfx`, Dual-CA `ca-bundle.pem` rollover, `VaultCertRenewalWorker`, `ehv_wrap_` -> `ehv_lease_`, `/api/vault/v1/*` + `/bundle` alias + optional `/v1/secret/data/{stack}/{name}` KV v2 shim), and Tier 3 `--vault-exec` / `.vault-exec.sh` bridge.
* **Env-to-Vault migration, `#vault` UI, RBAC, Audit & Portable Backup (`StackSecretMigration.cs`, `VaultBackupService.cs`, `SystemBackupService.cs`, `McpAndWebhookEngine.cs`, `RbacService.cs`, `LlmAssistantService.cs`, `AuditLogEnricher.cs`, `RecommendationsEngine.cs`, `VaultView.tsx`, `MoveToVaultModal.tsx`, `vaultHelpers.ts`, `App.tsx`, `yaml.ts`, `api.ts`, `types.ts`, `icons.tsx`):** Added heuristic Compose/`.env` scanner and YAML/`*_FILE` rewriter (`FindServiceBlock` indentation fixed for arbitrary child indentation), dedicated `#vault` page, YAML `secrets:` autocomplete with live `vaultSecretNames`, non-implied `vault:reveal`/`delete`/`backup` RBAC enforcement across 4 seeded built-in roles, MCP/AI hard-block on `reveal`/`backup` + `157` metadata-only MCP tool surface, `ActorKind.Container = 5` & `"Vault & Secrets"` audit category with coalescing/webhooks, and passphrase-protected `.ehvault` + Full System `"all"`/`"vault-only"` backups (`PBKDF2-HMAC-SHA512` 600k + `AES-256-GCM`).
* **Verification:** `dotnet build` (`0` errors), **51/51** server tests (`Tests/Program.cs` Tests 1–51, including Test 31 route guard, Vault tests 45–50, and new end-to-end Test 51 covering legacy migration, wrapped-token unwrap/replay burn, zero-plaintext audit logs, cross-host `.ehvault` restore, and cross-host system backup restore), client `typecheck` (`0` errors) + `npm test` (**70/70** checks across `yaml.test.mjs`, `utils.test.mjs`, `portal-card.test.mjs`, `theme-and-helpers.test.mjs`, `scopes.test.mjs`, `vault-helpers.test.mjs`) + `vite build`, and `./build.sh --no-push` building `ehudhazan/dockmanager:latest` & `ehudhazan/dockmanager:2026.12.4.49` (`020c1c2ffed2`, `94.5MB`) all passed after the final code edit. Updated `VAULT_PLAN.md` (`[x] done`) and created [`vault.md`](/project/vault.md). No `verified` entry was added.

# Twenty-sixth pass — AI Assistant tool-call recovery, clean finalization & Markdown rendering

* **Server AI loop & tool prioritization (`LlmAssistantService.cs`):** Added inline XML tool-call recovery (`ParseInlineToolCalls` for GLM `<tool_call>`/`<arg_key>`/`<arg_value>`, Qwen/Hermes JSON-in-`<tool_call>`, and `<invoke>`/`<parameter>` while ignoring `<think>` blocks, coercing args per tool schema, and restricting to `permittedTools`), protocol-tag sanitization (`SanitizeAssistantReply` / `ContainsToolMarkup` preserving `<VAULT:...>` and `<host>`), tool-free step-cap finalization (`BuildFinalSummaryConversation` omitting `tools`/`tool_calls`/`role:"tool"` with strict `user`/`assistant` alternation and deterministic `BuildFallbackSummaryFromTrace` fallback + `AiChatResponse.StepLimitReached`), `PendingExecution.ToolCallId` tracking in `ConfirmToolCallAsync`, hardened `InvokeOpenAiCompatibleAsync`, and `GetContextToolsAsync` prioritization (40-tool window, `vault` view, and boosted Vault/container diagnostic tools on `stacks`/`containers`/`vault`/`dashboard`).
* **Client Markdown formatting & defense-in-depth (`aiMessageFormat.ts`, `AiAssistantDrawer.tsx`, `types.ts`, `package.json`, `tests/ai-format.test.mjs`):** Added zero-dependency Markdown AST parser & protocol-tag sanitizer (`sanitizeAiDisplayText`, `parseMarkdownBlocks`, `parseMarkdownInlines`), safe React element rendering (headings, lists, blockquotes, GFM tables, `http(s)`-only links, copyable code blocks, intact snake_case identifiers), and a subtle `Step limit reached` notice.
* **Verification:** `dotnet build` (`0` errors), **52/52** server tests (`Tests/Program.cs` Tests 1–52 including stubbed OpenRouter Test 52), client `typecheck` (`0` errors) + `npm test` (**74/74** checks across 7 suites including `ai-format.test.mjs`) + `vite build` all passed cleanly. No `verified` entry was added.

# Twenty-seventh pass — Stack YAML change history, restore & delete

* **Backend storage, capture & REST API (`DomainModels.cs`, `SqliteWalStore.cs`, `ComposeAndConverters.cs`, `StackSecretMigration.cs`, `McpAndWebhookEngine.cs`, `Program.cs`, `AuditLogEnricher.cs`, `route-tool-allowlist.json`):** Added `StackYamlRevision` and SQLite `StackYamlRevisions` (with stack-scoped queries, 100-revision retention per stack, and `DeleteStackYamlRevisionAsync`/`DeleteAllStackYamlRevisionsAsync`); updated `ComposeStackService.SaveAsync` to capture pre-existing `baseline` or `external` on-disk YAML before overwriting, deduplicate identical SHA-256 `ContentHash` saves, and purge history on stack delete; added `GET /api/stacks/{name}/yaml-history`, `POST /api/stacks/{name}/yaml-history/{id:long}/restore` (optional `deploy`), `DELETE /api/stacks/{name}/yaml-history/{id:long}`, and step-up-guarded `DELETE /api/stacks/{name}/yaml-history`, along with `stack.yaml.restore`, `stack.yaml.history.delete`, and `stack.yaml.history.clear` audit enrichment and allowlist entries.
* **Client history UI & LCS diff (`types.ts`, `api.ts`, `stackHistoryUtils.ts`, `StackYamlHistoryPanel.tsx`, `App.tsx`, `tests/stack-history.test.mjs`):** Added `StackYamlHistoryPanel` inside `StacksView` (`YAML history` editor tab and toolbar shortcut) with revision list, `Current` badge, `computeLineDiff` LCS diff vs. current YAML, Full YAML copy, **Load in editor**, **Restore YAML**, **Restore & Deploy**, per-item **Delete**, and **Clear history** (`Tabs` spacing fix in `ui.tsx` + `VaultView.tsx` also included in client test coverage).
* **Verification:** `dotnet build` (`0` errors), **53/53** server tests (`Tests/Program.cs` Tests 1–53 including Test 31 route guard and new Test 53), client `typecheck` (`0` errors) + `npm test` (**79/79** checks across 8 suites including `stack-history.test.mjs` and `Tabs` spacing test) + `vite build` all passed cleanly. No `verified` entry was added.

# Twenty-eighth pass — Vault host-mount path translation, non-root permissions & stale-mount self-healing

* **Container-to-host mount discovery & POSIX permissions (`DomainModels.cs`, `VaultService.cs`, `Program.cs`, `SqliteWalStore.cs`, `VaultBackupService.cs`, `StackSecretMigration.cs`, `ComposeSchemaValidator.cs`, `yaml.ts`):** Added `VaultTmpfsMaterializer.SetHostMounts`/`TryTranslateToHostPath`/`CollectSelfContainerCandidates`/`ParseContainerHostMounts` and `VaultService.DiscoverHostMountMappingsAsync` (plus `--agent` container mount discovery) so Docker `.Mounts` translate fallback directories like `/data/.run-secrets` to their host bind source (throwing explicitly when container-local storage has no host bind and exposing `SecretsDirHostMapped` in `VaultStatusDto`); changed default `FileMode` from `0400` to `0444`, set service/version/custom directories to `0755` (keeping host stack dirs `0700`), set `.bridge-map.env`, `.bridge-map.json`, and `.tls/client.key` to `0444`, and hardened `.vault-exec.sh` readability diagnostics.
* **Stale mount detection, pre-start reconciliation & agent routing (`ComposeAndConverters.cs`, `Program.cs`, `McpAndWebhookEngine.cs`, `YarpPortalProxy.cs`, `DockerSocketClient.cs`):** Added `ExistingContainerMatchesVaultRuntime` so `DeployAsync` recreates containers whose `/run/secrets` host bind or `.vault-exec.sh` entrypoint drifted, fixed `PrepareServiceVaultSecretsAsync` so `imageCmd` is appended only when no explicit `entrypoint:` is set, wired `EnsureStackMaterializedAsync`/`EnsureContainerMaterializedAsync` and automatic `DeployAsync(..., skipPull: true)` reconciliation into `StartStackAsync`, `RestartStackAsync`, container actions (UI + MCP), and `ServerlessWakeMiddleware`, and fixed `DockerSocketClient.FormatApiUrl` + `RunAgentAsync` unversioned `/agent/*` routing.
* **UI diagnostics, Compose docs & regression tests (`types.ts`, `VaultView.tsx`, `docker-compose.yml`, `Tests/Program.cs`):** Added `secretsDirHostMapped` warning banner, stat hint, and `Host bind:` path display in `VaultView.tsx`, added `systemd-tmpfiles` notes to `docker-compose.yml`, and added Test 54 covering host-mount translation, non-root permissions, `ExistingContainerMatchesVaultRuntime`, and `/agent/*` routing.
* **Verification:** `dotnet build` (`0 Error(s)`), **54/54** server tests (`Tests/Program.cs` Tests 1–54 including Test 31 route guard and Test 54), client `typecheck` + `npm test` (**79/79** checks across 8 suites) + `vite build` all passed cleanly. No `verified` entry was added.

# Notes

`PROMPT.md` remains normative. Where the implemented system intentionally departs from a
literal reading, the departure is listed above and explained; a follow-up should either
revert it (once the noble images ship) or amend the requirement.[^prompt-md]

[^prompt-md]: PROMPT.md — build brief and requirements
- Stack delete (`DELETE /api/stacks/{name}`, MCP `delete_stack`) stops and removes the stack's containers first.
