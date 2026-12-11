---
type: Guide
title: UI & UX conventions
description: The design system, navigation model, and mobile behaviour of the eh.DockManager React client, including the icon set, info tooltips, clickable surfaces, and role-based views.
tags: [ui, ux, frontend, react, design-system, mobile]
status: stable
generated: { by: opencode/antigravity, at: 2026-12-11T15:20:45Z }
sources:
  - id: client-src
    resource: ../../src/eh.DockManager.Client/src
    title: React client sources (App.tsx, ui.tsx, icons.tsx, types.ts, api.ts, index.css)
  - id: prompt-md
    resource: ../../PROMPT.md
    title: PROMPT.md — build brief and requirements
    author: human:ehud
---

# Purpose

The client was rewritten for a gold-standard, self-explanatory experience on both desktop and
mobile. This concept records the conventions so later changes stay consistent.[^client-src]

# Structure

| File | Role |
|------|------|
| `src/App.tsx` | App shell (sidebar, top bar, bottom nav, command palette) plus every view and the terminal drawer |
| `src/yaml.ts` | Compose schema tree, completion engine, smart Enter/Tab indentation and the local enum lint behind `YamlEditor` |
| `src/utils.ts` | Pure client helpers: incremental SSE parser (`parseSseLines`) for `POST /api/images/pull`, pull-progress formatter (`formatPullEvent`), ANSI SGR log tokenizer (`parseAnsiSegments`), sensitive env key matcher (`isSensitiveEnvKey`), text download helper (`downloadTextFile`), and chart hover/axis/summary helpers (`chartHoverIndex`, `summarizeSeries`, `formatChartTimestamp`, `computeYAxisTicks`, `computeXAxisIndices`, `formatAxisTimestamp`) |
| `src/ui.tsx` | Shared atoms: `InfoTip`, `StatusPill`, `RoleBadge`, `PageHeader` (with optional `eyebrow`), `Section` (`min-w-0 max-w-full`), `StatTile` (`compact`, `active`, `.dense-stat`), `EmptyState`, `InteractiveChart` (`thresholds`), `Sparkline`, `TrafficChart`, `DonutGauge`, `MiniMetric`, `Tabs` (elevated segmented control using `flex-wrap` on mobile so tab labels and badges wrap rather than clipping; wraps `label` in `<span>` and auto-wraps primitive `number`/`string` `badge` values in a separated count pill with explicit spacing so labels and numeric counts never run together visually or in DOM text), `Toggle`, `Field`, `ConfirmButton` (tracks async `onConfirm` promises internally and renders a disabled `aria-busy` button with a spinning `loader` icon and optional `busyLabel` while in flight; separates `busy` from `disabled`), `Modal`, `Callout`, `Skeleton`, `Expand`, `MetricRow`, `NetworkPair`, `RefreshControl`, `counterRate`, `usePersistentState`, `classNames`, `formatExactTimestamp`, `formatBytes`, `formatNumber`, `formatPercent`, `formatRate`, `formatDuration`, `intervalLabel`, `roleBlurb`, and the `Notify`/`OpenTerminal`/`ChartSeries` prop types |
| `src/icons.tsx` | `lucide-react` (`^1.87.0`) tree-shaken enterprise icon wrapper (`Icon` + `IconName`) covering 98 named icons (including `loader` / `Loader2`, `vault`, `lockKeyhole`, `unlock`, `fileKey`, `shieldAlert`, `wand`, `upload`, `activity` Monitor, `scrollText` Activity logs, `bell` Events, `ban`, and `barChart`) |
| `src/theme.ts` | Dark / Light / System theme (`useTheme`) + Compact / Comfortable density (`useDensity`) state and CSS root synchronization |
| `src/components/*` | `VaultView.tsx` (`#vault` inventory, drawer, 30 s auto-mask reveal, versions, bindings, leases & operations), `MoveToVaultModal.tsx` & `vaultHelpers.ts`, `StackYamlHistoryPanel.tsx` & `stackHistoryUtils.ts` (Stacks YAML revision list, LCS line diff, load-in-editor, restore/deploy, delete item & clear history), `UpdateTimeline.tsx`, `RecommendationsBar.tsx`, lazy-loaded `AiAssistantDrawer.tsx` (`Ctrl/⌘+J`, with Markdown rendering, copyable code blocks, step-limit notice, and per-reply token counts) & `aiMessageFormat.ts` (zero-dependency Markdown AST parser & protocol-tag sanitizer), `AiSettingsView.tsx` (`#ai` with searchable MCP tool blocklist and `+ Add Provider` header CTA), `AiUsagePanel.tsx` (token usage charts, budgets, breakdowns & CSV/JSONL export), `VolumesAndNetworksViews.tsx` (`#volumes`, `#networks`), `LlmProvidersPanel.tsx` (`+ Add Provider` / `Edit` modal with connection-before-model ordering, live searchable model picker, and pre-save test), `ScopeMatrixEditor.tsx` & `scopeUtils.ts` (shared canonical `;`/`+` permission matrix), and `SessionAndRbacPanels.tsx` (`RbacRolesPanel`, `RbacTeamsPanel`, `AdminUserSessionsPanel`, `MySessionsPanel`) |
| `src/index.css` | Tailwind layers plus RGB CSS theme variables, `html.light` contrast/badge rules, system-wide `html[data-density="compact"\|"comfortable"]` spacing variables wired across `.dense-card`, `.dense-stat`, `.btn`, `.input`, `.dm-main`, tables, and `.dm-sidebar nav button`, layered card elevation, active nav indicator bar, focus rings, background gradient, thin mobile scrollbars, and min touch heights |
| `src/api.ts`, `src/types.ts` | Typed REST client (`reqBlob` with TOTP step-up loop, `api.vault.*`, `api.createSystemBackup`/`restoreBackup`); `ViewKey` includes `vault`, `monitor`, `audit`, `volumes`, `networks`, `ai`, `users`, `updates`, and `settings` |
| `src/main.tsx` | React entry point; registers the service worker for installability |
| `public/` | `manifest.webmanifest`, `sw.js`, `theme-init.js` (pre-paint theme/density script externalized from `index.html` to satisfy `script-src 'self'` CSP, served `no-cache`), `icon.svg`, `icon-maskable.svg` — copied into `wwwroot` by Vite |

# Conventions

* **No emoji in chrome.** All navigation and actions use `Icon`; a colour + icon conveys state.
* **Every page explains itself.** Each view starts with a `PageHeader` carrying a one-line
  subtitle and an `InfoTip`; complex sections use `Section` with `info`.
* **Info affordance (`i`).** `InfoTip` renders a small `i` button: it opens on tap and on hover —
  hover only when the pointer reports `hover: hover`, because a touch tap also synthesises
  `mouseenter` and would leave the balloon stuck open — closes on outside-pointer or `Escape`, and
  is never nested inside another button. When shown, the balloon uses `pointer-events-auto` and a
  short hover-leave grace timer across both the trigger and the portalled balloon so users can move
  their pointer into scrollable balloons (such as long image label lists) and click/drag scrollbars
  without dismissing them. The balloon is rendered through a **portal on
  `document.body`** as a `position: fixed` box placed from the trigger's viewport rect: clamped
  horizontally to the viewport (8 px margin), flipped above the trigger when it would run off the
  bottom edge, re-placed on resize or any scroll, and painted at `z-[65]` so it sits above the
  bottom sheet (`z-50`) and dialogs (`z-[60]`) but below the toast (`z-[70]`). Escaping to `body`
  does the real work: a balloon left in place enlarged the nearest scroll container (the blank
  side-scroll on a phone), and inside a card its `backdrop-filter` made the card the containing
  block for a fixed descendant, so it was measured against the card instead of the viewport.
* **Toasts.** `Toast` is a single transient notification. On a phone it spans the viewport width
  between 0.75rem margins — the old `left-1/2` (no `right`/width) capped the shrink-to-fit width at
  ~50vw, which is why it looked narrow; from `md` up it shrinks to content (max 28rem) and centres. It
  animates in (`animate-toastIn`) and out (`animate-toastOut`, 220 ms), using the independent
  `translate`/`scale` CSS properties so the centring `-translate-x-1/2` survives, with a
  `motion-reduce` opt-out. The lifetime defaults to 3.6 s (5.2 s for errors) and is overridable per
  call; the **Install app (PWA)** instructions pass `0` for a **sticky** toast that stays until
  dismissed, because they are long. It stays at `z-[70]`.
* **Clickable surfaces & Portal row layout.** Dashboard `StatTile`s navigate to the area they describe
  (Containers, Images, Proxy routes, Docker hosts, K8s clusters, Uptime/Settings); the Portal renders each
  app as its own full-width horizontal panel (not a multi-column card grid) inside collapsible category groups
  (persisted in `ehdm.portal.collapsedGroups` with an app-count badge) using fixed `xl` desktop grid tracks
  (`xl:grid-cols-[minmax(10rem,1fr)_8.5rem_16.5rem_18.5rem]` for admins, `5rem` action track for viewers)
  so the icon/clickable app name (with a chevron arrow to the left of the name that expands/collapses the extra info panel; the separate **Info** button is removed), left-aligned status/access tags, centered inline live sparklines (CPU, RAM, and dual
  In/Out Network rate via `ContainerLiveMiniCharts`), and compact icon-only `xl:flex-nowrap` right-hand action buttons (including icon-only **Open** and `ConfirmButton` **Delete** with tooltips, with **Open** left-aligned in the action column so it aligns vertically across all panels on wide screens even when Delete or Terminal is omitted) stay aligned; on narrower viewports (`< xl`), `ContainerLiveMiniCharts`
  wraps cleanly to a full-width row on the card.
* **Activity logs & Recent Events.** An admin-only **Activity logs** view (`#audit`, under `Overview` in `NAV`, icon `scrollText` distinct from Monitor `activity` and TopBar Events `bell`) streams `/api/events/stream` and queries `GET /api/system/audit` (with server-side SQLite `?filter`, `?actor` including `Container`, `?category` including `Vault & Secrets`, `?success`, `?envelope=1` facet counts, pagination, and `?format=csv` / `?format=jsonl` exports) plus an **Updates & Rollbacks** tab (`UpdateTimeline`). Every audit card/row shows a self-contained plain-English `Title`, `Category`, `Severity`, `Explanation`, and resolved `DisplayTarget` enriched on the server (so image/container/network targets render human names rather than raw `sha256:` hashes). `EventsDrawerModal` renders the same enriched title, category, readable target, explanation, and a direct button to `#audit`.
* **Built-in Secret Vault (`#vault`) & Env-to-Vault migration.** `VaultView.tsx` (accessible to Admins and non-admin users granted any `vault:*` RBAC scope via `canAccessVault`) exposes search/scope/kind/drifted/expiring/unused filters, Create/Generate/Validate modal, and a slide-over drawer with 30 s auto-mask secret reveal, copy telemetry, versions/rollback, container bindings/drift sync, Tier 2 leases, and Operations (passphrase-protected `.ehvault` export/preview/restore, Seal/Unseal/SealedMode, KEK rotation, Dual-CA rollover, and Vault policy). `MoveToVaultModal.tsx` attaches one-click **Move Env Vars to Vault** into the `StacksView` toolbar, `.env & Vault secrets` tab, New Stack editor, 3-Way Converter, and pre-save plaintext-secret warning banner, while Settings backup/restore adds passphrase-protected **All (System + Vault)** and **Vault Only** modes. See [Built-in Secret Vault](/project/vault.md).
* **Theme, system-wide density & dedicated AI menu.** Dark / Light / System theme and Compact / Comfortable density can be toggled live from the desktop TopBar or mobile More sheet (changing padding, stat-tile density, button/input heights, table row spacing, and sidebar item padding system-wide via `--density-*` CSS variables, with server defaults `ui.defaultTheme` / `ui.defaultDensity` in Settings). The **AI & Guardrails** menu (`#ai`, icon `sparkles`, also linked from the TopBar AI drawer **Guardrails** button and User Menu) uses **AI Assistant** branding across headers/drawers and houses **Guardrails & Limitations** (including per-call output caps, daily/monthly token budgets, and a searchable MCP tool blocklist fed by `GET /api/ai/tools`), **Usage & Tokens** (`AiUsagePanel.tsx` analytics, time-series, provider/model/user/view breakdowns, desktop table + mobile cards, and CSV/JSONL exports), **LLM Providers (BYOK)** (`LlmProvidersPanel.tsx` with clean empty state, `+ Add Provider` / `Edit` modal ordering connection & credentials before live searchable model selection via `POST /api/ai/providers/models`, pre-save `Test Connection`, and `ScopeMatrixEditor`), and **External MCP & Audit**. The **Users, Roles & Access** view (`#users`) organizes **Users**, **Roles (RBAC)**, **Teams**, and **Active Sessions** behind KPI tiles and segmented tabs with `+ Add User`, `+ Create Role` (`Clone`/`Edit`), `+ Create Team` (`Edit`), `Edit Access`, and the shared canonical `ScopeMatrixEditor`. `DashboardView` adds a top `RecommendationsBar` and Quick Jump strip alongside the TopBar breadcrumb and `⌘K` command pill.
* **Separated Manage views (`Images`, `Volumes`, `Networks`).** `ImagesAndRegistriesView` manages strictly container images and private registries; Docker persistent volumes and networks live in dedicated `Volumes` (`#volumes`, icon `hardDrive`) and `Networks` (`#networks`, icon `network`) views in `VolumesAndNetworksViews.tsx`.
* **Role clarity.** `RoleBadge` + `roleBlurb` describe Admin/Viewer/Pending; the top-bar user
  menu shows the role label and the desktop sidebar footer shows it as an icon-only badge inline
  with the username (its tooltip carries the `roleBlurb`). Non-admins see only Portal + Dashboard
  and are redirected away from admin-only views.
* **Human-readable values.** Use `formatBytes` for image sizes, disk totals, prune results and
  file listings, and `formatRelative` for created/last-seen timestamps; never show raw bytes.
* **Exec UX, persistent multi-tab terminals & WS downgrade.** `TerminalDrawer` keeps every open `TerminalPane` mounted (hiding inactive tabs or a collapsed drawer with CSS rather than unmounting them), so switching tabs or hiding the drawer never kills active shells or wipes scrollback. `TerminalPane` automatically downgrades `WebSocket → HTTP-SSE → HTTP-LongPoll` via `/api/terminal/sessions*` when WebSockets or SSE are blocked by enterprise proxies and displays a live `WS` / `HTTP-SSE` / `HTTP-Poll` badge in the tab bar. Each tab shows live/closed status, closed tabs offer **Reconnect**, the drawer toggles between compact (`55vh`) and expanded (`85vh`) heights, hiding active tabs shows a **Terminals (N)** pill in `TopBar`, and `MobileTouchBar` writes directly to the active terminal transport. Inspect offers a shell picker (`/bin/sh`, `/bin/bash`, `/bin/ash`, `/bin/busybox sh`) and the server replaces distroless "no shell" OCI errors with guidance to try another interpreter or use Files.
* **Container Inspector depth.** `ContainerInspector` displays the container's human name, status pill, and a one-click **Export Compose** modal (Copy YAML + Save & open in Stacks). Every row and mobile card in `ContainersView` exposes a direct **Logs** button (`scrollText`) next to **Inspect** that opens `ContainerInspector` straight on the **Logs** tab. The drawer widens from `max-w-3xl` to `max-w-6xl` when viewing **Logs** (`max-h-[68vh]`). Its four tabs cover **Overview** (image, restart policy, networks, mounts, labels, and environment variables with automatic masking + reveal/copy for sensitive keys), **Stats & CVE**, **Logs** (tail selector `100`–`2000`, Pause/Resume with buffered count, Auto-scroll, Clear, Copy, `.log` download, timestamps toggle, and ANSI SGR color rendering), and **Files** (auto-loads `/`, clickable path breadcrumbs, file upload via `PUT /api/containers/{id}/archive`, and inline UTF-8 text preview/editor up to 512 KB). Pressing `Escape` closes the inspector when no nested modal is open.
* **Images clarity & streaming pull.** Show repository:tag or an explicit `untagged` badge paired with a resolved hint name (`imageHintName`: `RepoDigests` repository, OCI/Docker labels such as `org.opencontainers.image.title` / `com.docker.compose.service`, or referencing container name, falling back to `no repository`), the short image ID, relative creation age, human size, and a used-by count derived from containers (Docker's `Containers` field is `-1`, so it is not trusted). Pull streams `POST /api/images/pull` via `fetch().body.getReader()` with a **Registry** selector, **Cancel pull**, and `activeHost` forwarding (`pruneImages`, `removeImage`, and `RunImageModal` also forward `activeHost`). Rows and cards are selectable (with a header select-all and a "Select unused" shortcut) and a bulk bar can delete the selection.
* **Run image.** Every image has a **Run** action that opens a dialog for a container name,
  command/args, `KEY=VALUE` environment lines, `host:container[/proto]` port mappings and a
  restart policy, then creates and starts it (`POST /api/containers`) and jumps to Containers.
* **Hover feedback uses outlines.** Cards use an always-present transparent outline that changes
  colour on hover, so nothing shifts or moves.
* **Explicit spaces in JSX prose.** JSX drops a line break that sits between prose and a tag, so
  `…<strong>Signed-in users</strong>` on one line followed by `requires …` on the next renders as
  “Signed-in usersrequires …”. Any prose that wraps around an inline element must carry an explicit
  `{' '}` at the break. (This shipped once; the tooltip text is now spot-checked in a browser.)
* **Dashboard & Monitor density.** The Dashboard adds CPU, memory, disk, network-traffic and published-port
  tiles plus a sortable per-container table (CPU / memory / network / ports / size) and compact equal-height
  (`h-full`) panels per Docker host, all from a single `GET /api/system/dashboard` call; see
  [Dashboard metrics & aggregation](/project/dashboard.md). `HostsView` likewise renders Docker hosts in a
  compact 2-column (`lg:grid-cols-2`) grid of equal-height cards instead of full-width sections. `MonitorView`
  (`#monitor`) uses `InteractiveChart` (with hex SVG `stroke` colors, never Tailwind `stroke-*` utility classes) and
  `TrafficChart` across its tabs with a persisted chart time-range selector (`1m`, `5m`, `15m`, `30m`, `1h`,
  `12h`, `1d`, `7d`, `1M`, stored in `ehdm.monitor.range`, default `15m`, rendered as a 5-column mobile grid /
  inline desktop pill strip; `formatAxisTimestamp` formats `> 7d` spans as `MMM d`): **CPU** (Total/User/System), **Memory** (Memory/Swap %), **Disk**
  (Read/Write throughput + Mounts table showing `usageReason` when `statvfs` is unavailable), **Network** (host NICs with `role` filter pills `all`/`physical`/`bridge`/`container`/`veth`/`loopback`, `mtu`/`address`, and `TrafficChart` when host-scoped `/proc/1/net/dev` is
  available, or container-aggregated `NetworkSummary` 1h/24h totals, `TrafficChart`, packets/errors/drops,
  and per-container Rx/Tx table plus live **Network I/O** KPI tile fallback when containerized without
  `/host`), **Sensors** (Max temperature history), and **Processes** (sortable & filterable Host Processes grid — filter by name/user/PID/state, clickable column headers + dropdown + Asc/Desc toggle, **default sorted by `name` ascending**), with compact clickable `StatTile compact` KPI tiles (clicking jumps straight to `cpu`, `memory`, `disk`, `network`, or `sensors`, highlighting active KPI selection), `DonutGauge` utilization rings, `InteractiveChart` alert threshold dashed lines, automatic SSE→HTTP-Poll fallback banner badge when `EventSource` is blocked, `RecommendationsBar` contextual tips, `ContainerFallback` remediation banner linking to `docs/host-metrics.md`, capability `sourcePath` tooltips, and wrapping header controls for narrow mobile and wide PC screens.
* **Portal visibility, order, delete & bulk add.** `PortalLandingView` collapses its action buttons,
  subtitle, search/toggles bar, and category filter chips by default behind a single compact **App
  Portal** title line so app panels sit higher on initial load; clicking the **App Portal** title
  expands or collapses those controls. Hidden apps show dimmed with a `hidden` badge, a
  **Show hidden** toggle reveals them, and each card has hide/unhide, move-earlier/move-later and a
  two-step **Delete** control (omitted on DockManager's own entry). Both `PortalAppEditor` and the
  **Add available** bulk-add dialog label the path slug as **Route** with a `/` prefix and show the
  live full URL `https://<portalDomain>/<route>` using the configured `landing.domain`. `PortalCard`
  renders the **Open** action as an `<a href target="_blank" rel="noopener noreferrer">`
  link (disabled on DockManager's own `self` entry or when `disableOpen` is enabled), while clicking the app name toggles the extra info panel; `manifest.webmanifest` scopes the installed PWA to `/_dm/` so `/<route>/` URLs sit
  outside the PWA scope and open in the default browser rather than the PWA window. The **Add available** button opens a dialog that loads one connected
  Docker host's containers or a Kubernetes cluster's public Services/Ingresses/HTTPRoutes with
  search, multi-select and per-item inline editing (name, route, category, target, access,
  scale-to-zero); see [Portal visibility & ordering](/project/portal.md).
* **Containers at a glance.** On desktop, each container renders in a compact two-line row: line 1 shows the
  selection checkbox, expand chevron, clickable container name, status pill, and right-aligned compact
  (`min-h-0`) action buttons (Inspect, Exec, Restart, Start/Stop, and two-step **Remove**); line 2 shows
  image, status text, relative creation age, writable-layer size (`size=1` on the Docker list), and
  published/exposed port badges. Above the list sit status filter pills (`All`/`Running`/`Stopped`/`Paused`),
  multi-select bulk actions (`Start`/`Stop`/`Restart`/`Remove`), and a **Run image** shortcut. Both
  `ContainersView` and `ContainerInspector` forward the selected `activeHost` (`hostId`) to stats, logs,
  files, exec and CVE scan calls. On narrow/mobile viewports (`md:hidden`), running `SwipeableContainerCard`
  entries render `ContainerLiveMiniCharts` (CPU, RAM, NET) inline above the **More info** disclosure.
* **Step-up TOTP confirmation.** When the signed-in user has TOTP enabled and triggers a destructive
  REST action (deleting stacks/stack Vault secrets/containers/images/registries/hosts/clusters/portal
  apps/webhooks/users/passkeys/MCP keys, pruning images, rotating keys, tearing down stacks or
  regenerating TLS certs), `api.ts` intercepts `403 { requiresStepUp: true }`, opens a global
  `StepUpTotpModal`, and retries with `X-EHDM-Totp`. Once confirmed, a 2-minute server window lets
  follow-up bulk items complete without re-prompting.
* **Security & SSO coverage.** Security & SSO includes a **Change password** card (requiring current
  password + TOTP code when 2FA is active), a current-code confirmation modal before disabling TOTP,
  provider tabs for Google and Microsoft OIDC (with a Microsoft **Tenant ID** field), an `Enabled`
  toggle for SAML 2.0 SP, and a **SAML 2.0 Identity Provider** card managing `allowedSps`
  (`EntityId` + `https://` `AcsUrl`).
* **Stacks `.env`, Vault secrets, stack list & unsaved guard.** `StacksView` forwards `activeHost` to stack
  stats, deploy, and lifecycle actions, adds busy states, error toasts, and a two-step confirmation
  on `down`, guards unsaved YAML/`.env` edits when switching stacks (`unsaved` badge + confirmation
  modal), adds a **`.env` & Vault secrets** tab (round-tripping `/data/stacks/{name}/.env` and
  managing names-only stack/global Vault secrets with `+ .env` / copy-ref / step-up-guarded delete),
  adds **Logs** (opening `ContainerInspector` directly on the `logs` tab with auto-scroll enabled by default),
  Exec, Start/Stop, and Restart quick buttons right-aligned on each service container header line in
  `StackStatsPanel` (so they stay visible without expanding), uses `NetworkPair` (`whitespace-nowrap` on
  each `↓`/`↑` reading) across `StackStatsPanel`, Dashboard traffic/table cells, `NetworkSection`, and
  container stats/interfaces so arrows, values, and units stay together when narrow tiles wrap, and adds Copy / Save-as-stack actions to
  the 3-way converter. On desktop (`lg+`), `StacksView` gives both the stack list sidebar and the selected-stack main panel independent vertical scroll containers (`lg:h-[calc(100dvh-11.5rem)]` with `lg:h-full lg:overflow-y-auto`) so scrolling stack details never scrolls the selected stack list item out of view. The Compose & `.env` editor is collapsible (open by default when creating/importing/saving a new stack, collapsed when selecting an existing stack), and the **Deploy** / `start` / `stop` / `restart` / `update` / `down` lifecycle buttons share the unified **Save** / **Validate** / **Reload** / **Delete stack** toolbar below the editor. Newly created stacks default to auto-update enabled weekly on Friday at `04:00` (`intervalMinutes: 10080`), and `StackSettingsConfig` (`PUT /api/stacks/{name}/settings`) configures `startDelayAfterRebootSeconds` (seconds or minutes) enforced by `StackRebootStartWorker` after a host reboot. In the stack list sidebar, each stack row replaces the wide state/auto-update pills with compact status, auto-update, container-issue (`hasContainerIssues` / `alertTriangle`), and error (`lastError` / `circleAlert`) icons (`stackStateMeta`) and adds a secondary summary line showing state, `serviceCount`, relative `lastDeployedAt`, update/rollback counts, any `containerIssueSummary`, and any `lastError`.
* **Kubernetes depth.** `KubernetesView` adds `RefreshControl`, workload search, **Workloads**
  (Pods with ready/restart counts and a **Logs** modal using `GET /api/clusters/{id}/pods/{ns}/{name}/logs`,
  plus Deployments whose Rollout/Scale actions use each deployment's own `metadata.namespace` even
  under **All namespaces** `*`) and **Networking** (`Services` and Gateway API `HTTPRoutes`) tabs.
* **Command palette & `/` search.** The top-bar button is labelled **Commands** (`Ctrl/⌘+K`); the
  palette supports `↑`/`↓`/`Enter`/`Esc` keyboard navigation and searches views, actions, hosts,
  portal apps, stacks, and containers (Inspect/Exec). Pressing `/` outside an input focuses the
  active view's search box (`[data-search-input]`).
* **MCP key editor.** Security → MCP API keys opens a dialog with per-service **list / read / write /
  delete** checkboxes (a searchable service list, an *All services* row with per-action toggles, presets and
  `Unrestricted (*:*)`), shows the resulting scope string as copyable text, and after creation
  reveals the token in a copy dialog that stays until the admin clicks OK. Each key in the list shows
  its scopes as chips plus an **Enabled** toggle, an **Edit** dialog (rename, re-scope, enable/disable —
  no secret shown), **Rotate** (new one-time secret) and **Revoke**, and a callout explains how to point an
  MCP client at `/mcp`, that users are manageable over MCP **except Admin accounts**, and that the key
  **name** is what appears in the audit log; see [MCP server permissions & audit](/project/mcp.md).
* **Refresh control everywhere it matters.** A compact **Refresh** dropdown (Off / 1s / 5s / 10s / 30s /
  1m / 5m / 10m / 30m) replaces the old Live checkbox on the Portal, Dashboard, Containers, Stacks, Kubernetes and Images
  views; changing it applies immediately on input/selection (without waiting for blur, triggering an immediate refresh when set > 0, and syncing `usePersistentState` across mounted views), governs live stats streams and extended counter/network polls via `useStatsStream` and `refreshSeconds` (`ContainerLiveMiniCharts`, `ContainerStatsPanel`, `ContainerExtendedCounters`), and the defaults are editable in
  Settings → **Display settings**. The legacy 5 s/12 s timers are gone.
* **Expandable operational info.** `Expand` is a disclosure: an always-visible summary line plus details
  hidden until expanded. It is used everywhere operational depth exists — portal cards ("More info"),
  the Dashboard per-container detail row, the container inspector, the network counters/TCP/interfaces,
  and every stack service — so panels stay calm but nothing is lost. `MetricRow` renders the dense
  label/value rows inside them.
* **Human-readable network labels.** Traffic is shown as In/Out rates and 1h/24h totals with named
  counters ("Receive drops", "Connection resets (established)", "Segments retransmitted"), never as bare
  rx/tx numbers; see [Network metrics & traffic history](/project/network-metrics.md).
* **Expand panels carry charts, not just rows.** Anything that runs gets a chart inside its `Expand`
  disclosure, so the panels stay calm until opened but are dense when they are: the Portal card's
  **More info** shows live Network in/out and Disk read/write sparklines (from the 2 s stats stream) plus
  process/thread, CPU-core, memory-peak and block-IO counters; the container **Inspect → Stats** tab adds a
  **Disk throughput** chart beside the network chart; the Dashboard **Network traffic** panel adds host
  load and process counters. Two shared atoms keep them consistent — `MiniMetric` (label + value +
  `Sparkline`) and `counterRate` (cumulative counter → per-second rate, 0 on a counter reset). The same
  pattern is the default for any new operational surface.
* **Interactive chart hover tooltips & axes.** Every `Sparkline`, `MiniMetric`, and `TrafficChart` delegates to
  the shared `InteractiveChart` atom: hovering moves a vertical pointing line and circular series markers
  across the samples and opens a portalled (`document.body`, `z-[65]`, viewport-clamped) tooltip showing
  the sample timestamp (or sample index) plus the formatted value, `min`, `avg`, and `peak` for **every**
  series in the chart. Pointing lines and dots use HTML overlays so `preserveAspectRatio="none"` SVGs
  never stretch circular markers into ovals. Full-size charts (`height >= 56`, or `showAxes`) also render
  Y-axis tick labels with horizontal dashed gridlines (`computeYAxisTicks`) and X-axis time ticks with
  axis labels (`computeXAxisIndices`, `formatAxisTimestamp`).
* **Log timestamps.** The container-inspector log view has a **Show timestamps** checkbox (persisted as
  `ehdm.logs.timestamps`, default on) that maps to Docker's `timestamps` flag; stack/pod logs honour the
  same preference.
* **Server disconnection & version skew.** A poll of `GET /api/system/health` raises a **"Server
  disconnected"** banner when the server is unreachable. When the returned `appVersion` changes (a
  redeploy) an **"App upgraded"** banner names the new version and reloads the shell after a short
  grace period (refreshing the service worker first); the running app version is shown as a
  bordered footer row of the desktop sidebar user card, in the mobile **More** sheet footer (every
  role), and in Settings → System information (with the boot id and build token). See
  [Client/server version negotiation & asset freshness](/project/client-server-versioning.md).
* **Navigation always starts at the top.** Changing views scrolls the window and `main` back to the top,
  so a deep page such as Images never opens mid-scroll after a navigation.
* **Mobile ergonomics.** The terminal drawer keeps a reachable **Hide** and a **Close all** button; the
  TOTP setup QR lives in a scrollable modal (no sideways drift, and a real close button); host rows use
  icon-only actions with wrapping endpoints; the agent-enrollment dialog replaces `window.prompt` on
  mobile; and username/email fields set `autoCapitalize="none"`/`inputMode` so mobile keyboards do not
  capitalise them, while the login form sets `enterKeyHint="next"` / `"go"` and moves focus on Enter
  from Username → Password (→ TOTP) so mobile keyboards offer Next instead of submitting early.
* **Stack YAML editor.** The Stacks editor is a compose-aware `YamlEditor`: schema/value validation
  (server `POST /api/stacks/validate` plus a local enum lint) with a clickable issue list and line-accurate
  findings, keyboard-driven key/value completions (`Ctrl/⌘+Space`, `↑`/`↓`, `Enter`/`Tab`, `Esc`) that show
  the resolved path, and smart `Enter` indentation that continues lists with `- ` and opens mappings at the
  next level; `Tab`/`Shift+Tab` indent selections. Details and the full check list:
  [Stack YAML editor](/project/stack-yaml-editor.md).
* **SAML labels explain themselves.** The Service Provider section carries a callout and per-field info
  tips describing the SP entity id and the IdP metadata URL.
* **Passkey guidance.** The Passkeys section carries a callout explaining that browsers refuse
  WebAuthn on a certificate-error origin and pointing at the `ca.crt` download.
* **Settings & Updates.** The Settings TLS section lists concise per-platform steps for trusting
  `ca.crt` (Windows / macOS / Linux / iOS / Android) and warns to browse by hostname, not IP; a
  **Let's Encrypt** section configures automatic HTTPS — see
  [Let's Encrypt (ACME v2)](/project/lets-encrypt.md). App version checking and self-update
  scheduling live on their own admin-only **Updates** view (`#updates`, under `Configure` in `NAV`),
  where admins see **Current version** vs **Latest checked / New version** (populated from `org.opencontainers.image.version` or image tags), exact last-check / update-found / applied / rollback / previous-image-deletion timestamps (`formatExactTimestamp` + `UpdateTimeline`), configure `KeepRollbackImages` (0–10, default 2) and trigger 1-click **Rollback**, check for a new DockManager image, trigger a step-up-guarded **Update now**, and
  configure an automatic daily (`HH:mm`), weekly (day + `HH:mm`), or interval schedule.
* **Installable app (PWA).** `public/manifest.webmanifest` (name, `standalone`, **raster PNG icons**
  at 192/512 plus maskable variants and an SVG extra), a pass-through `public/sw.js` registered from
  `main.tsx`, a PNG `apple-touch-icon`, and the `apple-*` meta tags make the client installable. A
  top-bar **Install** button appears once the browser fires `beforeinstallprompt`, and the **More**
  sheet always offers *Install app (PWA)*, falling back to per-browser instructions (Chrome/Edge
  “Install app”; iOS Safari Share → “Add to Home Screen”). The worker deliberately caches nothing, so
  a deploy never serves a stale shell.
  *Chrome’s install criteria require a **raster** icon of at least 192×192 with an explicit
  `sizes` value; an SVG-only manifest (or `sizes: "any"`) is not installable, and iOS ignores SVG
  `apple-touch-icon`s.*
  *Installation **also** requires a certificate the device trusts: with the untrusted internal CA,
  Chrome reports `Page.getInstallabilityErrors → not-from-secure-origin` and never fires
  `beforeinstallprompt`, even though the manifest, icons and service worker are all correct. Same
  root cause as WebAuthn — see [Let's Encrypt (ACME v2)](/project/lets-encrypt.md). The Install
  button is therefore always shown (unless already running standalone) and, when the prompt cannot
  fire, explains the browser-menu route **and** the certificate requirement.*

# Navigation

Desktop uses a grouped sidebar (`Overview`, `Manage`, `Configure`) built from a single `NAV`
array that also drives the command palette. Routing is hash-based with a `hashchange` listener so
back/forward work. `Ctrl/⌘+K` opens the command palette; its top-bar trigger is labelled
**Commands** and carries a tooltip plus a one-line explanation in the palette, because "command"
was being mistaken for a help button.

# Mobile

A fixed bottom bar shows four primary destinations plus **More**, which opens an **All views** bottom
sheet containing only the full view grid — it no longer repeats the top-bar command button or the
user-menu sign-out. The bar respects `env(safe-area-inset-bottom)` and keeps 56px tap targets.
Tables switch to stacked cards below the `md` breakpoint, and the terminal drawer gains the
`MobileTouchBar`. On mobile, container cards (`SwipeableContainerCard`) support touch swipe gestures
while preserving vertical scroll (`|dx| > |dy| * 1.2` axis lock and `touch-pan-y`): swipe right to
reveal **Start/Stop** and **Restart**; swipe left to reveal **Exec** and a two-step **Remove**
confirmation. The card wrapper clips with `overflow-hidden` so revealed action trays never cause
page-level side scroll, and all standard card buttons remain visible and accessible.

Horizontal drift is prevented with `overflow-x: clip` on `body` (not `hidden`, which would create a
scroll container and break the sticky header), and `main` carries `overflow-x: hidden` as the
backstop inside the scroll area. Both are belt and braces: the old blank side-scroll came from a
hidden info balloon parked off the right edge of `main`, which the portalled, viewport-clamped
balloon no longer does.

Mobile invariants, verified at `390×844` and `360×800` across all 16 live views (with long enterprise usernames, custom RBAC roles, and both density modes):

* **No side scroll** (`0px` overflow across document, `.dm-main`, header, and bottom nav) on any view, with every `Expand` disclosure open, and inside every dialog. Only deliberate inner wrappers scroll sideways (`overflow-x-auto` tables, log blocks, `MobileTouchBar`); `.dm-main .grid > * { min-width: 0; }` (`index.css`) and `Section` `min-w-0 max-w-full` prevent CSS grid blowout.
* **Wrapping navigation, controls & RBAC forms on mobile:** `TopBar` keeps the mobile view title flexible (`flex-1 min-w-0`) and moves live **Theme** and **Density** toggles plus PWA install into the mobile header profile menu / **More** sheet; `Tabs` wraps across rows (`flex-wrap`) so tabs and count badges never clip; `UsersView` (`flex-col` user/pending rows, full-width mobile selects), `SessionAndRbacPanels` (stacked session rows, wrapped custom-role scope chips, `max-w-full min-w-0` + `break-all` team-member checkbox labels), `AuditLogsView` (`break-all` target badges), `UpdateTimeline`, `LlmProvidersPanel`, `AiSettingsView`, and `RecommendationsBar` wrap cleanly within `360px` viewports.
* **Every balloon stays inside the viewport** — see the `i` affordance convention above.
* **Section & PageHeader headers wrap instead of squeezing the title.** Both `PageHeader` (`min-w-[12rem]`)
  and `Section` (`min-w-[10rem]`) keep a minimum width on the title column and `min-w-0 break-words` on the
  heading, so a wide actions row drops to its own line on mobile instead of crushing the title/subtitle into a
  narrow sliver or pushing the info tip or a badge out through the card edge.
* **A grid or flex item that holds a badge or chip needs `min-w-0`**, with `truncate` on the
  flexible text. Grid items default to `min-width: auto`, so a large `min-content` width pushes the
  card past its track — the Dashboard **Provenance event feed** card used to be ~45 px wider than
  the phone viewport and got clipped.
* **Placeholders must fit the narrowest field.** The Portal search reads “Search apps…” and the
  command palette reads “Type a command…”; the longer originals were clipped mid-word on a phone.
* **The Portal card action row wraps** (`flex-wrap`), so with the card in a 3–4 column desktop grid
  the icon buttons move to a second line instead of drawing outside the card.

# Related

* [Project overview](/project/overview.md) — where the client sits in the system.
* [Server identity & hostname settings](/project/server-identity.md) — the Settings view's hostname and TLS controls.
* [Dashboard metrics & aggregation](/project/dashboard.md) — the numbers behind the Dashboard tiles and panels.
* [Portal visibility & ordering](/project/portal.md) — hiding, revealing and sorting portal apps.
* [MCP server permissions & audit](/project/mcp.md) — the Security view's MCP key editor.
* [Operation guards across UI, MCP and server](/project/operation-guards.md) — why a blocked action is hidden here and also refused by REST and MCP.
* [Network metrics & traffic history](/project/network-metrics.md) — the charts behind the traffic panels.
* [Client/server version negotiation & asset freshness](/project/client-server-versioning.md) — the disconnect banner and redeploy reload.
* [Stack YAML editor](/project/stack-yaml-editor.md) — validation, completions and smart indentation in the Stacks view.
* [Let's Encrypt (ACME v2)](/project/lets-encrypt.md) — the Settings section that turns on automatic HTTPS.
* [Delivered implementation](/project/implementation-status.md) — the exact file set.
* [Update lifecycle, rollback retention, and self-explained audit logging](/project/update-audit-and-rollback.md) — exact update timestamps and searchable plain-English logs.
* [Contextual AI assistant and smart recommendations](/project/ai-assistant.md) — TopBar/mobile AI triggers, 7 providers, and `RecommendationsBar`.
* [Built-in Secret Vault](/project/vault.md) — `#vault` inventory, 3-tier delivery, `MoveToVaultModal`, and RBAC gating.
* [WebSocket auto-downgrade and transport resilience](/project/transport-resilience.md) — terminal `WS → HTTP-SSE → HTTP-LongPoll` and SSE-to-poll fallback.

[^client-src]: React client sources (App.tsx, ui.tsx, icons.tsx, types.ts, api.ts, index.css)
[^prompt-md]: PROMPT.md — build brief and requirements
