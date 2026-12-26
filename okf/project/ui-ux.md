---
type: Guide
title: UI & UX conventions
description: The design system, navigation model, and mobile behaviour of the eh.DockManager React client, including the icon set, info tooltips, clickable surfaces, and role-based views.
tags: [ui, ux, frontend, react, design-system, mobile]
status: stable
generated: { by: opencode/antigravity, at: 2026-12-26T11:02:00Z }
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
| `src/App.tsx` | App shell (4-group sidebar, calm top bar, mobile bottom nav & `MoreSheet`, command palette, `ErrorBoundary`, `ToastStack`) plus every view (`ResourcesView`, `AccessAndSsoView`, `MyAccountView`, etc.) and the terminal drawer |
| `src/routing.ts` | Pure hash deep-linking router (`CANONICAL_VIEWS`, `LEGACY_VIEW_ALIASES`, `parseHashRoute`, `serializeHashRoute`, `resolveViewTarget`, `buildShareUrl`) supporting query params (`tab`, `host`, `inspect`, `inspectTab`, `stack`, `secret`, `secretTab`, `category`, `target`), first-class `#updates` canonical view, and legacy view aliases (`images`, `volumes`, `networks`, `webhooks`, `users`, `security`) |
| `src/yaml.ts` | Compose schema tree, completion engine, smart Enter/Tab indentation and the local enum lint behind `YamlEditor` |
| `src/utils.ts` | Pure client helpers: incremental SSE parser (`parseSseLines`) for `POST /api/images/pull`, pull-progress formatter (`formatPullEvent`), ANSI SGR log tokenizer (`parseAnsiSegments`), sensitive env key matcher (`isSensitiveEnvKey`), string deduplication (`dedupeStrings`), text download helper (`downloadTextFile`), and responsive chart hover/axis/summary helpers (`chartHoverIndex`, `summarizeSeries`, `formatChartTimestamp`, `computeYAxisTicks`, `computeXAxisIndices`, `computeResponsiveMaxTicks`, `formatAxisTimestamp`) |
| `src/ui.tsx` | Shared atoms & a11y hooks: `InfoTip` (lazy-portalled only when open), `StatusPill` / `RoleBadge` / `Callout` (via `.tone-*` status tokens), `PageHeader` (with optional `eyebrow`), `Section` (`min-w-0 max-w-full`), `StatTile` (`compact`, `active`), `EmptyState`, `InteractiveChart` (`thresholds` kept inside plot bounds + memoized geometry + `ResizeObserver` responsive X-tick budget), `Sparkline`, `TrafficChart`, `DonutGauge` (2-decimal parity with header badges), `MiniMetric`, `Tabs` (WAI-ARIA `role="tablist"` / `role="tab"`, `aria-selected`, Left/Right/Home/End keyboard navigation, horizontal scroll strip on `< sm` phones with `.no-scrollbar`, preserved `<span>` label + space + badge markup), `Toggle`, `Field`, `ConfirmButton` (tracks async `onConfirm` promises with `aria-busy` & spinner), `useDialogA11y` (LIFO dialog stack, focus trap, focus restoration, topmost-only `Escape`), `Modal` (`role="dialog"`, `aria-modal="true"`, `aria-labelledby`), `Skeleton`, `Expand`, `MetricRow`, `NetworkPair`, `RefreshControl` (retains non-preset active intervals via `effectivePresets`), `counterRate`, `usePageVisible`, `useMediaQuery`, `usePersistentState`, `classNames`, formatting helpers, and the `Notify`/`OpenTerminal`/`ChartSeries` prop types |
| `src/icons.tsx` | `lucide-react` (`^1.87.0`) tree-shaken enterprise icon wrapper (`Icon` + `IconName`) covering 98 named icons (including `loader` / `Loader2`, `vault`, `lockKeyhole`, `unlock`, `fileKey`, `shieldAlert`, `wand`, `upload`, `activity` Monitor, `scrollText` Activity logs, `bell` Events, `ban`, and `barChart`) |
| `src/theme.ts` | Dark / Light / System theme (`useTheme`) state and CSS root synchronization (`#060914` midnight-navy dark / `#f4f7fc` frosted light `theme-color`); single tuned spacing scale |
| `src/components/*` | `ErrorBoundary.tsx` (`app`/`view` crash recovery boundary with `resetKey` auto-reset & copy details), `ToastStack.tsx` (stacked notifications, max 4, pause-on-hover/focus, `role="alert"`/`"status"`), `VaultView.tsx` (`#vault` inventory, deep-linked drawer + **Copy link**, 30 s auto-mask reveal, versions, bindings, leases & operations), `MoveToVaultModal.tsx` & `vaultHelpers.ts`, `StackYamlHistoryPanel.tsx` & `stackHistoryUtils.ts`, `UpdateTimeline.tsx`, `RecommendationsBar.tsx`, lazy-loaded `AiAssistantDrawer.tsx` (`Ctrl/⌘+J` + `useDialogA11y`) & `aiMessageFormat.ts`, `AiSettingsView.tsx` (`#ai` deep-linked tabs, MCP blocklist, `+ Add Provider`, links to `#access?tab=mcp`), `AiUsagePanel.tsx`, `VolumesAndNetworksViews.tsx` (`embedded` tab views inside `ResourcesView`), `LlmProvidersPanel.tsx`, `ScopeMatrixEditor.tsx` & `scopeUtils.ts`, and `SessionAndRbacPanels.tsx` |
| `src/index.css` | Tailwind layers plus **Luminous Glass** midnight-navy dark (`#060914` with GPU-composited `body::before` radial ambient glow) & frosted alabaster light (`#f4f7fc`) RGB variables (`--ink-*`, `--fg-*`, `--glass-*`), semantic status tokens (`--tone-*` / `.tone-*`), crisp `.card` (`rounded-2xl`, `transition-colors`, no per-card backdrop-blur repaint cost) and `.glass-chrome` surfaces, cyan-to-indigo gradient `.btn-primary`, `.btn` / `.badge` `max-w-full` guards, `.no-scrollbar` horizontal strip helper, inline `<code>` wrapping, glowing active nav pill, focus rings, thin scrollbars, and mobile touch tightening |
| `src/api.ts`, `src/types.ts` | Typed REST client (`reqBlob` with TOTP step-up loop, `api.vault.*`, `api.createSystemBackup`/`restoreBackup`); `CanonicalViewKey`, `LegacyViewKey`, and `ViewKey = CanonicalViewKey | LegacyViewKey` |
| `src/main.tsx` | React entry point: wraps `<App />` in `<ErrorBoundary scope="app">` and registers the service worker for installability |
| `public/` | `manifest.webmanifest`, `sw.js`, `theme-init.js` (pre-paint theme script without density, `#090b10` dark `theme-color`, externalized from `index.html` to satisfy `script-src 'self'` CSP, served `no-cache`), `icon.svg`, `icon-maskable.svg` — copied into `wwwroot` by Vite |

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
* **Stacked toasts & resilience boundaries.** `ToastStack` (`src/components/ToastStack.tsx`) renders up to 4 concurrent notifications (`slice(-4)`) and deduplicates identical `(text, tone)` messages within 1,500 ms. On a phone it spans the viewport width between 0.75rem margins; from `md` up it sits bottom-right at `24rem`. Each toast uses `role="alert"` (`aria-live="assertive"`) for errors or `role="status"` (`aria-live="polite"`) otherwise, pauses auto-dismiss on pointer hover or focus, animates via `animate-toastIn` / `animate-toastOut` (with `motion-reduce:animate-none`), defaults to 3.6 s (5.4 s for errors), and honors `durationMs = 0` for sticky PWA instructions at `z-[70]`. `<ErrorBoundary scope="app">` wraps the root app in `main.tsx`, and `<ErrorBoundary scope="view" resetKey=...>` wraps each main view in `App.tsx` with automatic reset on navigation plus Retry, Go to Dashboard, and Copy details.
* **WCAG dialog stack, skip link & accessible tabs.** `useDialogA11y` maintains a LIFO stack (`dialogStack`) so focus moves into newly opened dialogs, `Tab` / `Shift+Tab` stay trapped inside, `Escape` closes only the topmost dialog (honoring `event.defaultPrevented`), and focus returns to the prior trigger on close — shared across `Modal`, `ContainerInspector`, `CommandPalette`, `MoreSheet`, and `AiAssistantDrawer`. `Tabs` implements WAI-ARIA `role="tablist"` / `role="tab"`, `aria-selected`, roving `tabIndex`, and ArrowLeft/ArrowRight/Home/End keyboard switching. A "Skip to main content" link (`#main-content`) sits at the top of `App.tsx`.
* **Clickable surfaces & Portal Bento Grid / List layout.** Dashboard `StatTile`s navigate to the area they describe
  (Containers, Images, Proxy routes, Docker hosts, K8s clusters, Uptime/Settings); the Portal defaults to a responsive **Bento Grid** (`grid-cols-1 sm:grid-cols-2 xl:grid-cols-3`, persisted in `ehdm.portal.layout` with a `Grid | List` header toggle to switch back to aligned horizontal rows) inside collapsible category groups
  (persisted in `ehdm.portal.collapsedGroups` with an app-count badge). Each `PortalCard` features a deterministic colored glass `PortalAppIcon` (`h-10 w-10 rounded-xl`), glowing `StatusPill` badges, inline live sparklines (`ContainerLiveMiniCharts`), and compact action controls, plus an expandable detail panel when clicked.
* **Dedicated Updates page (`#updates`), Activity Log (`#audit`) & Recent Events.** **Updates** (`#updates`, top-level admin menu under `Platform` in `NAV`, shortcut `g u`, and clickable sidebar version badge) houses three dedicated tabs: **App Update** (`?tab=update`, `SelfUpdateSection` + `RecommendationsBar`), **Changelog** (`?tab=changelog`, backed by `GET /api/system/changelog`, synced automatically from GitHub `ehudhazan/DockManager` commits & releases), and **Update History** (`?tab=history`, `UpdateTimeline`), plus a header shortcut to **Update Alerts** (`#settings?tab=webhooks`). **Activity Log** (`#audit`, under `Observability`) stays focused on the live **Audit Log** (`GET /api/system/audit`, `/api/events/stream`, CSV/JSONL exports) and **Update History** (redirecting legacy `#audit?tab=self-update` / `#audit?tab=changelog` links to `#updates`). Every audit card/row shows a self-contained plain-English `Title`, `Category`, `Severity`, `Explanation`, and resolved `DisplayTarget` enriched on the server. `EventsDrawerModal` renders the same enriched title, category, readable target, explanation, and a direct button to `#audit`.
* **Built-in Secret Vault (`#vault`) & Env-to-Vault migration.** `VaultView.tsx` (accessible to Admins and non-admin users granted any `vault:*` RBAC scope via `canAccessVault`) exposes top-bar **Seal Vault** / **Unseal Vault** header actions and a unified lock-status banner (inline unseal trigger for AutoUnseal or `<form>` passphrase modal for `SealedMode`), deep-linked tabs (`?tab=`), search (including bound stack/service/container names) and scope/kind/drifted/expiring/unused filters, `Used By / Sync` stack & container badges directly in the secret list (desktop table & mobile cards), Create/Generate/Validate modal, and a deep-linked slide-over drawer (`?secret=<id>&secretTab=...`, with **Copy link**, 30 s auto-mask secret reveal, copy telemetry, versions/rollback, container bindings/drift sync, Tier 2 leases, and Operations: passphrase-protected `.ehvault` export/preview/restore, Seal/Unseal/SealedMode, KEK rotation, Dual-CA rollover, and Vault policy). `MoveToVaultModal.tsx` attaches one-click **Move Env Vars to Vault** into the `StacksView` toolbar, `.env & Vault secrets` tab, New Stack editor, 3-Way Converter, and pre-save plaintext-secret warning banner, while Settings → Backup & Restore adds passphrase-protected **All (System + Vault)** and **Vault Only** modes. See [Built-in Secret Vault](/project/vault.md).
* **Calm TopBar, semantic theme tokens, Access & SSO, and My Account.** Dark / Light / System themes use Linear/Vercel/Cloudflare `#090b10` dark and `#f8fafc` light RGB palettes paired with `--fg-*` text hierarchy and `--tone-*` semantic status tokens, synced with a single tuned enterprise spacing scale (no density toggle; `ui.defaultTheme` in `Settings → Display & System`). `TopBar` stays calm — keeping only Brand (sidebar collapse), Breadcrumb, Host switcher, `Search or jump… ⌘K` trigger, icon-only Events (`bell`), AI Assistant toggle, and the User Menu (which houses the Dark/Light/System theme selector, **My Account**, **Install app (PWA)**, **AI & Guardrails**, and Sign out). **AI & Guardrails** (`#ai`, deep-linked `?tab=`) houses Guardrails & Limitations (MCP tool blocklist), Usage & Tokens (`AiUsagePanel.tsx`), LLM Providers (BYOK, `LlmProvidersPanel.tsx`), and a quick link to `#access?tab=mcp`. **Access & SSO** (`#access`) consolidates **Users**, **Roles (RBAC)**, **Teams**, **Sessions** (admin revocation ledger), **SSO (OIDC & SAML)** (`?tab=sso`), and **MCP API Keys** (`?tab=mcp`). **My Account** (`#account`, available to all authenticated roles via the User Menu, Sidebar footer, and Mobile More sheet) holds personal **Change password**, **Passkeys**, **TOTP 2FA**, and **My Active Sessions**. `DashboardView` adds a top `RecommendationsBar` (`#account` / `#access?tab=mcp` deep-links) and Quick Jump strip.
* **Consolidated Resources view (`#resources`).** `ResourcesView` consolidates **Images & Registries** (`?tab=images`, `ImagesAndRegistriesView`), **Volumes** (`?tab=volumes`, including ephemeral-helper **Browse**, **Backup `.tar.gz`**, and step-up-guarded **Restore**), **Networks** (`?tab=networks`, `VolumesAndNetworksViews.tsx` with `embedded` prop), and interactive inline-SVG **Topology** (`?tab=topology`, `TopologyView.tsx` mapping Portal routes → Containers ↔ Networks ↔ Volumes) behind segmented tabs while preserving `#images`, `#volumes`, and `#networks` as deep-link hash aliases. Heavy feature views and modals (`VaultView`, `AiSettingsView`, `AiAssistantDrawer`, `TopologyView`, `ScheduledBackupPanel`, `StackGitOpsPanel`, `StackLogsModal`, `AppTemplatesModal`, `ScheduledCvePanel`, `KeyboardShortcutsModal`) are code-split via `React.lazy`.
* **Actionable Alert Center, Configurable State-Reflecting Menu, Fleet Mode, Log Superpowers & Keyboard Ergonomics.** `GET /api/system/alerts` returns `{ alerts, status }` — keeping real actionable issues (`degraded` stacks, down apps, expiring TLS certs, failed backups, pending users, High/Critical CVEs) in the TopBar bell while removing `vault-sealed` from bell alarms (since sealed is a normal security posture). Both the desktop `Sidebar` (expanded pills & collapsed dots) and mobile `MoreSheet` render user-configurable live indicators from `status` (persisted in `ehdm.menu.indicators` and editable under **Settings → Display & System**): **State & issue badges** (default ON: Vault `Sealed`/`Open`, Updates `New`, degraded Stacks, down Portal apps, pending Users, `TLS` expiry, Host errors `!`, Monitor high-load `>=85%`), **Live counters** (default OFF: running Containers, Stacks, Portal apps, Hosts), and **Live host CPU % on Monitor** (default OFF, reading `HostMetricsCollector.GetLatest` in-memory with zero extra overhead). The TopBar bell badge counts only **unread** alerts, and `EventsDrawerModal` adds per-alert **Mark read / Unread**, **Mark all read**, and **Show read (N)** controls persisted in `ehdm.alerts.read`. `ContainersView` supports an opt-in **All hosts** fleet toggle (`GET /api/containers?hostId=all`), `ContainerInspector` adds **Pause/Unpause**, **Rename**, live **Limits** (`/containers/{id}/update`), and log severity chips (`all`/`error`/`warn`/`5xx`), exclude filter, line wrap toggle, and **Explain with AI**. Global shortcuts add `?` (`KeyboardShortcutsModal`), `g` + view jump chords (`g p`, `g d`, `g c`, `g s`, `g r`, `g v`, `g m`, `g a`, `g u`, `g n`), and `Ctrl/⌘+S` inside `YamlEditor`.
* **Role clarity.** `RoleBadge` + `roleBlurb` describe Admin/Viewer/Pending; the top-bar user
  menu shows the role label and the desktop sidebar footer shows it as an icon-only badge inline
  with the username (its tooltip carries the `roleBlurb`), clicking the footer opens `#account`. Non-admins see Portal, Dashboard, and My Account (plus Secret Vault when granted `vault:*` scopes via `canAccessVault`) and are redirected away from admin-only views.
* **Human-readable values.** Use `formatBytes` for image sizes, disk totals, prune results and
  file listings, and `formatRelative` for created/last-seen timestamps; never show raw bytes.
* **Exec UX, persistent multi-tab terminals & WS downgrade.** `TerminalDrawer` keeps every open `TerminalPane` mounted (hiding inactive tabs or a collapsed drawer with CSS rather than unmounting them), so switching tabs or hiding the drawer never kills active shells or wipes scrollback. `TerminalPane` automatically downgrades `WebSocket → HTTP-SSE → HTTP-LongPoll` via `/api/terminal/sessions*` when WebSockets or SSE are blocked by enterprise proxies and displays a live `WS` / `HTTP-SSE` / `HTTP-Poll` badge in the tab bar. Each tab shows live/closed status, closed tabs offer **Reconnect**, the drawer toggles between compact (`55vh`) and expanded (`85vh`) heights, hiding active tabs shows a **Terminals (N)** pill in `TopBar`, and `MobileTouchBar` writes directly to the active terminal transport. Inspect offers a shell picker (`/bin/sh`, `/bin/bash`, `/bin/ash`, `/bin/busybox sh`) and the server replaces distroless "no shell" OCI errors with guidance to try another interpreter or use Files.
* **Container Inspector depth.** `ContainerInspector` displays the container's human name, status pill, top-right **Copy link** (`#containers?inspect=<id>&inspectTab=<tab>`) and close actions, and a second-row wrapping toolbar for **Export Compose**, **Recreate**, shell selector + **Exec**, **Audit**, and **Ask AI**. Every row and mobile card in `ContainersView` exposes a direct **Logs** button (`scrollText`) next to **Inspect** that opens `ContainerInspector` straight on the **Logs** tab. The drawer widens from `max-w-3xl` to `max-w-6xl` when viewing **Logs** (`max-h-[68vh]`). Its four tabs cover **Overview** (image, restart policy, networks, mounts, labels, and environment variables with automatic masking + reveal/copy for sensitive keys), **Stats & CVE**, **Logs** (tail selector `100`–`2000`, Pause/Resume with buffered count, Auto-scroll, Clear, Copy, `.log` download, timestamps toggle, and ANSI SGR color rendering), and **Files** (auto-loads `/`, clickable path breadcrumbs, file upload via `PUT /api/containers/{id}/archive`, and inline UTF-8 text preview/editor up to 512 KB). Modal focus/Escape lifecycle is governed by `useDialogA11y` so `Escape` closes only the topmost open modal.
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
* **Dashboard & Monitor density.** The Dashboard renders a compact 6-tile primary KPI strip (`StatTile compact` in a 2-up phone / 6-up desktop grid), a single-line clickable platform summary strip (Images, Proxy routes, Docker hosts, K8s clusters, Uptime), a horizontally scrollable Quick Jump bar, an always-visible `HostCpuChartCard` (persisted `1 Chart | Per CPU` toggle in `ehdm.cpuChartMode` displaying combined Total/User/System or per-core charts from `perCoreAvg` history + live `perCore`), plus a filterable/sortable container section (`Search`, `All`/`Running`/`Stopped`, `Sort`, deduplicated port pills via `dedupeStrings`, and sticky mobile expanded headers) and compact `Hosts` / `Network traffic` panels, feeding from `GET /api/system/dashboard`, `GET /api/hosts/{id}/metrics`, and `GET /api/hosts/{id}/metrics/history?range=15m`; see [Dashboard metrics & aggregation](/project/dashboard.md). `HostsView` renders Docker host cards above the collapsible `Connect a remote Docker engine` `Expand` guide (open by default only when `hosts.length === 0`) in a compact 2-column (`lg:grid-cols-2`) grid. `MonitorView` (`#monitor`) shares `HostCpuChartCard` (matching the `1 Chart | Per CPU` toggle), adds `MONITOR_REFRESH_PRESETS` (`Off`, `1s`, `2s`, `5s`, `10s`, `30s`, `1m`, `5m`), gates `EventSource` SSE strictly to `refresh > 0 && refresh <= 2 && !paused` (with interval throttling) and HTTP polling to `refresh > 0 && !paused` so `Off` freezes live updates while showing an explicit status badge (`Auto-refresh off` / `Paused` / `Live SSE` / `Auto` / `HTTP Poll`), tracks unique `selectedKpi` highlighting (separating **Memory** and **Swap** focus via an `All | Memory | Swap` toggle inside the Memory tab), uses a single-row scrollable `MONITOR_RANGES` strip (`1m`, `5m`, `15m`, `30m`, `1h`, `12h`, `1d`, `7d`, `1M`), and renders mobile cards (`sm:hidden`) for Host Processes.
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
* **Containers at a glance & tabbed live expansion.** On desktop, each container renders in a compact two-line row: line 1 shows the
  selection checkbox, expand chevron, clickable container name, status pill, and right-aligned compact
  (`min-h-0`) action buttons (Inspect, Exec, Restart, Start/Stop, and two-step **Remove**); line 2 shows
  image, status text, relative creation age, writable-layer size (`size=1` on the Docker list), and
  deduplicated published/exposed port badges (`dedupeStrings`). Above the list sit status filter pills (`All`/`Running`/`Stopped`/`Paused`),
  multi-select bulk actions (`Start`/`Stop`/`Restart`/`Remove`), and a **Run image** shortcut. Both
  `ContainersView` and `ContainerInspector` forward the selected `activeHost` (`hostId`) to stats, top, logs,
  files, exec and CVE scan calls. On narrow/mobile viewports (`< lg` on ContainersView, `< xl` on Dashboard), expanded container panels lock a sticky title bar (`sticky top-[52px] z-20`, showing container name, status pill, live `CPU % · RAM`, Inspect, and Hide) directly beneath the `h-[52px]` `TopBar`; `ContainerStatsPanel` organizes container details into segmented `Charts | Counters | Processes` tabs (adding `docker top` via `GET /api/containers/{id}/top` and a `1 Chart | Per CPU` toggle when `perCorePercent` is present, collapsing all-zero Network Issues, and omitting duplicate port lists when `hidePorts` is set).
* **Step-up TOTP confirmation.** When the signed-in user has TOTP enabled and triggers a destructive
  REST action (deleting stacks/stack Vault secrets/containers/images/registries/hosts/clusters/portal
  apps/webhooks/users/passkeys/MCP keys, pruning images, rotating keys, tearing down stacks or
  regenerating TLS certs), `api.ts` intercepts `403 { requiresStepUp: true }`, opens a global
  `StepUpTotpModal`, and retries with `X-EHDM-Totp`. Once confirmed, a 2-minute server window lets
  follow-up bulk items complete without re-prompting.
* **Access & SSO vs. My Account coverage.** Personal **Change password** (requiring current password + TOTP code when 2FA is active), TOTP 2FA setup/disable, hardware Passkeys, and **My Active Sessions** live under **My Account** (`#account`, accessible to all authenticated users). Tenant-wide SSO configuration — Google and Microsoft OIDC (with a Microsoft **Tenant ID** field), an `Enabled` toggle for SAML 2.0 SP, and a **SAML 2.0 Identity Provider** card managing `allowedSps` (`EntityId` + `https://` `AcsUrl`) — lives under **Access & SSO → SSO (OIDC & SAML)** (`#access?tab=sso`).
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
  the 3-way converter. On desktop (`lg+`), `StacksView` gives both the stack list sidebar and the selected-stack main panel independent vertical scroll containers (`lg:h-[calc(100dvh-11.5rem)]` with `lg:h-full lg:overflow-y-auto`); on mobile (`< lg`), `StacksView` switches to a Master→Detail flow (hiding the stack list once a stack is selected and showing a sticky `← Stacks` + stack `<select>` bar at `top-[52px]`). The Compose & `.env` editor is collapsible, the toolbar groups lifecycle (`Deploy`, `start`, `stop`, `restart`, `update`, `down`) above editing/history actions (`Save`, `Validate`, `Reload`, `Check updates`, `View logs`, `YAML history`, `Delete stack`), and `AutoUpdateConfig`, `StackSettingsConfig`, Update History, and the `3-way converter` stay collapsed behind `Expand` disclosures by default. Newly created stacks default to auto-update enabled weekly on Friday at `04:00` (`intervalMinutes: 10080`), and `StackSettingsConfig` (`PUT /api/stacks/{name}/settings`) configures `startDelayAfterRebootSeconds` (seconds or minutes) enforced by `StackRebootStartWorker` after a host reboot. In the stack list sidebar, each stack row replaces the wide state/auto-update pills with compact status, auto-update, container-issue (`hasContainerIssues` / `alertTriangle`), and error (`lastError` / `circleAlert`) icons (`stackStateMeta`) and adds a secondary summary line showing state, `serviceCount`, relative `lastDeployedAt`, update/rollback counts, any `containerIssueSummary`, and any `lastError`.
* **Kubernetes depth.** `KubernetesView` adds `RefreshControl`, a responsive 2-column/3-column filter bar, concise badged tabs (`Workloads`, `Networking`, `Resources`), collapsible `Import kubeconfig` (`Expand` open by default only when `clusters.length === 0`), **Workloads**
  (Pods with ready/restart counts and a **Logs** modal using `GET /api/clusters/{id}/pods/{ns}/{name}/logs`,
  plus Deployments whose Rollout/Scale actions use each deployment's own `metadata.namespace` even
  under **All namespaces** `*`), and **Networking** (`Services` and Gateway API `HTTPRoutes`).
* **Command palette & `/` search.** The top-bar button (`Ctrl/⌘+K`) opens the `CommandPalette` (governed by `useDialogA11y`); the palette supports `↑`/`↓`/`Enter`/`Esc` keyboard navigation and searches canonical views, deep-linked view tabs (`Resources → Images/Volumes/Networks`, `Activity & Updates → App Updates`, `Activity & Updates → Changelog (GitHub)`, `Access & SSO → SSO/MCP`, `Settings → Notifications & Webhooks`), actions (including Dark/Light/System theme switching), hosts, portal apps, stacks, and containers (Inspect/Exec). Pressing `/` outside an input focuses the active view's search box (`[data-search-input]`).
* **MCP key editor.** Access & SSO → MCP API Keys (`#access?tab=mcp`) opens a dialog with per-service **list / read / write / delete** checkboxes (a searchable service list, an *All services* row with per-action toggles, presets and `Unrestricted (*:*)`), shows the resulting scope string as copyable text, and after creation reveals the token in a copy dialog that stays until the admin clicks OK. Each key in the list shows its scopes as chips plus an **Enabled** toggle, an **Edit** dialog (rename, re-scope, enable/disable — no secret shown), **Rotate** (new one-time secret) and **Revoke**, and a callout explains how to point an MCP client at `/mcp`, that users are manageable over MCP **except Admin accounts**, and that the key **name** is what appears in the audit log; see [MCP server permissions & audit](/project/mcp.md).
* **Refresh control everywhere it matters.** A compact **Refresh** dropdown (Off / 1s / 5s / 10s / 30s /
  1m / 5m / 10m / 30m) replaces the old Live checkbox on the Portal, Dashboard, Containers, Stacks, Kubernetes and Images
  views; changing it applies immediately on input/selection (without waiting for blur, triggering an immediate refresh when set > 0, and syncing `usePersistentState` across mounted views), governs live stats streams and extended counter/network polls via `useStatsStream` and `refreshSeconds` (`ContainerLiveMiniCharts`, `ContainerStatsPanel`, `ContainerExtendedCounters`), and the defaults are editable in
  Settings → **Display & System** (`#settings?tab=system`, where server default theme is configured). The legacy 5 s/12 s timers are gone.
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
  Y-axis tick labels with horizontal dashed gridlines (`computeYAxisTicks`) and X-axis time ticks computed from the measured container width via `ResizeObserver` + `computeResponsiveMaxTicks` (`<= 3` ticks on narrow mobile plots up to `<= 6` on wide charts) via `computeXAxisIndices` / `formatAxisTimestamp` so `HH:MM:SS` labels never collide.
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
* **Settings, Push Notifications & App Updates.** Settings (`#settings`) organizes **General & TLS**, **Notifications** (`?tab=webhooks`, featuring **This Device — App Push Notifications** with 1-click browser/PWA `Notification` permission, `sw.js` `notificationclick` focus handler, SSE `push` stream delivery from `WebhookNotifier`, **Test push**, background-only toggle, and 18-event picker, PLUS external provider cards for Telegram Bot Token + Chat ID, ntfy, Gotify, Discord, Slack, and Generic HMAC with an 18-event categorized checklist and Edit/Enable/Pause/Test/Delete controls; `HostsView` links there from its header CTA), **Backup & Restore**, and **Display & System** under tabs. The Settings General & TLS section lists concise per-platform steps for trusting `ca.crt` (Windows / macOS / Linux / iOS / Android), warns to browse by hostname not IP, and configures **Let's Encrypt** automatic HTTPS — see [Let's Encrypt (ACME v2)](/project/lets-encrypt.md). App version checking, `KeepRollbackImages` (0–10, default 2), 1-click **Rollback**, step-up-guarded **Update now**, exact timestamps (`UpdateTimeline`), and daily/weekly/interval auto-update schedules live on the dedicated **Updates** page (`#updates`), alongside the live GitHub-synced **Changelog** tab (`#updates?tab=changelog`).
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

Desktop uses a 4-group sidebar (`Workspace`: Portal, Dashboard; `Workloads`: Stacks, Containers, Kubernetes, Resources, Secret Vault; `Observability`: Monitor, Activity & Updates; `Platform`: Hosts, Access & SSO, AI & Guardrails, Settings) built from the 13-item `NAV` array, plus non-sidebar **My Account** (`ACCOUNT_NAV_META`, `#account`). Deep-link routing lives in `src/routing.ts` (`parseHashRoute` / `serializeHashRoute` / `resolveViewTarget`), syncing canonical `#<view>?tab=...&host=...&inspect=...&inspectTab=...&stack=...&secret=...&secretTab=...&category=...&target=...` URLs with browser history (`hashchange` + `popstate`) and resolving legacy hash aliases (`#images`, `#volumes`, `#networks`, `#updates`, `#webhooks`, `#users`, `#security`) transparently. `Ctrl/⌘+K` opens the command palette.

# Mobile

A fixed bottom bar shows four primary destinations (`portal` displayed as **Portal**, `dashboard`, `containers`, `stacks`) inside `min-w-0` slots plus **More**, which opens an **All views** bottom
sheet (`MoreSheet`, governed by `useDialogA11y`) listing the admin **Active Docker host** selector (`#mobile-host-switch`), the 4 view groups in a `grid-cols-2 sm:grid-cols-3` card grid with `line-clamp-2` labels, **Ask AI**, **My Account**, **Theme** switching (`Dark`/`Light`/`System`), and **Install app (PWA)**. The bar respects `env(safe-area-inset-bottom)` and keeps 56px tap targets.
Wide tables switch to stacked mobile/tablet cards (`lg` = 1024 px for `ContainersView`, `VolumesView`, and `NetworksView`; `xl` = 1280 px for `DashboardView` container table, `ImagesAndRegistriesView`, and `AccessAndSsoView` user rows) so `768px`–`1024px` viewports with the `240px` sidebar never crush badges or spill columns off-screen, and the terminal drawer gains the
`MobileTouchBar`. On mobile, container cards (`SwipeableContainerCard`) use an opaque `bg-ink-850` foreground and keep inactive left/right action trays hidden when `offset === 0`, supporting touch swipe gestures
while preserving vertical scroll (`|dx| > |dy| * 1.2` axis lock and `touch-pan-y`): swipe right to
reveal **Start/Stop** and **Restart**; swipe left to reveal **Exec** and a two-step **Remove**
confirmation. The card wrapper clips with `overflow-x-clip`, omits inline CSS `transform` when `offset === 0`, and disables swipe (`disableSwipe`) while expanded so revealed trays never side-scroll and `position: sticky` headers stay pinned beneath the `h-[52px]` `TopBar`.

Horizontal drift is prevented with `overflow-x: clip` on both `body` and `main` (not `overflow-hidden` or nested `overflow-y-auto`, which would create a scroll container and break `position: sticky` view/card headers beneath `TopBar`). Both are belt and braces: the old blank side-scroll came from a
hidden info balloon parked off the right edge of `main`, which the portalled, viewport-clamped
balloon no longer does.

PC & mobile layout invariants (checked in headless Chromium via Playwright across `1440×900`, `1280×800`, `1024×768`, `768×1024`, `390×844`, and `360×800` across all 33 routes/sub-tabs, Monitor tabs, overlays, and Dark/Light modes with `0` DOM spill/clipping/overlap issues on **172** checks):

* **No side scroll or element spill** (`0px` horizontal overflow across `documentElement`, `.dm-main`, header, cards, and modals) on any view, with every `Expand` disclosure open, and inside every dialog. Only deliberate inner wrappers scroll sideways (`overflow-x-auto` tables inside `overflow-hidden` cards, `<pre>` log/YAML blocks, `MobileTouchBar`); `.dm-main .grid > * { min-width: 0; }`, `.dm-main :not(pre) > code { overflow-wrap: anywhere; }`, `.btn { max-w-full }`, `.btn > svg { flex-shrink: 0 }`, and `Section` `min-w-0 max-w-full` prevent blowout.
* **Responsive `TopBar` & mobile navigation:** At `768px` (`md`), `TopBar` shows the compact view label, bounded Host switcher (`max-w-[9.5rem]`), icon Search (`⌘K` tooltip), icon AI toggle, Events bell, and Role user-menu trigger; `lg` (`1024px`) expands the Host switcher (`12.5rem`), full Search field (`⌘K`), and `Ask AI` label; `xl` (`1280px`) adds Group breadcrumb + username. `MoreSheet` moves Host switching to mobile admins cleanly without squeezing headers.
* **Modal, StatusPill, StatTile & Expand wrapping:** `Modal` carries `min-w-0 max-w-full overflow-x-hidden` with `break-words [overflow-wrap:anywhere]` on `<h2>` so unbroken Vault/secret titles fit inside `360px` dialogs; `StatusPill` stays `shrink-0 whitespace-nowrap`; `StatTile` truncates long domains (`w-full truncate`); `Expand` keeps a `min-w-[11rem]` label track so action buttons wrap cleanly; `PortalCard` uses `xl:flex-wrap` so two-step confirm buttons never spill; `Sparkline` / `ContainerLiveMiniCharts` keep `awaiting samples…` single-line (`truncate`) inside compact tiles; and `CommandPalette` reads `Type a command or search…` cleanly on narrow phones.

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
