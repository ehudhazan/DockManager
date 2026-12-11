---
type: Reference
title: Portal visibility & ordering
description: How a published app is hidden from, revealed on, deleted from, or added in bulk to the portal catalogue, and how the manual SortOrder drives the order of the tiles within each category.
tags: [portal, landing, visibility, ordering, delete, candidates, bulk, api]
status: stable
generated: { by: opencode/antigravity, at: 2026-12-11T17:10:00Z }
sources:
  - id: program-cs
    resource: ../../src/eh.DockManager.Server/Program.cs
    title: Program.cs — /api/portal/landing and /api/portal/apps/reorder
  - id: yarp
    resource: ../../src/eh.DockManager.Server/Portal/YarpPortalProxy.cs
    title: YarpPortalProxy.cs — route generation
  - id: client
    resource: ../../src/eh.DockManager.Client/src/App.tsx
    title: App.tsx — PortalLandingView, PortalCard and PortalAppEditor
  - id: mcp
    resource: ../../src/eh.DockManager.Server/McpAndWebhooks/McpAndWebhookEngine.cs
    title: McpAndWebhookEngine.cs — delete_portal_app tool and portal access entries
  - id: candidates
    resource: ../../src/eh.DockManager.Server/Portal/PortalAppCandidates.cs
    title: PortalAppCandidates.cs — /api/portal/available, /api/portal/apps/bulk and PortalCandidateService
  - id: self
    resource: ../../src/eh.DockManager.Server/Portal/PortalSelf.cs
    title: PortalSelf.cs — the shared DockManager-self test used by the landing flag and both delete paths
  - id: kube
    resource: ../../src/eh.DockManager.Server/Kubernetes/KubeClusterService.cs
    title: KubeClusterService.cs — ListIngressesAsync and the cluster listing helpers
---

# Hiding an app

`PortalApp.Hidden` removes the app **from the landing list only** — the YARP route is still
generated, so `https://<subdomain>.<domain>` keeps working. This matches the label "hide from
portal" and is the opposite of the first implementation, which also dropped the route.[^yarp]

* `GET /api/portal/landing` omits hidden apps and enforces `PortalAuthMode`: `Sso` apps are
  returned only when authenticated (and `Admin` apps only to admins), and internal `ContainerName`/
  `TargetPort` fields are omitted for non-admin callers. A fault-tolerant 3-second cached lookup
  against the local Docker socket attaches `containerState` (`"running"`, `"exited"`, `"paused"`,
  etc.) so cards show a live status badge (displaying `sleeping` for exited `scale-0` apps) without
  requiring N concurrent SSE streams or leaking container names to Viewers. An administrator can add
  `?includeHidden=true` to reveal hidden apps; every returned app carries its `hidden` flag.
* `PUT /api/portal/apps`, `POST /api/portal/apps/bulk`, and MCP `save_portal_app` reject any
  `ExternalUrl` that is not an `http://` or `https://` URL (blocking `javascript:` and other
  schemes), and `ServerlessWakeMiddleware` runs after authentication/authorization so unauthenticated
  callers cannot wake protected containers or trigger Wake-on-LAN broadcasts.
* The Portal view has a **Show hidden** toggle (admins). Hidden cards render dimmed with a
  `hidden` badge, and each card has a hide/unhide (eye) button plus the editor toggle.
* `PrecompressedStaticMiddleware` consults `PortalHostHelper.ShouldBypassStaticFiles` so requests
  matching a subdomain/hyphenated host route or an active `portal-path-<app>` YARP route bypass
  the SPA `index.html` fallback and reach `ServerlessWakeMiddleware` and `MapReverseProxy()`.
* `PortalProxyConfigurator` serializes YARP rebuilds, resolves container upstreams via shared
  Docker network DNS, published host `PublicPort` (remote host IP or local Docker gateway), or
  container IP using `TargetScheme` (`http` or `https`, defaulting to `http` / port `80` or `443`
  for `https`), honors per-app `IgnoreSslErrors` (`DangerousAcceptAnyServerCertificate`, default
  `false`), applies an optional `ExpectedHost` `Host` header transform on both path and host
  routes, and rewrites root-relative `Location` redirects on `portal-path-*` routes to preserve
  `/<app>`.
* `GET /api/portal/landing` returns `TargetScheme`, `IgnoreSslErrors`, and `ExpectedHost` only to
  admin callers (matching `TargetPort` and `ContainerName`), returns `DisableOpen`, `CreatedAt`, and
  `UpdatedAt` for all visible apps (matching `list_portal_apps` over MCP), and `PortalAppEditor`
  groups the proxy fields under **Proxy settings** (`Target protocol`, `Target port`, `External URL`,
  `Expected host`, and `Ignore SSL validation errors`) alongside a **Disable Open button** toggle.
  `PortalCard`'s expanded info panel displays **Created** and **Modified** timestamps
  (`formatExactTimestamp` + relative hint); `SqliteWalStore.UpsertPortalAppAsync` preserves
  `CreatedAt` across updates and subdomain renames, and `PortalDiscoveryService.ReconcileAsync`
  skips no-op upserts when an auto-discovered app's fields are unchanged so `UpdatedAt` reflects real
  modifications rather than every 30-second reconcile tick.
* The editor toggle reads "Hide from the portal" with an explanatory hint.
* Hiding is not a pure visibility toggle at the data layer: `PUT /api/portal/apps` forces
  `Manual = true`, so using the card's hide button on an auto-discovered app converts it to a
  manual row (after which discovery no longer overwrites it). The Portal toast now explicitly notes
  this when hiding an auto-discovered app.

# Deleting an app

Deletion removes the `PortalApps` row and rebuilds the proxy config. It is exposed as the
admin-only `DELETE /api/portal/apps/{subdomain}` and the MCP tool `delete_portal_app`
(`portal:delete`).[^program-cs][^mcp]

* Each Portal card has a **Delete** button in its action row (admins, two-step confirm), and the
  Edit dialog's **Delete** button is offered for **every** app except DockManager itself — the
  previous `manual`-only guard is gone.[^client]
* **DockManager's own entry is protected everywhere.** One rule, `PortalSelf.IsSelf(app)`
  (`PortalSelf.cs`), matches DockManager's own container by `EHDM_SELF_CONTAINER`, the container id
  against `Environment.MachineName`, or the container name. `GET /api/portal/landing` flags that
  entry `self: true` and drives its base-domain URL, and the Portal omits the Delete button on the
  card and in the editor, which instead reads "DockManager's own entry — it can't be deleted from
  here." The protection is also enforced **server-side**: `DELETE /api/portal/apps/{subdomain}`
  returns **`409`** and the MCP `delete_portal_app` tool returns **`-32003`** when the target is the
  self entry, so no call can remove the management interface. (Auto-discovery would re-create the
  entry within 30 s anyway.)[^program-cs][^self][^mcp][^client]
* **A delete of an auto-discovered app is not durable.** `PortalDiscoveryService` reconciles
  every 30 seconds (and on Docker events), and `ReconcileAsync` re-creates any container that
  still exposes a portal unless a `Manual` row already exists, so a deleted auto-discovered app
  returns within ~30 s. To remove one permanently, stop exposing it (drop `eh.portal.enable` /
  `eh.portal.*` labels or stop the container) or **hide** it instead. Only manually-added apps
  (external links and API/MCP-created rows whose container is not exposing a portal) stay deleted.
* **Internal ephemeral containers are excluded and vanished auto-discovered apps are pruned.**
  `SelfUpdateService.BuildUpdaterConfig` labels detached self-update containers
  (`eh-dockmanager-updater-*`) with `eh.portal.enable=false` and
  `eh.dockmanager.internal=self-updater`, and `DockerHostMountHelper` labels short-lived mount-stat
  helper containers (`eh-dockmanager-mstat-*`) with `eh.portal.enable=false` and
  `eh.dockmanager.internal=host-mount-helper`. `PortalSelf.IsInternalEphemeralContainer` also filters
  out `eh-dockmanager-updater-*`, `eh-dockmanager-mstat-*`, `*__old_*` pre-cutover backup renames,
  and any `eh.dockmanager.internal` container in both `PortalDiscoveryService.ShouldExpose` and
  `PortalCandidateService.ForDockerHostAsync`.
  After each reconcile cycle, `PortalDiscoveryService.ReconcileAsync` prunes stale
  `AutoDiscovered && !Manual` portal rows whose container vanished on a successfully reconciled host
  (or matches an internal ephemeral updater name), so lingering updater tiles clean themselves up
  automatically.

# Ordering apps

Order is data-driven by `PortalApp.SortOrder`; `GetPortalAppsAsync` returns
`ORDER BY SortOrder, Name`.[^program-cs]

* `POST /api/portal/apps/reorder` takes `{ "order": ["sub1", "sub2", …] }` and assigns
  `SortOrder = index` to each, then rebuilds the proxy routes. It never flips an auto-discovered
  app to `manual` (unlike `PUT /api/portal/apps`, which does).
* Portal cards support HTML5 drag-and-drop reordering within the same category on desktop in
  addition to the accessible **move earlier / move later** buttons (admins), both persisting via
  `POST /api/portal/apps/reorder`. When more than one category exists, category filter chips (`All`
  plus each category) let users narrow the grid, `/` focuses the search input, and **More info**
  includes a one-click **Copy URL** button.
* The client groups tiles by `category` and lists categories **alphabetically** as collapsible groups (persisted in `ehdm.portal.collapsedGroups` alongside the collapsible **App Portal** header controls in `ehdm.portal.controlsOpen`); the order
  inside a category is the stored `SortOrder`.
* `PortalProxyLogService` ([`YarpPortalProxy.cs`](../../src/eh.DockManager.Server/Portal/YarpPortalProxy.cs)) records up to 250 recent reverse-proxy requests per app in memory inside `ServerlessWakeMiddleware`, exposed to admins via `GET`/`DELETE /api/portal/apps/{subdomain}/logs` and a **Proxy logs** modal on each Portal card.
* `PortalAppIconService` ([`YarpPortalProxy.cs`](../../src/eh.DockManager.Server/Portal/YarpPortalProxy.cs)) serves `GET /api/portal/apps/{subdomain}/icon` (enforcing per-app `PortalAuthMode` and caching hits for 10 minutes), fetching `/favicon.ico` or `<link rel="icon">` from the app's resolved YARP proxy upstream (`TargetScheme`, `TargetPort`, `ExternalUrl`, `ExpectedHost`, `IgnoreSslErrors`), so `PortalCard` defaults to the app's proxy target icon when `Icon` is blank and falls back to the initial letter on 404/error.
* On `PortalCard`, the 36×36 px app icon (`PortalAppIcon` in [`ui.tsx`](../../src/eh.DockManager.Client/src/ui.tsx)) reuses the single `getPortalOpenMeta` computation (`utils.ts`): when openable it renders as an accessible `<a href={openHref} target="_blank" rel="noopener noreferrer" aria-label="Open …">` with a focus ring, `stopPropagation()` (never toggling card expansion), and pointer-movement/drag click suppression (≥ 4 px threshold); when `self`, `disableOpen`, missing URL, or non-http(s), it stays a non-interactive `<div>` with the same explanatory `title` as the disabled Open button.
* Because every app is created with `SortOrder = 0`, the pre-existing behaviour was alphabetical
  by name until an admin reorders. To move an app to another group, edit its `Category`.

# Adding apps in bulk

The Portal's **Add available** button opens a dialog that loads one connected host's apps and lets
an administrator search, multi-select and inline-edit them before creating them all at once as
manual apps.[^candidates][^client]

* `GET /api/portal/available?hostId=<id>` lists a Docker host's containers; `?clusterId=<id>` lists
  a Kubernetes cluster's **public** Services (LoadBalancer, or NodePort with an external address),
  Ingresses and Gateway API HTTPRoutes.[^kube] Each candidate carries a suggested name, subdomain,
  category and target (`targetPort` for containers, `externalUrl` for Kubernetes) plus a `present`
  flag when that container, URL or subdomain is already in the catalogue. Both the app editor and
  bulk-add dialog present this slug as a `/route` field showing the live `https://<portalDomain>/<route>`
  URL, and `PUT /api/portal/apps` strips leading/trailing `/` characters.
* `POST /api/portal/apps/bulk` creates a batch in one call: every entry is written as a `Manual`
  app (`AutoDiscovered = false`), the proxy config is rebuilt once, and the batch is audited as
  `portal.bulk_add`. If any subdomain is empty/invalid or already taken — by the catalogue or by an
  earlier item in the same batch — the whole batch is rejected with `409` and a `conflicts` list,
  so nothing is half-added.
* Kubernetes candidates are stored as **external-URL** apps (`ResolveAddress` returns `ExternalUrl`),
  so the portal still proxies `https://<subdomain>.<domain>` to the Service address or the
  Ingress/HTTPRoute host. Docker candidates keep `ContainerName` + `TargetPort` and proxy to
  `http://<container>:<port>`, the same shape auto-discovery produces.
* The candidate builder reuses the discovery helpers (`ResolveSubdomain`/`ResolvePort`/`Slug`, now
  `internal static` on `PortalDiscoveryService`), so a hand-picked candidate looks like a
  discovered one.

# Related

* [UI & UX conventions](/project/ui-ux.md) — the Portal card actions and editor.
* [Operation guards across UI, MCP and server](/project/operation-guards.md) — the self-delete guard is the worked example.
* [Server identity & hostname settings](/project/server-identity.md) — the domain the tiles link to.
* [Delivered implementation](/project/implementation-status.md) — endpoints and tests.

[^program-cs]: Program.cs — /api/portal/landing and /api/portal/apps/reorder
[^yarp]: YarpPortalProxy.cs — route generation
[^client]: App.tsx — PortalLandingView, PortalCard and PortalAppEditor
[^mcp]: McpAndWebhookEngine.cs — delete_portal_app tool and portal access entries
[^candidates]: PortalAppCandidates.cs — /api/portal/available, /api/portal/apps/bulk and PortalCandidateService
[^kube]: KubeClusterService.cs — ListIngressesAsync and the cluster listing helpers
[^self]: PortalSelf.cs — the shared DockManager-self test used by the landing flag and both delete paths
