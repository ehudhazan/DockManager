# DockManager — Capability Gap Map (`GAPMAP.md`)

Generated as part of **Phase 0 (P0.1–P0.3)** of [`UPDATE_PLAN.md`](UPDATE_PLAN.md).

---

## 1. Entry-Point Map (P0.1)

| Surface | File | Entry Points / Structure |
|---|---|---|
| **MCP Tool Registry & Dispatcher** | [`src/eh.DockManager.Server/McpAndWebhooks/McpAndWebhookEngine.cs`](src/eh.DockManager.Server/McpAndWebhooks/McpAndWebhookEngine.cs) | `McpServer.BuildToolCatalog()` (`L1538+`) defines tool schemas (`("tool_name", Tool(...))`); `McpServer.ToolPermissions` (`L1459+`) maps each tool to `(resource, action, targetArg)`; `McpServer.CallToolAsync()` (`L370+`) dispatches `tools/call`. |
| **Minimal-API Endpoint Groups** | [`src/eh.DockManager.Server/Program.cs`](src/eh.DockManager.Server/Program.cs) | `auth` (`/api/auth`, `L645`), `security` (`/api/security`, `L983`), `users` (`/api/users`, `L1135`), `mcpKeysGroup` (`/api/mcp/keys`, `L1217`), `system` (`/api/system`, `L1282`), `stacks` (`/api/stacks`, `L1527`), `containers` (`/api/containers`, `L2070`), `images` (`/api/images`, `L2294`), `registries` (`/api/registries`, `L2327`), `hosts` (`/api/hosts`, `L2359`), `clusters` (`/api/clusters`, `L2438`), `portal` (`/api/portal`, `L2531`), `webhooks` (`/api/webhooks`, `L2766`), plus `app.Map*` for `/api/saml/idp/*`, `/api/events/stream`, `/ws/exec/{id}`, `/ws/k8s-exec/{clusterId}/{ns}/{pod}`, and `/mcp`. |
| **SPA API Client** | [`src/eh.DockManager.Client/src/api.ts`](src/eh.DockManager.Client/src/api.ts) | `export const api = { ... }` (`L102–L441`) wrapping `req`/`reqText`/`get`/`post`/`put`/`del` with automatic TOTP step-up retry (`setStepUpHandler`). |
| **SPA Views & Components** | [`src/eh.DockManager.Client/src/App.tsx`](src/eh.DockManager.Client/src/App.tsx) | Single-page React 19 app consuming `api.*` across Portal, Dashboard, Stacks, Containers, Images/Disk, Hosts, Clusters, Activity Logs (`#audit`), Security, Users, and Settings. |

---

## 2. Summary Counts (P0.3)

| Metric | Value | Notes |
|---|---|---|
| **Total API / WS routes in `Program.cs`** | **129** | 127 HTTP routes (including `GET`/`POST /mcp`) + 2 WebSocket routes (`/ws/exec/{id}`, `/ws/k8s-exec/{clusterId}/{ns}/{pod}`). Excluding `/mcp` transport itself: **127** functional routes. |
| **Total MCP tools in `McpAndWebhookEngine.cs`** | **60** | Up from 54 at the time of the initial audit (`delete_host`, `delete_cluster`, `list_k8s_httproutes`, `get_k8s_pod_logs`, `save_stack_secret`, `validate_stack` were already added). |
| **Existing functional routes exposed via MCP** | **~58 / 127 (45.7%)** | Counting distinct functional endpoints mapped to at least one of the 60 MCP tools (excluding auth/session/user/key endpoints that are out of scope, 58 of ~96 in-scope endpoints = **60.4%**). |

### Rows per Owner

| Owner | Count | Meaning |
|---|---|---|
| `covered` | 48 | Endpoint + MCP tool + GUI control all exist |
| `expose` | 32 | Endpoint exists (most have GUI), missing MCP tool (Phase 1) |
| `shape-fix` | 6 | Endpoint + MCP tool exist, need parameter/pagination/ring improvements (Phase 2) |
| `new feature` | 24 | Missing backend + MCP + GUI (Phases 4 & 5) |
| `out-of-scope` | 20 | Auth/session/passkey/TOTP/user-management/MCP-key-management endpoints |

---

## 3. Capability Matrix (P0.2)

### 3.1 Containers & Images

| Capability | Endpoint Exists? | MCP Tool? | GUI Control? | Owner | Plan ID |
|---|---|---|---|---|---|
| List containers | `GET /api/containers` | `list_containers` (needs pagination/filter) | Yes (ContainersView) | `shape-fix` | P2.3 |
| Inspect container | `GET /api/containers/{id}` | `get_container` | Yes (ContainerInspector) | `covered` | — |
| Create/run container | `POST /api/containers` | `create_container` | Yes (`api.runImage`) | `covered` | — |
| Container lifecycle action | `POST /api/containers/{id}/action` | `container_action` | Yes | `covered` | — |
| Container logs | `GET /api/containers/{id}/logs` | `get_container_logs` (needs filters) | Yes (`api.logsUrl`) | `shape-fix` | P2.2 |
| Container exec | `WS /ws/exec/{id}` | `exec_command` (needs env/workdir/user/timeout/stdin) | Yes (xterm.js) | `shape-fix` | P2.1 |
| Container live stats | `GET /api/containers/{id}/stats` | **No** | Yes (`api.statsUrl`) | `expose` | P1.1 |
| Container metrics history | `GET /api/containers/{id}/metrics` | **No** | Yes (`api.containerMetrics`) | `expose` | P1.2 |
| Container network history | `GET /api/containers/{id}/network` | **No** | Yes (`api.containerNetwork`) | `expose` | P1.3 |
| Container CVE scan | `POST /api/containers/{id}/cve-scan` | **No** | Yes (`api.cveScan`) | `expose` | P1.4 |
| Export container as compose | `POST /api/containers/{id}/export-compose` | **No** | Yes (`api.exportCompose`) | `expose` | P1.5 |
| List container files | `GET /api/containers/{id}/archive` | `list_container_files` | Yes (`api.archiveList`) | `covered` | — |
| Read/download container file | `GET /api/containers/{id}/archive/file` | `read_container_file` (text); missing `download_container_file` (base64) | Yes (`api.archiveFileUrl`) | `expose` | P1.7 |
| Write/upload container file | `PUT /api/containers/{id}/archive` | **No** | Yes (`api.uploadArchiveFile`) | `expose` | P1.6 |
| Recreate container | **No** | **No** | **No** | `new feature` | P4.4 |
| List images | `GET /api/images` | `list_images` (needs pagination/filter) | Yes (ImagesView) | `shape-fix` | P2.3 |
| Inspect image | `GET /api/images` (filtered) | `get_image` | Yes | `covered` | — |
| Pull image | `POST /api/images/pull` | `pull_image` | Yes (`api.pullImageStream`) | `covered` | — |
| Remove image | `DELETE /api/images/{id}` | `remove_image` | Yes (`api.removeImage`) | `covered` | — |
| Prune unused images | `POST /api/images/prune` | `prune_unused_images` | Yes (`api.pruneImages`) | `covered` | — |
| Build image | **No** | **No** | **No** | `new feature` | P4.3 |
| Tag image | **No** | **No** | **No** | `new feature` | P4.3 |
| Push image | **No** | **No** | **No** | `new feature` | P4.3 |

### 3.2 Docker Volumes & Networks

| Capability | Endpoint Exists? | MCP Tool? | GUI Control? | Owner | Plan ID |
|---|---|---|---|---|---|
| List volumes | **No** | **No** | **No** | `new feature` | P4.1 |
| Inspect volume | **No** | **No** | **No** | `new feature` | P4.1 |
| Create volume | **No** | **No** | **No** | `new feature` | P4.1 |
| Remove volume | **No** | **No** | **No** | `new feature` | P4.1 |
| Prune volumes | **No** | **No** | **No** | `new feature` | P4.1 |
| List networks | **No** | **No** | **No** | `new feature` | P4.2 |
| Inspect network | **No** | **No** | **No** | `new feature` | P4.2 |
| Create network | **No** | **No** | **No** | `new feature` | P4.2 |
| Connect container to network | **No** | **No** | **No** | `new feature` | P4.2 |
| Disconnect container from network | **No** | **No** | **No** | `new feature` | P4.2 |
| Remove network | **No** | **No** | **No** | `new feature` | P4.2 |

### 3.3 Stacks & Registries

| Capability | Endpoint Exists? | MCP Tool? | GUI Control? | Owner | Plan ID |
|---|---|---|---|---|---|
| List stacks | `GET /api/stacks` | `list_stacks` (needs pagination/filter) | Yes (StacksView) | `shape-fix` | P2.3 |
| Get stack | `GET /api/stacks/{name}` | `get_stack` | Yes | `covered` | — |
| Validate stack YAML | `POST /api/stacks/validate` | `validate_stack` | Yes | `covered` | — |
| Save stack | `PUT /api/stacks/{name}` | `save_stack` (needs `hostId` / revision) | Yes | `shape-fix` | P2.4 |
| Delete stack | `DELETE /api/stacks/{name}` | `delete_stack` | Yes | `covered` | — |
| Deploy stack | `POST /api/stacks/{name}/deploy` | `deploy_stack` | Yes | `covered` | — |
| Stack action (start/stop/restart/down) | `POST /api/stacks/{name}/action` | `stack_action` | Yes | `covered` | — |
| Stack auto-update config | `PUT /api/stacks/{name}/autoupdate` | `set_stack_autoupdate` | Yes | `covered` | — |
| Stack reboot delay settings | `PUT /api/stacks/{name}/settings` | **No** (optional follow-up) | Yes (`api.setStackSettings`) | `expose` | — |
| Convert docker run / compose→k8s | `POST /api/stacks/convert/*` | `convert_docker_run`, `convert_compose_to_k8s` | Yes | `covered` | — |
| Import stack from URL | `POST /api/stacks/import` | **No** | Yes (`api.importStack`) | `expose` | P1.8 |
| Get stack stats | `GET /api/stacks/{name}/stats` | **No** | Yes (`api.stackStats`) | `expose` | P1.9 |
| List stack secrets | `GET /api/stacks/secrets` | **No** | Yes (`api.stackSecrets`) | `expose` | P1.10 |
| Save stack secret | `POST /api/stacks/secrets` | `save_stack_secret` | Yes | `covered` | — |
| Delete stack secret | `DELETE /api/stacks/secrets/{name}` | **No** | Yes (`api.deleteSecret`) | `expose` | P1.11 |
| List/save/delete registries | `GET/POST/DELETE /api/registries` | `list_registries`, `save_registry`, `delete_registry` | Yes | `covered` | — |

### 3.4 Portal & Webhooks

| Capability | Endpoint Exists? | MCP Tool? | GUI Control? | Owner | Plan ID |
|---|---|---|---|---|---|
| List portal apps | `GET /api/portal/apps` | `list_portal_apps` (needs pagination/filter) | Yes | `shape-fix` | P2.3 |
| Save portal app | `PUT /api/portal/apps` | `save_portal_app` | Yes | `covered` | — |
| Delete portal app | `DELETE /api/portal/apps/{subdomain}` | `delete_portal_app` | Yes | `covered` | — |
| Refresh portal routes | `POST /api/portal/refresh` | `refresh_portal` | Yes | `covered` | — |
| List portal candidates | `GET /api/portal/available` | **No** | Yes (`api.portalCandidates`) | `expose` | P1.12 |
| Bulk add portal apps | `POST /api/portal/apps/bulk` | **No** | Yes (`api.bulkAddPortalApps`) | `expose` | P1.13 |
| Reorder portal apps | `POST /api/portal/apps/reorder` | **No** | Yes (`api.reorderPortalApps`) | `expose` | P1.14 |
| Get/clear portal app proxy logs | `GET/DELETE /api/portal/apps/{subdomain}/logs` | **No** | Yes (`api.portalAppLogs`) | `expose` | P1.15 |
| Get portal landing | `GET /api/portal/landing` | **No** | Yes (`api.landing`) | `expose` | P1.16 |
| List/save/delete/test webhooks | `GET/POST/DELETE /api/webhooks*` | `list_webhooks`, `save_webhook`, `delete_webhook`, `test_webhook` | Yes | `covered` | — |

### 3.5 Hosts & Kubernetes Clusters

| Capability | Endpoint Exists? | MCP Tool? | GUI Control? | Owner | Plan ID |
|---|---|---|---|---|---|
| List/save/delete/test/wake hosts | `GET/POST/DELETE /api/hosts*` | `list_hosts`, `save_host`, `delete_host`, `test_host`, `wake_host` | Yes | `covered` | — |
| Enroll host agent | `POST /api/hosts/agent/enroll` | **No** | Yes (`api.enrollAgent`) | `expose` | P1.18 |
| List/save/delete clusters | `GET/POST/DELETE /api/clusters*` | `list_clusters`, `save_cluster`, `delete_cluster` | Yes | `covered` | — |
| Test cluster | `POST /api/clusters/{id}/test` | **No** | Yes (`api.testCluster`) | `expose` | P1.19 |
| List K8s namespaces/pods/deployments/services/httproutes | `GET /api/clusters/{id}/*` | `list_k8s_*` (needs pagination/filter) | Yes | `shape-fix` | P2.3 |
| K8s pod logs | `GET /api/clusters/{id}/pods/{ns}/{name}/logs` | `get_k8s_pod_logs` | Yes | `covered` | — |
| K8s restart/scale deployment, apply manifest | `POST /api/clusters/{id}/*` | `restart_k8s_deployment`, `scale_k8s_deployment`, `apply_k8s_manifest` | Yes | `covered` | — |
| K8s breadth (statefulsets, daemonsets, jobs, cronjobs, configmaps, secrets metadata, ingresses, nodes, PVCs, events, delete pod/deploy, restart statefulset, set deployment image) | **No** | **No** | **No** | `new feature` | P4.7 |

### 3.6 System, Security, Events & Host Monitor

| Capability | Endpoint Exists? | MCP Tool? | GUI Control? | Owner | Plan ID |
|---|---|---|---|---|---|
| System info | `GET /api/system/info` | **No** | Yes (`api.systemInfo`) | `expose` | P1.21 |
| System health | `GET /api/system/health` | **No** | Yes (`api.health`) | `expose` | P1.22 |
| System dashboard | `GET /api/system/dashboard` | **No** | Yes (`api.dashboard`) | `expose` | P1.23 |
| System network | `GET /api/system/network` | **No** | Yes (`api.network`) | `expose` | P1.24 |
| System settings | `GET/PUT /api/system/settings` | `get_settings`, `update_settings` (already exposed!) | Yes | `covered` | P1.25 |
| Regenerate SSL certificate | `POST /api/system/ssl/regenerate` | **No** | Yes (`api.sslRegenerate`) | `expose` | P1.26 |
| Download CA certificate | `GET /api/system/ssl/download` | **No** | Yes (`api.sslDownloadUrl`) | `expose` | P1.27 |
| ACME settings & issue | `GET/PUT /api/system/acme`, `POST /issue` | **No** | Yes (`api.acmeSettings`, `saveAcme`, `issueAcme`) | `expose` | P1.28–P1.29 |
| Self-update settings, check, apply | `GET/PUT /api/system/self-update`, `POST /check`, `/apply` | **No** | Yes (`api.selfUpdateStatus`, `saveSelfUpdate`, `checkSelfUpdate`, `applySelfUpdate`) | `expose` | P1.30–P1.31 |
| OIDC provider config | `GET/PUT /api/security/oidc/{provider}` | **No** | Yes (`api.oidcProvider`, `saveOidcProvider`) | `expose` | P1.32 |
| SAML SP config | `GET/PUT /api/security/saml/sp` | **No** | Yes (`api.samlSp`, `saveSamlSp`) | `expose` | P1.33 |
| SAML IdP config | `GET/PUT /api/security/saml/idp` | **No** | Yes (`api.samlIdp`, `saveSamlIdp`) | `expose` | P1.34 |
| List audit logs | `GET /api/system/audit` | `list_audit` (needs actor/action/from/to/offset) | Yes (`AuditLogsView`) | `shape-fix` | P2.5 |
| Event ring + recent events | `GET /api/events/stream` (SSE only) | **No** | **No** | `shape-fix` | P2.6 |
| Event persistence (SQLite 7d) | **No** | **No** | **No** | `new feature` | P4.5 |
| Backup / restore | **No** | **No** | **No** | `new feature` | P4.6 |
| Host metrics & Monitor (`IHostMetricsSource`, parsers, collector, retention, API, SSE, MCP, GUI, alerts, Glances decommission) | **No** | **No** | **No** | `new feature` | P5.1–P5.10 |

### 3.7 Out of Scope (Auth, Users, MCP Keys)

- `/api/auth/*` (19 endpoints: login, logout, password, totp, passkeys, oidc challenge, saml2 sp metadata/login/acs) — `out-of-scope`
- `/api/saml/idp/metadata`, `/api/saml/idp/sso` — `out-of-scope`
- `/api/users/*` (6 endpoints) & `/api/mcp/keys/*` (5 endpoints) — `out-of-scope` (note: MCP already has `list_users`/`get_user`/`create_user`/`update_user`/`delete_user` for non-admin users, which are left untouched).
