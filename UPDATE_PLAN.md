# DockManager — MCP + GUI Completion Plan

**Status:** revision 2 — Phases 0–4, 5.1–5.9, and Phase 6 (P6.1–P6.20) complete (142 MCP tools, HostCapabilities invariant enforced, HostRoot compose defaults + Monitor fallback banner, route-vs-tool CI guard). Only P5.10 (Glances decommission) remains gated on the 7-day parity window.  
**Re-measure before executing:** tool counts and container facts below are dated observations, not constants.  
**Scope:** close every capability gap in DockManager's MCP server and web UI, add a native host-stats screen that retires the Glances container, and fix the shape problems that make existing tools unusable for real operations.  
**Out of scope:** user account management (create/update/delete/approve, pending approvals, roles, MCP API keys).

---

## Progress Summary

| Phase | Status | Completed / Total | Notes |
|---|---|---|---|
| Phase 0 — Discovery and inventory | `done` | 3 / 3 | `GAPMAP.md` created; 129 routes, 60 existing MCP tools |
| Phase 1 — Expose what already exists | `done` | 34 / 34 | 97 total MCP tools; Test 26 passes |
| Phase 2 — Shape fixes | `done` | 6 / 6 | 98 total MCP tools; Test 27 passes |
| Phase 3 — GUI parity | `done` | 9 / 9 | Export YAML download, typed host delete, SSO test-connection; K8s breadth UI pairs with P4.7 |
| Phase 4 — Product gaps | `done` | 7 / 7 | Volumes, networks, image build/tag/push, container recreate, SQLite events, backup/restore, K8s breadth; 128 MCP tools; Test 28 passes |
| Phase 5 — Host stats page (replaces Glances) | `in_progress` | 9 / 10 | P5.1–P5.9 done (136 MCP tools, Test 29 passes); P5.10 gated on 7-day Glances parity window |
| Phase 6 — Close the last exposure gaps + defects | `done` | 20 / 20 | 142 MCP tools, UI MCP scope picker updated, HostCapabilities invariant (P6.18), HostRoot compose defaults & Monitor banner (P6.19), route-vs-tool CI guard (P6.20); Tests 30 & 31 pass |

Status legend: `[ ]` pending · `[~]` in progress · `[x]` done · `[-]` skipped/blocked

---

## 1. Target state

DockManager exposes **117 MCP tools** as of 2026-12-01 18:55 UTC (measured against the live `/mcp` endpoint — re-measure before executing). Phases 1–5 of this plan have landed: the tool surface covers stacks, containers, images, portal, hosts, clusters, system/security, Kubernetes breadth, event history and host metrics, and the UI has Monitor, Volumes, Networks and Backup surfaces. What remains is **exposure parity** — 19 endpoints the app already serves still have no tool (or were hidden from UI-created scoped keys / lacked confirm & parameter parity) — plus two defects in the new host-metrics surface.

When this plan is done:

1. Every endpoint the UI uses is reachable from MCP, so an agent can do what the web UI can do.
2. Tools that exist are shaped for real work: filtered lists, paginated audit, exec with env/stdin/timeout, logs with since/timestamps, events without polling.
3. Every new MCP capability has a GUI control in the screen that already owns that object.
4. Docker volumes, networks, image builds, container recreate, event persistence, backup/restore and a reasonable slice of Kubernetes are real product features, not just MCP wishlist items.
5. A native **Monitor** screen shows true host state per Docker host, keeps 7 days of history, and makes the Glances stack safe to delete.

---

## 2. Ground rules (apply to every phase)

- **Additive only.** Never rename, remove or tighten an existing MCP tool or parameter. New parameters are optional.
- **One capability, three surfaces.** API endpoint → MCP tool → GUI control. A phase is not done while any of the three is missing, unless the plan says otherwise.
- **Auth and audit.** MCP tools are admin-scope gated; every mutation writes an audit row with `actor = MCP key name`. GUI mutations keep the existing actor labels (`eh.dockmanager.actor`).
- **No secrets in output.** No key, password, token or secret value may appear in a tool result, log line, audit row or UI response.
- **Caps everywhere.** Logs 64 KB, file reads 1 MB, lists 500 items, history 360 points per series. Truncation is explicit (`truncated: true`), never silent.
- **Destructive actions confirm.** Delete / prune / down / restore take `confirm: true`; without it, return a dry-run summary of what would be removed.
- **Mirror existing patterns.** Same endpoint registration, auth filter, error body shape, validation, and SPA component library. No new runtime dependency unless unavoidable; no new chart library.
- **Descriptions are API.** One imperative line, then `hostId` / `clusterId` semantics, then caps.
- **Migrations are additive** with a rollback test. Nothing that the portal proxy or auth depends on changes shape.
- **Do not touch:** portal proxy routing logic, YARP cluster resolution, certificate generation internals, the SSO login flow.

Effort bands used below: **S** ≤ 1 day, **M** 2–3 days, **L** 4–5 days of focused work. They are relative sizing, not commitments.

---

## 3. Phase 0 — Discovery and inventory

No implementation before this lands.

| Status | ID | Task | Output | Size |
|---|---|---|---|---|
| [x] | P0.1 | Locate the MCP tool registry (declarations for `list_stacks`, `deploy_stack`, `container_action`, …), the `/api/*` minimal-API endpoint groups, and the SPA API client object (`hosts:()=>qe("/api/hosts")`, `saveStack:(n,y)=>zs(...)`). | Short map of files + entry points | S |
| [x] | P0.2 | Produce `GAPMAP.md`: one row per capability — capability \| endpoint exists? \| MCP tool? \| GUI control? \| owner (expose / shape-fix / new feature). | `GAPMAP.md` | M |
| [x] | P0.3 | Print the counts: total endpoints, total MCP tools, exposed %, and the number of rows per owner. | Numbers in `GAPMAP.md` & summary | S |

**Acceptance:** `GAPMAP.md` reviewed and merged before any Phase 1 code. Disagreements about "does the endpoint exist" are settled by reading the route registration, not the UI.

---

## 4. Phase 1 — Expose what already exists

Each line is one MCP tool over an existing endpoint. All take optional `hostId` unless stated.

### 4.1 Containers / images

| Status | ID | Tool | Endpoint | Size |
|---|---|---|---|---|
| [x] | P1.1 | `get_container_stats(id, hostId?)` | `GET /api/containers/{id}/stats` | S |
| [x] | P1.2 | `get_container_metrics(id, hostId?, since?)` | `GET /api/containers/{id}/metrics` | S |
| [x] | P1.3 | `get_container_network(id, hostId?)` | `GET /api/containers/{id}/network` | S |
| [x] | P1.4 | `scan_container_cves(id, hostId?)` | `POST /api/containers/{id}/cve-scan` | S |
| [x] | P1.5 | `export_container_compose(id, hostId?)` | `POST /api/containers/{id}/export-compose` | S |
| [x] | P1.6 | `write_container_file(id, path, contentBase64, hostId?)` | `PUT /api/containers/{id}/archive?path=&fileName=` | M |
| [x] | P1.7 | `download_container_file(id, path, hostId?)` — base64 + size, 1 MB cap | `GET /api/containers/{id}/archive/file` | S |

### 4.2 Stacks

| Status | ID | Tool | Endpoint | Size |
|---|---|---|---|---|
| [x] | P1.8 | `import_stack(name, url, hostId?)` | `POST /api/stacks/import` | S |
| [x] | P1.9 | `get_stack_stats(name, hostId?)` | `GET /api/stacks/{name}/stats` | S |
| [x] | P1.10 | `list_stack_secrets(stack?)` | `GET /api/stacks/secrets` | S |
| [x] | P1.11 | `delete_stack_secret(name, stack?)` | `DELETE /api/stacks/secrets/{name}` | S |

### 4.3 Portal

| Status | ID | Tool | Endpoint | Size |
|---|---|---|---|---|
| [x] | P1.12 | `list_portal_candidates(hostId? \| clusterId?)` | `GET /api/portal/available` | S |
| [x] | P1.13 | `bulk_add_portal_apps(apps[])` | `POST /api/portal/apps/bulk` | S |
| [x] | P1.14 | `reorder_portal_apps(order[])` | `POST /api/portal/apps/reorder` | S |
| [x] | P1.15 | `get_portal_app_logs(subdomain, limit?)` | `GET /api/portal/apps/{subdomain}/logs` | S |
| [x] | P1.16 | `get_portal_landing(includeHidden?)` | `GET /api/portal/landing` | S |

### 4.4 Hosts and clusters

| Status | ID | Tool | Endpoint | Size |
|---|---|---|---|---|
| [x] | P1.17 | `delete_host(id)` | `DELETE /api/hosts/{id}` | S |
| [x] | P1.18 | `enroll_host_agent(name, host, port)` | `POST /api/hosts/agent/enroll` | M |
| [x] | P1.19 | `test_cluster(id)` | `POST /api/clusters/{id}/test` | S |
| [x] | P1.20 | `delete_cluster(id)` | `DELETE /api/clusters/{id}` | S |

### 4.5 System and security

| Status | ID | Tool | Endpoint | Size |
|---|---|---|---|---|
| [x] | P1.21 | `get_system_info()` | `GET /api/system/info` | S |
| [x] | P1.22 | `get_system_health()` | `GET /api/system/health` | S |
| [x] | P1.23 | `get_system_dashboard(hostId?, fresh?)` | `GET /api/system/dashboard` | S |
| [x] | P1.24 | `get_system_network(hostId?)` | `GET /api/system/network` | S |
| [x] | P1.25 | `get_system_settings()` / `update_system_settings(settings)` | `GET/PUT /api/system/settings` | S |
| [x] | P1.26 | `regenerate_certificate(dnsNames, ipAddresses)` | `POST /api/system/ssl/regenerate` | S |
| [x] | P1.27 | `get_certificate_download()` | `GET /api/system/ssl/download` | S |
| [x] | P1.28 | `get_acme_settings()` / `update_acme_settings(settings)` | `GET/PUT /api/system/acme` | S |
| [x] | P1.29 | `issue_acme_certificate()` | `POST /api/system/acme/issue` | S |
| [x] | P1.30 | `get_self_update()` / `update_self_update(settings)` | `GET/PUT /api/system/self-update` | S |
| [x] | P1.31 | `check_self_update()` / `apply_self_update()` | `POST /api/system/self-update/check`, `/apply` | M |
| [x] | P1.32 | `get_oidc_provider(provider)` / `save_oidc_provider(id, config)` | `GET/PUT /api/security/oidc/{provider}` | S |
| [x] | P1.33 | `get_saml_sp()` / `save_saml_sp(config)` | `GET/PUT /api/security/saml/sp` | S |
| [x] | P1.34 | `get_saml_idp()` / `save_saml_idp(config)` | `GET/PUT /api/security/saml/idp` | S |

**Acceptance:** `tools/list` returns every new tool with a description and schema; each is exercised once against a live container/stack; audit row exists for every mutation; a schema-snapshot test fails if any pre-existing tool signature changes.

---

## 5. Phase 2 — Shape fixes

| Status | ID | Task | Detail | Size |
|---|---|---|---|---|
| [x] | P2.1 | `exec_command` grows up | Add optional `env` (KEY=VALUE[]), `workdir`, `user`, `timeoutSeconds`, `stdin` (string, fed then closed). Non-zero exit returns exit code + stderr, not a tool error. Old argv-only call must keep working. | M |
| [x] | P2.2 | `get_container_logs` filters | Add `since`, `until`, `timestamps`, `grep` (server-side substring), keep `tail`. | S |
| [x] | P2.3 | List tools paginate | `list_containers`, `list_stacks`, `list_images`, `list_audit`, `list_portal_apps`, `list_k8s_*`: add optional `filter` (name substring), `status`, `limit`, `cursor`. Never return unbounded lists. | M |
| [x] | P2.4 | `save_stack` hostId | Add `hostId` (its sibling `deploy_stack` already has one). Document last-write-wins explicitly, or add `expectedRevision`. | S |
| [x] | P2.5 | `list_audit` filters | Add `actor`, `action`, `from`, `to`, `offset`; keep `limit ≤ 200`. | S |
| [x] | P2.6 | Event ring + `get_events` | Persist the last 500 events from the existing SSE hub in a ring; new tool `get_events(sinceId?, limit?, kind?)`. One new endpoint: `GET /api/events/recent`. | M |

**Acceptance:** per-tool regression test proving the old call shape still works; a test proving large lists are capped and flagged; `get_events` returns an event produced after a container stop.

---

## 6. Phase 3 — GUI parity

No new top-level navigation. Every capability from Phases 1 and 2 lands in the screen that already owns the object.

| Status | ID | Screen | Work | Size |
|---|---|---|---|---|
| [x] | P3.1 | Container detail | Live stats, metrics, network tab, CVE scan with result badge, "Export as compose" download | L |
| [x] | P3.2 | Container files | File browser with upload, download, delete (if endpoint exists), size guard, binary detection | M |
| [x] | P3.3 | Stack detail | Stats panel, secrets list/delete, import-from-URL dialog | M |
| [x] | P3.4 | Portal | Candidate picker with bulk add, drag-to-reorder persisted, per-app proxy log drawer ("why does Open 502") | M |
| [x] | P3.5 | Hosts | Delete with typed confirmation, enroll-agent wizard | S |
| [x] | P3.6 | Clusters | Test/delete, namespace create, deployment image update, pod delete, events list (paired with P4.7) | M |
| [x] | P3.7 | System | Health/info/dashboard, settings, certificate + ACME panels, self-update check/apply with progress | L |
| [x] | P3.8 | Security | OIDC / SAML forms with a test-connection button | M |
| [x] | P3.9 | Shell | Use the existing websocket terminal wherever a shell action exists; no second terminal UI | S |

**UI rules:** inline error text from the API error shape (no `alert()`); disabled state while a request is in flight; confirm dialog that names the exact object; no polling faster than 5 s.

**Acceptance:** one Playwright test per new control (load screen → act on fixture → assert visible result); screenshots in the PR.

---

## 7. Phase 4 — Product gaps (backend + MCP + GUI)

Ship in this order. One PR each, with its own migration and API notes.

| Status | ID | Feature | Detail | Size |
|---|---|---|---|---|
| [x] | P4.1 | Docker volumes | `list_volumes`, `inspect_volume`, `create_volume`, `remove_volume`, `prune_volumes(dangling only)`; new `/api/volumes` group; GUI on the Disk screen with size column and prune preview | L |
| [x] | P4.2 | Docker networks | `list_networks`, `inspect_network`, `create_network`, `connect_container`, `disconnect_container`, `remove_network`; refuse removal while containers are attached | L |
| [x] | P4.3 | Image lifecycle | `build_image` (inline Dockerfile + optional tar context, tag, noCache), `tag_image`, `push_image` (credentials from existing registry records); GUI build/push dialogs with streamed log output | L |
| [x] | P4.4 | Container recreate | `recreate_container(id, image?, env?, ports?, restartPolicy?)` = stop → rename-with-suffix → create from spec → health check → remove old, roll back on failure. The only way to apply env changes to a standalone container | M |
| [x] | P4.5 | Event persistence | Store the Phase 2 ring in SQLite with 7-day retention; `/api/events/recent` gains level/kind filters; GUI Events drawer in the header | M |
| [x] | P4.6 | Backup / restore | `GET /api/system/backup` returns a zip of `dockmanager.db` (+`-wal`, `-shm`) and config; `POST /api/system/restore` validates, writes a pre-restore copy, restarts. Restore requires `confirm` + admin | M |
| [x] | P4.7 | Kubernetes breadth | List statefulsets, daemonsets, jobs, cronjobs, configmaps, secrets (metadata only, never values), ingresses, nodes, PVCs, events; plus `delete_pod`, `delete_deployment`, `restart_statefulset`, `set_deployment_image` | L |

**Acceptance per item:** endpoint documented; MCP tool with description and caps; GUI control; audit coverage; destructive-action dry-run test.

---

## 8. Phase 5 — Host stats page (replaces Glances)

### 8.1 Why

The running Glances container (`nicolargo/glances:ubuntu-latest-full` v4.5.9, port 61208, `docker.sock` read-only, **bridge network, no host mounts**) reports several container-relative values as host values:

- hostname = container id (`83cce9db560f`, real host is `nuc-hap`)
- network = container `eth0` only, `lo`; no host NICs
- filesystems = container mounts only (3 entries)
- process list = container PID namespace (2 processes)
- GPU temperature and memory = null

Only CPU, memory, load, block-device I/O and thermal zones are genuinely host-wide. DM's own dashboard is also not a host view: its CPU tile is the **sum of running-container CPU**, and memory/disk come from Docker's system df.

Target: one native screen showing true host state for every Docker host DM manages, degrading honestly when a metric is unavailable, keeping 7 days of history, and making the Glances stack safe to delete.

### 8.2 Tasks

| Status | ID | Task | Detail | Size |
|---|---|---|---|---|
| [x] | P5.1 | `IHostMetricsSource` + capabilities | Three implementations with a reported capability set: `DirectProcSource` (DM on the host), `HostRootSource` (host root bind-mounted read-only at `EHDM_HOST_ROOT`, default `/host`), `AgentSource` (remote hosts over the existing mTLS agent channel). `GET /api/hosts/{id}/capabilities` returns per-field availability + reason | L |
| [x] | P5.2 | Parsers | `/proc/stat` deltas (per core, hotplug, wrap), `/proc/meminfo`, `/proc/loadavg`, `/proc/diskstats`, `/proc/uptime`, `/proc/pressure/*`, `/sys/class/thermal` + hwmon, `/proc/net/dev` (from host namespace), mount table + statvfs | L |
| [x] | P5.3 | Collector loop | One sampler per host every 2 s, fan-out to all clients; never per-browser-tab sampling. Host CPU computed as a delta over the interval, not an instant read | M |
| [x] | P5.4 | Storage / retention | In-memory ring 300 samples; SQLite tables `host_samples_10s` (24 h) and `host_samples_1m` (7 d), one row per host per bucket, JSON payload; prune on timer + startup; server-side downsampling to ≤ 360 points using min/avg/max | M |
| [x] | P5.5 | API | `GET /api/hosts/{id}/metrics`, `/metrics/history?range=10m\|1h\|24h\|7d&series=…`, `/processes?sort=&limit=`, `/sensors`, `/disks`, `/network`, `/capabilities`; `GET/PUT /api/hosts/{id}/alert-rules`; `POST /api/hosts/{id}/processes/{pid}/signal` (guarded, audited) | L |
| [x] | P5.6 | SSE | `/api/events/stream` gains event type `host.metrics` `{hostId, sample}` every 2 s per subscribed host. Do not add a second stream | S |
| [x] | P5.7 | MCP tools | `get_host_metrics(hostId?, sections?)`, `get_host_history(hostId?, range, series[])`, `list_host_processes(hostId?, sort?, limit=10)`, `list_host_sensors`, `get_host_disks`, `get_host_network`, `get_host_capabilities`, `signal_host_process(hostId, pid, signal, confirm)` | M |
| [x] | P5.8 | GUI Monitor screen | `#monitor`, Overview group next to Dashboard | L |
| [x] | P5.9 | Alerts | Threshold rules per host (CPU, mem, swap, mount %, temp, pressure) surfaced as a warning strip; optional forward to existing webhooks | M |
| [ ] | P5.10 | Parity + decommission | Run alongside Glances for 7 days, compare, then stop the stack, remove its portal app, close 61208, note it in the runbook *(gated on 7-day parity window)* | M |

### 8.3 Collected model (per host, per sample, UTC)

- **cpu**: total, user, system, nice, iowait, irq, softirq, steal, guest, `perCore[]`, cores (phys/log), model, base/current MHz
- **mem**: total, used, available, free, buffers, cached, shared, swap total/used, dirty, writeback, derived percent
- **pressure**: cpu.some/10/60, mem.some/full, io.some/full (null when absent)
- **load**: 1/5/15, running/total threads, pidMax
- **diskIO**: per device — read/write Bps, IOPS, busy %, avg queue, await
- **mounts**: path, device, fstype, size, used, avail, used %, inode %, warn/crit flag
- **network**: per iface — rx/tx Bps, pps, errors, drops, speed, state; default-route iface
- **sensors**: name, type, value, high, critical
- **identity**: uptime, kernel, distro, hostname, virtualization, boot time
- **processes**: top 50 only — pid, ppid, name, user, state, cpu %, mem %, rss, threads, started
- **containers**: reuse existing Docker stats; include an explicit "unaccounted host CPU/memory" delta

### 8.4 GUI specification

**Header:** host selector (all known hosts, online badge), hostname, distro + kernel, uptime, load 1/5/15, CPU model, live/paused toggle, refresh interval (reuse the `ehdm.refresh.dashboard` pattern), range switch `10m | 1h | 24h | 7d`.

**KPI strip (6 tiles, same look as Dashboard):** CPU % (hint: cores) · Memory used/total · Swap · busiest mount % · Network in/out · max temperature. Each shows `—` with a reason tooltip when unsupported; warn tone above threshold.

**Tabs:**
- **CPU** — total gauge, per-core bars, stacked user/system/iowait/steal area over the selected range, load overlay, pressure stall if available.
- **Memory** — used/cached/buffers/available bar, swap bar, pressure line.
- **Disk** — per-device table (read/write, IOPS, busy %, await) and a mounts table (size/used/avail/%/inodes) with a bar per mount; warn 85 %, crit 92 %.
- **Network** — per-interface rate chart, error/drop counters, default-route highlight, per-container attribution linking to container detail.
- **Sensors** — zone list with value and high/critical markers.
- **Processes** — sortable top table (CPU/mem/user/threads/start); kill behind a confirm dialog naming pid + name; hidden entirely when `capabilities.processes` is false.
- **Containers** — existing per-container table plus the "unaccounted host CPU/memory" row.

**Behaviour:** SSE-driven, no client polling faster than 2 s, pause freezes the window, per-panel loading and error states, no `alert()`, destructive actions confirm. Mobile: single column, tabs collapse to a segmented control.

**Footer:** explicit list of Glances features not carried over in v1 — wifi, ports, folders, amps, alerts-plugin, raid, SMART, irq — so nobody expects them.

### 8.5 Correctness rule

`/proc/stat`, `/proc/meminfo`, `/proc/loadavg`, `/proc/diskstats`, `/proc/uptime` and `/sys/class/thermal` are host-wide even inside a container with the default PID namespace. **Network, mounts, hostname and processes are not** — read them from the host root or the agent, or return null with a reason. Never substitute a container-relative value. That substitution is exactly the bug this phase fixes.

### 8.6 Acceptance

- CPU within ±3 points of the host's `top`/`/proc/stat` delta; memory within ±200 MB of `free`; load identical; per-mount usage identical; network rate within ±5 % of a host `/proc/net/dev` delta; temps matching `/sys`.
- Comparison table pasted in the PR (page vs. `ssh nuc-hap`).
- Page idle cost < 2 % of one core on the 4-core NUC; snapshot from cache < 20 ms; 7-day history query < 300 ms.
- Failure simulation: missing host root → every host-wide panel shows `—` with reason and no container numbers leak in; agent unreachable → last-known timestamp shown, page stays usable.
- Glances stays running until the 7-day parity window closes. The page PR does not delete the stack.

---

## 9. Phase 6 — Close the last exposure gaps + defects

Measured 2026-12-01: **117 MCP tools** (on a UI-scoped key; 136 registered in code). All 19 items below have a working endpoint and a GUI control already — only the agent surface / parameter parity / UI scope picker is missing. No new product surface, no migrations. Total target: 136 → 142 tools (all exposed to UI-created full keys).

### 9.1 Volumes (4)

| Status | ID | Tool | Endpoint | Size |
|---|---|---|---|---|
| [x] | P6.1 | `list_volumes(hostId?, filter?, limit?, cursor?)` — include name, driver, mountpoint, size, refCount, labels | `GET /api/volumes` | S |
| [x] | P6.2 | `create_volume(name, driver?, labels?, hostId?)` | `POST /api/volumes` | S |
| [x] | P6.3 | `remove_volume(name, confirm, force?, hostId?)` — refuse when in use unless `force` | `DELETE /api/volumes/{name}?confirm=` | S |
| [x] | P6.4 | `prune_volumes(confirm, filter?, hostId?)` — dry-run without `confirm` returns the reclaimable list + total bytes | `POST /api/volumes/prune?confirm=` | S |

### 9.2 Networks (5)

| Status | ID | Tool | Endpoint | Size |
|---|---|---|---|---|
| [x] | P6.5 | `list_networks(hostId?)` — name, driver, scope, subnet, gateway, attached containers | `GET /api/networks` | S |
| [x] | P6.6 | `create_network(name, driver?, subnet?, gateway?, labels?, hostId?)` | `POST /api/networks` | S |
| [x] | P6.7 | `connect_container(network, container, aliases?, hostId?)` | `POST /api/networks/{name}/connect` | S |
| [x] | P6.8 | `disconnect_container(network, container, force?, hostId?)` | `POST /api/networks/{name}/disconnect` | S |
| [x] | P6.9 | `remove_network(name, confirm, hostId?)` — refuse while containers are attached | `DELETE /api/networks/{name}?confirm=` | S |

### 9.3 System backup, restore, settings (3 rows / 4 tools)

| Status | ID | Tool | Endpoint | Size |
|---|---|---|---|---|
| [x] | P6.10 | `create_backup()` — never inline base64: write to `EHDM_BACKUP_DIR` (default `/data/backups`), return `{path, bytes, sha256}`; delete after 1 h unless pinned | `GET /api/system/backup` | M |
| [x] | P6.11 | `restore_backup(path \| contentBase64, confirm)` — validate zip, verify it contains `dockmanager.db` and `config`, take a pre-restore copy, then restart | `POST /api/system/restore?confirm=` | M |
| [x] | P6.12 | `get_system_settings()` / `update_system_settings(settings)` — full object, not the portal-domain subset that `get_settings` exposes; document the difference in both descriptions | `GET/PUT /api/system/settings` | S |

`get_settings` / `update_settings` keep their current meaning (portal domain, LAN IP, certificate). Do not merge them; the naming collision is resolved in the descriptions.

### 9.4 Deletes (4)

| Status | ID | Tool | Endpoint | Size |
|---|---|---|---|---|
| [x] | P6.13 | `delete_host(id, confirm)` — refuse to delete the host that owns DockManager itself | `DELETE /api/hosts/{id}` | S |
| [x] | P6.14 | `delete_cluster(id, confirm)` | `DELETE /api/clusters/{id}` | S |
| [x] | P6.15 | `delete_pod(clusterId, namespace, name, confirm)` | `DELETE /api/clusters/{id}/pods/{ns}/{name}` | S |
| [x] | P6.16 | `delete_deployment(clusterId, namespace, name, confirm)` | `DELETE /api/clusters/{id}/deployments/{ns}/{name}` | S |

### 9.5 Host alert rules (2)

| Status | ID | Tool | Endpoint | Size |
|---|---|---|---|---|
| [x] | P6.17 | `get_host_alert_rules(hostId)` / `update_host_alert_rules(hostId, rules)` — CPU, memory, swap, mount %, temperature, pressure thresholds; same rule shape the Monitor UI edits | `GET/PUT /api/hosts/{id}/alert-rules` | S |

### 9.6 Defects found during verification (2)

| Status | ID | Defect | Fix | Size |
|---|---|---|---|---|
| [x] | P6.18 | `get_host_capabilities` contradicts itself: `Pressure` and `Sensors` return `Available: true` alongside a reason that says the metric is unavailable ("PSI not enabled in kernel", "No thermal/hwmon sysfs"). The Monitor UI badges them as working. | Invariant: `Available == (Reason == null)`, enforced when the capability object is built. Contract test asserts it for every section on every source kind, including `ContainerFallback`. | S |
| [x] | P6.19 | Monitor runs as `ContainerFallback` on this host: mounts, network, identity and processes all unavailable because the container has no host root mount. Correct degradation, wrong default. | Ship the host-root mount in the documented compose file (`/:/host:ro,rslave` + `EHDM_HOST_ROOT=/host`); startup log states the resolved source kind; Monitor shows a banner with the exact remediation line when falling back. | M |

### 9.7 Regression guard (this is how the gap stops recurring)

| Status | ID | Task | Detail | Size |
|---|---|---|---|---|
| [x] | P6.20 | Route-vs-tool test | CI step that extracts the registered `/api/*` routes and the live `tools/list`, then fails when a mutating or list endpoint has no MCP tool and no entry in an allowlist file with a one-line justification. Run it on every build, not just in review. | M |

### 9.8 Acceptance

- `tools/list` exposes all new tools (136 → 142); every new tool has a description naming `hostId`/`clusterId` semantics and its caps.
- Every delete/prune/restore without `confirm` returns a dry-run payload listing exactly what would be removed, and writes no audit row.
- `get_system_settings` and `get_settings` descriptions explain which object each returns.
- Backup tool writes a real file, `sha256` matches, restore round-trips on a scratch instance.
- P6.18 contract test fails if a future source reports `Available: true` with a reason.
- P6.19 verified: `docker-compose.yml` mounts `/:/host:ro,rslave` with `EHDM_HOST_ROOT=/host`, startup logs resolved source kind, and Monitor shows the remediation banner when falling back.
- P6.20 fails when a route is added without a tool — proven by temporarily removing `list_volumes` from the registry.

---

## 10. Verification (every phase)

Run and paste output in the PR:

```
dotnet build -warnaserror
dotnet test
npm run build            # zero type errors
```

MCP probe — initialize, then `tools/list` over HTTPS with a scoped key; assert expected tool count and that every tool has a description and `inputSchema`. Then one live end-to-end per phase:

1. create a container from a stack, read its stats
2. exec with env + stdin, upload and download a file
3. deploy a stack, open its portal app, read its proxy log
4. run a CVE scan, export the container as compose
5. check self-update status, read the audit trail
6. open Monitor, confirm each tab shows host data or an explicit reason

Negative tests:

- non-admin key refused on admin tools
- delete without `confirm` returns dry-run
- oversized file read refused, not silently truncated
- `grep` for key/password patterns in captured output returns nothing

---

## 11. Sequencing and dependencies

```
P0 ──▶ P1 ──▶ P3(1–3)          P1 ──▶ P3(4–9)
        P2 ──▶ P4.5            P2.6 ──▶ P4.5
        P4.1 / P4.2 ──▶ P4.3 (push needs networks)
        P4.4 independent
        P5.1–P5.2 ──▶ P5.3 ──▶ P5.4 ──▶ P5.5 ──▶ P5.7/P5.8 ──▶ P5.10
        P5.6 after P5.3
```

- Phase 1 can run in parallel with Phase 2 by different hands; both must land before Phase 3 GUI work starts on the affected screens.
- P4.5 depends on P2.6 (ring buffer exists first).
- P5.4 depends on P5.3 (sampling cadence fixed before retention design).
- P5.10 is the only task allowed to stop the Glances stack, and only after the parity window.
- Phase 6 is independent of Phases 3–5 and is the cheapest place to start: every endpoint already exists. P6.18/P6.19 are hotfix-shaped and can ship ahead of the rest.

---

## 12. Risks

| Risk | Mitigation |
|---|---|
| Host metrics silently degrade to container-relative values | Capability gating + failure test in P5.1/P5.6; `/capabilities` surfaced in GUI |
| 54 → 80+ tools makes MCP unwieldy | One tool per risky action, read tools grouped by section param; keep descriptions tight |
| `save_stack`/`deploy_stack` last-write-wins races with auto-update | `expectedRevision` or documented conflict; auto-update job takes the same lock |
| Backup/restore corrupts the DB on partial restore | Pre-restore copy + validation + explicit confirm; never restore over a live WAL |
| Recreate-container rollback leaves a renamed orphan | Rollback test deletes the suffixed container; audit row records both names |
| Gui parity drift (tool exists, no control) | GAPMAP is a living table; PR template requires the row |
| Glances removed before parity proven | P5.10 gated on the 7-day window, separate PR |

---

## 13. Definition of done (per capability)

1. Endpoint exists and is documented (new or confirmed).
2. MCP tool registered, listed by `tools/list`, with description, caps and audit for mutations.
3. GUI control wired with loading, error and confirm states.
4. Unit test + at least one integration or Playwright test.
5. GAPMAP row updated.
6. Verified against a real host/stack, not a mock.

---

## Appendix A — Coverage, measured 2026-12-01 18:55 UTC

Re-measure before using these numbers; DM self-updates.

- MCP tools: **117** observed on a UI-scoped key (**136** registered in `McpAndWebhookEngine.cs`; was 54 at the 2026-11-28 audit).
- Landed from this plan: Phase 1 exposures, all Phase 2 shape fixes, Phase 3 GUI parity screens, Phase 4 image build/tag/push + container recreate + Kubernetes breadth, Phase 5 host metrics + Monitor screen.
- Still missing at measurement time: 19 tools / exposures over endpoints that already exist — volumes (4), networks (5), backup/restore/system-settings (4), deletes for host/cluster/pod/deployment (4), host alert rules (2). Tracked as Phase 6.
- Defects open: capability flags report `Available: true` with an unavailable reason (P6.18); Monitor defaults to `ContainerFallback` because the shipped compose file has no host root mount (P6.19).
- Excluded by design: user account management, MCP key management.

## Appendix B — Host facts used for Phase 5 acceptance

- Host: `nuc-hap`, 4 logical cores, 16 256 232 kB MemTotal, kernel 6.8.0-151-generic, Ubuntu 26.04
- Thermal zones readable from inside containers: yes (`/sys/class/thermal`, values seen 58 °C and 72 °C)
- `/proc/pressure` present: yes
- Glances reported hostname `83cce9db560f` (its own container), IP `172.17.0.4`, 3 mounts, 2 processes — evidence that its network/fs/process panels are container-scoped
