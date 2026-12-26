---
type: Reference
title: Dashboard metrics & aggregation
description: What the Dashboard shows, where each metric comes from, and how the server keeps the per-container stats fan-out cheap for the host and the browser.
tags: [dashboard, metrics, docker, stats, api, performance]
status: stable
generated: { by: opencode/antigravity, at: 2026-12-26T09:24:00Z }
sources:
  - id: program-cs
    resource: ../../src/eh.DockManager.Server/Program.cs
    title: Program.cs — DashboardAggregator and GET /api/system/dashboard
  - id: client
    resource: ../../src/eh.DockManager.Client/src/App.tsx
    title: App.tsx — DashboardView and the inline-SVG Sparkline
---

# Endpoint

`GET /api/system/dashboard?hostId=<id>&fresh=1` (admin). One call returns everything the view
needs:[^program-cs]

| Field | Contents |
|-------|----------|
| `overall` | containers total/running/paused/stopped, images, CPU %, CPU cores, memory used/total MB, network in/out bytes, published host-port count, and disk (images/layers/volumes/build cache/total). |
| `containers[]` | per container: name, image, state, CPU % (+ cores, throttled periods/time), memory used/limit/peak MB + allocation failures, PIDs, block read/written, network in/out + packets + errors + drops, published/exposed ports, writable-layer and root-fs size, created. |
| `hosts[]` | one panel per configured Docker host: online, container counts, images, CPU %, cores, memory used/total, disk used, or the last error. |
| `network` | the selected host's `NetworkSummaryResponse` from [Network metrics & traffic history](/project/network-metrics.md): 1h/24h in+out totals, packet/error/drop counters, TCP connection health, host interfaces, host load/process counters (`system`) and the sampled timeline. |

# Data sources

* Docker `/info` → `NCPU`, `MemTotal`, `Images`.
* Docker `/system/df` → disk, summed from `Images.Size`, `Containers.SizeRw`,
  `Volumes.UsageData.Size`, `BuildCache.Size`.
* Docker `/containers/json?all=1&size=1` → the container list including `SizeRw`/`SizeRootFs`,
  `Ports` and `Created`.
* Docker `/containers/{id}/stats?stream=false`, one call per **running** container, parsed by
  `NetworkMetricsTracker.ParseExtendedMetric` — the same routine the tracker and the per-container
  metrics endpoint use (see [Network metrics & traffic history](/project/network-metrics.md)).

# Efficiency

* The whole aggregate is cached server-side for 2 seconds, keyed by `hostId`, with single-flight
  coalescing (`InFlight`) so concurrent requests share one build; `fresh=1` bypasses the cache
  (used by the Refresh button and by `DashboardView` when the refresh interval is ≤ 5 s, with an
  in-flight guard so slow hosts never stack overlapping requests). Inside `DashboardAggregator`,
  enabled hosts are snapshotted in parallel (`Task.WhenAll`), `/info`, `/containers/json` (using a
  60-second container-size cache to avoid forcing `dockerd` overlayfs walks on every poll), and a
  30-second-cached `/system/df` run in parallel, and when `fresh=false` warm per-container metrics
  (< 45 s old, strictly above `NetworkMetricsTracker`'s 30 s cadence) are reused directly from
  `NetworkMetricsTracker` (falling back to Docker `/stats` with a 5 s per-container timeout only for
  missing/stale containers and feeding fetched metrics back into the tracker). On the client, both
  `DashboardView` and `MonitorView` fetch `GET /api/hosts/{id}/metrics` and
  `GET /api/hosts/{id}/metrics/history` independently of `GET /api/system/dashboard`, pause all
  polling/SSE when the browser tab is hidden (`usePageVisible`), and render only the active desktop
  or mobile branch (`useMediaQuery`) so hidden duplicate `ContainerStatsPanel`s never mount.
* The stats calls fan out through a `SemaphoreSlim` capped at **8 concurrent** requests, so a
  busy or remote host is never flooded; a single container's failure is skipped, not fatal.
* Ports and sizes come from the single list call, not per-container requests; `DashboardAggregator.ReadPorts`
  deduplicates `(PrivatePort, PublicPort, Protocol)` pairs (eliminating dual-stack IPv4/IPv6 duplicates) and
  orders by **container port** so columns never reshuffle between refreshes.
* The client polls on the interval chosen in the **Refresh** dropdown (Off / 1s / 5s / 10s / 30s / 1m / 5m / 10m / 30m; the default is persisted per view), organizes KPIs into a compact 6-tile grid plus a 1-line clickable platform summary strip, provides container search/state filtering and deduplicated ports, and renders `HostCpuChartCard` and container stats (`Charts | Counters | Processes` via `GET /api/containers/{id}/top`, with sticky mobile headers and `onLiveSample` header sync) using inline SVGs (`InteractiveChart` / `Sparkline` / `TrafficChart`).
* Container rows link straight into `ContainerInspector` (and an inline Exec button for running containers); the **Vulnerability summary** lets admins pick a specific running container or run **Scan all** against `activeHost`.

# Related

* [UI & UX conventions](/project/ui-ux.md) — where the tiles and panels sit in the client.
* [Network metrics & traffic history](/project/network-metrics.md) — the `network` block and its endpoints.
* [Delivered implementation](/project/implementation-status.md) — the behaviour exercised.

[^program-cs]: Program.cs — DashboardAggregator and GET /api/system/dashboard
[^client]: App.tsx — DashboardView and the inline-SVG Sparkline
