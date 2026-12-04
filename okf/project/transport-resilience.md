---
type: Architecture
title: WebSocket auto-downgrade and transport resilience
description: How interactive terminals and live telemetry feeds automatically downgrade across WebSocket, HTTP-SSE, and HTTP long-polling when enterprise proxies block WebSockets, and why the React 19 UI stack was retained over Blazor.
tags: [websocket, sse, long-poll, terminal, enterprise-proxy, react, architecture]
status: stable
generated: { by: opencode/antigravity, at: 2026-12-04T08:45:30Z }
sources:
  - id: http-term-mgr
    resource: ../../src/eh.DockManager.Server/Docker/HttpTerminalSessionManager.cs
    title: HttpTerminalSessionManager — HTTP-SSE & HTTP long-poll shell bridge
  - id: program-cs
    resource: ../../src/eh.DockManager.Server/Program.cs
    title: /api/terminal/sessions* fallback endpoints
  - id: client-app
    resource: ../../src/eh.DockManager.Client/src/App.tsx
    title: TerminalPane auto-downgrade and useEventSource SSE-to-poll fallback
  - id: prompt-md
    resource: ../../PROMPT.md
    title: PROMPT.md §8 — React 19 + Vite static SPA specification
---

# Interactive terminal auto-downgrade (`WS → HTTP-SSE → HTTP-LongPoll`)

Corporate proxies and Layer-7 inspection firewalls sometimes strip `Upgrade: websocket` headers or
timeout long-lived SSE streams. DockManager degrades cleanly in both the browser and server with zero
manual configuration:[^http-term-mgr][^program-cs][^client-app]

1. **Primary (`WS`):** `TerminalPane` opens a native WebSocket first (`wss://…/api/containers/{id}/exec`
   or Kubernetes pod exec).
2. **First downgrade (`HTTP-SSE`):** If the WebSocket fails before opening or disconnects without
   clean completion, `TerminalPane` calls `POST /api/terminal/sessions` to allocate an owner-bound
   `HttpTerminalSession` (bridging either Docker `DockerHijackStream` or Kubernetes exec `WebSocket`
   upstream, capped at `32` concurrent sessions with a 256-chunk buffer and 15-minute idle sweep),
   streams base64 output chunks over `GET /api/terminal/sessions/{sid}/stream`, and forwards keystrokes
   over `POST /api/terminal/sessions/{sid}/input`.
3. **Second downgrade (`HTTP-Poll`):** If SSE fails cleanly on restrictive proxies that buffer chunked
   responses, `TerminalPane` automatically switches the same session to HTTP long-polling on
   `GET /api/terminal/sessions/{sid}/poll` (`cursor`), while keeping `MobileTouchBar` and xterm
   keyboard input connected seamlessly and surfacing the live `WS` / `HTTP-SSE` / `HTTP-Poll` mode
   badge in the terminal tab bar.
4. **Teardown:** `DELETE /api/terminal/sessions/{sid}` closes and disposes the upstream Docker/K8s
   session.

# Telemetry & audit stream auto-fallback

`useEventSource` and `MonitorView` (`#monitor`) listen on `GET /api/events/stream` for real-time host
metrics and audit events; when `EventSource` encounters repeated proxy errors or blocked streaming,
the client falls back automatically to interval HTTP polling (`GET /api/hosts/{id}/metrics`,
`GET /api/system/audit`) and surfaces an **HTTP Poll** indicator so live monitoring keeps updating.[^client-app]

# Why React 19 + .NET 11 SPA was retained over Blazor Server

Rather than rewriting the client into Blazor Server (whose `InteractiveServer` SignalR circuits hold
per-client DOM state in server memory and pull ASP.NET Core SignalR/Blazor framework assemblies into
the container, increasing RAM footprint and container size):[^prompt-md]

* `PROMPT.md` §8 specifies `React 19 + TypeScript + Tailwind + Vite`, precompressed at build time into
  `.zst`/`.br`/`.gz` static files served directly by Kestrel with near-zero server CPU and zero
  per-connection SignalR circuit memory.
* Enterprise WebSocket-blocking environments are solved cleanly at the HTTP transport layer using the
  `WS → HTTP-SSE → HTTP-LongPoll` session bridge above while keeping the trimmed single-file distroless
  image compact (`93.2 MB`).

# Related

* [Stack constraints](/project/stack-constraints.md) — Trimmed single-file build & container rules.
* [UI & UX conventions](/project/ui-ux.md) — `TerminalDrawer`, `MonitorView`, and transport badges.

[^http-term-mgr]: HttpTerminalSessionManager.cs — HTTP-SSE & HTTP long-poll shell bridge
[^program-cs]: Program.cs — /api/terminal/sessions* fallback endpoints
[^client-app]: App.tsx — TerminalPane auto-downgrade and useEventSource SSE-to-poll fallback
[^prompt-md]: PROMPT.md §8 — React 19 + Vite static SPA specification
