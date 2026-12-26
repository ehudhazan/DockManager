<div align="center">

# eh.DockManager

**One lightweight container that replaces your reverse proxy, app portal, Docker/Kubernetes manager, auto-updater, secret vault, host monitor, CVE scanner, backup cron, and SSO proxy.**

[![Docker Image](https://img.shields.io/docker/v/ehudhazan/dockmanager?sort=semver&label=Docker%20Hub&logo=docker&color=0ea5e9)](https://hub.docker.com/r/ehudhazan/dockmanager)
[![Docker Pulls](https://img.shields.io/docker/pulls/ehudhazan/dockmanager?logo=docker&color=6366f1)](https://hub.docker.com/r/ehudhazan/dockmanager)
[![.NET 11](https://img.shields.io/badge/.NET-11-512bd4?logo=dotnet)](https://dotnet.microsoft.com/)
[![React 19](https://img.shields.io/badge/React-19-0ea5e9?logo=react)](https://react.dev/)
[![MCP Tools](https://img.shields.io/badge/MCP_Tools-159-10b981)](https://modelcontextprotocol.io/)
[![App Catalog](https://img.shields.io/badge/App_Templates-60-38bdf8)](#-ready-to-use-samples)

[**Get Started in 60s**](#-get-started-in-60-seconds) · [**What's Built In**](#-whats-already-built-in-no-extra-containers-needed) · [**Copy-Paste Samples**](#-ready-to-use-samples) · [**Push Notifications**](#-push-notifications-telegram-ntfy-discord-slack) · [**AI & MCP**](#-ai-assistant--mcp-server-159-tools) · [**Docs**](#%EF%B8%8F-configuration--reference)

<br/>

<img src="docs/images/hero-banner.svg" alt="eh.DockManager Desktop & Mobile Control Plane" width="100%"/>

</div>

---

## ⚡ Get Started in 60 Seconds

### Option 1 — Docker Compose (Recommended)

1. **Create a folder and prepare `./data` (runs as non-root UID `64198`):**

```bash
mkdir -p dockmanager/data && cd dockmanager
sudo chown -R 64198:64198 data
echo "DOCKER_GID=$(getent group docker | cut -d: -f3)" > .env
```

2. **Save this `docker-compose.yml`:**

```yaml
name: eh-dockmanager

services:
  eh-dockmanager:
    image: ehudhazan/dockmanager:latest
    container_name: eh-dockmanager
    restart: unless-stopped
    ports:
      - "80:80"                                 # HTTP → HTTPS redirect & ACME HTTP-01
      - "443:443"                               # App Portal, Reverse Proxy & Web UI
      - "8443:8443"                             # Dedicated Admin & mTLS API
      - "${EHDM_VAULT_PORT:-8444}:8444"         # Secret Vault Tier-2 mTLS pull API
    volumes:
      # Optional RAM tmpfs for Vault Tier-1 /run/secrets mounts (falls back to ./data/.run-secrets)
      - ${EHDM_SECRETS_DIR:-/run/ehdm-secrets}:${EHDM_SECRETS_DIR:-/run/ehdm-secrets}:rw
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - ./data:/data
      # Optional read-only host root for full Host Monitor telemetry (remove to opt out)
      - type: bind
        source: /
        target: /host
        read_only: true
    group_add:
      - "${DOCKER_GID:-999}"
    environment:
      EHDM_DATA_DIR: /data
      EHDM_DOCKER_SOCKET: /var/run/docker.sock
      EHDM_HOST_ROOT: /host
      EHDM_PORTAL_DOMAIN: ${EHDM_PORTAL_DOMAIN:-dock.lan}
      EHDM_LAN_IP: ${EHDM_LAN_IP:-}
      EHDM_VAULT_PORT: ${EHDM_VAULT_PORT:-8444}
      EHDM_SECRETS_DIR: ${EHDM_SECRETS_DIR:-/run/ehdm-secrets}
      TZ: ${TZ:-UTC}
    security_opt:
      - no-new-privileges:true
    read_only: true
    tmpfs:
      - /tmp:size=128m,mode=1777
    healthcheck:
      test: ["CMD-SHELL", "curl -fk https://127.0.0.1:443/api/system/health || exit 1"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 15s
```

3. **Launch it:**

```bash
docker compose up -d
```

### Option 2 — Quick One-Liner Try-Out (`docker run`)

```bash
mkdir -p ./dm-data && sudo chown -R 64198:64198 ./dm-data
docker run -d --name eh-dockmanager --restart unless-stopped \
  -p 80:80 -p 443:443 -p 8443:8443 -p 8444:8444 \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  -v "$(pwd)/dm-data:/data" \
  --group-add "$(getent group docker | cut -d: -f3)" \
  -e EHDM_PORTAL_DOMAIN=dock.lan \
  ehudhazan/dockmanager:latest
```

### 🚀 Your First 3 Minutes After Launch

1. Open **`https://<your-host-ip>`** (or `https://dock.lan`) in your browser and accept the auto-generated local TLS certificate on first visit.
2. Create your **Admin account** on the setup wizard (or download `ca.crt` / enable **Let's Encrypt** under **Settings → General & TLS** for browser-trusted HTTPS & Passkeys).
3. Try these 3 instant wins:
   - **Deploy an app in 2 clicks:** Open **Stacks → Templates** and deploy any of the **60 curated stacks** (PostgreSQL, SQL Server, ClickHouse, Zabbix, Grafana, Ollama, Immich, etc.).
   - **Set up Telegram push alerts:** Open **Settings → Notifications**, pick **Telegram**, paste your Bot Token + Chat ID, pick your events, and click **Test**.
   - **Ask AI or press `Ctrl/⌘+K`:** Jump anywhere with the Command Palette, or open the **AI Assistant (`Ctrl/⌘+J`)** with your own OpenAI, Anthropic, Gemini, Bedrock, or Ollama key.

> **Prefer building from source?**
> ```bash
> git clone https://github.com/ehudhazan/DockManager.git && cd DockManager
> cp .env.example .env && mkdir -p data && sudo chown -R 64198:64198 data
> docker compose up -d --build
> ```

---

## 🧩 What's Already Built In (No Extra Containers Needed)

Most homelab and self-hosted setups glue together 8–10 separate containers. **eh.DockManager ships all of these in a single ~200–250 MB container:**

```mermaid
flowchart LR
    U[Browser / Mobile PWA / AI MCP Client] -->|HTTPS 443 / MCP| DM

    subgraph DM["eh.DockManager (Single Container — .NET 11 + React 19)"]
        direction TB
        RP[YARP TLS Reverse Proxy + Let's Encrypt]
        PO[App Portal + Synthetic Uptime + Scale-to-Zero]
        DK[Multi-Host Docker + Multi-Cluster K8s + 60-App Stacks]
        VT[AES-256-GCM Secret Vault + RAM /run/secrets]
        MO[Host Monitor + Agentless CVE Scanner + S3 Backups]
        AI[BYOK AI Assistant + 159 MCP Tools + Push Alerts]
    end

    DM -->|Unix Socket / mTLS 2376| D[Local & Remote Docker Hosts]
    DM -->|Kubeconfig / Token| K[Kubernetes Clusters]
    DM -->|Telegram / ntfy / Gotify / Discord / Slack| N[Push Notifications]
    DM -->|S3 SigV4| S3[Off-Site S3 Backups]
```

| Separate container you **don't** need | Built directly into **eh.DockManager** |
|---|---|
| **Traefik / Nginx Proxy Manager / Caddy** | Dynamic **YARP TLS Reverse Proxy** (`:443`), automatic **Let's Encrypt (`HTTP-01` & `DNS-01`)**, local ECDSA CA, IP allowlists, rate limiting, custom headers, and **Scale-to-Zero** + Wake-on-LAN. |
| **Homepage / Heimdall / Homarr** | Categorized **App Portal** (Bento Grid or List) with pinned favorites, live CPU/RAM/network sparklines, synthetic uptime bars, and 1-click container/K8s bulk import. |
| **Portainer** | Full multi-host Docker & multi-cluster Kubernetes UI: persistent multi-tab terminal (with **WS → HTTP-SSE → HTTP-Poll** downgrade), ANSI logs, tar file browser, live cgroup limits, Fleet mode, volume browse/backup/restore, and SVG topology map. |
| **Watchtower / Diun** | Per-stack & self **auto-updater** with daily/weekly/interval schedules, 25-second health guard, configurable rollback image retention, and 1-click rollback. |
| **HashiCorp Vault / Infisical** | Built-in envelope-encrypted **Secret Vault** (AES-256-GCM, optional `SealedMode`, RAM `tmpfs` `/run/secrets`, isolated port `8444` mTLS pull API, one-click Env-to-Vault migration, and `.ehvault` backups). |
| **Netdata / Glances / Uptime Kuma** | Real-time **Host Monitor** (CPU, Per-CPU, RAM, Swap, Disk I/O, Mounts, Network, Sensors, Processes, 30-day history, threshold alerts) + synthetic **Portal Uptime** monitoring. |
| **Trivy / Grype** | Built-in **agentless CVE scanner** (reads dpkg/apk DBs via Docker `/archive` and batch-queries OSV.dev) with scheduled scans and High/Critical alerts. |
| **Backup Cron / Duplicati** | Built-in **Scheduled Backups** (full system + Vault `.ehvault`) with local retention and pure-C# **S3 SigV4** upload, plus Docker Volume `.tar.gz` backup & restore. |
| **Authelia / Authentik (for LAN SSO)** | Built-in **SAML 2.0 Identity Provider (IdP)** & Service Provider (SP), Google/Microsoft OIDC, WebAuthn Passkeys, TOTP 2FA, and Enterprise RBAC/Teams. |

---

## 📸 Visual Tour

### Host Monitor & 60-App Compose Catalog
Ultra-low-overhead host telemetry (Workstation GC, 60 s batched SQLite WAL, background-tab pausing) paired with **60 curated 1-click Compose stacks** across Databases, Monitoring, AI, Networking, Media, Messaging, and Utilities.

<img src="docs/images/monitor-stacks.svg" alt="Host Monitor and 60-App Compose Template Catalog" width="100%"/>

### Secret Vault, AI Assistant (159 MCP Tools) & Push Notifications
Envelope-encrypted secrets delivered to containers via RAM `tmpfs`, a BYOK AI Assistant + scoped MCP server, and guided push notifications across 6 providers and 18 events.

<img src="docs/images/vault-ai-notifications.svg" alt="Secret Vault, AI Assistant with MCP, and Push Notifications" width="100%"/>

---

## 📋 Ready-to-Use Samples

### Sample 1 — Auto-Publish Any Container to the App Portal (with SSO & Scale-to-Zero)

Add `eh.portal.*` labels to any Compose service. DockManager discovers it automatically over Docker `/events`, publishes it at `https://<your-domain>/grafana`, enforces SSO, and can stop it when idle:

```yaml
services:
  grafana:
    image: grafana/grafana:latest
    restart: unless-stopped
    labels:
      eh.portal.enable: "true"
      eh.portal.subdomain: "grafana"          # Served at https://dock.lan/grafana
      eh.portal.name: "Grafana"
      eh.portal.category: "Monitoring"
      eh.portal.port: "3000"
      eh.portal.auth: "sso"                   # public | sso | admin
      eh.portal.autoscale: "idle-1h"          # optional: idle-15m | idle-1h (scale-to-zero)
```

### Sample 2 — Inject Encrypted Secrets from the Built-In Secret Vault

Instead of plaintext passwords in `.env`, create a secret in **Secret Vault** (or click **Move Env Vars to Vault** inside **Stacks**) and reference it directly:

```yaml
services:
  postgres:
    image: postgres:17-alpine
    environment:
      POSTGRES_USER: appuser
      POSTGRES_PASSWORD_FILE: /run/secrets/db_password
    volumes:
      # DockManager atomically materializes the secret into RAM tmpfs
      - /run/ehdm-secrets/my-stack/db_password:/run/secrets/db_password:ro
```

### Sample 3 — Connect Claude Desktop, Cursor, or VS Code to the 159-Tool MCP Server

1. Create a scoped API key (`ehdm_...`) in **Access & SSO → MCP API Keys** (`#access?tab=mcp`).
2. Add this to your MCP client config (`claude_desktop_config.json` / `.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "dockmanager": {
      "type": "http",
      "url": "https://dock.lan/mcp",
      "headers": {
        "Authorization": "Bearer ehdm_YOUR_SCOPED_API_KEY"
      }
    }
  }
}
```

Now your AI agent can list containers, inspect logs, browse and deploy any of the **60 app templates** (`list_app_templates`, `render_app_template`, `deploy_stack`), check host metrics, and manage Kubernetes — all under your exact RBAC scopes and logged in **Activity & Updates**. *(Note: `vault:reveal` and `vault:backup` are hard-blocked over MCP by design.)*

### Sample 4 — Connect a Remote Docker Host (`--agent` Mode)

1. Open **Docker Hosts → Generate agent** (`#hosts`) in DockManager to generate a ready-to-run Compose snippet with a client-verified mTLS certificate.
2. Run it on your remote Linux server (listens on mTLS port `2376`, supports Docker management, Host Monitor metrics, and remote Vault secret sync):

```bash
docker run -d --name ehdm-agent --restart unless-stopped \
  -p 2376:2376 \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  -v /:/host:ro \
  -v ./agent-certs:/certs:ro \
  ehudhazan/dockmanager:latest --agent --certs /certs
```

---

## 🔔 Push Notifications (This Device, Telegram, ntfy, Discord, Slack)

Open **Settings → Notifications** (`#settings?tab=webhooks`) to configure push alerts in under a minute:

- **This Device — Browser & PWA Push (1-click, zero setup):** Enable native OS/desktop/PWA push notifications directly on your current device with a 1-click toggle, **Test push**, background-only option, and selectable event chips — no Telegram bot or external server needed.
- **Telegram (guided setup):**
  1. Message `@BotFather` on Telegram, run `/newbot`, and copy your **Bot Token**.
  2. Open your new bot and tap **Start**, then get your numeric **Chat ID** from `@userinfobot` (or a `-100...` group ID).
  3. Paste both into **Settings → Notifications → Telegram**, check the events you want, click **Save**, and hit **Test**.
- **Also supported natively:** **ntfy** (ntfy.sh or self-hosted), **Gotify**, **Discord**, **Slack**, and **Generic HMAC-SHA256** (`X-Hub-Signature-256`).
- **18 selectable events** (with **Recommended**, **Select all**, and **Clear** presets):
  - *Uptime & Health:* `app.down`, `app.recovered`, `host.alert`, `cve.alert`
  - *Stacks & Updates:* `stack.deploy`, `stack.update`, `stack.rollback`, `system.self_update`
  - *Backups:* `backup.completed`, `backup.failed`
  - *Security, Vault & Access:* `user.pending`, `session.revoke`, `rbac.change`, `vault.secret.reveal`, `vault.secret.delete`, `vault.secret.expiring`, `vault.container.fetch_denied`, `vault.backup.export`

---

## 🤖 AI Assistant & MCP Server (159 Tools)

- **Built-In AI Assistant (`Ctrl/⌘+J`):** Bring your own key (BYOK) for **7 providers** — OpenAI, Anthropic, Google Gemini, Azure OpenAI, Amazon Bedrock (pure-C# SigV4), Ollama, and OpenAI-compatible endpoints — with SSE streaming, visual before/after confirmation diffs, tool blocklists, and token budgets (**AI & Guardrails**, `#ai`).
- **Dedicated App Updates & Live GitHub Changelog (`Updates`, `#updates`):** One top-level menu item for checking/installing DockManager updates, 1-click rollback, update history, and an automatic **Changelog** tab synced live from GitHub (`ehudhazan/DockManager`) commits and releases.

---

## ⚙️ Configuration & Reference

<details>
<summary><strong>Ports exposed by the container</strong></summary>

| Port | Purpose |
|---|---|
| `80` | HTTP → HTTPS redirect and Let's Encrypt `HTTP-01` challenge endpoint |
| `443` | Public/LAN App Portal, reverse proxy, and Web UI (TLS 1.2/1.3, HSTS) |
| `8443` | Dedicated Admin & mTLS API port |
| `8444` | Isolated Vault Tier 2 runtime mTLS/wrapped-token pull API (`EHDM_VAULT_PORT`) |
| `2376` | `--agent` mode: mTLS client-cert-validated remote Docker & Vault secrets sync endpoint |

</details>

<details>
<summary><strong>Environment variables</strong></summary>

| Variable | Default | Purpose |
|---|---|---|
| `EHDM_DATA_DIR` | `/data` | Persistent SQLite WAL, keys, certs, stacks, and backups |
| `EHDM_DOCKER_SOCKET` | `/var/run/docker.sock` | Local Docker daemon Unix socket |
| `EHDM_HOST_ROOT` | `/host` | Optional read-only host root mount for full Host Monitor telemetry ([guide](docs/host-metrics.md)) |
| `EHDM_PORTAL_DOMAIN` | `dock.lan` | Base hostname for portal URLs and TLS SANs |
| `EHDM_LAN_IP` | *(auto)* | Optional LAN IP added to the local TLS SAN |
| `EHDM_VAULT_PORT` | `8444` | Isolated Vault Tier 2 mTLS API port |
| `EHDM_SECRETS_DIR` | `/run/ehdm-secrets` | RAM `tmpfs` directory for Vault Tier 1 `/run/secrets` mounts |
| `EHDM_GITHUB_REPO` | `ehudhazan/DockManager` | Optional GitHub `owner/repo` override for the live Changelog tab |
| `EHDM_GITHUB_TOKEN` | *(none)* | Optional GitHub PAT for higher API rate limits on the Changelog tab |
| `TZ` | `UTC` | Container timezone for schedules and logs |

</details>

<details>
<summary><strong>60 Curated App Templates included in Stacks</strong></summary>

- **Databases (18):** PostgreSQL 17, MySQL 8, MariaDB + Adminer, Microsoft SQL Server 2022, ClickHouse, MongoDB + Express, Redis + Insight, Valkey, TimescaleDB, Qdrant, Neo4j, CockroachDB, Apache Cassandra, Apache CouchDB, Elasticsearch + Kibana, InfluxDB, MinIO, pgAdmin
- **Monitoring & Observability (11):** Zabbix (Server + Web + Postgres), Uptime Kuma, Grafana + Prometheus, Grafana + Loki, Dozzle, Beszel, Netdata, Glances, cAdvisor, Jaeger, VictoriaMetrics
- **Messaging & Queues (3):** RabbitMQ, Apache Kafka, NATS
- **AI & Local LLMs (2):** Ollama, Open WebUI
- **Networking & Security (8):** AdGuard Home, Pi-hole, WireGuard Easy, Cloudflare Tunnel, Nginx Proxy Manager, Vaultwarden, Keycloak, Authelia
- **Media, Home & Productivity (12):** Home Assistant, Jellyfin, Navidrome, Immich, Plex, Nextcloud, Paperless-ngx, BookStack, n8n, Memos, Excalidraw, Homepage
- **Developer & Utilities (6):** Gitea, VS Code Server, Private Docker Registry + UI, IT-Tools, Stirling-PDF, File Browser, OpenSpeedTest, ntfy

*(You can also connect your own custom JSON template catalog URL in **Stacks → Templates**.)*

</details>

<details>
<summary><strong>Architecture, security & development verification</strong></summary>

- **Server:** **.NET 11** (`net11.0`) — trimmed, ReadyToRun, single-file, Workstation GC (`DOTNET_gcServer=0`, `DOTNET_GCConserveMemory=5`), invariant globalization.
- **Client:** **React 19 + TypeScript + Vite + Tailwind CSS** (`lucide-react`, `@xterm/xterm`), pre-compressed `.zst`/`.br`/`.gz`, installable PWA, Dark/Light/System themes.
- **Minimal NuGet footprint:** `Microsoft.Data.Sqlite`, `Yarp.ReverseProxy`, `YamlDotNet`, `Fido2.AspNet`, `KubernetesClient`, `ITfoxtec.Identity.Saml2`, `System.Security.Cryptography.Xml`. Zero bloated third-party Docker/TOTP/AWS SDKs.
- **Security:** AES-256-GCM envelope vault, PBKDF2-SHA512 passwords, RFC 6238 TOTP with step-up confirmation, WebAuthn Passkeys, OIDC + SAML 2.0 SP/IdP, SSRF guards, read-only rootfs, non-root UID `64198`.

```bash
# Server build & 62-test security/integration regression suite
dotnet build src/eh.DockManager.Server/eh.DockManager.Server.csproj
dotnet run --project tests/eh.DockManager.Server.Tests/eh.DockManager.Server.Tests.csproj

# Client typecheck, 90-check unit test suite & production build (.zst/.br/.gz)
npm --prefix src/eh.DockManager.Client run typecheck
npm --prefix src/eh.DockManager.Client test
npm --prefix src/eh.DockManager.Client run build

# Build, version-tag, and publish container image
./build.sh --no-push   # local build + tag only; omit --no-push to push to Docker Hub
```

</details>

---

## 📚 Further Documentation

- [Host Monitor setup (`EHDM_HOST_ROOT` & `--agent`)](docs/host-metrics.md)
- [Knowledge base index](okf/index.md) — architecture, [Secret Vault](okf/project/vault.md), [Let's Encrypt](okf/project/lets-encrypt.md), [MCP Server](okf/project/mcp.md), [UI/UX conventions](okf/project/ui-ux.md)
- [Normative specification](PROMPT.md)
