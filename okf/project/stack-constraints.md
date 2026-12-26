---
type: Reference
title: Stack constraints
description: Binding dependency, build, container, port, and storage constraints for eh.DockManager, including the audited NuGet allowlist and banned packages.
tags: [constraints, dependencies, build, security]
status: stable
generated: { by: opencode/antigravity, at: 2026-12-26T09:24:00Z }
sources:
  - id: prompt-md
    resource: ../../PROMPT.md
    title: PROMPT.md — build brief and requirements
    author: human:ehud
    last_modified: 2026-11-13T09:38:00Z
---

# Runtime and publish flags

Target `.NET 11` (`net11.0`), published with:

| Property | Value |
|----------|-------|
| `PublishTrimmed` | `true` |
| `TrimMode` | `partial` |
| `PublishReadyToRun` / `PublishReadyToRunComposite` | `true` |
| `TieredPGO` | `true` |
| `PublishSingleFile` | `true` |
| `InvariantGlobalization` | `true` |
| `ServerGarbageCollection` / `DOTNET_gcServer` / `DOTNET_GCConserveMemory` | `false` / `0` / `5` (Workstation GC + memory conservation in `eh.DockManager.Server.csproj` and `Dockerfile` keeps container RSS well below 300 MB) |
| `DebugType` / `DebugSymbols` (`Release`) | `none` / `false` (paired with Stage 2 stripping of `*.pdb`/`*.xml`/`*.dbg` in `Dockerfile`, keeping `UseSystemResourceKeys` unset so exception messages remain readable) |
| `DebuggerSupport` / `MetadataUpdaterSupport` (`Release`) | `false` / `false` (shrinks trimmed single-file distroless image to `93.2 MB`) |

`global.json` pins the SDK to `11.0.100` with `rollForward: latestMajor` and
`allowPrerelease: true`.[^prompt-md]

# Trimming prerequisites

Because `PublishTrimmed` is on, two settings in `eh.DockManager.Server.csproj` are load
bearing and must not be removed:

| Setting | Why |
|---------|-----|
| `<JsonSerializerIsReflectionEnabledByDefault>true</JsonSerializerIsReflectionEnabledByDefault>` | Trimming disables reflection-based `System.Text.Json` by default; the control plane serializes dynamic payloads and throws at startup without this |
| `<TrimmerRootAssembly Include="…" />` for `YamlDotNet`, `Fido2`, `Fido2.Models`, `Fido2.AspNet`, `ITfoxtec.Identity.Saml2`, `KubernetesClient`, `Microsoft.IdentityModel.Tokens.Saml`, `System.ServiceModel.Primitives`, `SQLitePCLRaw.batteries_v2`, `SQLitePCLRaw.core` | Keeps the reflection-driven libraries intact under `TrimMode=partial` |
| `<TrimmerRootDescriptor Include="ILLink.Descriptors.xml" />` | `SignedXml` resolves its digest/signature algorithms via `CryptoConfig` at run time; the descriptor preserves the `*Managed` hash shims and the RSA PKCS#1 formatters, without which SAML metadata / AuthnRequest signing throws `Could not create hash algorithm object` (see [SAML 2.0 SSO](/project/saml-sso.md) and dotnet/runtime#97274) |

Trim analysis still emits IL2026/IL2104 warnings; these are accepted warnings, not build
failures. Upgrading `System.Security.Cryptography.Xml` to `11.0.0` cleared all `NU1903`
vulnerability warnings (`dotnet list package --vulnerable --include-transitive` reports 0
vulnerable packages).

# Container baselines

* Multi-stage build: Node 22 (UI), a .NET SDK stage (server publish), and a distroless
  runtime stage.
* Target base images per PROMPT.md are `mcr.microsoft.com/dotnet/sdk:11.0-noble` and
  `mcr.microsoft.com/dotnet/runtime-deps:11.0-noble-chiseled`.
* **As-built deviation:** MCR publishes no `11.0-noble` or `11.0-noble-chiseled` tags
  (Noble variants exist only through 10.x; .NET 11 ships on Azure Linux and Alpine). The
  `Dockerfile` therefore declares `ARG SDK_IMAGE` / `ARG RUNTIME_IMAGE` defaulting to the
  available distroless images
  (`mcr.microsoft.com/dotnet/sdk:11.0-azurelinux3.0`,
  `mcr.microsoft.com/dotnet/runtime-deps:11.0-azurelinux3.0-distroless`) and can be
  overridden at build time with `--build-arg`.
* Non-root user `$APP_UID` `64198` (`ENV APP_UID=64198`, `USER $APP_UID`).
* **Published image:** `ehudhazan/dockmanager` (Docker Hub). `docker-compose.yml` sets
  `image: ehudhazan/dockmanager:latest` **and** keeps its `build:` section, so `./build.sh`
  builds from source and tags both `latest` and the date-based version, while
  `docker compose pull` fetches the published `latest`. The container and compose project
  keep the name `eh-dockmanager`.
* **Publishing:** `./build.sh` is the release entry point. It builds from source, tags the
  image **both** `latest` and the date-based version (`yyyy.M.d.<buildNumber>`), and pushes
  **both** tags to Docker Hub. The registry is Docker Hub and the credentials live in the
  operator's `~/.docker/config.json` (`docker login`); no push happens in CI or in the
  Dockerfile. Pass `./build.sh --no-push` to build and tag locally without publishing. The
  version tag pins the exact release; `latest` is the moving convenience tag. Last
  successful push: `2026-11-28T08:14Z`, which pushed both `latest` and
  `2026.11.28.15` (git commit count 15, commit `b0425e7`) with digest
  `sha256:dfe78fab96f2d0d62e150a86c2348f817f75ccc054c23ed5459aed56cf9a6898`. Always publish
  through `./build.sh`, so the pushed layer carries the git-commit-count build number; a
  plain `docker compose build` leaves `BUILD_NUMBER` empty, stamps a clock fallback, and
  does not push.
* Hardened compose flags: `--read-only`, `--cap-drop=ALL`,
  `--security-opt=no-new-privileges:true`.[^prompt-md]

# Host bind mount and first-run permissions

The compose stack mounts `./data:/data`. Docker creates a missing bind-mount
directory as `root:root`, while the image runs as uid `64198`; the first
`docker compose up` therefore fails with `UnauthorizedAccessException` on
`/data/stacks`. Pre-create the host directory and give it to the container's uid:

```bash
mkdir -p data
sudo chown -R 64198:64198 data
```

The container must also join the host's docker group to read `/var/run/docker.sock`
(`660 root:docker`); set `DOCKER_GID` to the host's gid in `.env` (see `.env.example`).
See [Host preparation](/project/deployment.md) for the full runbook.

# First-run bootstrap admin

`EHDM_ADMIN_USER` and `EHDM_ADMIN_PASSWORD` are read from the environment. Empty
values are treated as unset (the `Program.cs` fix checks `is { Length: > 0 }`): the
admin password falls back to a random 16-byte value, logged once at startup as
`Initial admin credentials -> user: admin password: …`. The bootstrap only runs when
the users table is empty.

# NuGet allowlist (audited — nothing else is permitted)

| Package | Version | Role |
|---------|---------|------|
| `Yarp.ReverseProxy` | `2.3.0` | Port 443 reverse proxy, SNI routing, WebSockets, scale-to-zero request holding |
| `YamlDotNet` | `18.1.0` | YAML 1.2 parsing/emitting for `docker-compose.yml` (anchors, multiline blocks) |
| `Microsoft.Data.Sqlite` | `11.0.0-*` | ACID persistence, `PRAGMA journal_mode = WAL;` at `/data/dockmanager.db` |
| `Microsoft.AspNetCore.Authentication.OpenIdConnect` | `11.0.0-*` | Google & Microsoft OAuth2 / OIDC |
| `Fido2.AspNet` | `4.3.3` | WebAuthn / passkey passwordless login |
| `KubernetesClient` | `21.0.41` (or later) | Multi-cluster Kubernetes management; `>= 18.0.13` carries the CVE-2025-9708 mTLS CA validation fix |
| `ITfoxtec.Identity.Saml2` | `4.22.3` | SAML 2.0 SP & IdP |
| `System.Security.Cryptography.Xml` | `11.0.0` | SAML hardening (resolves `GHSA-r955-8q5j-3h83`, `GHSA-7hqp-7c5m-4vq6`, `GHSA-c399-9853-6jmj` on `10.0.12`) |
| `Microsoft.IdentityModel.Tokens.Saml` | `8.23.0` | SAML token handling (patched against CVE-2026-50653) |

**Banned:** `Docker.DotNet`, `Sustainsys.Saml2`, `Newtonsoft.Json`, and any third-party TOTP
package (TOTP must be a pure RFC 6238 implementation, and Amazon Bedrock requests use the pure-C#
`AwsSigV4Signer` with zero AWS SDK NuGets). On the Vite/React 19 client (`src/eh.DockManager.Client/package.json`),
`lucide-react` (`^1.87.0`) was added cleanly for enterprise iconography alongside React 19 and `@xterm/xterm`
(`npm audit` reports 0 vulnerabilities), bundled with Vite `manualChunks` (`vendor-react`, `vendor-xterm`,
`vendor-icons`).[^prompt-md]

# Code generation rules

* Every file must be complete and production-ready — no placeholders, no
  `// TODO`, no `// rest of implementation` truncation.
* Prefix every generated code block with `// File: relative/path/to/file`.
* `PROMPT.md` §9 fixes the file generation order and the intended module boundaries.[^prompt-md]

# Version & build number

The app version is date-based: `yyyy.M.d.<buildNumber>` (e.g. `2026.11.14.8`), baked into the assembly by the
`ResolveBuildVersion` MSBuild target in `eh.DockManager.Server.csproj` and surfaced by `GET /api/system/health`
and `/api/system/info`; see
[Client/server version negotiation & asset freshness](/project/client-server-versioning.md).

`<buildNumber>` resolves from, in order: the `BuildNumber` MSBuild property (`-p:BuildNumber`, fed by the
`BUILD_NUMBER` Docker build arg), the git commit count when a repository checkout is present, then a
build-time `HHmm` fallback. `docker-compose.yml` passes `BUILD_NUMBER: ${BUILD_NUMBER:-}`, and the root
`build.sh` exports it as `git rev-list --count HEAD`, so `./build.sh` stamps the commit count while a plain
`docker compose build` uses the fallback. Docker's build context excludes `.git` (`.dockerignore`).

# Ports, storage, and secrets

| Item | Value |
|------|-------|
| `443` | Public/LAN app portal, reverse proxy, and admin UI (TLS 1.2/1.3, HSTS) |
| `8443` | Admin and mTLS API port (plus SNI selector routing `vault.ehdm.internal` to `vault-server.pfx`) |
| `8444` | Dedicated isolated Vault Tier 2 runtime mTLS/token pull API (`EHDM_VAULT_PORT`) backed by `/data/certs/vault-server.pfx` |
| `80` | HTTP-to-HTTPS redirect |
| `2376` | `--agent` mode: mTLS client-cert-validated Kestrel proxying to a remote Docker socket and `/agent/secrets/*` RAM `tmpfs` sync |
| Compose stacks | `/data/stacks/{stackName}/compose.yaml` and `.env` on disk (so manual `docker compose` stays compatible) |
| Database | `/data/dockmanager.db` (SQLite, WAL mode) |
| Vault key & RAM secrets | `/data/.master.key` (`0600`) wraps `VaultKeyEnvelope` KEK (with per-version 256-bit DEKs for Vault secrets, optional `SealedMode`, and legacy `${VAULT:SECRET_NAME}` migration); Tier 1 mounts `/run/ehdm-secrets` (`EHDM_SECRETS_DIR` / `EHDM_HOST_SECRETS_DIR`, RAM `tmpfs`) -> `:ro` `/run/secrets` (see [Built-in Secret Vault](/project/vault.md)) |
| PKI | `/data/certs/ca.pfx`, `/data/certs/ca.crt`, `/data/certs/tls.pfx`, isolated `/data/certs/vault-server.pfx`, and Dual-CA rollover files (`ca-bundle.pem`, `ca-prev.crt`, `ca-rotation.json`); ECDSA P-384 root CA, ECDSA P-256 leaf with hot-swapped certificate selector. Separate self-signed SAML signing certificates: `/data/certs/sp-signing.pfx` and `/data/certs/idp-signing.pfx` (see [SAML 2.0 SSO](/project/saml-sso.md)) |

Listen ports are read from the environment, defaulting to the values above:
`EHDM_HTTP_PORT` (80), `EHDM_PORTAL_PORT` (443), `EHDM_ADMIN_PORT` (8443),
`EHDM_VAULT_PORT` (8444), and secret directories `EHDM_SECRETS_DIR` / `EHDM_HOST_SECRETS_DIR`
(`/run/ehdm-secrets`); this lets the server run unprivileged for local development and smoke
tests. The binary also accepts `--health-probe` (container healthcheck against
`/api/system/health`, exit 0/1), `--agent` (mTLS agent mode), `--host-stat`,
`--self-update`, and `--vault-exec` (Tier 3 container env-bridge entrypoint).

# Notes

Transcribed from `PROMPT.md` §1, §2, §3, §6, and §9. No independent verification has been
recorded (unverified trust tier); `PROMPT.md` is authoritative, and any dependency change
must be reflected here in the same task.

[^prompt-md]: PROMPT.md — build brief and requirements
