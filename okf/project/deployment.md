---
type: Runbook
title: Host preparation
description: "Host-side steps required before the compose stack starts: bind-mount ownership, the host docker group id, and the empty-password bootstrap fallback."
tags: [deployment, compose, permissions, bootstrap]
status: stable
generated: { by: opencode/antigravity, at: 2026-12-04T21:24:00Z }
sources:
  - id: compose-file
    resource: ../../docker-compose.yml
    title: docker-compose.yml — the stack definition
  - id: k8s-quickstart
    resource: ../../deploy/k8s/quickstart.yaml
    title: deploy/k8s/quickstart.yaml — Kubernetes quickstart bundle
  - id: dockerfile
    resource: ../../Dockerfile
    title: Dockerfile — distroless runtime image
  - id: program-cs
    resource: ../../src/eh.DockManager.Server/Program.cs
    title: Program.cs — startup, data directories, bootstrap admin
  - id: env-example
    resource: ../../.env.example
    title: .env.example — host-local values template
---

# Purpose

`docker compose up` on a fresh host fails with `UnauthorizedAccessException` on
`/data/stacks` before the app starts. The image is distroless and runs as uid `64198`
(`USER $APP_UID` in the `Dockerfile`), while Docker creates a missing bind-mount
directory as `root:root`. The container therefore cannot create the `/data/stacks`,
`/data/certs`, `/data/keys`, or `/data/dockmanager.db` entries. This runbook records the
host-side steps that make the first run succeed.

# Host preparation

1. **Bind-mount ownership.** The compose file mounts `./data:/data`. Create the host
   directory and give it to the container's uid/gid:

   ```bash
   mkdir -p data
   sudo chown -R 64198:64198 data
   ```

   `64198` is the fixed `$APP_UID` in the `Dockerfile`; no host user or group of that
   name needs to exist. The app creates its own subdirectories (`stacks`, `certs`,
   `keys`, `.master.key`) under the writable `/data` root.

2. **Docker group id.** The container needs the host's docker group id to read
   `/var/run/docker.sock` (mode `660 root:docker`). The compose file passes
   `group_add: "${DOCKER_GID:-999}"`; set the host's actual gid in `.env`:

   ```bash
   getent group docker | cut -d: -f3
   # then write e.g. DOCKER_GID=988 into .env
   ```

   `.env.example` is the committed template; `.env` is host-local and gitignored. The
   default `999` is only correct on hosts whose docker group is 999.

3. **First-run bootstrap admin.** The compose file exports
   `EHDM_ADMIN_PASSWORD=${EHDM_ADMIN_PASSWORD:-}`. An empty value is treated as unset
   after the fix in `Program.cs`: the app generates a random 16-byte password and logs
   `Initial admin credentials -> user: admin password: <random>` once. Set
   `EHDM_ADMIN_PASSWORD` in `.env` to choose a password; the generated value is only
   logged when the users table is empty.

# Verification

```bash
docker compose up -d
docker compose ps                       # container is Up
curl -sk https://127.0.0.1/api/system/health   # 200
docker logs eh-dockmanager | grep -E 'Initial admin|Seeded the local Docker host'
```

A successful login with the generated password and `GET /api/containers` returning the
container list confirms the Docker socket is reachable through the `group_add` gid.

# Kubernetes deployment

In addition to Docker Compose, production-ready Kubernetes manifests are provided under [`deploy/k8s/`](../../deploy/k8s/):

1. **ConfigMap & Secret** ([`deploy/k8s/01-configmap.yaml`](../../deploy/k8s/01-configmap.yaml)):
   - ConfigMap `dockmanager-config` with standard `EHDM_DATA_DIR`, `EHDM_HTTP_PORT=80`, `EHDM_PORTAL_PORT=443`, `EHDM_ADMIN_PORT=8443`, `EHDM_PORTAL_DOMAIN`, and `EHDM_LAN_IP`.
   - Secret `dockmanager-secret` for optional first-run `EHDM_ADMIN_PASSWORD` bootstrap.
2. **Persistent Storage** ([`deploy/k8s/02-pvc.yaml`](../../deploy/k8s/02-pvc.yaml)):
   - PVC `dockmanager-data` requesting 10Gi for `/data` (SQLite WAL database, TLS/SAML certificates, crypto master keys, and stack files).
3. **Deployment** ([`deploy/k8s/03-deployment.yaml`](../../deploy/k8s/03-deployment.yaml)):
   - Hardened non-root pod (`runAsUser: 64198`, `runAsGroup: 64198`, `fsGroup: 64198`).
   - Read-only root filesystem (`readOnlyRootFilesystem: true`, `drop: [ALL]`, `allowPrivilegeEscalation: false`).
   - In-memory tmpfs mounted at `/tmp` (32Mi).
   - Single replica with `strategy.type: Recreate` (preserving SQLite single-writer semantics).
   - Startup, liveness, and readiness probes using `/app/eh-dockmanager --health-probe`.
4. **Service** ([`deploy/k8s/04-service.yaml`](../../deploy/k8s/04-service.yaml)):
   - Exposes ports 80 (HTTP redirect), 443 (Portal/HTTPS), and 8443 (Admin API).
5. **Ingress** ([`deploy/k8s/05-ingress.yaml`](../../deploy/k8s/05-ingress.yaml)):
   - Routing for `dock.lan` to backend port 443 with HTTPS backend protocol.
6. **Quickstart bundles**:
   - `kubectl apply -f deploy/k8s/quickstart.yaml` applies the complete stack.
   - `kubectl apply -k deploy/k8s/` applies via Kustomize ([`kustomization.yaml`](../../deploy/k8s/kustomization.yaml)).

# Notes

* The host's `./data` directory is owned by `64198:64198`; the app's own subdirectories
  are `64198:root` because the image's `USER $APP_UID` sets the uid but leaves the
  primary gid at 0. That is expected and does not affect the app.
* If the host already ran the app with an empty password, the users table is not empty;
  delete `/data/dockmanager.db` (or change the password in the UI) before the next
  bootstrap. The bootstrap only runs when the users table is empty.
* **`.env` changes to `EHDM_ADMIN_USER`/`EHDM_ADMIN_PASSWORD` have no effect once the
  users table is non-empty** — the values only seed the *first* admin. A login with the
  `.env` password then fails with `401 {"error":"Invalid credentials."}` (surfaced in the
  UI only as a ~3.2 s toast), which looks like the env not loading but is not. To make the
  `.env` value take effect without wiping the rest of the database, stop the stack and
  clear just the `Users` rows instead of the whole file:

  ```bash
  docker compose stop          # checkpoints the WAL so no -wal/-shm sidecar remains
  # edit data/dockmanager.db: DELETE FROM Users; (and Passkeys), or delete the file
  docker compose up -d         # bootstrap re-runs and logs the credentials once
  ```

  The `.db` is owned by `64198:root` mode `644`, so on a host where the operator is not
  `64198`/root it can only be edited through a root container (e.g. `busybox`) or `sudo`.
* **Image name.** The stack runs the Docker Hub image `ehudhazan/dockmanager:latest`
  (`docker-compose.yml` keeps its `build:` section, so `./build.sh` still builds and tags it
  locally and `docker compose build` retags it). The container and compose project are still
  named `eh-dockmanager`, so `docker logs eh-dockmanager` and the `.env`/`./data` steps above
  are unchanged.
* **Read-only host root bind (`EHDM_HOST_ROOT=/host`).** `docker-compose.yml` mounts `/`
  read-only at `/host` (`type: bind`, `source: /`, `target: /host`, `read_only: true`) with
  `EHDM_HOST_ROOT=/host` so Host Monitor can read `/host/proc/1/mountinfo` and
  `/host/proc/1/net/dev` without `pid: host` or `privileged`. Do **not** add `rslave` by
  default (rejected on hosts whose `/` is not a shared/slave mount; offered commented out).
  See [`docs/host-metrics.md`](../../docs/host-metrics.md) for security exposure and opt-out.
* **Snap Docker (`snap.docker.dockerd`) AppArmor conflict.** On Ubuntu hosts using the
  Snap package of Docker, `snap.docker.dockerd` runs confined and AppArmor blocks the
  profile transition to `docker-default` when `no-new-privileges:true` is set, failing
  with `exec /app/eh-dockmanager: operation not permitted` (exit `255`) before the binary
  starts. Recommended fix: switch to the official `apt` `docker-ce` package. Workaround
  if keeping Snap Docker: clear `security_opt` in a local `docker-compose.override.yml`
  (`security_opt: []`) or comment out `no-new-privileges:true` in `docker-compose.yml`
  (keep `cap_drop: [ALL]` and `read_only: true`). See the quick-start and troubleshooting
  comments in [`docker-compose.yml`](../../docker-compose.yml).
* **RAM-backed Vault `/run/ehdm-secrets` across reboots.** Linux `/run` is an ephemeral
  `tmpfs` recreated as `root:root` after every reboot. To keep Tier-1 Vault secrets in RAM
  `tmpfs`, configure `systemd-tmpfiles` on the Docker host:

  ```bash
  echo "d /run/ehdm-secrets 0755 64198 64198 -" | sudo tee /etc/tmpfiles.d/eh-dockmanager.conf
  sudo systemd-tmpfiles --create
  ```

  If `/run/ehdm-secrets` is absent or unwritable (e.g. `root`-owned), DockManager
  automatically falls back to `/data/.run-secrets`, inspects its own Docker `.Mounts` to
  translate the container path into the host's `./data/.run-secrets` bind source, and
  warns in `#vault` if no host bind mount backs the active secrets tree.
* **Publishing to Docker Hub.** `./build.sh` builds, tags the image both `latest` and the
  date-based version (`yyyy.M.d.<buildNumber>`), and pushes both tags from the build host
  (the operator's `docker login` credentials in `~/.docker/config.json` are already in
  place). The version tag pins the release; `latest` follows the newest build. Run
  `./build.sh --no-push` to build and tag without publishing. The last push
  (`2026-11-28T08:14Z`) carried tags `latest` and `2026.11.28.15` (commit `b0425e7`) with the
  same digest `sha256:dfe78fab96f2d0d62e150a86c2348f817f75ccc054c23ed5459aed56cf9a6898`. See
  the Publishing bullet in [Stack constraints](/project/stack-constraints.md) for the build
  ordering rule.
