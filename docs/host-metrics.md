# Host Metrics & Read-Only Host Root Mount

DockManager's **Host Monitor** (`#monitor`) and `get_host_*` MCP tools report true host-level CPU, memory, PSI pressure, load, disk I/O, filesystem mounts, network interfaces, thermal sensors, identity, and host processes.

## Why the `/host` bind mount is needed

Inside a Docker container, Linux namespaces isolate the container from the host:

| Metric | Without `/host` (`ContainerFallback`) | With `/host` (`HostRoot`) |
|---|---|---|
| CPU, Memory, Load, Disk I/O, PSI, Sensors | Available (kernel-global `/proc` & `/sys`) | Available via `/host/proc` & `/host/sys` |
| Filesystem Mounts | Unavailable (`null`) | Available via `/host/proc/1/mountinfo` + `statvfs` |
| Network Interfaces | Unavailable (`null` — container NIC `eth0` is never leaked) | Available via `/host/proc/1/net/dev`, `route`, `/host/sys/class/net/*` |
| Host Identity (`/etc/hostname`, `/etc/os-release`) | Unavailable (`null`) | Available via `/host/etc/*` |
| Host Processes | Unavailable (`null`) | Available via `/host/proc/<pid>/{stat,status}` |

> **Why `/proc/1/...` instead of `/proc/...`?**
> On Linux, `/proc/mounts` is a symlink to `self/mounts` and `/proc/net` is a symlink to `self/net`. Inside a container, `self` always resolves to the container's own namespaces. Reading `/host/proc/1/mountinfo` and `/host/proc/1/net/dev` reads PID 1 (the host init process), which lives in the host's mount and network namespaces.

## Compose configuration

The default [`docker-compose.yml`](../docker-compose.yml) mounts the host root read-only at `/host` and sets `EHDM_HOST_ROOT=/host`:

```yaml
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - ./data:/data
      # Read-only host root for the Monitor page (mounts, network, identity,
      # processes, sensors). Without it DockManager falls back to container-
      # relative values and marks those sections unavailable.
      - type: bind
        source: /
        target: /host
        read_only: true
      # Optional: for hosts that support shared propagation and need hot-plug
      # mounts to propagate automatically:
      # - /:/host:ro,rslave
    environment:
      - EHDM_HOST_ROOT=/host
```

> **Note on `rslave`:** Do not add `rslave` unless your host's `/` mount is configured as `shared` or `slave`. On standard Linux hosts where `/` is a private mount, Docker rejects `rslave` with `path / is mounted on / but it is not a shared or slave mount`.

## `pid: host` is NOT required

| Option | Required? | Recommendation |
|---|---|---|
| `read_only` bind of `/` to `/host` | Optional (needed for full Monitor) | Recommended when Host Monitor is desired |
| `pid: host` | **Not required** | **Not recommended** — unnecessary namespace sharing; DockManager reads `/host/proc/1/*` without sharing the host PID namespace |
| `privileged: true` | **Not required** | **Never use** — DockManager runs as non-root uid `64198` with `cap_drop: [ALL]` |

## Security exposure & opting out

* Keep the bind mount **read-only** (`read_only: true` / `:ro`).
* **Be aware of what this exposes:** Mounting `/` read-only gives the DockManager container process (uid `64198`) read access to any world-readable file on the host — including configuration files under `/etc`, world-readable files under `/home`, or SSH keys/configs if their permissions are overly permissive.
* **How to opt out:** Remove the `/host` bind mount from `docker-compose.yml` and unset `EHDM_HOST_ROOT` (or set it empty). DockManager will start cleanly in `ContainerFallback` mode: CPU, Memory, Load, Disk I/O, PSI, Sensors, and container-aggregated network traffic continue to work, while Mounts, Host Network, Identity, and Processes are cleanly marked unavailable with no container-NIC leakage.

## Verification

1. **Check the startup log** for the resolved source summary:
   ```bash
   docker logs eh-dockmanager | grep "Host metrics source:"
   # Expected:
   # Host metrics source: HostRoot (/host) — mounts=3 net=9 sensors=6
   ```
2. **Check capabilities** (`GET /api/hosts/0/capabilities` or MCP `get_host_capabilities`):
   * `sourceKind` is `"HostRoot"`.
   * Every section satisfies `available == (reason == null)` and includes `sourcePath` under `/host/...`.
3. **Check mounts & network** (`GET /api/hosts/0/metrics` or MCP `get_host_metrics`):
   * `mounts` includes your host partitions (`/`, `/boot`, `/boot/efi`, etc.) matching `df -h`.
   * `network` includes your host physical NIC (e.g., `eno1` / `enp2s0`) with `isDefaultRoute: true`, `role: "physical"`, and **no** container `eth0`.
