// File: src/eh.DockManager.Client/src/components/VolumesAndNetworksViews.tsx
import { useCallback, useEffect, useState } from 'react';
import { api } from '../api';
import { Icon } from '../icons';
import type { DockerContainerSummary, DockerNetworkInfo, DockerVolumeInfo, ViewKey } from '../types';
import {
  ConfirmButton,
  EmptyState,
  Field,
  Modal,
  PageHeader,
  RefreshControl,
  Section,
  StatTile,
  formatBytes,
  usePersistentState,
  type Notify
} from '../ui';
import { RecommendationsBar } from './RecommendationsBar';

export function VolumesView({
  activeHost,
  notify,
  setView,
  onAskAi,
  embedded = false
}: {
  activeHost?: number;
  notify: Notify;
  setView: (view: ViewKey) => void;
  onAskAi?: (prompt?: string) => void;
  embedded?: boolean;
}) {
  const [volumes, setVolumes] = useState<DockerVolumeInfo[]>([]);
  const [query, setQuery] = useState('');
  const [newVolName, setNewVolName] = useState('');
  const [newVolDriver, setNewVolDriver] = useState('local');
  const [prunePreview, setPrunePreview] = useState<{
    count: number;
    reclaimableBytes: number;
    volumes: { name: string; sizeBytes: number }[];
  } | null>(null);
  const [pruningPreview, setPruningPreview] = useState(false);
  const [pruning, setPruning] = useState(false);
  const [refresh, setRefresh] = usePersistentState<number>('ehdm.refresh.volumes', 0);

  const load = useCallback(() => {
    api.volumes(activeHost).then((r) => setVolumes(r.volumes ?? [])).catch(() => setVolumes([]));
  }, [activeHost]);

  useEffect(load, [load]);

  useEffect(() => {
    if (refresh <= 0) return undefined;
    const timer = window.setInterval(load, refresh * 1000);
    return () => window.clearInterval(timer);
  }, [load, refresh]);

  const filtered = volumes.filter((v) =>
    `${v.name} ${v.driver} ${v.mountpoint}`.toLowerCase().includes(query.trim().toLowerCase())
  );
  const totalBytes = volumes.reduce((sum, v) => sum + (v.sizeBytes > 0 ? v.sizeBytes : 0), 0);
  const unusedCount = volumes.filter((v) => v.refCount === 0).length;

  return (
    <div className="space-y-4">
      {embedded ? (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p className="text-xs text-fg-muted">
            Named volumes store persistent database and application state independently of container lifecycles.
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <RefreshControl value={refresh} onChange={(next) => { setRefresh(next); if (next > 0) load(); }} />
            <button type="button" className="btn-ghost" onClick={load}>
              <Icon name="refreshCw" className="h-4 w-4" /> Refresh
            </button>
          </div>
        </div>
      ) : (
        <PageHeader
          eyebrow="Workloads"
          title="Docker Volumes"
          icon="hardDrive"
          subtitle="Persistent data volumes attached to containers on the selected host."
          info="Named volumes store database and application state independently of container lifecycles. Dangling volumes have zero container references and can be previewed before pruning."
          actions={
            <>
              <RefreshControl value={refresh} onChange={(next) => { setRefresh(next); if (next > 0) load(); }} />
              <button type="button" className="btn-ghost" onClick={load}>
                <Icon name="refreshCw" className="h-4 w-4" /> Refresh
              </button>
            </>
          }
        />
      )}

      <RecommendationsBar view="volumes" hostId={activeHost} onNavigate={setView} onAskAi={onAskAi} />

      <div className="grid sm:grid-cols-3">
        <StatTile label="Total Volumes" value={String(volumes.length)} icon="hardDrive" compact />
        <StatTile label="Measured Size" value={formatBytes(totalBytes)} icon="database" tone="ok" compact />
        <StatTile
          label="Dangling (Unused)"
          value={String(unusedCount)}
          icon="trash"
          tone={unusedCount > 0 ? 'warn' : 'ok'}
          hint="0 attached containers"
          compact
        />
      </div>

      <Section
        title="Create & prune volumes"
        info="Manage persistent Docker volumes on the active host. Prune previews dangling (unused) volumes before removing them."
      >
        <div className="flex flex-wrap items-center gap-2">
          <input
            className="input min-w-[10rem] flex-1"
            placeholder="Volume name"
            value={newVolName}
            onChange={(e) => setNewVolName(e.target.value)}
          />
          <input
            className="input w-32"
            placeholder="Driver"
            value={newVolDriver}
            onChange={(e) => setNewVolDriver(e.target.value)}
          />
          <button
            type="button"
            className="btn-primary"
            disabled={!newVolName.trim()}
            onClick={async () => {
              try {
                await api.createVolume({ name: newVolName.trim(), driver: newVolDriver.trim() || 'local' }, activeHost);
                notify(`Created volume ${newVolName.trim()}`, 'success');
                setNewVolName('');
                load();
              } catch (e) {
                notify((e as Error).message, 'error');
              }
            }}
          >
            <Icon name="plus" className="h-4 w-4" /> Create volume
          </button>
          <button
            type="button"
            className="btn-ghost"
            disabled={pruningPreview}
            onClick={async () => {
              setPruningPreview(true);
              try {
                const preview = await api.pruneVolumes(false, activeHost);
                setPrunePreview({
                  count: preview.count ?? 0,
                  reclaimableBytes: preview.reclaimableBytes ?? 0,
                  volumes: preview.volumes ?? []
                });
              } catch (e) {
                notify((e as Error).message, 'error');
              } finally {
                setPruningPreview(false);
              }
            }}
          >
            <Icon name={pruningPreview ? 'loader' : 'trash'} className={`h-4 w-4${pruningPreview ? ' animate-spin' : ''}`} /> {pruningPreview ? 'Checking…' : 'Prune dangling'}
          </button>
        </div>
      </Section>

      <div className="flex items-center gap-2">
        <div className="relative flex-1">
          <Icon name="search" className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
          <input
            data-search-input
            className="input pl-9"
            placeholder="Filter volumes by name, driver, or mountpoint…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
      </div>

      <div className="card hidden overflow-hidden p-0 lg:block">
        <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead className="text-left text-xs uppercase tracking-wide text-slate-400">
            <tr className="border-b border-ink-800">
              <th className="px-3 py-2">Name</th>
              <th className="px-3 py-2">Driver</th>
              <th className="px-3 py-2">Size</th>
              <th className="px-3 py-2">Containers</th>
              <th className="px-3 py-2 text-right">Actions</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((v) => (
              <tr key={v.name} className="table-row">
                <td className="px-3 py-2 font-mono text-xs text-slate-200">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="break-all">{v.name}</span>
                    {v.refCount === 0 && (
                      <span className="badge border-amber-500/30 bg-amber-500/10 text-amber-300">Dangling</span>
                    )}
                  </div>
                </td>
                <td className="px-3 py-2 text-xs text-slate-400">{v.driver}</td>
                <td className="px-3 py-2 text-xs tabular-nums text-slate-300">
                  {v.sizeBytes >= 0 ? formatBytes(v.sizeBytes) : '—'}
                </td>
                <td className="px-3 py-2 text-xs tabular-nums text-slate-400">
                  {v.refCount >= 0 ? v.refCount : '—'}
                </td>
                <td className="px-3 py-2 text-right">
                  <ConfirmButton
                    label="Remove"
                    confirmLabel={`Remove ${v.name}`}
                    onConfirm={async () => {
                      try {
                        await api.removeVolume(v.name, true, activeHost);
                        notify(`Removed volume ${v.name}`, 'success');
                        load();
                      } catch (e) {
                        notify((e as Error).message, 'error');
                      }
                    }}
                  />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        </div>
      </div>

      <div className="space-y-2 lg:hidden">
        {filtered.map((v) => (
          <div key={v.name} className="card dense-card space-y-2">
            <div className="flex items-start justify-between gap-2">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="break-all font-mono text-xs font-semibold text-slate-200">{v.name}</span>
                  {v.refCount === 0 && (
                    <span className="badge border-amber-500/30 bg-amber-500/10 text-amber-300">Dangling</span>
                  )}
                </div>
                <div className="text-[11px] text-slate-400">
                  {v.driver} · {v.sizeBytes >= 0 ? formatBytes(v.sizeBytes) : 'size unknown'} ·{' '}
                  {v.refCount >= 0 ? `${v.refCount} refs` : '—'}
                </div>
              </div>
              <ConfirmButton
                label="Remove"
                confirmLabel={`Remove ${v.name}`}
                onConfirm={async () => {
                  try {
                    await api.removeVolume(v.name, true, activeHost);
                    notify(`Removed volume ${v.name}`, 'success');
                    load();
                  } catch (e) {
                    notify((e as Error).message, 'error');
                  }
                }}
              />
            </div>
          </div>
        ))}
      </div>

      {filtered.length === 0 && (
        <EmptyState
          icon="hardDrive"
          title={volumes.length === 0 ? 'No volumes on this host' : 'No volumes match your filter'}
          hint="Create a volume above or deploy a Compose stack."
        />
      )}

      {prunePreview && (
        <Modal title="Prune dangling volumes" onClose={() => setPrunePreview(null)}>
          <div className="space-y-3">
            <p className="text-sm text-slate-300">
              {prunePreview.count} unused volume(s) would be removed, reclaiming{' '}
              <strong>{formatBytes(prunePreview.reclaimableBytes)}</strong>.
            </p>
            {prunePreview.volumes.length > 0 && (
              <ul className="max-h-48 space-y-1 overflow-auto rounded-lg bg-ink-950 p-2 font-mono text-xs text-slate-300">
                {prunePreview.volumes.map((v) => (
                  <li key={v.name} className="flex justify-between">
                    <span className="truncate">{v.name}</span>
                    <span className="text-slate-400">{formatBytes(v.sizeBytes)}</span>
                  </li>
                ))}
              </ul>
            )}
            <div className="flex justify-end gap-2">
              <button type="button" className="btn-ghost" disabled={pruning} onClick={() => setPrunePreview(null)}>
                Cancel
              </button>
              <button
                type="button"
                className="btn-danger"
                disabled={pruning || prunePreview.count === 0}
                onClick={async () => {
                  setPruning(true);
                  try {
                    const res = await api.pruneVolumes(true, activeHost);
                    notify(
                      `Pruned ${res.VolumesDeleted?.length ?? prunePreview.count} volumes; reclaimed ${formatBytes(res.SpaceReclaimed ?? prunePreview.reclaimableBytes)}`,
                      'success'
                    );
                    setPrunePreview(null);
                    load();
                  } catch (e) {
                    notify((e as Error).message, 'error');
                  } finally {
                    setPruning(false);
                  }
                }}
              >
                {pruning && <Icon name="loader" className="h-3.5 w-3.5 animate-spin" />}
                {pruning ? 'Pruning…' : 'Prune volumes'}
              </button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
}

export function NetworksView({
  activeHost,
  notify,
  setView,
  onAskAi,
  embedded = false
}: {
  activeHost?: number;
  notify: Notify;
  setView: (view: ViewKey) => void;
  onAskAi?: (prompt?: string) => void;
  embedded?: boolean;
}) {
  const [networks, setNetworks] = useState<DockerNetworkInfo[]>([]);
  const [containers, setContainers] = useState<DockerContainerSummary[]>([]);
  const [query, setQuery] = useState('');
  const [newNetName, setNewNetName] = useState('');
  const [newNetDriver, setNewNetDriver] = useState('bridge');
  const [newNetSubnet, setNewNetSubnet] = useState('');
  const [connectNetTarget, setConnectNetTarget] = useState<DockerNetworkInfo | null>(null);
  const [connectContainerId, setConnectContainerId] = useState('');
  const [refresh, setRefresh] = usePersistentState<number>('ehdm.refresh.networks', 0);

  const load = useCallback(() => {
    api.networks(activeHost).then(setNetworks).catch(() => setNetworks([]));
    api.containers(activeHost).then(setContainers).catch(() => setContainers([]));
  }, [activeHost]);

  useEffect(load, [load]);

  useEffect(() => {
    if (refresh <= 0) return undefined;
    const timer = window.setInterval(load, refresh * 1000);
    return () => window.clearInterval(timer);
  }, [load, refresh]);

  const filtered = networks.filter((n) =>
    `${n.Name} ${n.Driver} ${n.Scope} ${n.IPAM?.Config?.[0]?.Subnet ?? ''}`
      .toLowerCase()
      .includes(query.trim().toLowerCase())
  );
  const attachedTotal = networks.reduce((sum, n) => sum + Object.keys(n.Containers ?? {}).length, 0);
  const customCount = networks.filter((n) => !['bridge', 'host', 'none'].includes(n.Name)).length;

  return (
    <div className="space-y-4">
      {embedded ? (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p className="text-xs text-fg-muted">
            Create isolated bridge, overlay, or macvlan networks and connect or disconnect containers live.
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <RefreshControl value={refresh} onChange={(next) => { setRefresh(next); if (next > 0) load(); }} />
            <button type="button" className="btn-ghost" onClick={load}>
              <Icon name="refreshCw" className="h-4 w-4" /> Refresh
            </button>
          </div>
        </div>
      ) : (
        <PageHeader
          eyebrow="Workloads"
          title="Docker Networks"
          icon="network"
          subtitle="Container bridge, overlay, and macvlan networks on the active host."
          info="Create isolated bridge/overlay/macvlan networks, connect or disconnect containers live, and inspect CIDR subnets."
          actions={
            <>
              <RefreshControl value={refresh} onChange={(next) => { setRefresh(next); if (next > 0) load(); }} />
              <button type="button" className="btn-ghost" onClick={load}>
                <Icon name="refreshCw" className="h-4 w-4" /> Refresh
              </button>
            </>
          }
        />
      )}

      <RecommendationsBar view="networks" hostId={activeHost} onNavigate={setView} onAskAi={onAskAi} />

      <div className="grid sm:grid-cols-3">
        <StatTile label="Total Networks" value={String(networks.length)} icon="network" compact />
        <StatTile label="Custom Networks" value={String(customCount)} icon="layers" tone="ok" compact />
        <StatTile label="Attached Containers" value={String(attachedTotal)} icon="box" compact />
      </div>

      <Section title="Create network" info="Create a Docker network with optional driver and CIDR subnet.">
        <div className="flex flex-wrap items-center gap-2">
          <input
            className="input min-w-[10rem] flex-1"
            placeholder="Network name"
            value={newNetName}
            onChange={(e) => setNewNetName(e.target.value)}
          />
          <select
            className="input w-full sm:w-32"
            value={newNetDriver}
            onChange={(e) => setNewNetDriver(e.target.value)}
            aria-label="Network driver"
          >
            <option value="bridge">bridge</option>
            <option value="overlay">overlay</option>
            <option value="macvlan">macvlan</option>
          </select>
          <input
            className="input w-full font-mono text-xs sm:w-44"
            placeholder="Subnet (e.g. 172.28.0.0/16)"
            value={newNetSubnet}
            onChange={(e) => setNewNetSubnet(e.target.value)}
          />
          <button
            type="button"
            className="btn-primary"
            disabled={!newNetName.trim()}
            onClick={async () => {
              try {
                await api.createNetwork(
                  { name: newNetName.trim(), driver: newNetDriver, subnet: newNetSubnet.trim() || undefined },
                  activeHost
                );
                notify(`Created network ${newNetName.trim()}`, 'success');
                setNewNetName('');
                setNewNetSubnet('');
                load();
              } catch (e) {
                notify((e as Error).message, 'error');
              }
            }}
          >
            <Icon name="plus" className="h-4 w-4" /> Create network
          </button>
        </div>
      </Section>

      <div className="flex items-center gap-2">
        <div className="relative flex-1">
          <Icon name="search" className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
          <input
            data-search-input
            className="input pl-9"
            placeholder="Filter networks by name, driver, or subnet…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
      </div>

      <div className="card hidden overflow-hidden p-0 lg:block">
        <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead className="text-left text-xs uppercase tracking-wide text-slate-400">
            <tr className="border-b border-ink-800">
              <th className="px-3 py-2">Name</th>
              <th className="px-3 py-2">Driver / Scope</th>
              <th className="px-3 py-2">Subnet</th>
              <th className="px-3 py-2">Containers</th>
              <th className="px-3 py-2 text-right">Actions</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((net) => {
              const attached = Object.entries(net.Containers ?? {});
              const subnet = net.IPAM?.Config?.[0]?.Subnet ?? '—';
              return (
                <tr key={net.Id} className="table-row">
                  <td className="px-3 py-2 font-mono text-xs text-slate-200">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="break-all">{net.Name}</span>
                      {attached.length > 0 ? (
                        <span className="badge border-emerald-500/30 bg-emerald-500/10 text-emerald-300">In use</span>
                      ) : (
                        <span className="badge border-slate-700 bg-ink-800 text-slate-400">Not in use</span>
                      )}
                    </div>
                  </td>
                  <td className="px-3 py-2 text-xs text-slate-400">
                    {net.Driver} · {net.Scope}
                  </td>
                  <td className="px-3 py-2 font-mono text-xs text-slate-400">{subnet}</td>
                  <td className="px-3 py-2 text-xs text-slate-300">
                    {attached.length === 0 ? (
                      '0'
                    ) : (
                      <div className="flex flex-wrap gap-1">
                        {attached.map(([cid, c]) => (
                          <span
                            key={cid}
                            className="inline-flex items-center gap-1 rounded-md border border-ink-700 bg-ink-900/70 px-1.5 py-0.5 font-mono text-[11px]"
                          >
                            {c.Name || cid.slice(0, 12)}
                            <button
                              type="button"
                              title={`Disconnect ${c.Name || cid.slice(0, 12)}`}
                              aria-label={`Disconnect ${c.Name || cid.slice(0, 12)}`}
                              className="text-slate-400 hover:text-red-300"
                              onClick={async () => {
                                try {
                                  await api.disconnectNetwork(net.Id, { containerId: cid }, activeHost);
                                  notify(`Disconnected ${c.Name || cid.slice(0, 12)} from ${net.Name}`, 'info');
                                  load();
                                } catch (e) {
                                  notify((e as Error).message, 'error');
                                }
                              }}
                            >
                              <Icon name="x" className="h-3 w-3" />
                            </button>
                          </span>
                        ))}
                      </div>
                    )}
                  </td>
                  <td className="px-3 py-2 text-right">
                    <div className="inline-flex items-center gap-1">
                      <button
                        type="button"
                        className="btn-ghost px-2 py-1 text-xs"
                        onClick={() => {
                          setConnectNetTarget(net);
                          setConnectContainerId(containers[0]?.Id ?? '');
                        }}
                      >
                        Connect
                      </button>
                      {attached.length > 0 ? (
                        <span className="text-[11px] text-slate-500" title="Disconnect all containers before removing">
                          In use
                        </span>
                      ) : (
                        <ConfirmButton
                          label="Remove"
                          confirmLabel={`Remove ${net.Name}`}
                          onConfirm={async () => {
                            try {
                              await api.removeNetwork(net.Id, true, activeHost);
                              notify(`Removed network ${net.Name}`, 'success');
                              load();
                            } catch (e) {
                              notify((e as Error).message, 'error');
                            }
                          }}
                        />
                      )}
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        </div>
      </div>

      <div className="space-y-2 lg:hidden">
        {filtered.map((net) => {
          const attached = Object.entries(net.Containers ?? {});
          const subnet = net.IPAM?.Config?.[0]?.Subnet ?? '—';
          return (
            <div key={net.Id} className="card dense-card space-y-2">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="min-w-0 flex-1">
                  <div className="break-all font-mono text-xs font-semibold text-slate-200">{net.Name}</div>
                  <div className="text-[11px] text-slate-400">
                    {net.Driver} · {net.Scope} · {subnet}
                  </div>
                </div>
                <div className="flex shrink-0 flex-wrap items-center gap-1">
                  <button
                    type="button"
                    className="btn-ghost px-2 py-1 text-xs"
                    onClick={() => {
                      setConnectNetTarget(net);
                      setConnectContainerId(containers[0]?.Id ?? '');
                    }}
                  >
                    Connect
                  </button>
                  {attached.length === 0 && (
                    <ConfirmButton
                      label="Remove"
                      confirmLabel={`Remove ${net.Name}`}
                      onConfirm={async () => {
                        try {
                          await api.removeNetwork(net.Id, true, activeHost);
                          notify(`Removed network ${net.Name}`, 'success');
                          load();
                        } catch (e) {
                          notify((e as Error).message, 'error');
                        }
                      }}
                    />
                  )}
                </div>
              </div>
              {attached.length > 0 && (
                <div className="text-[11px] text-slate-400">
                  Attached: {attached.map(([, c]) => c.Name).filter(Boolean).join(', ')}
                </div>
              )}
            </div>
          );
        })}
      </div>

      {filtered.length === 0 && (
        <EmptyState
          icon="network"
          title={networks.length === 0 ? 'No networks on this host' : 'No networks match your filter'}
          hint="Create a custom Docker network above."
        />
      )}

      {connectNetTarget && (
        <Modal title={`Connect container to "${connectNetTarget.Name}"`} onClose={() => setConnectNetTarget(null)}>
          <div className="space-y-3">
            <Field label="Container">
              <select
                className="input"
                value={connectContainerId}
                onChange={(e) => setConnectContainerId(e.target.value)}
              >
                {containers.map((c) => (
                  <option key={c.Id} value={c.Id}>
                    {(c.Names?.[0] ?? c.Id).replace(/^\//, '')}
                  </option>
                ))}
              </select>
            </Field>
            <div className="flex justify-end gap-2">
              <button type="button" className="btn-ghost" onClick={() => setConnectNetTarget(null)}>
                Cancel
              </button>
              <button
                type="button"
                className="btn-primary"
                disabled={!connectContainerId}
                onClick={async () => {
                  try {
                    await api.connectNetwork(connectNetTarget.Id, { containerId: connectContainerId }, activeHost);
                    notify('Container connected', 'success');
                    setConnectNetTarget(null);
                    load();
                  } catch (e) {
                    notify((e as Error).message, 'error');
                  }
                }}
              >
                Connect
              </button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
}
