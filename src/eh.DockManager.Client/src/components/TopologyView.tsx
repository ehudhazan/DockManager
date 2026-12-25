// File: src/eh.DockManager.Client/src/components/TopologyView.tsx
import { useCallback, useEffect, useMemo, useState } from 'react';
import { api } from '../api';
import { Icon } from '../icons';
import type { DockerContainerSummary, DockerNetworkInfo, DockerVolumeInfo, PortalApp } from '../types';
import { EmptyState, Section, classNames } from '../ui';

interface TopoNode {
  id: string;
  kind: 'portal' | 'container' | 'network' | 'volume';
  label: string;
  sublabel: string;
  status?: string;
  containerId?: string;
}

interface TopoEdge {
  from: string;
  to: string;
}

export function TopologyView({
  activeHost,
  onInspectContainer
}: {
  activeHost?: number;
  onInspectContainer?: (id: string, name: string) => void;
}) {
  const [apps, setApps] = useState<PortalApp[]>([]);
  const [containers, setContainers] = useState<DockerContainerSummary[]>([]);
  const [networks, setNetworks] = useState<DockerNetworkInfo[]>([]);
  const [volumes, setVolumes] = useState<DockerVolumeInfo[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const load = useCallback(() => {
    setLoading(true);
    Promise.all([
      api.portalApps().catch(() => [] as PortalApp[]),
      api.containers(activeHost).catch(() => [] as DockerContainerSummary[]),
      api.networks(activeHost).catch(() => [] as DockerNetworkInfo[]),
      api.volumes(activeHost).then((r) => r.volumes ?? []).catch(() => [] as DockerVolumeInfo[])
    ])
      .then(([p, c, n, v]) => {
        setApps(p);
        setContainers(c);
        setNetworks(n);
        setVolumes(v);
      })
      .finally(() => setLoading(false));
  }, [activeHost]);

  useEffect(load, [load]);

  const { columns, edges } = useMemo(() => {
    const portalNodes: TopoNode[] = apps.slice(0, 18).map((a) => ({
      id: `portal:${a.subdomain}`,
      kind: 'portal',
      label: a.name,
      sublabel: `/${a.subdomain}`,
      status: a.hidden ? 'hidden' : 'running'
    }));

    const containerNodes: TopoNode[] = containers.slice(0, 24).map((c) => {
      const name = (c.Names?.[0] ?? c.Id.slice(0, 12)).replace(/^\//, '');
      return {
        id: `container:${name}`,
        kind: 'container',
        label: name,
        sublabel: c.Image.split('/').pop() ?? c.Image,
        status: c.State,
        containerId: c.Id
      };
    });

    const networkNodes: TopoNode[] = networks.slice(0, 16).map((n) => ({
      id: `network:${n.Name}`,
      kind: 'network',
      label: n.Name,
      sublabel: n.Driver
    }));

    const volumeNodes: TopoNode[] = volumes.slice(0, 16).map((v) => ({
      id: `volume:${v.name}`,
      kind: 'volume',
      label: v.name,
      sublabel: v.driver
    }));

    const edgeList: TopoEdge[] = [];
    const containerByName = new Set(containerNodes.map((n) => n.label.toLowerCase()));
    const netByName = new Set(networkNodes.map((n) => n.label.toLowerCase()));
    const volByName = new Set(volumeNodes.map((n) => n.label.toLowerCase()));

    for (const a of apps) {
      if (a.containerName && containerByName.has(a.containerName.toLowerCase())) {
        const match = containerNodes.find((c) => c.label.toLowerCase() === a.containerName!.toLowerCase());
        if (match) edgeList.push({ from: `portal:${a.subdomain}`, to: match.id });
      }
    }

    for (const c of containers) {
      const cname = (c.Names?.[0] ?? c.Id.slice(0, 12)).replace(/^\//, '');
      const cid = `container:${cname}`;
      const nets = (c as unknown as { NetworkSettings?: { Networks?: Record<string, unknown> } }).NetworkSettings?.Networks;
      if (nets) {
        for (const netName of Object.keys(nets)) {
          if (netByName.has(netName.toLowerCase())) {
            const match = networkNodes.find((n) => n.label.toLowerCase() === netName.toLowerCase());
            if (match) edgeList.push({ from: cid, to: match.id });
          }
        }
      }
      const mounts = (c as unknown as { Mounts?: { Type?: string; Name?: string }[] }).Mounts;
      if (Array.isArray(mounts)) {
        for (const m of mounts) {
          if (m.Type === 'volume' && m.Name && volByName.has(m.Name.toLowerCase())) {
            const match = volumeNodes.find((v) => v.label.toLowerCase() === m.Name!.toLowerCase());
            if (match) edgeList.push({ from: cid, to: match.id });
          }
        }
      }
    }

    return {
      columns: [
        { title: 'Port 443 Portal', nodes: portalNodes, accent: 'border-cyan-500/40 bg-cyan-500/10 text-cyan-200' },
        { title: 'Containers', nodes: containerNodes, accent: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200' },
        { title: 'Docker Networks', nodes: networkNodes, accent: 'border-violet-500/40 bg-violet-500/10 text-violet-200' },
        { title: 'Volumes', nodes: volumeNodes, accent: 'border-amber-500/40 bg-amber-500/10 text-amber-200' }
      ],
      edges: edgeList
    };
  }, [apps, containers, networks, volumes]);

  const connectedIds = useMemo(() => {
    if (!selectedId) return null;
    const set = new Set<string>([selectedId]);
    for (const e of edges) {
      if (e.from === selectedId) set.add(e.to);
      if (e.to === selectedId) set.add(e.from);
    }
    return set;
  }, [selectedId, edges]);

  const maxRows = Math.max(1, ...columns.map((c) => c.nodes.length));
  const rowH = 54;
  const colW = 240;
  const gapX = 56;
  const svgW = columns.length * colW + (columns.length - 1) * gapX + 32;
  const svgH = Math.max(240, maxRows * rowH + 64);

  const nodePos = useMemo(() => {
    const map = new Map<string, { x: number; y: number }>();
    columns.forEach((col, ci) => {
      const x = 16 + ci * (colW + gapX);
      col.nodes.forEach((n, ri) => {
        map.set(n.id, { x, y: 42 + ri * rowH });
      });
    });
    return map;
  }, [columns]);

  return (
    <Section
      title="Interactive Infrastructure Topology"
      info="Visualizes how Port 443 Portal routes connect to Containers, Docker Networks, and Named Volumes on the active host. Click any node to highlight its connections; double-click a container to inspect it."
      actions={
        <div className="flex items-center gap-2">
          {selectedId && (
            <button type="button" className="btn-ghost text-xs" onClick={() => setSelectedId(null)}>
              Clear highlight
            </button>
          )}
          <button type="button" className="btn-ghost text-xs" disabled={loading} onClick={load}>
            <Icon name={loading ? 'loader' : 'refreshCw'} className={`h-3.5 w-3.5${loading ? ' animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      }
    >
      {containers.length === 0 && apps.length === 0 ? (
        <EmptyState icon="network" title="No resources to map" hint="Deploy a stack or container to view its live topology." />
      ) : (
        <div className="overflow-x-auto rounded-xl border border-ink-800 bg-ink-950/70 p-2">
          <svg width={svgW} height={svgH} className="block select-none">
            {columns.map((col, ci) => (
              <text
                key={col.title}
                x={16 + ci * (colW + gapX) + 4}
                y={22}
                className="fill-slate-400 text-[11px] font-semibold uppercase tracking-wider"
              >
                {col.title} ({col.nodes.length})
              </text>
            ))}

            {edges.map((e, idx) => {
              const p1 = nodePos.get(e.from);
              const p2 = nodePos.get(e.to);
              if (!p1 || !p2) return null;
              const x1 = p1.x + colW;
              const y1 = p1.y + 20;
              const x2 = p2.x;
              const y2 = p2.y + 20;
              const midX = (x1 + x2) / 2;
              const active = !connectedIds || (connectedIds.has(e.from) && connectedIds.has(e.to));
              return (
                <path
                  key={idx}
                  d={`M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`}
                  fill="none"
                  stroke={active ? 'rgba(56, 189, 248, 0.55)' : 'rgba(148, 163, 184, 0.12)'}
                  strokeWidth={active && selectedId ? 2.2 : 1.4}
                />
              );
            })}

            {columns.map((col) =>
              col.nodes.map((node) => {
                const pos = nodePos.get(node.id);
                if (!pos) return null;
                const dimmed = connectedIds && !connectedIds.has(node.id);
                const isSelected = selectedId === node.id;
                return (
                  <g
                    key={node.id}
                    transform={`translate(${pos.x}, ${pos.y})`}
                    className={classNames('cursor-pointer transition-opacity', dimmed && 'opacity-25')}
                    onClick={() => setSelectedId((prev) => (prev === node.id ? null : node.id))}
                    onDoubleClick={() => {
                      if (node.kind === 'container' && node.containerId && onInspectContainer)
                        onInspectContainer(node.containerId, node.label);
                    }}
                  >
                    <rect
                      width={colW}
                      height={40}
                      rx={10}
                      className={classNames(
                        'fill-slate-900/90',
                        isSelected ? 'stroke-sky-400' : 'stroke-slate-700/80'
                      )}
                      strokeWidth={isSelected ? 2 : 1}
                    />
                    <circle
                      cx={14}
                      cy={20}
                      r={4}
                      className={
                        node.kind === 'portal'
                          ? 'fill-cyan-400'
                          : node.kind === 'container'
                            ? node.status === 'running'
                              ? 'fill-emerald-400'
                              : 'fill-slate-500'
                            : node.kind === 'network'
                              ? 'fill-violet-400'
                              : 'fill-amber-400'
                      }
                    />
                    <text x={26} y={17} className="fill-slate-100 text-[12px] font-medium">
                      {node.label.length > 26 ? node.label.slice(0, 25) + '…' : node.label}
                    </text>
                    <text x={26} y={32} className="fill-slate-400 text-[10px]">
                      {node.sublabel.length > 30 ? node.sublabel.slice(0, 29) + '…' : node.sublabel}
                    </text>
                  </g>
                );
              })
            )}
          </svg>
        </div>
      )}
    </Section>
  );
}
