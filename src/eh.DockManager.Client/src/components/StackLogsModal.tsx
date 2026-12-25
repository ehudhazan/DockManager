// File: src/eh.DockManager.Client/src/components/StackLogsModal.tsx
import { useCallback, useEffect, useMemo, useState } from 'react';
import { api } from '../api';
import { Icon } from '../icons';
import type { StackLogLine } from '../types';
import { Modal, classNames } from '../ui';

const SERVICE_COLORS = [
  'text-cyan-300 border-cyan-500/30 bg-cyan-500/10',
  'text-violet-300 border-violet-500/30 bg-violet-500/10',
  'text-emerald-300 border-emerald-500/30 bg-emerald-500/10',
  'text-amber-300 border-amber-500/30 bg-amber-500/10',
  'text-rose-300 border-rose-500/30 bg-rose-500/10',
  'text-sky-300 border-sky-500/30 bg-sky-500/10'
];

export function StackLogsModal({
  stackName,
  hostId,
  onClose,
  onAskAi
}: {
  stackName: string;
  hostId?: number;
  onClose: () => void;
  onAskAi?: (prompt: string) => void;
}) {
  const [services, setServices] = useState<string[]>([]);
  const [lines, setLines] = useState<StackLogLine[]>([]);
  const [enabledServices, setEnabledServices] = useState<Record<string, boolean>>({});
  const [tail, setTail] = useState(120);
  const [timestamps, setTimestamps] = useState(true);
  const [search, setSearch] = useState('');
  const [exclude, setExclude] = useState('');
  const [severity, setSeverity] = useState<'all' | 'error' | 'warn'>('all');
  const [wrap, setWrap] = useState(true);
  const [loading, setLoading] = useState(false);

  const load = useCallback(() => {
    setLoading(true);
    api.stackLogs(stackName, { tail, timestamps, hostId })
      .then((res) => {
        setServices(res.services ?? []);
        setLines(res.lines ?? []);
        setEnabledServices((prev) => {
          const next = { ...prev };
          for (const s of res.services ?? []) {
            if (next[s] === undefined) next[s] = true;
          }
          return next;
        });
      })
      .catch(() => setLines([]))
      .finally(() => setLoading(false));
  }, [stackName, tail, timestamps, hostId]);

  useEffect(load, [load]);

  const serviceColor = useMemo(() => {
    const map: Record<string, string> = {};
    services.forEach((s, i) => { map[s] = SERVICE_COLORS[i % SERVICE_COLORS.length]; });
    return map;
  }, [services]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const ex = exclude.trim().toLowerCase();
    return lines.filter((l) => {
      if (enabledServices[l.service] === false) return false;
      const hay = `${l.service} ${l.line}`.toLowerCase();
      if (q && !hay.includes(q)) return false;
      if (ex && hay.includes(ex)) return false;
      if (severity === 'error' && !/(error|err\b|exception|fatal|panic|fail|50\d)/i.test(l.line)) return false;
      if (severity === 'warn' && !/(warn|warning|deprecated|4\d\d|5\d\d)/i.test(l.line)) return false;
      return true;
    });
  }, [lines, enabledServices, search, exclude, severity]);

  return (
    <Modal title={`Aggregated Stack Logs — ${stackName}`} onClose={onClose} wide>
      <div className="space-y-3">
        <div className="flex flex-wrap items-center gap-2 text-xs">
          {services.map((svc) => {
            const active = enabledServices[svc] !== false;
            return (
              <button
                key={svc}
                type="button"
                onClick={() => setEnabledServices((prev) => ({ ...prev, [svc]: !active }))}
                className={classNames(
                  'rounded-full border px-2.5 py-0.5 font-mono text-[11px] transition-opacity',
                  serviceColor[svc],
                  !active && 'opacity-35 line-through'
                )}
              >
                {svc}
              </button>
            );
          })}
          <div className="ml-auto flex flex-wrap items-center gap-1.5">
            <select className="input py-1 text-xs" value={tail} onChange={(e) => setTail(Number(e.target.value))}>
              <option value={50}>50 / svc</option>
              <option value={120}>120 / svc</option>
              <option value={300}>300 / svc</option>
            </select>
            <label className="inline-flex items-center gap-1 text-slate-300">
              <input type="checkbox" checked={timestamps} onChange={(e) => setTimestamps(e.target.checked)} />
              Timestamps
            </label>
            <label className="inline-flex items-center gap-1 text-slate-300">
              <input type="checkbox" checked={wrap} onChange={(e) => setWrap(e.target.checked)} />
              Wrap
            </label>
            <button type="button" className="btn-ghost px-2 py-1 text-xs" disabled={loading} onClick={load}>
              <Icon name={loading ? 'loader' : 'refreshCw'} className={`h-3.5 w-3.5${loading ? ' animate-spin' : ''}`} />
              Refresh
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <input
            className="input min-w-[10rem] flex-1 py-1 text-xs"
            placeholder="Filter logs…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          <input
            className="input w-44 py-1 text-xs"
            placeholder="Exclude pattern…"
            value={exclude}
            onChange={(e) => setExclude(e.target.value)}
          />
          <div className="flex items-center gap-1">
            {(['all', 'error', 'warn'] as const).map((lvl) => (
              <button
                key={lvl}
                type="button"
                onClick={() => setSeverity(lvl)}
                className={classNames(
                  'rounded-lg border px-2 py-1 text-[11px] uppercase',
                  severity === lvl
                    ? 'border-accent/60 bg-accent/20 text-white'
                    : 'border-ink-800 bg-ink-900 text-slate-400 hover:text-slate-200'
                )}
              >
                {lvl}
              </button>
            ))}
          </div>
          {onAskAi && filtered.length > 0 && (
            <button
              type="button"
              className="btn-ghost px-2 py-1 text-xs text-accent"
              onClick={() => {
                const snippet = filtered.slice(-40).map((l) => `[${l.service}] ${l.line}`).join('\n');
                onAskAi(`Analyze these logs from stack "${stackName}" and explain any errors or root causes:\n\n\`\`\`\n${snippet}\n\`\`\``);
                onClose();
              }}
            >
              <Icon name="sparkles" className="h-3.5 w-3.5" /> Explain with AI
            </button>
          )}
        </div>

        <div className="max-h-[60vh] overflow-auto rounded-xl border border-ink-800 bg-ink-950 p-2 font-mono text-[11px] leading-relaxed">
          {filtered.map((l, idx) => (
            <div key={idx} className={classNames('flex gap-2 py-0.5', wrap ? 'whitespace-pre-wrap break-words' : 'whitespace-pre')}>
              <span className={classNames('shrink-0 rounded border px-1.5 py-0 text-[10px]', serviceColor[l.service])}>
                {l.service}
              </span>
              <span className={l.stream === 'stderr' ? 'text-rose-200' : 'text-slate-200'}>{l.line}</span>
            </div>
          ))}
          {!loading && filtered.length === 0 && (
            <div className="p-6 text-center text-slate-400">No log lines match the current filters.</div>
          )}
        </div>
      </div>
    </Modal>
  );
}
