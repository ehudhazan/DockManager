// File: src/eh.DockManager.Client/src/components/RecommendationsBar.tsx
import { useCallback, useEffect, useState } from 'react';
import { api } from '../api';
import { Icon } from '../icons';
import type { RecommendationItem, ViewKey } from '../types';
import { classNames, usePersistentState } from '../ui';

const SEVERITY_STYLE: Record<string, string> = {
  critical: 'border-red-900/60 bg-red-950/40 text-red-200',
  warning: 'border-amber-800/60 bg-amber-950/40 text-amber-200',
  info: 'border-sky-800/60 bg-sky-950/40 text-sky-200'
};

export function RecommendationsBar({
  view,
  hostId,
  target,
  onNavigate,
  onAskAi
}: {
  view: string;
  hostId?: number | null;
  target?: string | null;
  onNavigate?: (view: ViewKey, extra?: { tab?: string }) => void;
  onAskAi?: (prompt: string) => void;
}) {
  const [items, setItems] = useState<RecommendationItem[]>([]);
  const [dismissed, setDismissed] = useState<Set<string>>(() => new Set());
  const [collapsed, setCollapsed] = usePersistentState<boolean>(`ehdm.recommendations.collapsed.${view}`, false);

  const load = useCallback(async () => {
    try {
      const list = await api.recommendations({ view, hostId, target });
      setItems(list);
    } catch {
      /* optional advisory strip; ignore transient errors */
    }
  }, [view, hostId, target]);

  useEffect(() => {
    void load();
  }, [load]);

  const visible = items.filter((i) => !dismissed.has(i.id));
  if (visible.length === 0) return null;

  return (
    <div className="rounded-xl border border-ink-700 bg-ink-900/60 px-3 py-2.5">
      <div className="flex items-center justify-between gap-2">
        <button
          type="button"
          onClick={() => setCollapsed((v) => !v)}
          className="flex items-center gap-2 text-xs font-semibold text-slate-200 hover:text-accent"
        >
          <Icon name="lightbulb" className="h-4 w-4 text-amber-400" />
          <span>Smart Recommendations ({visible.length})</span>
          <Icon name={collapsed ? 'chevronRight' : 'chevronDown'} className="h-3.5 w-3.5 text-slate-400" />
        </button>
        <button
          type="button"
          onClick={() => void load()}
          className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] text-slate-400 hover:bg-ink-800 hover:text-slate-200"
          title="Refresh contextual recommendations"
        >
          <Icon name="refreshCw" className="h-3 w-3" />
          Refresh
        </button>
      </div>

      {!collapsed && (
        <div className="mt-2 grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
          {visible.slice(0, 6).map((rec) => (
            <div
              key={rec.id}
              className={classNames(
                'flex min-w-0 flex-col justify-between gap-2 break-words rounded-lg border p-2.5 text-xs',
                SEVERITY_STYLE[rec.severity] ?? SEVERITY_STYLE.info
              )}
            >
              <div className="space-y-1">
                <div className="flex items-start justify-between gap-2">
                  <span className="font-semibold leading-snug">{rec.title}</span>
                  <button
                    type="button"
                    aria-label="Dismiss recommendation"
                    onClick={() => setDismissed((prev) => new Set(prev).add(rec.id))}
                    className="shrink-0 rounded p-0.5 opacity-70 hover:opacity-100"
                  >
                    <Icon name="x" className="h-3 w-3" />
                  </button>
                </div>
                <p className="text-[11px] opacity-90 leading-relaxed">{rec.detail}</p>
              </div>

              <div className="flex flex-wrap items-center gap-1.5 pt-1">
                {rec.actionView && onNavigate && (
                  <button
                    type="button"
                    onClick={() => {
                      if (rec.id === 'sec.admin-no-mfa') {
                        onNavigate('account');
                      } else if (rec.id.startsWith('sec.mcp-')) {
                        onNavigate('access', { tab: 'mcp' });
                      } else {
                        onNavigate(rec.actionView as ViewKey);
                      }
                    }}
                    className="inline-flex items-center gap-1 rounded bg-ink-950/50 px-2 py-1 text-[11px] font-medium hover:bg-ink-950/80"
                  >
                    {rec.actionLabel ?? 'Review'}
                    <Icon name="arrowUpRight" className="h-3 w-3" />
                  </button>
                )}
                {rec.aiPrompt && onAskAi && (
                  <button
                    type="button"
                    onClick={() => onAskAi(rec.aiPrompt!)}
                    className="inline-flex items-center gap-1 rounded bg-ink-950/40 px-2 py-1 text-[11px] font-medium hover:bg-ink-950/75"
                  >
                    <Icon name="bot" className="h-3 w-3" />
                    Ask AI
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
