// File: src/eh.DockManager.Client/src/components/ScopeMatrixEditor.tsx
import { useMemo, useState } from 'react';
import { Icon } from '../icons';
import { classNames } from '../ui';
import {
  applyScopePreset,
  getScopeResources,
  parseScopes,
  serializeScopes,
  splitScopeTokens,
  STANDARD_SCOPE_ACTIONS,
  type ScopeAction,
  type ScopePresetKind,
  type StandardScopeAction
} from './scopeUtils';

export function ScopeMatrixEditor({
  value,
  onChange,
  includeVault = true,
  label = 'Permissions & Scopes',
  hint,
  compact = false
}: {
  value: string;
  onChange: (next: string) => void;
  includeVault?: boolean;
  label?: string;
  hint?: string;
  compact?: boolean;
}) {
  const [search, setSearch] = useState('');
  const [showRaw, setShowRaw] = useState(false);

  const resources = useMemo(() => getScopeResources(includeVault), [includeVault]);
  const parsed = useMemo(() => parseScopes(value, includeVault), [value, includeVault]);
  const chips = useMemo(() => splitScopeTokens(value), [value]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return resources;
    return resources.filter((r) =>
      `${r.label} ${r.key} ${r.hint} ${r.category}`.toLowerCase().includes(q)
    );
  }, [resources, search]);

  const toggleWildcard = (nextWildcard: boolean) => {
    if (nextWildcard) {
      onChange('*:*');
      return;
    }
    onChange(serializeScopes({ wildcardAll: false, grants: parsed.grants, extraTokens: parsed.extraTokens }, includeVault));
  };

  const toggleAction = (resKey: string, action: ScopeAction) => {
    const nextGrants: Record<string, ScopeAction[]> = {};
    for (const r of resources) {
      if (parsed.wildcardAll) {
        nextGrants[r.key] = [...r.actions];
      } else if (parsed.grants[r.key]) {
        nextGrants[r.key] = [...parsed.grants[r.key]];
      }
    }
    const cur = new Set<ScopeAction>(nextGrants[resKey] ?? []);
    if (cur.has(action)) cur.delete(action);
    else cur.add(action);
    if (cur.size === 0) delete nextGrants[resKey];
    else nextGrants[resKey] = Array.from(cur);

    onChange(serializeScopes({ wildcardAll: false, grants: nextGrants, extraTokens: parsed.extraTokens }, includeVault));
  };

  const actionAllOn = (action: StandardScopeAction) => {
    if (parsed.wildcardAll) return true;
    const eligible = resources.filter((r) => r.actions.includes(action));
    return eligible.length > 0 && eligible.every((r) => (parsed.grants[r.key] ?? []).includes(action));
  };

  const toggleColumn = (action: StandardScopeAction) => {
    const allOn = actionAllOn(action);
    const nextGrants: Record<string, ScopeAction[]> = {};
    for (const r of resources) {
      const base = parsed.wildcardAll ? [...r.actions] : [...(parsed.grants[r.key] ?? [])];
      const set = new Set<ScopeAction>(base);
      if (r.actions.includes(action)) {
        if (allOn) set.delete(action);
        else set.add(action);
      }
      if (set.size > 0) nextGrants[r.key] = Array.from(set);
    }
    onChange(serializeScopes({ wildcardAll: false, grants: nextGrants, extraTokens: parsed.extraTokens }, includeVault));
  };

  const applyPreset = (preset: ScopePresetKind) => {
    onChange(applyScopePreset(preset, includeVault));
  };

  return (
    <div className="min-w-0 space-y-2.5">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <div>
          <div className="text-xs font-medium text-slate-200">{label}</div>
          {hint && <div className="text-[11px] text-slate-400">{hint}</div>}
        </div>
        <button
          type="button"
          onClick={() => setShowRaw((s) => !s)}
          className="text-[11px] font-medium text-accent hover:underline"
        >
          {showRaw ? 'Hide raw scope string' : 'Edit raw scope string'}
        </button>
      </div>

      {/* Presets & Wildcard */}
      <div className="flex flex-wrap items-center gap-1.5">
        <span className="text-[11px] text-slate-400">Presets:</span>
        <button type="button" onClick={() => applyPreset('readonly')} className="btn-ghost px-2 py-1 text-[11px]">
          <Icon name="eye" className="h-3 w-3" /> Read-only (*:read)
        </button>
        <button type="button" onClick={() => applyPreset('operator')} className="btn-ghost px-2 py-1 text-[11px]">
          <Icon name="sliders" className="h-3 w-3" /> Operator
        </button>
        <button type="button" onClick={() => applyPreset('stackManager')} className="btn-ghost px-2 py-1 text-[11px]">
          <Icon name="layers" className="h-3 w-3" /> Stack Manager
        </button>
        <button type="button" onClick={() => applyPreset('full')} className="btn-ghost px-2 py-1 text-[11px]">
          <Icon name="crown" className="h-3 w-3" /> Full access
        </button>
        <button type="button" onClick={() => applyPreset('none')} className="btn-ghost px-2 py-1 text-[11px] text-slate-400">
          Clear
        </button>
        <label className="ml-auto inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-ink-700 bg-ink-900/60 px-2 py-1 text-[11px] text-slate-200">
          <input
            type="checkbox"
            checked={parsed.wildcardAll}
            onChange={(e) => toggleWildcard(e.target.checked)}
          />
          <span className="font-mono">Unrestricted (*:*)</span>
        </label>
      </div>

      {/* Search */}
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-0 flex-1">
          <Icon name="search" className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
          <input
            className="input pl-8 text-xs"
            placeholder="Filter resources (e.g. stack, container, vault, cluster)…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            aria-label="Filter permission resources"
          />
        </div>
        <span className="text-[10px] text-slate-400">
          <span className="font-mono">write</span> implies <span className="font-mono">read + list</span> ·{' '}
          <span className="font-mono">delete</span> is separate
        </span>
      </div>

      {/* Matrix */}
      <div className={classNames('overflow-y-auto rounded-xl border border-ink-800 bg-ink-950/40', compact ? 'max-h-56' : 'max-h-72')}>
        <div className="sticky top-0 z-10 flex items-center gap-2 border-b border-ink-800 bg-ink-900/95 px-3 py-2 backdrop-blur">
          <span className="min-w-0 flex-1 text-[10px] font-semibold uppercase tracking-wide text-slate-400">
            All resources ({filtered.length})
          </span>
          <div className="flex shrink-0 items-center gap-1 sm:gap-2">
            {STANDARD_SCOPE_ACTIONS.map((action) => (
              <label
                key={action}
                className="flex w-10 cursor-pointer flex-col items-center gap-0.5 text-[10px] uppercase text-slate-400 sm:w-12"
              >
                <input
                  type="checkbox"
                  checked={actionAllOn(action)}
                  onChange={() => toggleColumn(action)}
                  aria-label={`Toggle ${action} on all resources`}
                />
                {action}
              </label>
            ))}
          </div>
        </div>

        {filtered.length === 0 ? (
          <div className="px-3 py-6 text-center text-xs text-slate-400">No resources match "{search}".</div>
        ) : (
          filtered.map((res) => {
            const activeSet = new Set<ScopeAction>(
              parsed.wildcardAll ? res.actions : (parsed.grants[res.key] ?? [])
            );
            const extraActions = res.actions.filter(
              (a): a is 'reveal' | 'backup' => a === 'reveal' || a === 'backup'
            );

            return (
              <div
                key={res.key}
                className="flex flex-col gap-2 border-b border-ink-800/60 px-3 py-2 last:border-b-0 sm:flex-row sm:items-center"
              >
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-xs font-medium text-slate-100">{res.label}</span>
                    <code className="rounded bg-ink-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                      {res.key}
                    </code>
                  </div>
                  <div className="mt-0.5 break-words text-[11px] text-slate-400">{res.hint}</div>
                  {extraActions.length > 0 && (
                    <div className="mt-1.5 flex flex-wrap gap-2">
                      {extraActions.map((extra) => {
                        const checked = activeSet.has(extra);
                        return (
                          <label
                            key={extra}
                            className={classNames(
                              'inline-flex cursor-pointer items-center gap-1.5 rounded border px-2 py-0.5 text-[10px] font-mono uppercase',
                              checked
                                ? 'border-accent/60 bg-accent-muted/35 text-accent'
                                : 'border-ink-700 bg-ink-900/70 text-slate-300'
                            )}
                          >
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() => toggleAction(res.key, extra)}
                              aria-label={`${extra} ${res.label}`}
                            />
                            {extra}
                          </label>
                        );
                      })}
                    </div>
                  )}
                </div>

                <div className="flex shrink-0 items-center justify-end gap-1 sm:gap-2">
                  {STANDARD_SCOPE_ACTIONS.map((action) => {
                    const supported = res.actions.includes(action);
                    const checked = supported && activeSet.has(action);
                    return (
                      <label
                        key={action}
                        className={classNames(
                          'flex w-10 flex-col items-center gap-0.5 text-[10px] uppercase sm:w-12',
                          supported ? 'cursor-pointer text-slate-300' : 'text-slate-700 opacity-50'
                        )}
                      >
                        <input
                          type="checkbox"
                          disabled={!supported}
                          checked={checked}
                          onChange={() => toggleAction(res.key, action)}
                          aria-label={`${action} ${res.label}`}
                        />
                        {action}
                      </label>
                    );
                  })}
                </div>
              </div>
            );
          })
        )}
      </div>

      {/* Live Scope Preview & Optional Raw Input */}
      {showRaw ? (
        <div className="space-y-1">
          <input
            className="input font-mono text-xs"
            value={value}
            onChange={(e) => onChange(e.target.value)}
            placeholder="e.g. stack:write;container:read;stack:write:prod-*"
            aria-label="Raw scope string"
          />
          <div className="text-[10px] text-slate-400">
            Canonical grammar: <code className="text-slate-300">resource:action+action[:target-glob]</code> separated by{' '}
            <code className="text-slate-300">;</code>.
          </div>
        </div>
      ) : (
        <div className="flex flex-wrap items-center gap-1 rounded-lg border border-ink-800/80 bg-ink-950/60 px-2.5 py-2">
          <span className="mr-1 text-[10px] font-semibold uppercase tracking-wide text-slate-400">Effective:</span>
          {chips.length === 0 ? (
            <span className="text-[11px] text-slate-500">No extra scopes selected</span>
          ) : (
            chips.map((chip) => (
              <span
                key={chip}
                className="max-w-full break-all rounded border border-ink-700 bg-ink-900 px-1.5 py-0.5 font-mono text-[10px] text-accent"
              >
                {chip}
              </span>
            ))
          )}
        </div>
      )}
    </div>
  );
}
