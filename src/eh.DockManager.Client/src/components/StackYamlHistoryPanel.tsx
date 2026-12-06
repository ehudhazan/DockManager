// File: src/eh.DockManager.Client/src/components/StackYamlHistoryPanel.tsx
import { useEffect, useMemo, useState } from 'react';
import { Icon } from '../icons';
import type { StackYamlRevision } from '../types';
import {
  ConfirmButton,
  EmptyState,
  classNames,
  formatBytes,
  formatExactTimestamp,
  formatRelative
} from '../ui';
import { computeLineDiff, formatRevisionSource } from './stackHistoryUtils';

export function StackYamlHistoryPanel({
  stackName,
  currentYaml,
  currentHash,
  revisions,
  loading,
  busy,
  onRefresh,
  onLoadIntoEditor,
  onRestore,
  onDelete,
  onClearAll
}: {
  stackName: string;
  currentYaml: string;
  currentHash?: string | null;
  revisions: StackYamlRevision[];
  loading: boolean;
  busy: boolean;
  onRefresh: () => void;
  onLoadIntoEditor: (yaml: string, version: number) => void;
  onRestore: (id: number, deploy: boolean) => Promise<void> | void;
  onDelete: (id: number) => Promise<void> | void;
  onClearAll: () => Promise<void> | void;
}) {
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [viewMode, setViewMode] = useState<'diff' | 'full'>('diff');
  const [copied, setCopied] = useState(false);

  // Pick the newest non-current revision when available so the diff highlights prior changes immediately.
  useEffect(() => {
    if (revisions.length === 0) {
      setSelectedId(null);
      return;
    }
    setSelectedId((prev) => {
      if (prev !== null && revisions.some((r) => r.id === prev)) return prev;
      const nonCurrent = currentHash ? revisions.find((r) => r.contentHash !== currentHash) : undefined;
      return (nonCurrent ?? revisions[0]).id;
    });
  }, [revisions, currentHash]);

  const selectedRev = useMemo(
    () => revisions.find((r) => r.id === selectedId) ?? revisions[0] ?? null,
    [revisions, selectedId]
  );

  const diff = useMemo(
    () => (selectedRev ? computeLineDiff(currentYaml, selectedRev.yamlContent) : null),
    [currentYaml, selectedRev]
  );

  const handleCopyYaml = async (text: string) => {
    try {
      await navigator.clipboard?.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      /* clipboard may be unavailable */
    }
  };

  return (
    <div className="min-w-0 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-ink-800 bg-ink-900/60 px-3 py-2 text-xs">
        <div className="min-w-0">
          <span className="font-semibold text-slate-200">
            {revisions.length} saved YAML revision{revisions.length === 1 ? '' : 's'}
          </span>
          <span className="text-slate-400">
            {' '}· snapshots of <code className="font-mono">compose.yaml</code> only (never <code className="font-mono">.env</code> secrets)
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            className="btn-ghost px-2.5 py-1 text-xs"
            disabled={loading || busy}
            onClick={onRefresh}
          >
            <Icon name="refreshCw" className={classNames('h-3.5 w-3.5', loading && 'animate-spin')} /> Refresh
          </button>
          {revisions.length > 0 && (
            <ConfirmButton
              label="Clear history"
              confirmLabel="Delete all revisions"
              busyLabel="Clearing…"
              disabled={busy}
              onConfirm={onClearAll}
            />
          )}
        </div>
      </div>

      {loading && revisions.length === 0 ? (
        <div className="py-8 text-center text-xs text-slate-400">Loading YAML change history…</div>
      ) : revisions.length === 0 ? (
        <EmptyState
          icon="history"
          title="No YAML change history yet"
          hint={`Saving, importing, or migrating compose.yaml for "${stackName}" automatically records restorable snapshots here.`}
        />
      ) : (
        <div className="grid min-w-0 gap-3 lg:grid-cols-[290px_1fr]">
          {/* Revision List */}
          <div className="max-h-96 min-w-0 divide-y divide-ink-800/70 overflow-y-auto rounded-lg border border-ink-800 bg-ink-950/50">
            {revisions.map((rev) => {
              const isSelected = selectedRev?.id === rev.id;
              const isCurrent = Boolean(currentHash && rev.contentHash === currentHash);
              const srcMeta = formatRevisionSource(rev.source);
              return (
                <div
                  key={rev.id}
                  role="button"
                  tabIndex={0}
                  onClick={() => setSelectedId(rev.id)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      setSelectedId(rev.id);
                    }
                  }}
                  className={classNames(
                    'w-full cursor-pointer space-y-1 p-2.5 text-left text-xs transition-colors',
                    isSelected ? 'bg-accent-muted/35 ring-1 ring-inset ring-accent-soft/40' : 'hover:bg-ink-800/40'
                  )}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                      <span className="font-mono font-semibold text-slate-100">v{rev.version}</span>
                      <span className={classNames('badge border text-[10px]', srcMeta.tone)}>
                        {srcMeta.label}
                      </span>
                      {isCurrent && (
                        <span className="badge border border-emerald-800/60 bg-emerald-950/60 text-[10px] text-emerald-300">
                          Current
                        </span>
                      )}
                    </div>
                    <div className="shrink-0" onClick={(e) => e.stopPropagation()}>
                      <ConfirmButton
                        label={`Delete v${rev.version}`}
                        confirmLabel="Delete"
                        iconOnly
                        disabled={busy}
                        title={`Delete revision v${rev.version}`}
                        onConfirm={() => onDelete(rev.id)}
                      />
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-slate-400">
                    <span title={formatExactTimestamp(rev.createdAt)}>{formatRelative(rev.createdAt)}</span>
                    <span>· {rev.actorDetail ? `${rev.actor} (${rev.actorDetail})` : rev.actor}</span>
                    <span>· {rev.serviceCount} svc</span>
                    <span>· {formatBytes(rev.byteLength)}</span>
                  </div>
                  {rev.changeNote && (
                    <div className="truncate text-[11px] text-slate-300" title={rev.changeNote}>
                      {rev.changeNote}
                    </div>
                  )}
                </div>
              );
            })}
          </div>

          {/* Selected Revision Inspector */}
          {selectedRev && (
            <div className="flex min-w-0 flex-col gap-2.5 rounded-lg border border-ink-800 bg-ink-900/50 p-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-ink-800 pb-2">
                <div className="min-w-0 space-y-0.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-sm font-semibold text-slate-100">
                      Revision v{selectedRev.version}
                    </span>
                    <span className="font-mono text-[10px] text-slate-500">
                      {selectedRev.contentHash.slice(0, 12)}
                    </span>
                    {diff && !diff.identical && (
                      <span className="font-mono text-[11px]">
                        <span className="text-emerald-300">+{diff.added}</span>{' '}
                        <span className="text-red-300">-{diff.removed}</span>
                      </span>
                    )}
                  </div>
                  <div className="text-[11px] text-slate-400">
                    {formatExactTimestamp(selectedRev.createdAt)} ·{' '}
                    {selectedRev.actorDetail ? `${selectedRev.actor} (${selectedRev.actorDetail})` : selectedRev.actor}
                    {selectedRev.changeNote ? ` · ${selectedRev.changeNote}` : ''}
                  </div>
                </div>

                <div className="inline-flex rounded-lg border border-ink-700 bg-ink-950 p-0.5 text-[11px]">
                  <button
                    type="button"
                    onClick={() => setViewMode('diff')}
                    className={classNames(
                      'rounded-md px-2.5 py-1 font-medium transition-colors',
                      viewMode === 'diff' ? 'bg-ink-800 text-white' : 'text-slate-400 hover:text-slate-200'
                    )}
                  >
                    Diff vs current
                  </button>
                  <button
                    type="button"
                    onClick={() => setViewMode('full')}
                    className={classNames(
                      'rounded-md px-2.5 py-1 font-medium transition-colors',
                      viewMode === 'full' ? 'bg-ink-800 text-white' : 'text-slate-400 hover:text-slate-200'
                    )}
                  >
                    Full YAML
                  </button>
                </div>
              </div>

              {viewMode === 'diff' ? (
                diff?.identical ? (
                  <div className="rounded-lg border border-emerald-800/50 bg-emerald-950/30 px-3 py-2 text-xs text-emerald-200">
                    This revision is identical to your current <code className="font-mono">compose.yaml</code> content.
                  </div>
                ) : (
                  <pre className="max-h-72 overflow-auto rounded-lg border border-ink-800 bg-ink-950 p-2.5 font-mono text-[11px] leading-relaxed">
                    {diff?.lines.map((line, idx) => (
                      <div
                        key={idx}
                        className={classNames(
                          line.type === 'add' && 'bg-emerald-950/45 text-emerald-300',
                          line.type === 'del' && 'bg-red-950/45 text-red-300',
                          line.type === 'same' && 'text-slate-400'
                        )}
                      >
                        {line.type === 'add' ? '+ ' : line.type === 'del' ? '- ' : '  '}
                        {line.text}
                      </div>
                    ))}
                  </pre>
                )
              ) : (
                <div className="space-y-1.5">
                  <div className="flex justify-end">
                    <button
                      type="button"
                      className="btn-ghost px-2 py-0.5 text-[11px]"
                      onClick={() => void handleCopyYaml(selectedRev.yamlContent)}
                    >
                      <Icon name={copied ? 'check' : 'copy'} className="h-3 w-3" /> {copied ? 'Copied' : 'Copy YAML'}
                    </button>
                  </div>
                  <pre className="max-h-72 overflow-auto rounded-lg border border-ink-800 bg-ink-950 p-2.5 font-mono text-[11px] leading-relaxed text-slate-200">
                    {selectedRev.yamlContent}
                  </pre>
                </div>
              )}

              <div className="flex flex-wrap items-center gap-2 pt-1">
                <button
                  type="button"
                  className="btn-ghost px-2.5 py-1.5 text-xs"
                  disabled={busy}
                  onClick={() => onLoadIntoEditor(selectedRev.yamlContent, selectedRev.version)}
                >
                  <Icon name="file" className="h-3.5 w-3.5" /> Load in editor
                </button>
                <ConfirmButton
                  label="Restore YAML"
                  confirmLabel={`Restore v${selectedRev.version}`}
                  busyLabel="Restoring…"
                  icon="rotateCcw"
                  disabled={busy}
                  onConfirm={() => onRestore(selectedRev.id, false)}
                />
                <ConfirmButton
                  label="Restore & Deploy"
                  confirmLabel={`Restore v${selectedRev.version} & Deploy`}
                  busyLabel="Deploying…"
                  icon="rocket"
                  disabled={busy}
                  onConfirm={() => onRestore(selectedRev.id, true)}
                />
                <ConfirmButton
                  className="ml-auto"
                  label="Delete item"
                  confirmLabel={`Delete v${selectedRev.version}`}
                  busyLabel="Deleting…"
                  disabled={busy}
                  onConfirm={() => onDelete(selectedRev.id)}
                />
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
