// File: src/eh.DockManager.Client/src/components/UpdateTimeline.tsx
import { useMemo, useState } from 'react';
import { Icon } from '../icons';
import type { UpdateHistoryEntry } from '../types';
import { ConfirmButton, EmptyState, StatusPill, classNames, formatExactTimestamp, formatRelative } from '../ui';

export interface RollbackCandidateOption {
  imageId: string;
  label: string;
  detail?: string;
  isCurrent?: boolean;
}

function outcomeStatusLabel(entry: UpdateHistoryEntry): string {
  if (entry.outcome === 'deferred') return 'Deferred (Vault sealed)';
  if (!entry.success || entry.outcome === 'failed') return 'Failed';
  switch (entry.outcome) {
    case 'updated':
      return 'Updated';
    case 'update_available':
      return 'Update available';
    case 'rolled_back':
      return 'Rolled back';
    case 'pruned':
      return 'Cleaned up';
    case 'no_update':
      return 'Up to date';
    default:
      return entry.outcome || entry.eventKind;
  }
}

function outcomeBadgeTone(entry: UpdateHistoryEntry): string {
  if (entry.outcome === 'deferred')
    return 'bg-amber-950/60 text-amber-300 border-amber-800/60';
  if (!entry.success || entry.outcome === 'failed')
    return 'bg-red-950/60 text-red-300 border-red-900/60';
  if (entry.outcome === 'updated' || entry.outcome === 'no_update')
    return 'bg-emerald-950/60 text-emerald-300 border-emerald-800/60';
  if (entry.outcome === 'update_available')
    return 'bg-sky-950/60 text-sky-300 border-sky-800/60';
  if (entry.outcome === 'rolled_back')
    return 'bg-amber-950/60 text-amber-300 border-amber-800/60';
  return 'bg-ink-800/80 text-slate-300 border-ink-700';
}

function shortId(id?: string | null): string {
  if (!id) return '—';
  return id.replace(/^sha256:/i, '').slice(0, 12);
}

function parseListJson(raw?: string | null): string[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.map(String) : [];
  } catch {
    return [];
  }
}

export function UpdateTimeline({
  entries,
  rollbackCandidates = [],
  onRollback,
  rollbackBusy = false,
  showTarget = false,
  emptyTitle = 'No update or rollback events recorded yet',
  emptyHint = 'Run "Check for updates" or wait for the scheduled updater to record exact check, apply, and image-cleanup timestamps.'
}: {
  entries: UpdateHistoryEntry[];
  rollbackCandidates?: RollbackCandidateOption[];
  onRollback?: (imageId: string) => Promise<void> | void;
  rollbackBusy?: boolean;
  showTarget?: boolean;
  emptyTitle?: string;
  emptyHint?: string;
}) {
  const nonCurrentCandidates = useMemo(
    () => rollbackCandidates.filter((c) => !c.isCurrent),
    [rollbackCandidates]
  );
  const [selectedRollbackId, setSelectedRollbackId] = useState<string>('');
  const effectiveRollbackId =
    selectedRollbackId && nonCurrentCandidates.some((c) => c.imageId === selectedRollbackId)
      ? selectedRollbackId
      : (nonCurrentCandidates[0]?.imageId ?? '');

  return (
    <div className="space-y-3">
      {rollbackCandidates.length > 0 && (
        <div className="rounded-lg border border-ink-700 bg-ink-900/60 p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-200">
                <Icon name="rotateCcw" className="h-3.5 w-3.5 text-accent" />
                Retained Rollback Images ({rollbackCandidates.length})
              </div>
              <p className="text-[11px] text-slate-400">
                Previous containers are always removed cleanly; up to your configured N older images remain available for 1-click rollback.
              </p>
            </div>
            {onRollback && nonCurrentCandidates.length > 0 && (
              <div className="flex flex-wrap items-center gap-2">
                <select
                  aria-label="Rollback target image"
                  value={effectiveRollbackId}
                  onChange={(e) => setSelectedRollbackId(e.target.value)}
                  className="input w-full text-xs sm:max-w-[260px]"
                >
                  {nonCurrentCandidates.map((c) => (
                    <option key={c.imageId} value={c.imageId}>
                      {c.label} {c.detail ? `(${c.detail})` : ''}
                    </option>
                  ))}
                </select>
                <ConfirmButton
                  label="Roll back"
                  confirmLabel="Confirm rollback"
                  busyLabel="Rolling back…"
                  icon="rotateCcw"
                  busy={rollbackBusy}
                  disabled={!effectiveRollbackId}
                  onConfirm={() => {
                    if (effectiveRollbackId) return onRollback(effectiveRollbackId);
                  }}
                />
              </div>
            )}
          </div>
          <div className="mt-2 flex flex-wrap gap-1.5">
            {rollbackCandidates.map((c) => (
              <span
                key={c.imageId}
                className={classNames(
                  'inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px]',
                  c.isCurrent
                    ? 'border-emerald-800/70 bg-emerald-950/40 text-emerald-300'
                    : 'border-ink-700 bg-ink-850 text-slate-300'
                )}
              >
                <span className="font-mono">{shortId(c.imageId)}</span>
                <span className="max-w-[200px] truncate">{c.label}</span>
                {c.isCurrent && <span className="text-[10px] font-semibold uppercase">(current)</span>}
              </span>
            ))}
          </div>
        </div>
      )}

      {entries.length === 0 ? (
        <EmptyState icon="history" title={emptyTitle} hint={emptyHint} />
      ) : (
        <div className="space-y-2">
          {entries.map((entry) => {
            const deletedImgs = parseListJson(entry.deletedImagesJson);
            const keptImgs = parseListJson(entry.keptRollbackImagesJson);
            return (
              <div
                key={entry.id}
                className="rounded-lg border border-ink-700 bg-ink-900/50 p-3 text-xs transition-colors hover:border-ink-600"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className={classNames('badge border normal-case tracking-normal', outcomeBadgeTone(entry))}>
                      {outcomeStatusLabel(entry)}
                    </span>
                    <span className="font-mono text-[11px] uppercase text-slate-400">{entry.eventKind}</span>
                    {showTarget && (
                      <span className="rounded bg-ink-800 px-1.5 py-0.5 font-mono text-[11px] text-slate-200">
                        {entry.targetKind}:{entry.targetName}
                      </span>
                    )}
                    <StatusPill status={entry.actor + (entry.actorDetail ? ` (${entry.actorDetail})` : '')} dot={false} />
                  </div>
                  <span className="text-[11px] tabular-nums text-slate-400" title={entry.createdAt}>
                    {formatExactTimestamp(entry.createdAt)} · {formatRelative(entry.createdAt)}
                  </span>
                </div>

                <div className="mt-2 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
                  <div>
                    <div className="text-[10px] uppercase tracking-wide text-slate-500">Checked for Update</div>
                    <div className="font-mono text-[11px] text-slate-200 tabular-nums">
                      {formatExactTimestamp(entry.checkedAt ?? entry.createdAt)}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] uppercase tracking-wide text-slate-500">Update Available?</div>
                    <div className="text-[11px] font-medium text-slate-200">
                      {entry.updateAvailable === true ? 'Yes' : entry.updateAvailable === false ? 'No' : '—'}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] uppercase tracking-wide text-slate-500">
                      {entry.rolledBackAt ? 'Rolled Back At' : 'Applied At'}
                    </div>
                    <div className="font-mono text-[11px] text-slate-200 tabular-nums">
                      {formatExactTimestamp(entry.rolledBackAt ?? entry.appliedAt)}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] uppercase tracking-wide text-slate-500">Previous Image Deleted?</div>
                    <div className="text-[11px] font-medium">
                      {entry.previousImageDeleted ? (
                        <span className="text-amber-300">
                          Yes · {formatExactTimestamp(entry.previousImageDeletedAt)}
                        </span>
                      ) : (
                        <span className="text-slate-300">No (retained for rollback)</span>
                      )}
                    </div>
                  </div>
                </div>

                {(entry.previousImageRef || entry.newImageRef || entry.previousImageId || entry.newImageId) && (
                  <div className="mt-2 flex flex-wrap items-center gap-2 break-all rounded bg-ink-950/60 px-2.5 py-1.5 font-mono text-[11px] text-slate-300">
                    <span>
                      Prev: {entry.previousImageRef ?? '—'} ({shortId(entry.previousImageId)})
                    </span>
                    <span className="text-slate-500">→</span>
                    <span>
                      New: {entry.newImageRef ?? '—'} ({shortId(entry.newImageId)})
                    </span>
                  </div>
                )}

                {entry.detail && <p className="mt-1.5 break-words text-[11px] text-slate-300">{entry.detail}</p>}

                {(deletedImgs.length > 0 || keptImgs.length > 0) && (
                  <div className="mt-1.5 flex flex-wrap gap-3 break-all text-[10px] text-slate-400">
                    {deletedImgs.length > 0 && <span>Deleted: {deletedImgs.join(', ')}</span>}
                    {keptImgs.length > 0 && <span>Kept for rollback: {keptImgs.join(', ')}</span>}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
