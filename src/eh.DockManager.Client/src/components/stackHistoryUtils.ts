// File: src/eh.DockManager.Client/src/components/stackHistoryUtils.ts

export interface DiffLine {
  type: 'same' | 'add' | 'del';
  text: string;
}

export interface LineDiffResult {
  lines: DiffLine[];
  added: number;
  removed: number;
  identical: boolean;
}

function normalizeText(raw: string): string {
  return (raw ?? '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
}

/**
 * Computes a line-level diff showing what changes to transform `currentYaml` into `targetYaml`.
 * Uses Myers/LCS DP for files up to 1,200 lines (400k matrix cells) with a linear fallback.
 */
export function computeLineDiff(currentYaml: string, targetYaml: string): LineDiffResult {
  const normCurrent = normalizeText(currentYaml);
  const normTarget = normalizeText(targetYaml);

  if (normCurrent === normTarget) {
    const lines = normTarget ? normTarget.split('\n').map((text) => ({ type: 'same' as const, text })) : [];
    return { lines, added: 0, removed: 0, identical: true };
  }

  const a = normCurrent === '' ? [] : normCurrent.split('\n');
  const b = normTarget === '' ? [] : normTarget.split('\n');
  const m = a.length;
  const n = b.length;

  if (m > 1200 || n > 1200 || m * n > 400_000) {
    const lines: DiffLine[] = [];
    let added = 0;
    let removed = 0;
    const max = Math.max(m, n);
    for (let i = 0; i < max; i += 1) {
      if (a[i] === b[i]) {
        lines.push({ type: 'same', text: a[i] ?? '' });
      } else {
        if (a[i] !== undefined) {
          lines.push({ type: 'del', text: a[i] });
          removed += 1;
        }
        if (b[i] !== undefined) {
          lines.push({ type: 'add', text: b[i] });
          added += 1;
        }
      }
    }
    return { lines, added, removed, identical: added === 0 && removed === 0 };
  }

  const cols = n + 1;
  const dp = new Int32Array((m + 1) * cols);
  for (let i = m - 1; i >= 0; i -= 1) {
    const rowOffset = i * cols;
    const nextRowOffset = (i + 1) * cols;
    for (let j = n - 1; j >= 0; j -= 1) {
      if (a[i] === b[j]) {
        dp[rowOffset + j] = 1 + dp[nextRowOffset + j + 1];
      } else {
        const down = dp[nextRowOffset + j];
        const right = dp[rowOffset + j + 1];
        dp[rowOffset + j] = down >= right ? down : right;
      }
    }
  }

  const lines: DiffLine[] = [];
  let i = 0;
  let j = 0;
  let added = 0;
  let removed = 0;

  while (i < m || j < n) {
    if (i < m && j < n && a[i] === b[j]) {
      lines.push({ type: 'same', text: a[i] });
      i += 1;
      j += 1;
    } else if (i < m && (j === n || dp[(i + 1) * cols + j] >= dp[i * cols + j + 1])) {
      lines.push({ type: 'del', text: a[i] });
      removed += 1;
      i += 1;
    } else {
      lines.push({ type: 'add', text: b[j] });
      added += 1;
      j += 1;
    }
  }

  return { lines, added, removed, identical: added === 0 && removed === 0 };
}

export function formatRevisionSource(source: string): { label: string; tone: string } {
  switch ((source || '').trim().toLowerCase()) {
    case 'restore':
      return {
        label: 'Restored',
        tone: 'border-amber-800/60 bg-amber-950/60 text-amber-300'
      };
    case 'import':
      return {
        label: 'Imported',
        tone: 'border-sky-800/60 bg-sky-950/60 text-sky-300'
      };
    case 'vault-migrate':
      return {
        label: 'Vault migrated',
        tone: 'border-violet-800/60 bg-violet-950/60 text-violet-300'
      };
    case 'baseline':
      return {
        label: 'Baseline',
        tone: 'border-ink-700 bg-ink-800/80 text-slate-300'
      };
    case 'external':
      return {
        label: 'Disk / External',
        tone: 'border-amber-800/60 bg-amber-950/50 text-amber-200'
      };
    default:
      return {
        label: 'Saved',
        tone: 'border-emerald-800/60 bg-emerald-950/60 text-emerald-300'
      };
  }
}
