// File: src/eh.DockManager.Client/src/utils.ts

/**
 * Incrementally parses Server-Sent Events (SSE) frames from a streamed text chunk.
 * Returns decoded `data:` payloads plus the trailing incomplete buffer for the next chunk.
 */
export function parseSseLines(chunk: string, carry = ''): { events: string[]; carry: string } {
  const normalized = (carry + chunk).replace(/\r\n/g, '\n');
  const blocks = normalized.split('\n\n');
  const nextCarry = blocks.pop() ?? '';
  const events: string[] = [];
  for (const block of blocks) {
    const dataLines: string[] = [];
    for (const rawLine of block.split('\n')) {
      if (rawLine.startsWith('data:')) {
        const value = rawLine.slice(5);
        dataLines.push(value.startsWith(' ') ? value.slice(1) : value);
      }
    }
    if (dataLines.length > 0) events.push(dataLines.join('\n'));
  }
  return { events, carry: nextCarry };
}

/**
 * Formats a raw Docker pull JSON event line (or plain text) into a concise progress line.
 */
export function formatPullEvent(raw: string): { line: string; done: boolean; error?: string } {
  try {
    const parsed = JSON.parse(raw) as {
      id?: string;
      status?: string;
      progress?: string;
      done?: boolean;
      error?: string;
      errorDetail?: { message?: string };
    };
    const err = parsed.error || parsed.errorDetail?.message;
    if (err) return { line: `Error: ${err}`, done: true, error: err };
    if (parsed.done) return { line: parsed.status || 'Pull complete', done: true };
    const parts = [parsed.id, parsed.status, parsed.progress].filter(Boolean);
    return { line: parts.join(' · ') || raw, done: false };
  } catch {
    return { line: raw, done: false };
  }
}

export interface AnsiSegment {
  text: string;
  className?: string;
}

const FG_MAP: Record<number, string> = {
  30: 'text-slate-500',
  31: 'text-red-400',
  32: 'text-emerald-400',
  33: 'text-amber-300',
  34: 'text-sky-400',
  35: 'text-fuchsia-400',
  36: 'text-cyan-300',
  37: 'text-slate-200',
  90: 'text-slate-400',
  91: 'text-red-300',
  92: 'text-emerald-300',
  93: 'text-yellow-200',
  94: 'text-sky-300',
  95: 'text-fuchsia-300',
  96: 'text-cyan-200',
  97: 'text-white'
};

/**
 * Splits a log line containing ANSI SGR escape codes into styled React-safe text segments.
 * Non-SGR CSI sequences are stripped so escape noise never pollutes the log viewer.
 */
export function parseAnsiSegments(line: string): AnsiSegment[] {
  if (!line.includes('\x1b[')) return [{ text: line }];
  const segments: AnsiSegment[] = [];
  const regex = /\x1b\[([0-9;?]*)([A-Za-z])/g;
  let lastIndex = 0;
  let fg = '';
  let bold = false;
  let dim = false;

  const currentClass = () => [fg, bold ? 'font-semibold' : '', dim ? 'opacity-70' : ''].filter(Boolean).join(' ') || undefined;

  let match: RegExpExecArray | null;
  while ((match = regex.exec(line)) !== null) {
    if (match.index > lastIndex) {
      segments.push({ text: line.slice(lastIndex, match.index), className: currentClass() });
    }
    const [, params, cmd] = match;
    if (cmd === 'm') {
      const codes = params === '' ? [0] : params.split(';').map((n) => Number.parseInt(n || '0', 10));
      for (const code of codes) {
        if (code === 0) {
          fg = '';
          bold = false;
          dim = false;
        } else if (code === 1) {
          bold = true;
        } else if (code === 2) {
          dim = true;
        } else if (code === 22) {
          bold = false;
          dim = false;
        } else if (code === 39) {
          fg = '';
        } else if (FG_MAP[code]) {
          fg = FG_MAP[code];
        }
      }
    }
    lastIndex = match.index + match[0].length;
  }
  if (lastIndex < line.length) {
    segments.push({ text: line.slice(lastIndex), className: currentClass() });
  }
  return segments.length > 0 ? segments : [{ text: '' }];
}

/** Returns true when an environment variable key likely holds a sensitive value. */
export function isSensitiveEnvKey(key: string): boolean {
  return /(secret|pass|passwd|password|token|api[_-]?key|private[_-]?key|pwd|auth|credential)/i.test(key);
}

/** Triggers a browser download of a UTF-8 text blob without extra dependencies. */
export function downloadTextFile(filename: string, content: string): void {
  const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

/** Maps a normalized horizontal pointer ratio [0..1] to the nearest sample index. */
export function chartHoverIndex(ratioX: number, length: number): number {
  if (length <= 1 || !Number.isFinite(ratioX)) return 0;
  const clamped = Math.max(0, Math.min(1, ratioX));
  return Math.round(clamped * (length - 1));
}

/** Computes min, max, and arithmetic mean for a chart series. */
export function summarizeSeries(data: number[]): { min: number; max: number; avg: number } {
  if (data.length === 0) return { min: 0, max: 0, avg: 0 };
  let min = Infinity;
  let max = -Infinity;
  let sum = 0;
  for (const value of data) {
    const n = Number.isFinite(value) ? value : 0;
    if (n < min) min = n;
    if (n > max) max = n;
    sum += n;
  }
  return { min, max, avg: sum / data.length };
}

/** Formats an ISO timestamp for chart hover tooltips; returns null when invalid/absent. */
export function formatChartTimestamp(input: string | undefined): string | null {
  if (!input) return null;
  const date = new Date(input);
  if (Number.isNaN(date.getTime())) return null;
  const now = new Date();
  const sameDay =
    date.getFullYear() === now.getFullYear() &&
    date.getMonth() === now.getMonth() &&
    date.getDate() === now.getDate();
  const time = date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  if (sameDay) return time;
  const day = date.toLocaleDateString([], { month: 'short', day: 'numeric' });
  return `${day}, ${time}`;
}

/** Computes evenly spaced Y-axis tick values from top (max) to bottom (min). */
export function computeYAxisTicks(min: number, max: number, count: number): number[] {
  const safeCount = Math.max(2, Math.floor(count));
  const lo = Number.isFinite(min) ? min : 0;
  const hi = Number.isFinite(max) && max > lo ? max : lo + 1;
  const step = (hi - lo) / (safeCount - 1);
  return Array.from({ length: safeCount }, (_, i) => hi - i * step);
}

/** Picks evenly spaced sample indices along [0..length-1] for X-axis ticks. */
export function computeXAxisIndices(length: number, maxTicks = 5): number[] {
  if (length <= 0) return [];
  if (length === 1) return [0];
  const count = Math.min(length, Math.max(2, Math.floor(maxTicks)));
  const seen = new Set<number>();
  const out: number[] = [];
  for (let i = 0; i < count; i += 1) {
    const idx = Math.round((i / (count - 1)) * (length - 1));
    if (!seen.has(idx)) {
      seen.add(idx);
      out.push(idx);
    }
  }
  return out;
}

/** Formats an ISO timestamp concisely for X-axis ticks based on total chart time span. */
export function formatAxisTimestamp(input: string | undefined, spanMs: number): string {
  if (!input) return '';
  const date = new Date(input);
  if (Number.isNaN(date.getTime())) return '';
  if (spanMs > 7 * 24 * 3600 * 1000) {
    return date.toLocaleDateString([], { month: 'short', day: 'numeric' });
  }
  if (spanMs > 24 * 3600 * 1000) {
    const day = date.toLocaleDateString([], { month: 'short', day: 'numeric' });
    const time = date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false });
    return `${day} ${time}`;
  }
  if (spanMs > 15 * 60 * 1000) {
    return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false });
  }
  return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
}

/** Single-source computation for whether a portal app can be opened and why it is disabled. */
export interface PortalOpenMeta {
  openHref?: string;
  disabledTitle: string;
}

export function getPortalOpenMeta(app: {
  name: string;
  self?: boolean;
  disableOpen?: boolean;
  url?: string | null;
}): PortalOpenMeta {
  const openHref = !app.self && !app.disableOpen && app.url && /^https?:\/\//i.test(app.url)
    ? app.url
    : undefined;
  const disabledTitle = app.self
    ? 'Current app'
    : app.disableOpen
      ? 'Open is disabled for this app'
      : !app.url
        ? 'No URL configured for this app'
        : !/^https?:\/\//i.test(app.url)
          ? 'Unsupported URL scheme'
          : `Open ${app.name}`;
  return { openHref, disabledTitle };
}

/** Computes maximum non-overlapping X-axis tick count from the plot container width in px. */
export function computeResponsiveMaxTicks(widthPx: number): number {
  if (!Number.isFinite(widthPx) || widthPx <= 0) return 3;
  if (widthPx < 210) return 2;
  if (widthPx < 340) return 3;
  if (widthPx < 480) return 4;
  return 5;
}

/** Deduplicates formatted port strings while preserving order. */
export function dedupeStrings(items: readonly string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of items) {
    if (!seen.has(item)) {
      seen.add(item);
      out.push(item);
    }
  }
  return out;
}

/** Returns true when pointer movement exceeds the drag threshold (~4 px). */
export function exceededDragThreshold(
  start: { x: number; y: number } | null,
  current: { x: number; y: number },
  thresholdPx = 4
): boolean {
  if (!start) return false;
  return Math.hypot(current.x - start.x, current.y - start.y) >= thresholdPx;
}
