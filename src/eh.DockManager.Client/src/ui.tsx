// File: src/eh.DockManager.Client/src/ui.tsx
import { cloneElement, isValidElement, useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import type { ReactElement, ReactNode, RefObject } from 'react';
import { Icon, type IconName } from './icons';
import {
  chartHoverIndex,
  computeResponsiveMaxTicks,
  computeXAxisIndices,
  computeYAxisTicks,
  formatAxisTimestamp,
  formatChartTimestamp,
  summarizeSeries
} from './utils';
import {
  INDENT,
  enterInsertion,
  indentSelection,
  lintEnums,
  suggest,
  type Completion,
  type YamlIssue
} from './yaml';

export type Notify = (message: string, tone?: 'info' | 'success' | 'error', durationMs?: number) => void;
export type OpenTerminal = (title: string, url: string) => void;

export function classNames(...parts: (string | false | null | undefined)[]): string {
  return parts.filter(Boolean).join(' ');
}

/** Human-readable byte size, e.g. 1536 -> "1.5 KB". */
export function formatBytes(bytes: number | null | undefined, digits = 1): string {
  const value = Number(bytes ?? 0);
  if (!Number.isFinite(value) || value <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  const index = Math.min(units.length - 1, Math.floor(Math.log(value) / Math.log(1024)));
  const scaled = value / 1024 ** index;
  return `${scaled.toFixed(index === 0 ? 0 : digits)} ${units[index]}`;
}

/** Exact local timestamp such as "2026-12-04 14:23:05"; returns "Never" when empty. */
export function formatExactTimestamp(input: string | number | null | undefined): string {
  if (input === null || input === undefined || input === '') return 'Never';
  const date = typeof input === 'number' ? new Date(input * 1000) : new Date(input);
  if (Number.isNaN(date.getTime())) return 'Never';
  const p = (n: number) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${p(date.getMonth() + 1)}-${p(date.getDate())} ${p(date.getHours())}:${p(date.getMinutes())}:${p(date.getSeconds())}`;
}

/** Relative time such as "3h ago"; falls back to a locale date for older values. */
export function formatRelative(input: string | number | null | undefined): string {
  if (input === null || input === undefined || input === '') return 'never';
  const date = typeof input === 'number' ? new Date(input * 1000) : new Date(input);
  if (Number.isNaN(date.getTime())) return 'never';
  const seconds = Math.round((Date.now() - date.getTime()) / 1000);
  if (seconds < 60) return 'just now';
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.round(hours / 24);
  if (days < 30) return `${days}d ago`;
  return date.toLocaleDateString();
}

// ────────────────────────────────────────────────────────────────────────────
// Status + role pills
// ────────────────────────────────────────────────────────────────────────────
function statusTone(status: string): string {
  const value = status.toLowerCase();
  if (/(update available|admin)/.test(value))
    return 'tone-info';
  if (/(running|online|healthy|active|ready|succeeded|up|deployed|bound|public|current)/.test(value))
    return 'tone-ok';
  if (/(paused|starting|pending|degraded|provisioning|creating|restarting|warning|sso|idle|stopped|exited)/.test(value))
    return 'tone-warn';
  if (/(failed|error|dead|unhealthy|offline|crash|down)/.test(value))
    return 'tone-bad';
  return 'tone-neutral';
}

export function StatusPill({ status, dot = true }: { status: string; dot?: boolean }) {
  return (
    <span className={classNames('badge shrink-0 whitespace-nowrap border normal-case tracking-normal', statusTone(status))}>
      {dot && <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-current shadow-[0_0_6px_currentColor]" />}
      {status}
    </span>
  );
}

const ROLE_META: Record<string, { icon: IconName; tone: string; blurb: string }> = {
  Admin: {
    icon: 'shieldCheck',
    tone: 'tone-info',
    blurb: 'Full control: containers, stacks, clusters, hosts, users and settings.'
  },
  Viewer: {
    icon: 'eye',
    tone: 'tone-info',
    blurb: 'Portal access only: can open published apps but cannot change the system.'
  },
  Pending: {
    icon: 'clock',
    tone: 'tone-warn',
    blurb: 'Waiting for an administrator to approve access.'
  }
};

export function RoleBadge({ role, withLabel = true }: { role?: string; withLabel?: boolean }) {
  const key = role ?? 'Viewer';
  const meta = ROLE_META[key] ?? ROLE_META.Viewer;
  return (
    <span className={classNames('badge border', meta.tone)} title={meta.blurb}>
      <Icon name={meta.icon} className="h-3.5 w-3.5" />
      {withLabel && key}
    </span>
  );
}

export function roleBlurb(role?: string): string {
  return (ROLE_META[role ?? 'Viewer'] ?? ROLE_META.Viewer).blurb;
}

// ────────────────────────────────────────────────────────────────────────────
// Info tooltip — the "i" affordance. Hover on desktop, tap on touch.
// ────────────────────────────────────────────────────────────────────────────
export function InfoTip({ label, children, className }: { label: string; children: ReactNode; className?: string }) {
  const [open, setOpen] = useState(false);
  const [hovered, setHovered] = useState(false);
  const ref = useRef<HTMLSpanElement | null>(null);
  const tipRef = useRef<HTMLSpanElement | null>(null);
  const leaveTimer = useRef<number | null>(null);
  const shown = open || hovered;

  const cancelLeave = () => {
    if (leaveTimer.current !== null) {
      window.clearTimeout(leaveTimer.current);
      leaveTimer.current = null;
    }
  };

  const enterHover = () => {
    cancelLeave();
    // Hover-open is for real pointers only: a touch tap also synthesises mouseenter,
    // which would otherwise leave the balloon stuck open on a phone.
    if (window.matchMedia('(hover: hover)').matches) setHovered(true);
  };

  const scheduleLeave = () => {
    cancelLeave();
    leaveTimer.current = window.setTimeout(() => {
      setHovered(false);
    }, 140);
  };

  useEffect(() => () => cancelLeave(), []);

  // The balloon is rendered in a portal on `document.body` and positioned from the
  // trigger's viewport rect. Two reasons:
  //
  //  1. It must never enlarge a scroll container. A balloon left in place near the right
  //     edge of a phone made `main`'s scrollWidth exceed its width, so the phone could
  //     swipe the view sideways — the "blank side-scroll". Escaping to `body` also escapes
  //     the cards' `backdrop-filter`, which otherwise turns each card into the containing
  //     block for a fixed descendant (so `fixed` was measured against the card, not the
  //     viewport).
  //  2. Measuring lets us clamp it inside the viewport instead of letting it spill past
  //     an edge; when it would run off the bottom we flip it above the trigger.
  const place = useCallback(() => {
    const wrap = ref.current;
    const tip = tipRef.current;
    if (!wrap || !tip) return;
    const anchor = wrap.getBoundingClientRect();
    const width = tip.offsetWidth;
    const height = tip.offsetHeight;
    const margin = 8;
    const vw = document.documentElement.clientWidth;
    const vh = document.documentElement.clientHeight;
    const centered = anchor.left + anchor.width / 2 - width / 2;
    const left = Math.max(margin, Math.min(centered, vw - width - margin));
    let top = anchor.bottom + margin;
    if (top + height > vh - margin) {
      const above = anchor.top - margin - height;
      top = above >= margin ? above : Math.max(margin, vh - height - margin);
    }
    tip.style.left = `${Math.round(left)}px`;
    tip.style.top = `${Math.round(top)}px`;
  }, []);

  useLayoutEffect(() => {
    if (shown) place();
  }, [shown, place]);

  useEffect(() => {
    if (!shown) return undefined;
    window.addEventListener('resize', place);
    window.addEventListener('scroll', place, true);
    return () => {
      window.removeEventListener('resize', place);
      window.removeEventListener('scroll', place, true);
    };
  }, [shown, place]);

  useEffect(() => {
    if (!open) return undefined;
    const onDown = (event: PointerEvent) => {
      const target = event.target as Node;
      if (!ref.current?.contains(target) && !tipRef.current?.contains(target)) setOpen(false);
    };
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        setOpen(false);
      }
    };
    document.addEventListener('pointerdown', onDown);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('pointerdown', onDown);
      document.removeEventListener('keydown', onKey);
    };
  }, [open]);

  return (
    <span
      ref={ref}
      className={classNames('relative inline-flex align-middle', className)}
      onMouseEnter={enterHover}
      onMouseLeave={scheduleLeave}
    >
      <button
        type="button"
        aria-label={`About ${label}`}
        aria-expanded={open}
        onClick={(event) => {
          event.stopPropagation();
          setOpen((value) => !value);
        }}
        className="inline-flex h-6 w-6 items-center justify-center rounded-full text-slate-400 transition-colors hover:bg-ink-800 hover:text-accent focus:outline-none focus-visible:ring-2 focus-visible:ring-accent/70"
      >
        <Icon name="info" className="h-3.5 w-3.5" />
      </button>
      {shown &&
        createPortal(
          <span
            ref={tipRef}
            role="tooltip"
            onMouseEnter={enterHover}
            onMouseLeave={scheduleLeave}
            className="pointer-events-auto fixed z-[65] w-64 max-w-[78vw] rounded-xl border border-ink-700 bg-ink-850 p-3 text-left text-xs font-normal normal-case leading-relaxed tracking-normal text-slate-300 shadow-2xl"
          >
            {children}
          </span>,
          document.body
        )}
    </span>
  );
}

// ────────────────────────────────────────────────────────────────────────────
// Layout atoms
// ────────────────────────────────────────────────────────────────────────────
export function PageHeader({
  title,
  subtitle,
  eyebrow,
  icon,
  info,
  actions
}: {
  title: string;
  subtitle?: ReactNode;
  eyebrow?: string;
  icon?: IconName;
  info?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-start gap-3 border-b border-ink-800/60 pb-3.5">
      {icon && (
        <span className="mt-0.5 hidden h-10 w-10 shrink-0 items-center justify-center rounded-2xl border border-accent/25 bg-gradient-to-br from-sky-500/20 via-indigo-500/15 to-violet-500/20 text-accent shadow-[0_4px_16px_rgba(56,189,248,0.16)] sm:inline-flex">
          <Icon name={icon} className="h-4 w-4" />
        </span>
      )}
      {/* `min-w-[10rem]`: keep the title and subtitle from being squeezed into a narrow column by actions on mobile */}
      <div className="min-w-[10rem] flex-1">
        {eyebrow && (
          <div className="mb-0.5 text-[10px] font-semibold uppercase tracking-wider text-fg-muted">{eyebrow}</div>
        )}
        <div className="flex min-w-0 items-center gap-1.5">
          <h1 className="min-w-0 break-words text-lg font-semibold tracking-[-0.02em] text-fg-primary sm:text-xl">{title}</h1>
          {info && <InfoTip label={title}>{info}</InfoTip>}
        </div>
        {subtitle && <p className="mt-0.5 text-xs text-fg-muted sm:text-sm">{subtitle}</p>}
      </div>
      {actions && <div className="flex max-w-full flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

export function Section({
  title,
  description,
  info,
  actions,
  children,
  className
}: {
  title?: ReactNode;
  description?: ReactNode;
  info?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={classNames('card dense-card min-w-0 max-w-full', className)}>
      {(title || actions) && (
        <div className="mb-3 flex flex-wrap items-start gap-2">
          {title && (
            // `min-w-[10rem]`: the title column must not be squeezed to a sliver by a wide
            // actions row — the header row wraps instead, so the title, its info tip and any
            // badges stay readable on a phone.
            <div className="min-w-[10rem] flex-1">
              <div className="flex min-w-0 items-center gap-1.5">
                <h2 className="min-w-0 break-words text-sm font-semibold">{title}</h2>
                {info && <InfoTip label={typeof title === 'string' ? title : 'section'}>{info}</InfoTip>}
              </div>
              {description && <p className="mt-0.5 text-xs text-slate-400">{description}</p>}
            </div>
          )}
          {actions && <div className="flex max-w-full flex-wrap items-center gap-2">{actions}</div>}
        </div>
      )}
      {children}
    </section>
  );
}

export function StatTile({
  label,
  value,
  hint,
  icon,
  tone = 'accent',
  info,
  onClick,
  active = false,
  compact = false
}: {
  label: string;
  value: string;
  hint?: ReactNode;
  icon: IconName;
  tone?: 'accent' | 'ok' | 'warn' | 'bad' | 'violet';
  info?: ReactNode;
  onClick?: () => void;
  active?: boolean;
  compact?: boolean;
}) {
  const tones: Record<string, string> = {
    accent: 'text-sky-300 border-sky-400/30 bg-gradient-to-br from-sky-500/20 to-indigo-500/20 shadow-[0_0_12px_rgba(56,189,248,0.18)]',
    ok: 'text-emerald-300 border-emerald-400/30 bg-gradient-to-br from-emerald-500/20 to-teal-500/20 shadow-[0_0_12px_rgba(16,185,129,0.18)]',
    warn: 'text-amber-300 border-amber-400/30 bg-gradient-to-br from-amber-500/20 to-orange-500/20 shadow-[0_0_12px_rgba(245,158,11,0.18)]',
    bad: 'text-red-300 border-red-400/30 bg-gradient-to-br from-red-500/20 to-rose-500/20 shadow-[0_0_12px_rgba(239,68,68,0.18)]',
    violet: 'text-violet-300 border-violet-400/30 bg-gradient-to-br from-violet-500/20 to-indigo-500/20 shadow-[0_0_12px_rgba(139,92,246,0.2)]'
  };
  const interactive = Boolean(onClick);
  const hintTitle = typeof hint === 'string' ? hint : undefined;
  const body = compact ? (
    <>
      <div className="flex min-w-0 items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-1.5">
          <span className={classNames('inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border', tones[tone])}>
            <Icon name={icon} className="h-3.5 w-3.5" />
          </span>
          <span className="truncate text-xs font-medium text-slate-300" title={label}>{label}</span>
        </div>
        {interactive && (
          <Icon name="chevronRight" className="h-3.5 w-3.5 shrink-0 text-slate-400 transition-transform group-hover:translate-x-0.5 group-hover:text-accent" />
        )}
      </div>
      <div className="mt-2 truncate text-base font-semibold leading-tight tracking-tight tabular-nums sm:text-lg" title={value}>{value}</div>
      {hint && <div className="mt-0.5 truncate text-[11px] text-slate-400" title={hintTitle}>{hint}</div>}
    </>
  ) : (
    <>
      <div className="flex items-start justify-between gap-2">
        <span className={classNames('inline-flex h-9 w-9 items-center justify-center rounded-xl border shadow-sm', tones[tone])}>
          <Icon name={icon} className="h-4 w-4" />
        </span>
        {interactive && (
          <span className="mt-1 inline-flex items-center gap-1 text-[10px] font-medium uppercase tracking-wide text-slate-400 transition-colors group-hover:text-accent">
            Open
            <Icon name="chevronRight" className="h-3 w-3 transition-transform group-hover:translate-x-0.5" />
          </span>
        )}
      </div>
      <div className="mt-3 w-full truncate text-2xl font-semibold tracking-tight tabular-nums" title={value}>{value}</div>
      <div className="w-full truncate text-xs font-medium text-slate-300" title={label}>{label}</div>
      {hint && <div className="mt-0.5 w-full truncate text-[11px] text-slate-400" title={hintTitle}>{hint}</div>}
    </>
  );

  return (
    <div className="relative h-full min-w-0">
      {interactive ? (
        <button
          type="button"
          onClick={onClick}
          aria-pressed={active}
          className={classNames(
            'card dense-stat group flex h-full w-full min-w-0 flex-col justify-between text-left outline outline-1 outline-transparent transition-all hover:border-accent/40 hover:outline-accent/35 focus:outline-none focus-visible:ring-2 focus-visible:ring-accent/70',
            active && 'border-accent/60 bg-accent-muted/25 ring-1 ring-accent/50 shadow-[0_0_20px_rgba(56,189,248,0.18)]'
          )}
        >
          {body}
        </button>
      ) : (
        <div className="card dense-stat flex h-full w-full min-w-0 flex-col justify-between">{body}</div>
      )}
      {info && (
        <span className={classNames('absolute z-10', compact ? 'bottom-2 right-2' : 'bottom-3 right-3')}>
          <InfoTip label={label}>{info}</InfoTip>
        </span>
      )}
    </div>
  );
}

export function EmptyState({ icon = 'sparkles', title, hint, action }: { icon?: IconName; title: string; hint?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 rounded-xl border border-dashed border-ink-700 bg-ink-900/40 px-6 py-10 text-center">
      <span className="inline-flex h-11 w-11 items-center justify-center rounded-full border border-ink-700 bg-ink-850 text-slate-400">
        <Icon name={icon} className="h-5 w-5" />
      </span>
      <div className="text-sm font-medium text-slate-300">{title}</div>
      {hint && <p className="max-w-md text-xs text-slate-400">{hint}</p>}
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}

export interface ChartThreshold {
  value: number;
  label: string;
  color: string;
}

export interface ChartSeries {
  label: string;
  data: number[];
  stroke: string;
  fill?: string;
  formatValue?: (value: number) => string;
}

/** Shared interactive SVG line chart with pointing line, series markers, optional threshold lines, and portalled hover tooltip. */
export function InteractiveChart({
  series,
  height = 30,
  timestamps,
  strokeWidth = 1.6,
  showAxes,
  yAxisLabel,
  xAxisLabel,
  thresholds
}: {
  series: ChartSeries[];
  height?: number;
  timestamps?: string[];
  strokeWidth?: number;
  showAxes?: boolean;
  yAxisLabel?: string;
  xAxisLabel?: string;
  thresholds?: ChartThreshold[];
}) {
  const length = series.reduce((maxLen, s) => (s.data.length > maxLen ? s.data.length : maxLen), 0);
  const hasChart = length >= 2;
  const [hoverIndex, setHoverIndex] = useState<number | null>(null);
  const [plotWidth, setPlotWidth] = useState(300);
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const tipRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!hasChart) return undefined;
    const el = wrapRef.current;
    if (!el) return undefined;
    const measure = () => {
      const w = el.clientWidth;
      if (w > 0) setPlotWidth((prev) => (prev === w ? prev : w));
    };
    measure();
    if (typeof ResizeObserver === 'undefined') return undefined;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, [hasChart]);

  const activeIndex = hoverIndex !== null && hasChart ? Math.min(hoverIndex, length - 1) : null;

  const place = useCallback(() => {
    const wrap = wrapRef.current;
    const tip = tipRef.current;
    if (!wrap || !tip || activeIndex === null || length < 2) return;
    const rect = wrap.getBoundingClientRect();
    const tipWidth = tip.offsetWidth;
    const tipHeight = tip.offsetHeight;
    const margin = 8;
    const vw = document.documentElement.clientWidth;
    const vh = document.documentElement.clientHeight;
    const anchorX = rect.left + (activeIndex / (length - 1)) * rect.width;
    const left = Math.max(margin, Math.min(anchorX - tipWidth / 2, vw - tipWidth - margin));
    let top = rect.top - tipHeight - margin;
    if (top < margin) {
      const below = rect.bottom + margin;
      top = below + tipHeight <= vh - margin ? below : Math.max(margin, vh - tipHeight - margin);
    }
    tip.style.left = `${Math.round(left)}px`;
    tip.style.top = `${Math.round(top)}px`;
  }, [activeIndex, length]);

  useLayoutEffect(() => {
    if (activeIndex !== null) place();
  }, [activeIndex, place]);

  useEffect(() => {
    if (activeIndex === null) return undefined;
    const clear = () => setHoverIndex(null);
    window.addEventListener('resize', place);
    window.addEventListener('scroll', clear, true);
    return () => {
      window.removeEventListener('resize', place);
      window.removeEventListener('scroll', clear, true);
    };
  }, [activeIndex, place]);

  const width = 600;
  const padY = Math.min(3, height * 0.1);
  const plotHeight = Math.max(1, height - padY * 2);

  const geometry = useMemo(() => {
    if (!hasChart) {
      return {
        min: 0,
        max: 1,
        range: 1,
        paths: [] as { label: string; stroke: string; fill?: string; points: string; area: string }[],
        stats: [] as ReturnType<typeof summarizeSeries>[]
      };
    }
    let min = 0;
    let max = 1;
    for (const s of series) {
      for (let i = 0; i < s.data.length; i++) {
        const v = s.data[i];
        if (v < min) min = v;
        if (v > max) max = v;
      }
    }
    if (thresholds) {
      for (const th of thresholds) {
        if (Number.isFinite(th.value) && th.value > max) max = th.value;
      }
    }
    const range = max - min || 1;
    const xAt = (index: number, len: number) => (len <= 1 ? 0 : (index / (len - 1)) * width);
    const yAt = (value: number) => height - padY - ((value - min) / range) * plotHeight;
    const paths = series.map((s) => {
      if (s.data.length < 2) return { label: s.label, stroke: s.stroke, fill: s.fill, points: '', area: '' };
      const pts = new Array<string>(s.data.length);
      for (let i = 0; i < s.data.length; i++) {
        pts[i] = `${xAt(i, s.data.length).toFixed(1)},${yAt(s.data[i]).toFixed(1)}`;
      }
      const points = pts.join(' ');
      const area = s.fill ? `${points} ${xAt(s.data.length - 1, s.data.length).toFixed(1)},${height} 0,${height}` : '';
      return { label: s.label, stroke: s.stroke, fill: s.fill, points, area };
    });
    const stats = series.map((s) => summarizeSeries(s.data));
    return { min, max, range, paths, stats };
  }, [hasChart, series, thresholds, height, padY, plotHeight]);

  if (!hasChart) return null;

  const { min, max, range, paths, stats } = geometry;
  const yFor = (value: number) => height - padY - ((value - min) / range) * plotHeight;

  const xPct = activeIndex !== null ? (activeIndex / (length - 1)) * 100 : 0;
  const tsLabel = activeIndex !== null ? formatChartTimestamp(timestamps?.[activeIndex]) : null;
  const axes = showAxes ?? height >= 56;
  const fmtY = series[0]?.formatValue ?? ((v: number) => v.toFixed(1));
  const yTickCount = height >= 100 ? 5 : 3;
  const yTicks = axes ? computeYAxisTicks(min, max, yTickCount) : [];
  const xIndices = axes ? computeXAxisIndices(length, computeResponsiveMaxTicks(plotWidth)) : [];
  const firstMs = timestamps?.[0] ? new Date(timestamps[0]).getTime() : Number.NaN;
  const lastMs = timestamps?.[length - 1] ? new Date(timestamps[length - 1]).getTime() : Number.NaN;
  const spanMs = Number.isFinite(firstMs) && Number.isFinite(lastMs) ? Math.max(0, lastMs - firstMs) : 0;

  const plotElement = (
    <div
      ref={wrapRef}
      className={classNames('relative select-none', axes && 'min-w-0 flex-1 border-b border-l border-ink-700/80')}
      style={{ height }}
      onMouseMove={(event) => {
        const rect = event.currentTarget.getBoundingClientRect();
        if (rect.width <= 0) return;
        const ratioX = (event.clientX - rect.left) / rect.width;
        const nextIdx = chartHoverIndex(ratioX, length);
        setHoverIndex((prev) => (prev === nextIdx ? prev : nextIdx));
      }}
      onMouseLeave={() => setHoverIndex(null)}
    >
      {axes &&
        yTicks.map((_, idx) => {
          const topPct = yTicks.length > 1 ? (idx / (yTicks.length - 1)) * 100 : 0;
          return (
            <div
              key={`grid-${idx}`}
              className="pointer-events-none absolute inset-x-0 border-t border-dashed border-ink-800/70"
              style={{ top: `${topPct}%` }}
            >
              <span className="absolute -left-1 -top-px h-px w-1 bg-ink-600" />
            </div>
          );
        })}
      <svg viewBox={`0 0 ${width} ${height}`} className="h-full w-full" preserveAspectRatio="none">
        {paths.map((p) =>
          p.fill && p.area ? <polygon key={`${p.label}-fill`} points={p.area} fill={p.fill} /> : null
        )}
        {paths.map((p) =>
          p.points ? (
            <polyline
              key={p.label}
              points={p.points}
              fill="none"
              stroke={p.stroke}
              strokeWidth={strokeWidth}
              vectorEffect="non-scaling-stroke"
            />
          ) : null
        )}
      </svg>

      {thresholds?.map((th, idx) => {
        if (!Number.isFinite(th.value)) return null;
        const topPct = Math.max(0, Math.min(100, (yFor(th.value) / height) * 100));
        // Keep the badge inside the plot bounds: if the threshold line sits near the top of the
        // chart (e.g. Warn 85% when CPU is low), place the badge below the dashed line so it never
        // overflows upward onto headers or right-aligned current-usage readouts.
        const placeBelow = topPct < 24;
        return (
          <div
            key={`th-${idx}-${th.label}`}
            className="pointer-events-none absolute inset-x-0 border-t border-dashed"
            style={{ top: `${topPct}%`, borderColor: th.color }}
          >
            <span
              className={classNames(
                'absolute right-1 rounded px-1 py-0.5 text-[9px] font-semibold uppercase tracking-wide bg-ink-950/85',
                placeBelow ? 'top-0.5' : '-top-4'
              )}
              style={{ color: th.color }}
            >
              {th.label}
            </span>
          </div>
        );
      })}

      {activeIndex !== null && (
        <>
          <div className="pointer-events-none absolute inset-y-0 w-px bg-slate-300/60" style={{ left: `${xPct}%` }} />
          {series.map((s) => {
            if (activeIndex >= s.data.length) return null;
            const yPct = (yFor(s.data[activeIndex]) / height) * 100;
            return (
              <span
                key={`${s.label}-dot`}
                className="pointer-events-none absolute h-2.5 w-2.5 -translate-x-1/2 -translate-y-1/2 rounded-full border-2 border-ink-950 shadow-sm"
                style={{ left: `${xPct}%`, top: `${yPct}%`, backgroundColor: s.stroke }}
              />
            );
          })}
          {createPortal(
            <div
              ref={tipRef}
              role="tooltip"
              className="pointer-events-none fixed z-[65] min-w-[200px] max-w-[280px] rounded-xl border border-ink-700 bg-ink-850/95 p-2.5 text-left text-xs text-slate-200 shadow-2xl backdrop-blur-sm"
            >
              <div className="mb-1.5 flex items-center justify-between gap-3 border-b border-ink-700/80 pb-1 text-[10px] text-slate-400">
                <span className="font-medium text-slate-300">{tsLabel ?? `Sample #${activeIndex + 1}`}</span>
                <span className="tabular-nums">{activeIndex + 1} / {length}</span>
              </div>
              <div className="space-y-1.5">
                {series.map((s, sIdx) => {
                  const fmt = s.formatValue ?? ((v: number) => v.toFixed(1));
                  const val = activeIndex < s.data.length ? s.data[activeIndex] : undefined;
                  const sStats = stats[sIdx] ?? summarizeSeries(s.data);
                  return (
                    <div key={s.label} className="space-y-0.5">
                      <div className="flex items-center justify-between gap-3">
                        <span className="flex items-center gap-1.5 text-slate-300">
                          <span className="inline-block h-2 w-2 shrink-0 rounded-full" style={{ backgroundColor: s.stroke }} />
                          <span>{s.label}</span>
                        </span>
                        <span className="font-semibold tabular-nums text-white">{val !== undefined ? fmt(val) : '—'}</span>
                      </div>
                      <div className="pl-3.5 text-[10px] tabular-nums text-slate-400">
                        min {fmt(sStats.min)} · avg {fmt(sStats.avg)} · peak {fmt(sStats.max)}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>,
            document.body
          )}
        </>
      )}
    </div>
  );

  if (!axes) return plotElement;

  const resolvedXLabel = xAxisLabel ?? (timestamps && timestamps.length > 0 ? `Time (${length} samples)` : `Samples (${length})`);

  return (
    <div className="select-none">
      {yAxisLabel && (
        <div className="mb-1 text-[10px] font-medium text-slate-400">{yAxisLabel}</div>
      )}
      <div className="flex items-stretch">
        <div
          className="flex w-14 shrink-0 flex-col justify-between pr-2 text-right text-[10px] leading-none tabular-nums text-slate-400 sm:w-16"
          style={{ height }}
        >
          {yTicks.map((tick, idx) => (
            <span key={`y-${idx}`} className="truncate">
              {fmtY(tick)}
            </span>
          ))}
        </div>
        {plotElement}
      </div>
      <div className="flex">
        <div className="w-14 shrink-0 sm:w-16" />
        <div className="relative min-w-0 flex-1 pt-1.5">
          {xIndices.map((idx, i) => {
            const leftPct = length > 1 ? (idx / (length - 1)) * 100 : 0;
            const tickLabel = (timestamps?.[idx] ? formatAxisTimestamp(timestamps[idx], spanMs) : '') || `#${idx + 1}`;
            const alignClass =
              i === 0 ? 'translate-x-0 text-left' : i === xIndices.length - 1 ? '-translate-x-full text-right' : '-translate-x-1/2 text-center';
            return (
              <div
                key={`x-${idx}`}
                className={classNames('pointer-events-none absolute top-0', alignClass)}
                style={{ left: `${leftPct}%` }}
              >
                <span
                  className={classNames(
                    'block h-1 w-px bg-ink-600',
                    i === 0 ? 'mr-auto' : i === xIndices.length - 1 ? 'ml-auto' : 'mx-auto'
                  )}
                />
                <span className="block whitespace-nowrap text-[10px] leading-tight tabular-nums text-slate-400">
                  {tickLabel}
                </span>
              </div>
            );
          })}
          <div className="h-3.5" aria-hidden="true" />
          <div className="mt-0.5 text-center text-[10px] text-slate-500">{resolvedXLabel}</div>
        </div>
      </div>
    </div>
  );
}

export function Sparkline({
  data,
  stroke = '#38bdf8',
  height = 30,
  label = 'Value',
  timestamps,
  formatValue,
  showAxes,
  yAxisLabel,
  xAxisLabel
}: {
  data: number[];
  stroke?: string;
  height?: number;
  label?: string;
  timestamps?: string[];
  formatValue?: (value: number) => string;
  showAxes?: boolean;
  yAxisLabel?: string;
  xAxisLabel?: string;
}) {
  if (data.length < 2) return <div style={{ height }} className="flex items-center truncate text-[10px] text-slate-400" title="Awaiting samples…">awaiting samples…</div>;
  return (
    <InteractiveChart
      series={[{ label, data, stroke, formatValue }]}
      height={height}
      timestamps={timestamps}
      strokeWidth={1.6}
      showAxes={showAxes}
      yAxisLabel={yAxisLabel}
      xAxisLabel={xAxisLabel}
    />
  );
}

/** Circular donut utilization ring for KPI and monitor cards. */
export function DonutGauge({
  value,
  max = 100,
  label,
  sublabel,
  color = 'rgb(var(--accent))',
  size = 76,
  digits = 2
}: {
  value: number;
  max?: number;
  label: string;
  sublabel?: string;
  color?: string;
  size?: number;
  digits?: number;
}) {
  const pct = max > 0 ? Math.max(0, Math.min(100, (value / max) * 100)) : 0;
  const displayPct = pct >= 100 ? '100%' : `${pct.toFixed(digits)}%`;
  const radius = 30;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference * (1 - pct / 100);
  return (
    <div className="flex items-center gap-3">
      <div className="relative shrink-0" style={{ width: size, height: size }}>
        <svg viewBox="0 0 76 76" className="h-full w-full -rotate-90 overflow-visible">
          <circle cx="38" cy="38" r={radius} fill="none" stroke="rgb(var(--ink-700) / 0.55)" strokeWidth="7" />
          <circle
            cx="38"
            cy="38"
            r={radius}
            fill="none"
            stroke={color}
            strokeWidth="7"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={offset}
            className="transition-[stroke-dashoffset] duration-300"
          />
        </svg>
        <div className="absolute inset-0 flex items-center justify-center text-[11px] font-bold tabular-nums text-fg-primary">
          {displayPct}
        </div>
      </div>
      <div className="min-w-0">
        <div className="truncate text-xs font-semibold text-slate-200">{label}</div>
        {sublabel && <div className="truncate text-[11px] text-slate-400">{sublabel}</div>}
      </div>
    </div>
  );
}

/** A labelled sparkline row for dense operational panels (portal cards, stacks, inspectors). */
export function MiniMetric({
  label,
  value,
  data,
  stroke = '#38bdf8',
  height = 26,
  hint,
  timestamps,
  formatValue
}: {
  label: string;
  value: ReactNode;
  data: number[];
  stroke?: string;
  height?: number;
  hint?: string;
  timestamps?: string[];
  formatValue?: (value: number) => string;
}) {
  return (
    <div>
      <div className="flex items-baseline justify-between gap-2 text-[10px] text-slate-400">
        <span className="truncate">{label}</span>
        <span className="shrink-0 tabular-nums text-slate-200" title={hint}>{value}</span>
      </div>
      <Sparkline data={data} stroke={stroke} height={height} label={label} timestamps={timestamps} formatValue={formatValue} />
    </div>
  );
}

/** Per-second rate between two cumulative counter samples; 0 when the counter reset. */
export function counterRate(previous: number | undefined, current: number, seconds: number): number {
  if (previous === undefined || seconds <= 0) return 0;
  const delta = current - previous;
  return delta >= 0 ? delta / seconds : 0;
}

export function Tabs<T extends string>({
  value,
  onChange,
  tabs,
  ariaLabel = 'Sections'
}: {
  value: T;
  onChange: (value: T) => void;
  tabs: { key: T; label: string; icon?: IconName; badge?: ReactNode }[];
  ariaLabel?: string;
}) {
  const tabRefs = useRef<(HTMLButtonElement | null)[]>([]);

  const handleKeyDown = (index: number, event: React.KeyboardEvent<HTMLButtonElement>) => {
    if (tabs.length === 0) return;
    let nextIndex: number | null = null;
    if (event.key === 'ArrowRight') nextIndex = (index + 1) % tabs.length;
    else if (event.key === 'ArrowLeft') nextIndex = (index - 1 + tabs.length) % tabs.length;
    else if (event.key === 'Home') nextIndex = 0;
    else if (event.key === 'End') nextIndex = tabs.length - 1;
    if (nextIndex === null) return;
    event.preventDefault();
    const targetTab = tabs[nextIndex];
    if (!targetTab) return;
    onChange(targetTab.key);
    tabRefs.current[nextIndex]?.focus();
  };

  return (
    <div
      role="tablist"
      aria-orientation="horizontal"
      aria-label={ariaLabel}
      className="flex max-w-full flex-nowrap gap-1 overflow-x-auto rounded-xl border border-ink-700/80 bg-ink-900/75 p-1 shadow-inner sm:inline-flex sm:flex-wrap"
    >
      {tabs.map((tab, index) => {
        const active = value === tab.key;
        const hasBadge = tab.badge !== undefined && tab.badge !== null && tab.badge !== false;
        const badgeNode = !hasBadge
          ? null
          : typeof tab.badge === 'number' || typeof tab.badge === 'string'
            ? (
                <span
                  className={classNames(
                    'rounded-full px-1.5 py-0.5 font-mono text-[10px] font-semibold leading-none tabular-nums',
                    active ? 'bg-accent/20 text-accent' : 'bg-ink-800 text-slate-300'
                  )}
                >
                  {tab.badge}
                </span>
              )
            : tab.badge;

        return (
          <button
            key={tab.key}
            ref={(el) => {
              tabRefs.current[index] = el;
            }}
            type="button"
            role="tab"
            aria-selected={active}
            tabIndex={active ? 0 : -1}
            onClick={() => onChange(tab.key)}
            onKeyDown={(event) => handleKeyDown(index, event)}
            className={classNames(
              'inline-flex shrink-0 max-w-full items-center gap-1.5 whitespace-nowrap rounded-lg px-2.5 py-1.5 text-xs font-medium transition-colors duration-150 sm:px-3',
              active
                ? 'bg-ink-800 text-fg-primary shadow-sm ring-1 ring-accent-soft/40'
                : 'text-fg-muted hover:bg-ink-800/60 hover:text-fg-secondary'
            )}
          >
            {tab.icon && <Icon name={tab.icon} className="h-3.5 w-3.5 shrink-0" />}
            <span>{tab.label}</span>
            {hasBadge && ' '}
            {badgeNode}
          </button>
        );
      })}
    </div>
  );
}

export function Toggle({ checked, onChange, label }: { checked: boolean; onChange: (value: boolean) => void; label: string }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      onClick={() => onChange(!checked)}
      className={classNames(
        'relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors',
        checked ? 'border-accent-soft/60 bg-accent-soft/80' : 'border-ink-700 bg-ink-800'
      )}
    >
      <span className={classNames('inline-block h-3.5 w-3.5 rounded-full bg-white transition-transform', checked ? 'translate-x-[1.15rem]' : 'translate-x-[0.15rem]')} />
    </button>
  );
}

export function Field({ label, hint, info, children, className }: { label: string; hint?: ReactNode; info?: ReactNode; children: ReactNode; className?: string }) {
  // A <label> wrapper alone is not enough: without text inside it the control still has no
  // accessible name, and the visible label sits in a sibling. Put the name on the control itself
  // (keeping any aria-label the caller already set) so the `label`/`select-name` audits pass for
  // inputs, selects and textareas alike without restructuring the caller's markup.
  const child = children as ReactElement<{ 'aria-label'?: string }>;
  const control = isValidElement(children)
    ? cloneElement(child, { 'aria-label': child.props['aria-label'] ?? label })
    : children;
  return (
    <div className={className}>
      <div className="label flex items-center gap-1.5">
        <span>{label}</span>
        {info && <InfoTip label={label}>{info}</InfoTip>}
      </div>
      {control}
      {hint && <p className="mt-1 text-[11px] text-slate-400">{hint}</p>}
    </div>
  );
}

export function ConfirmButton({
  label,
  confirmLabel = 'Confirm',
  busyLabel,
  onConfirm,
  className,
  icon = 'trash',
  busy = false,
  disabled = false,
  iconOnly = false,
  title,
  tone = 'danger'
}: {
  label: string;
  confirmLabel?: string;
  busyLabel?: string;
  onConfirm: () => void | Promise<void>;
  className?: string;
  icon?: IconName;
  busy?: boolean;
  disabled?: boolean;
  iconOnly?: boolean;
  title?: string;
  tone?: 'danger' | 'primary';
}) {
  const [armed, setArmed] = useState(false);
  const [pending, setPending] = useState(false);
  const timer = useRef<number | null>(null);
  const mounted = useRef(true);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  useEffect(() => {
    if (!armed) return undefined;
    timer.current = window.setTimeout(() => setArmed(false), 3500);
    return () => {
      if (timer.current) window.clearTimeout(timer.current);
    };
  }, [armed]);

  const isBusy = busy || pending;
  const isDisabled = disabled || isBusy;

  const activeBtnClass = tone === 'primary' ? 'btn-primary px-2.5 py-1 text-xs' : 'btn-danger px-2 py-1 text-xs';

  if (isBusy) {
    const activeLabel = busyLabel ?? label;
    return (
      <button
        type="button"
        className={classNames(activeBtnClass, className)}
        disabled
        aria-busy="true"
        title={title ?? activeLabel}
        aria-label={title ?? activeLabel}
      >
        <Icon name="loader" className="h-3.5 w-3.5 animate-spin" />
        {!iconOnly && activeLabel}
      </button>
    );
  }

  if (armed) {
    return (
      <button
        type="button"
        className={classNames(activeBtnClass, className)}
        disabled={isDisabled}
        title={confirmLabel}
        aria-label={confirmLabel}
        onClick={() => {
          if (isDisabled) return;
          setArmed(false);
          const result = onConfirm();
          if (result && typeof (result as Promise<void>).then === 'function') {
            setPending(true);
            void result.then(
              () => {
                if (mounted.current) setPending(false);
              },
              () => {
                if (mounted.current) setPending(false);
              }
            );
          }
        }}
      >
        <Icon name={tone === 'primary' ? icon : 'alertTriangle'} className="h-3.5 w-3.5" />
        {!iconOnly && confirmLabel}
      </button>
    );
  }
  return (
    <button
      type="button"
      className={classNames('btn-ghost px-2 py-1 text-xs', className)}
      disabled={isDisabled}
      title={title ?? (iconOnly ? label : undefined)}
      aria-label={title ?? label}
      onClick={() => setArmed(true)}
    >
      <Icon name={icon} className="h-3.5 w-3.5" />
      {!iconOnly && label}
    </button>
  );
}

// ────────────────────────────────────────────────────────────────────────────
// Accessible Dialog Stack & Focus Trap
// ────────────────────────────────────────────────────────────────────────────
const dialogStack: symbol[] = [];

const FOCUSABLE_SELECTOR = [
  'a[href]',
  'button:not([disabled])',
  'input:not([disabled]):not([type="hidden"])',
  'select:not([disabled])',
  'textarea:not([disabled])',
  '[tabindex]:not([tabindex="-1"])',
  '[contenteditable="true"]'
].join(', ');

function getFocusableElements(container: HTMLElement): HTMLElement[] {
  return Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
    (el) =>
      !el.hasAttribute('disabled') &&
      el.getAttribute('aria-hidden') !== 'true' &&
      (el.offsetWidth > 0 || el.offsetHeight > 0 || el.getClientRects().length > 0)
  );
}

export function useDialogA11y(
  ref: RefObject<HTMLElement | null>,
  onClose: () => void,
  active = true
): void {
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    if (!active || typeof document === 'undefined') return undefined;
    const token = Symbol('dialog');
    dialogStack.push(token);
    const previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;

    const raf = window.requestAnimationFrame(() => {
      const container = ref.current;
      if (!container) return;
      if (document.activeElement && container.contains(document.activeElement)) return;
      const focusables = getFocusableElements(container);
      if (focusables.length > 0) focusables[0].focus();
      else container.focus();
    });

    const onKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented) return;
      if (dialogStack[dialogStack.length - 1] !== token) return;
      const container = ref.current;
      if (!container) return;

      if (event.key === 'Escape') {
        event.preventDefault();
        event.stopPropagation();
        onCloseRef.current();
        return;
      }

      if (event.key === 'Tab') {
        const focusables = getFocusableElements(container);
        if (focusables.length === 0) {
          event.preventDefault();
          container.focus();
          return;
        }
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        const current = document.activeElement as HTMLElement | null;
        if (event.shiftKey) {
          if (!current || current === first || !container.contains(current)) {
            event.preventDefault();
            last.focus();
          }
        } else if (!current || current === last || !container.contains(current)) {
          event.preventDefault();
          first.focus();
        }
      }
    };

    document.addEventListener('keydown', onKeyDown);
    return () => {
      window.cancelAnimationFrame(raf);
      document.removeEventListener('keydown', onKeyDown);
      const idx = dialogStack.lastIndexOf(token);
      if (idx >= 0) dialogStack.splice(idx, 1);
      if (previousFocus && previousFocus.isConnected) {
        try {
          previousFocus.focus();
        } catch {
          /* ignore focus restore failure */
        }
      }
    };
  }, [ref, active]);
}

export function Modal({ title, children, onClose, wide = false }: { title: string; children: ReactNode; onClose: () => void; wide?: boolean }) {
  const titleId = useId();
  const panelRef = useRef<HTMLDivElement | null>(null);
  useDialogA11y(panelRef, onClose);

  return (
    <div className="fixed inset-0 z-[60] flex items-end justify-center bg-black/55 p-0 backdrop-blur-[2px] sm:items-center sm:p-4" onClick={onClose}>
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        tabIndex={-1}
        className={classNames('card max-h-[92vh] w-full min-w-0 max-w-full overflow-x-hidden overflow-y-auto rounded-b-none p-5 outline-none sm:rounded-xl', wide ? 'sm:max-w-2xl' : 'sm:max-w-lg')}
        onClick={(event) => event.stopPropagation()}
      >
        <div className="mb-4 flex min-w-0 items-center gap-2 border-b border-ink-800/80 pb-3">
          <h2 id={titleId} className="min-w-0 flex-1 break-words [overflow-wrap:anywhere] text-sm font-semibold text-fg-primary">{title}</h2>
          <button type="button" className="btn-ghost ml-auto min-h-0 shrink-0 px-2 py-1 text-xs" onClick={onClose} aria-label="Close dialog">
            <Icon name="x" className="h-4 w-4" />
          </button>
        </div>
        {children}
      </div>
    </div>
  );
}

export function Callout({ tone = 'info', icon, title, children }: { tone?: 'info' | 'warn' | 'ok' | 'bad'; icon?: IconName; title?: ReactNode; children: ReactNode }) {
  const tones = {
    info: 'tone-info',
    warn: 'tone-warn',
    ok: 'tone-ok',
    bad: 'tone-bad'
  } as const;
  const icons: Record<string, IconName> = { info: 'info', warn: 'alertTriangle', ok: 'circleCheck', bad: 'circleAlert' };
  return (
    <div className={classNames('flex gap-2.5 rounded-xl border p-3 text-xs leading-relaxed', tones[tone])}>
      <Icon name={icon ?? icons[tone]} className="mt-0.5 h-4 w-4 shrink-0" />
      <div className="min-w-0 flex-1 break-words">
        {title && <div className="font-semibold">{title}</div>}
        <div className={title ? 'mt-0.5' : ''}>{children}</div>
      </div>
    </div>
  );
}

export function Skeleton({ className }: { className?: string }) {
  return <div className={classNames('animate-pulseSoft rounded-lg bg-ink-800/70', className)} />;
}

// ────────────────────────────────────────────────────────────────────────────
// Formatting helpers shared across views
// ────────────────────────────────────────────────────────────────────────────

/** Thousands-separated integer, e.g. 12345 -> "12,345". */
export function formatNumber(value: number | null | undefined, digits = 0): string {
  const n = Number(value ?? 0);
  if (!Number.isFinite(n)) return '0';
  return n.toLocaleString(undefined, { minimumFractionDigits: digits, maximumFractionDigits: digits });
}

/** One-decimal percentage, e.g. 12.34 -> "12.3%". */
export function formatPercent(value: number | null | undefined, digits = 1): string {
  const n = Number(value ?? 0);
  if (!Number.isFinite(n)) return '0%';
  return `${n.toFixed(digits)}%`;
}

/** Seconds-based rate, e.g. 1536 -> "1.5 KB/s". */
export function formatRate(bytesPerSecond: number | null | undefined): string {
  return `${formatBytes(bytesPerSecond)}/s`;
}

/** Human-friendly duration in seconds, e.g. 3720 -> "1h 2m". */
export function formatDuration(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${s % 60}s`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ${m % 60}m`;
  const d = Math.floor(h / 24);
  return `${d}d ${h % 24}h`;
}

/** A human label for a refresh interval expressed in seconds (0 = "Off"). */
export function intervalLabel(seconds: number): string {
  if (seconds <= 0) return 'Off';
  if (seconds < 60) return `${seconds}s`;
  const m = seconds / 60;
  if (m < 60) return `${m}m`;
  const h = m / 60;
  return h < 24 ? `${h}h` : `${h / 24}d`;
}

// ────────────────────────────────────────────────────────────────────────────
// Persisted UI preference (localStorage) so display settings survive reloads
/** Tracks whether the browser tab is currently visible so polling and SSE pause in background tabs. */
export function usePageVisible(): boolean {
  const [visible, setVisible] = useState<boolean>(() =>
    typeof document === 'undefined' ? true : document.visibilityState !== 'hidden'
  );
  useEffect(() => {
    if (typeof document === 'undefined') return undefined;
    const onChange = () => setVisible(document.visibilityState !== 'hidden');
    document.addEventListener('visibilitychange', onChange);
    return () => document.removeEventListener('visibilitychange', onChange);
  }, []);
  return visible;
}

/** Tracks a CSS media query so responsive branches only mount the active desktop or mobile subtree. */
export function useMediaQuery(query: string): boolean {
  const [matches, setMatches] = useState<boolean>(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return true;
    return window.matchMedia(query).matches;
  });
  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return undefined;
    const mql = window.matchMedia(query);
    setMatches(mql.matches);
    const onChange = (event: MediaQueryListEvent) => setMatches(event.matches);
    mql.addEventListener('change', onChange);
    return () => mql.removeEventListener('change', onChange);
  }, [query]);
  return matches;
}

// ────────────────────────────────────────────────────────────────────────────
export function usePersistentState<T>(
  key: string,
  initial: T
): [T, (value: T | ((prev: T) => T)) => void] {
  const initialRef = useRef(initial);
  initialRef.current = initial;

  const parseStored = useCallback((raw: string | null): T => {
    if (raw === null) return initialRef.current;
    try {
      const parsed = JSON.parse(raw) as T;
      if (Array.isArray(initialRef.current) && !Array.isArray(parsed)) {
        return initialRef.current;
      }
      return parsed;
    } catch {
      return initialRef.current;
    }
  }, []);

  const [value, setValue] = useState<T>(() => {
    try {
      return parseStored(window.localStorage.getItem(key));
    } catch {
      return initial;
    }
  });
  const valueRef = useRef<T>(value);
  valueRef.current = value;
  const mountedKeyRef = useRef<string>(key);

  useEffect(() => {
    if (mountedKeyRef.current !== key) {
      mountedKeyRef.current = key;
      try {
        const next = parseStored(window.localStorage.getItem(key));
        valueRef.current = next;
        setValue(next);
      } catch {
        valueRef.current = initialRef.current;
        setValue(initialRef.current);
      }
    }
    const onSync = (event: Event) => {
      const detail = (event as CustomEvent<{ key: string; value: T }>).detail;
      if (detail?.key === key && !Object.is(valueRef.current, detail.value)) {
        valueRef.current = detail.value;
        setValue(detail.value);
      }
    };
    const onStorage = (event: StorageEvent) => {
      if (event.key !== key) return;
      const next = parseStored(event.newValue);
      valueRef.current = next;
      setValue(next);
    };
    window.addEventListener('ehdm-persistent-state', onSync);
    window.addEventListener('storage', onStorage);
    return () => {
      window.removeEventListener('ehdm-persistent-state', onSync);
      window.removeEventListener('storage', onStorage);
    };
  }, [key, parseStored]);

  const update = useCallback((next: T | ((prev: T) => T)) => {
    const resolved = typeof next === 'function' ? (next as (p: T) => T)(valueRef.current) : next;
    valueRef.current = resolved;
    setValue(resolved);
    try {
      window.localStorage.setItem(key, JSON.stringify(resolved));
    } catch {
      /* private mode: keep the in-memory value only */
    }
    window.dispatchEvent(new CustomEvent('ehdm-persistent-state', { detail: { key, value: resolved } }));
  }, [key]);
  return [value, update];
}

// ────────────────────────────────────────────────────────────────────────────
// Refresh interval control — a compact dropdown (Off / 1s / 5s / 10s / 30s / 1m …)
// ────────────────────────────────────────────────────────────────────────────
export const REFRESH_PRESETS = [0, 1, 5, 10, 30, 60, 300, 600, 1800] as const;

export function RefreshControl({
  value,
  onChange,
  label = 'Auto-refresh',
  presets = REFRESH_PRESETS
}: {
  value: number;
  onChange: (seconds: number) => void;
  label?: string;
  presets?: readonly number[];
}) {
  const effectivePresets = presets.includes(value) ? presets : [...presets, value].sort((a, b) => a - b);
  const handleImmediateChange = (raw: string) => {
    const next = Number(raw);
    if (!Number.isNaN(next) && next !== value) onChange(next);
  };
  return (
    <label className="flex items-center gap-1.5 text-xs text-slate-400">
      <Icon name="refreshCw" className="h-3.5 w-3.5" />
      <span className="hidden sm:inline">{label}</span>
      <select
        className="input w-20 py-1 text-xs"
        value={value}
        aria-label={label}
        onChange={(event) => handleImmediateChange(event.currentTarget.value)}
      >
        {effectivePresets.map((seconds) => (
          <option key={seconds} value={seconds}>{intervalLabel(seconds)}</option>
        ))}
      </select>
    </label>
  );
}

// ────────────────────────────────────────────────────────────────────────────
// Disclosure — always-visible summary line with details hidden until expanded.
// Used for operational info everywhere so panels stay calm but remain deep.
// ────────────────────────────────────────────────────────────────────────────
export function Expand({
  title,
  hint,
  actions,
  icon = 'chevronRight',
  defaultOpen = false,
  children,
  className
}: {
  title: ReactNode;
  hint?: ReactNode;
  actions?: ReactNode;
  icon?: IconName;
  defaultOpen?: boolean;
  children: ReactNode;
  className?: string;
}) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <div className={classNames('rounded-xl border border-ink-800 bg-ink-900/40', className)}>
      <div className="flex flex-wrap items-center gap-2 px-3 py-2 hover:bg-ink-800/50">
        <button
          type="button"
          onClick={() => setOpen((v) => !v)}
          aria-expanded={open}
          className="flex min-w-[11rem] max-w-full flex-1 items-center gap-2 text-left text-sm text-slate-300"
        >
          <Icon name={open ? 'chevronDown' : icon} className="h-4 w-4 shrink-0 text-slate-400" />
          <span className="min-w-0 flex-1 truncate">{title}</span>
          {hint && <span className="min-w-0 max-w-[45%] truncate text-[11px] text-slate-400">{hint}</span>}
        </button>
        {actions && <div className="ml-auto flex shrink-0 flex-wrap items-center gap-1">{actions}</div>}
      </div>
      {open && <div className="border-t border-ink-800 px-3 py-2">{children}</div>}
    </div>
  );
}

/** Label/value row for dense operational tables. */
export function MetricRow({ label, value, hint }: { label: ReactNode; value: ReactNode; hint?: ReactNode }) {
  return (
    <div className="flex items-baseline justify-between gap-3 border-b border-ink-800/50 py-1 text-xs last:border-b-0">
      <span className="text-slate-400">{label}</span>
      <span className="text-right tabular-nums text-slate-200">
        {value}
        {hint && <span className="ml-1 text-slate-400">{hint}</span>}
      </span>
    </div>
  );
}

// ────────────────────────────────────────────────────────────────────────────
// TrafficChart — a dual series (In / Out) line chart for network history.
// ────────────────────────────────────────────────────────────────────────────
export function TrafficChart({
  inData,
  outData,
  height = 120,
  inLabel = 'In',
  outLabel = 'Out',
  timestamps,
  formatValue = formatRate,
  yAxisLabel = 'Throughput (rate)',
  xAxisLabel
}: {
  inData: number[];
  outData: number[];
  height?: number;
  inLabel?: string;
  outLabel?: string;
  timestamps?: string[];
  formatValue?: (value: number) => string;
  yAxisLabel?: string;
  xAxisLabel?: string;
}) {
  const length = Math.max(inData.length, outData.length);
  if (length < 2) {
    return (
      <div style={{ height }} className="flex items-center justify-center text-[11px] text-slate-400">
        collecting samples…
      </div>
    );
  }
  let max = 1;
  for (let i = 0; i < inData.length; i++) if (inData[i] > max) max = inData[i];
  for (let i = 0; i < outData.length; i++) if (outData[i] > max) max = outData[i];
  return (
    <div>
      <InteractiveChart
        series={[
          { label: inLabel, data: inData, stroke: '#38bdf8', fill: 'rgba(56,189,248,0.12)', formatValue },
          { label: outLabel, data: outData, stroke: '#34d399', fill: 'rgba(52,211,153,0.12)', formatValue }
        ]}
        height={height}
        timestamps={timestamps}
        strokeWidth={1.8}
        showAxes
        yAxisLabel={yAxisLabel}
        xAxisLabel={xAxisLabel}
      />
      <div className="mt-1 flex items-center justify-end gap-3 text-[10px] text-slate-400">
        <span className="flex items-center gap-1"><span className="inline-block h-2 w-2 rounded-sm bg-sky-400" /> {inLabel}</span>
        <span className="flex items-center gap-1"><span className="inline-block h-2 w-2 rounded-sm bg-emerald-400" /> {outLabel}</span>
        <span className="ml-auto">peak {formatValue(max)}</span>
      </div>
    </div>
  );
}


// ────────────────────────────────────────────────────────────────────────────
// YamlEditor — a compose-aware textarea
//   * Ctrl/⌘+Space or typing opens schema-driven key/value suggestions (keyboard:
//     ↑/↓ to move, Enter/Tab to apply, Esc to dismiss),
//   * Enter keeps indentation and continues lists with "- ",
//   * Tab / Shift+Tab indent or outdent (selection aware),
//   * issues from the server validator and the local enum lint are listed below and
//     click to jump to the offending line.
// ────────────────────────────────────────────────────────────────────────────
// Geometry of the textarea used to anchor the completion list near the caret.
const YAML_LINE_HEIGHT = 20; // matches `leading-5`
const YAML_PAD_TOP = 8; // matches `.input` `py-2`
const YAML_POPUP_MAX_HEIGHT = 176; // matches `max-h-44`

export function YamlEditor({
  value,
  onChange,
  serverIssues = [],
  vaultSecretNames,
  validate,
  className,
  ariaLabel = 'Compose YAML',
  placeholder,
  onSave
}: {
  value: string;
  onChange: (value: string) => void;
  serverIssues?: YamlIssue[];
  vaultSecretNames?: string[];
  validate?: (value: string) => void;
  className?: string;
  ariaLabel?: string;
  placeholder?: string;
  onSave?: () => void;
}) {
  const ref = useRef<HTMLTextAreaElement | null>(null);
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const blurTimerRef = useRef<number | null>(null);
  const [caret, setCaret] = useState(0);

  useEffect(() => () => {
    if (blurTimerRef.current !== null) window.clearTimeout(blurTimerRef.current);
  }, []);
  const [open, setOpen] = useState(false);
  const [forced, setForced] = useState(false);
  const [selected, setSelected] = useState(0);
  const [popupTop, setPopupTop] = useState(YAML_PAD_TOP);

  const suggestion = useMemo(() => suggest(value, caret, { vaultSecretNames }), [value, caret, vaultSecretNames]);
  const issues = useMemo(() => {
    const seen = new Set<string>();
    const all: YamlIssue[] = [];
    for (const issue of [...serverIssues, ...lintEnums(value)]) {
      const key = `${issue.line}:${issue.severity}:${issue.message}`;
      if (seen.has(key)) continue;
      seen.add(key);
      all.push(issue);
    }
    return all.sort((a, b) => a.line - b.line || a.column - b.column);
  }, [serverIssues, value]);
  const errors = issues.filter((issue) => issue.severity === 'error').length;
  const items = suggestion.items;
  const show = open && items.length > 0;

  // Anchor the completion list to the caret line so it never covers the hint labels below
  // the editor; flip above the caret when there is not enough room underneath.
  useLayoutEffect(() => {
    if (!show) return;
    const el = ref.current;
    const wrap = wrapRef.current;
    if (!el || !wrap) return;
    const line = value.slice(0, caret).split('\n').length - 1;
    const caretTop = YAML_PAD_TOP + line * YAML_LINE_HEIGHT - el.scrollTop;
    const below = caretTop + YAML_LINE_HEIGHT + 2;
    const room = wrap.clientHeight;
    const flip = below + YAML_POPUP_MAX_HEIGHT > room && caretTop - YAML_POPUP_MAX_HEIGHT - 2 > 0;
    setPopupTop(flip
      ? Math.max(2, caretTop - YAML_POPUP_MAX_HEIGHT - 2)
      : Math.min(below, Math.max(2, room - YAML_POPUP_MAX_HEIGHT)));
  }, [show, caret, value, items.length]);

  // Debounced server validation; the local lint already gives instant feedback.
  useEffect(() => {
    if (!validate) return undefined;
    const timer = window.setTimeout(() => validate(value), 700);
    return () => window.clearTimeout(timer);
  }, [value, validate]);

  const syncCaret = () => {
    const el = ref.current;
    if (el) setCaret(el.selectionStart ?? 0);
  };

  const placeCaret = (position: number) => {
    requestAnimationFrame(() => {
      const el = ref.current;
      if (!el) return;
      el.focus();
      el.setSelectionRange(position, position);
      setCaret(position);
    });
  };

  const apply = (completion: Completion) => {
    const el = ref.current;
    const start = suggestion.replaceFrom;
    // `replaceFrom` is absolute; splice up to the caret (or the end of any selection).
    const end = Math.max(start, el?.selectionEnd ?? start + suggestion.prefix.length);
    const next = value.slice(0, start) + completion.insertText + value.slice(end);
    onChange(next);
    setOpen(false);
    setForced(false);
    setSelected(0);
    placeCaret(start + completion.insertText.length);
  };

  const onKeyDown = (event: React.KeyboardEvent<HTMLTextAreaElement>) => {
    const el = event.currentTarget;
    const start = el.selectionStart ?? 0;
    const end = el.selectionEnd ?? 0;

    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 's' && onSave) {
      event.preventDefault();
      onSave();
      return;
    }

    if (event.key === ' ' && (event.ctrlKey || event.metaKey)) {
      event.preventDefault();
      setForced(true);
      setOpen(true);
      setSelected(0);
      return;
    }

    if (show) {
      if (event.key === 'ArrowDown') {
        event.preventDefault();
        setSelected((value0) => Math.min(value0 + 1, items.length - 1));
        return;
      }
      if (event.key === 'ArrowUp') {
        event.preventDefault();
        setSelected((value0) => Math.max(value0 - 1, 0));
        return;
      }
      if (event.key === 'Escape') {
        event.preventDefault();
        setOpen(false);
        return;
      }
      if (event.key === 'Enter' || event.key === 'Tab') {
        event.preventDefault();
        apply(items[selected] ?? items[0]);
        return;
      }
    }

    if (event.key === 'Enter' && !event.shiftKey) {
      event.preventDefault();
      // Collapse a selection first so the rest of the line is not duplicated.
      const base = start === end ? value : value.slice(0, start) + value.slice(end);
      const { insert, caret: caretOffset } = enterInsertion(base, start);
      const next = base.slice(0, start) + insert + base.slice(start);
      onChange(next);
      setOpen(false);
      placeCaret(start + caretOffset);
      return;
    }

    if (event.key === 'Tab') {
      event.preventDefault();
      const result = indentSelection(value, start, end, event.shiftKey);
      onChange(result.text);
      requestAnimationFrame(() => {
        el.setSelectionRange(result.start, result.end);
        setCaret(result.start);
      });
      return;
    }

    if (event.key === 'Escape') setOpen(false);
  };

  const onTextChange = (next: string) => {
    onChange(next);
    const el = ref.current;
    const position = el?.selectionStart ?? next.length;
    setCaret(position);
    const next0 = suggest(next, position, { vaultSecretNames });
    setOpen((forced || (next0.auto && next0.prefix.length >= 1)) && next0.items.length > 0);
    setSelected(0);
  };

  return (
    <div className={classNames('flex flex-col', className)}>
      <div ref={wrapRef} className="relative min-h-0 flex-1">
      <textarea
        ref={ref}
        value={value}
        onChange={(event) => onTextChange(event.target.value)}
        onKeyDown={onKeyDown}
        onClick={syncCaret}
        onKeyUp={(event) => {
          if (!['ArrowUp', 'ArrowDown', 'Enter', 'Tab', 'Escape'].includes(event.key)) syncCaret();
        }}
        onBlur={() => {
          if (blurTimerRef.current !== null) window.clearTimeout(blurTimerRef.current);
          blurTimerRef.current = window.setTimeout(() => setOpen(false), 150);
        }}
        spellCheck={false}
        aria-label={ariaLabel}
        placeholder={placeholder}
        style={{ tabSize: INDENT }}
        className="input h-full w-full resize-none font-mono text-xs leading-5"
      />

      {show && (
        <div
          role="listbox"
          aria-label="Completions"
          style={{ top: popupTop }}
          className="absolute inset-x-2 z-20 max-h-44 overflow-y-auto rounded-lg border border-ink-700 bg-ink-850/95 p-1 shadow-2xl backdrop-blur"
        >
          <div className="flex items-center gap-2 px-2 py-1 text-[10px] uppercase tracking-wide text-slate-400">
            <Icon name="sparkles" className="h-3 w-3" />
            <span className="truncate">{suggestion.context || 'document'}</span>
            <span className="ml-auto shrink-0 normal-case">↑↓ move · Enter apply · Esc close</span>
          </div>
          {items.map((item, index) => (
            <button
              key={item.label}
              type="button"
              role="option"
              aria-selected={index === selected}
              className={classNames(
                'flex w-full items-baseline gap-2 rounded px-2 py-1 text-left text-xs',
                index === selected ? 'bg-accent-muted/60 text-white' : 'text-slate-300 hover:bg-ink-800'
              )}
              onMouseDown={(event) => {
                event.preventDefault();
                apply(item);
              }}
            >
              <span className="font-mono">{item.label}</span>
              {item.detail && <span className="min-w-0 flex-1 truncate text-[10px] text-slate-400">{item.detail}</span>}
            </button>
          ))}
        </div>
      )}
      </div>

      <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
        <span>
          <kbd className="rounded border border-ink-600 px-1 text-[10px]">Ctrl/⌘ Space</kbd> suggestions
        </span>
        <span><kbd className="rounded border border-ink-600 px-1 text-[10px]">Tab</kbd> indent</span>
        <span>Enter keeps indentation and continues lists</span>
        {errors > 0 && <span className="text-red-300">{errors} error{errors === 1 ? '' : 's'}</span>}
        {errors === 0 && issues.length > 0 && <span className="text-amber-300">{issues.length} warning{issues.length === 1 ? '' : 's'}</span>}
        {errors === 0 && issues.length === 0 && <span className="text-emerald-300">schema ok</span>}
      </div>

      {issues.length > 0 && (
        <div className="mt-1 max-h-28 space-y-0.5 overflow-y-auto rounded-lg border border-ink-800 bg-ink-900/50 p-2">
          {issues.map((issue, index) => (
            <button
              key={`${issue.line}-${index}`}
              type="button"
              className="flex w-full items-start gap-2 rounded px-1 py-0.5 text-left text-[11px] hover:bg-ink-800/60"
              onClick={() => {
                const el = ref.current;
                if (!el) return;
                const lines = value.split('\n');
                let offset = 0;
                for (let i = 0; i < issue.line - 1 && i < lines.length; i += 1) offset += lines[i].length + 1;
                const lineEnd = offset + (lines[issue.line - 1]?.length ?? 0);
                el.focus();
                el.setSelectionRange(offset, lineEnd);
                const ratio = issue.line / Math.max(1, lines.length);
                el.scrollTop = Math.max(0, ratio * el.scrollHeight - el.clientHeight / 2);
              }}
            >
              <Icon
                name={issue.severity === 'error' ? 'circleAlert' : 'alertTriangle'}
                className={classNames('mt-0.5 h-3.5 w-3.5 shrink-0', issue.severity === 'error' ? 'text-red-300' : 'text-amber-300')}
              />
              <span className="min-w-0 flex-1 text-slate-300">
                <span className="font-mono text-slate-400">L{issue.line}:{issue.column}</span> {issue.message}
                {issue.path && <span className="ml-1 font-mono text-slate-500">{issue.path}</span>}
              </span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

/** Renders a ↓/↑ network pair where each arrow, value, and unit stay together on wrap. */
export function NetworkPair({ rx, tx, separator = ' · ' }: { rx: string; tx: string; separator?: string }) {
  return (
    <>
      <span className="whitespace-nowrap">↓ {rx}</span>
      {separator}
      <span className="whitespace-nowrap">↑ {tx}</span>
    </>
  );
}

const APP_ICON_GRADIENTS = [
  'from-sky-500/25 to-cyan-500/15 border-sky-400/30 text-sky-200',
  'from-violet-500/25 to-indigo-500/15 border-violet-400/30 text-violet-200',
  'from-emerald-500/25 to-teal-500/15 border-emerald-400/30 text-emerald-200',
  'from-amber-500/25 to-orange-500/15 border-amber-400/30 text-amber-200',
  'from-rose-500/25 to-pink-500/15 border-rose-400/30 text-rose-200',
  'from-indigo-500/25 to-blue-500/15 border-indigo-400/30 text-indigo-200'
] as const;

function appIconTone(name: string): string {
  let hash = 0;
  for (let i = 0; i < name.length; i += 1) hash = (hash * 31 + name.charCodeAt(i)) >>> 0;
  return APP_ICON_GRADIENTS[hash % APP_ICON_GRADIENTS.length];
}

/** Portal card app icon: renders as an accessible link when openHref is present, or a non-interactive box otherwise. */
export function PortalAppIcon({
  name,
  iconSrc,
  iconFailed,
  onIconError,
  openHref,
  disabledTitle,
  shouldSuppressClick
}: {
  name: string;
  iconSrc: string;
  iconFailed: boolean;
  onIconError: () => void;
  openHref?: string;
  disabledTitle: string;
  shouldSuppressClick?: () => boolean;
}) {
  const tone = appIconTone(name);
  const content = !iconFailed
    ? <img src={iconSrc} alt="" className="h-5 w-5 object-contain" onError={onIconError} />
    : <span className="font-bold">{name.slice(0, 1).toUpperCase()}</span>;

  if (openHref) {
    return (
      <a
        href={openHref}
        target="_blank"
        rel="noopener noreferrer"
        draggable={false}
        title={`Open ${name}`}
        aria-label={`Open ${name}`}
        onClick={(e) => {
          e.stopPropagation();
          if (shouldSuppressClick?.()) {
            e.preventDefault();
          }
        }}
        className={classNames(
          'flex h-10 w-10 shrink-0 items-center justify-center overflow-hidden rounded-xl border bg-gradient-to-br text-base shadow-[inset_0_1px_0_rgba(255,255,255,0.15)] transition-all hover:scale-[1.03] hover:brightness-110 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-2 focus-visible:ring-offset-ink-900',
          tone
        )}
      >
        {content}
      </a>
    );
  }

  return (
    <div
      title={disabledTitle}
      className={classNames(
        'flex h-10 w-10 shrink-0 items-center justify-center overflow-hidden rounded-xl border bg-gradient-to-br text-base shadow-[inset_0_1px_0_rgba(255,255,255,0.12)]',
        tone
      )}
    >
      {content}
    </div>
  );
}
