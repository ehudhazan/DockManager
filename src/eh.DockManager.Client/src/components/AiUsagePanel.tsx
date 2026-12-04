// File: src/eh.DockManager.Client/src/components/AiUsagePanel.tsx
import { useCallback, useEffect, useMemo, useState } from 'react';
import { api } from '../api';
import { Icon } from '../icons';
import type { AiUsageReport } from '../types';
import {
  classNames,
  EmptyState,
  formatExactTimestamp,
  formatNumber,
  InteractiveChart,
  Section,
  StatTile,
  type ChartSeries,
  type Notify
} from '../ui';

const RANGE_OPTIONS = [
  { days: 1, label: '24h' },
  { days: 7, label: '7d' },
  { days: 30, label: '30d' },
  { days: 90, label: '90d' }
];

const PAGE_SIZE = 25;

function BudgetBar({ label, used, limit }: { label: string; used: number; limit: number }) {
  if (limit <= 0) return null;
  const pct = Math.min(100, Math.round((used / limit) * 100));
  const tone = pct >= 100 ? 'bg-red-500' : pct >= 80 ? 'bg-amber-400' : 'bg-emerald-400';
  const textTone = pct >= 100 ? 'text-red-300' : pct >= 80 ? 'text-amber-300' : 'text-emerald-300';
  return (
    <div className="min-w-0 space-y-1.5 rounded-xl border border-ink-800 bg-ink-900/50 p-3">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <span className="font-medium text-slate-200">{label}</span>
        <span className={classNames('font-mono text-[11px]', textTone)}>
          {formatNumber(used)} / {formatNumber(limit)} ({pct}%)
        </span>
      </div>
      <div className="h-2 w-full overflow-hidden rounded-full bg-ink-800">
        <div className={classNames('h-full rounded-full transition-all duration-300', tone)} style={{ width: `${pct}%` }} />
      </div>
    </div>
  );
}

export function AiUsagePanel({
  notify,
  onOpenGuardrails
}: {
  notify: Notify;
  onOpenGuardrails?: () => void;
}) {
  const [days, setDays] = useState(30);
  const [userFilter, setUserFilter] = useState('');
  const [providerFilter, setProviderFilter] = useState('');
  const [modelFilter, setModelFilter] = useState('');
  const [offset, setOffset] = useState(0);
  const [report, setReport] = useState<AiUsageReport | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const data = await api.aiUsage({
        days,
        user: userFilter || undefined,
        provider: providerFilter || undefined,
        model: modelFilter || undefined,
        limit: PAGE_SIZE,
        offset
      });
      setReport(data);
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      setLoading(false);
    }
  }, [days, userFilter, providerFilter, modelFilter, offset, notify]);

  useEffect(() => {
    void load();
  }, [load]);

  const resetPage = () => setOffset(0);

  const chartSeries: ChartSeries[] = useMemo(() => {
    if (!report || report.timeSeries.length < 2) return [];
    const fmt = (v: number) => `${formatNumber(Math.round(v))} tok`;
    return [
      {
        label: 'Total tokens',
        data: report.timeSeries.map((b) => b.totalTokens),
        stroke: '#38bdf8',
        fill: 'rgba(56, 189, 248, 0.14)',
        formatValue: fmt
      },
      {
        label: 'Prompt (in)',
        data: report.timeSeries.map((b) => b.promptTokens),
        stroke: '#34d399',
        formatValue: fmt
      },
      {
        label: 'Completion (out)',
        data: report.timeSeries.map((b) => b.completionTokens),
        stroke: '#a78bfa',
        formatValue: fmt
      }
    ];
  }, [report]);

  const timestamps = useMemo(() => (report ? report.timeSeries.map((b) => b.bucketStart) : []), [report]);
  const summary = report?.summary;
  const budgets = report?.budgets;
  const hasAnyBudget =
    !!budgets &&
    (budgets.dailyTokenBudgetOrg > 0 || budgets.dailyTokenBudgetPerUser > 0 || budgets.monthlyTokenBudgetOrg > 0);

  const maxProviderTokens = Math.max(1, ...(report?.byProvider.map((p) => p.totalTokens) ?? [1]));
  const maxUserTokens = Math.max(1, ...(report?.byUser.map((u) => u.totalTokens) ?? [1]));

  const csvUrl = api.aiUsageExportUrl('csv', {
    days,
    user: userFilter || undefined,
    provider: providerFilter || undefined,
    model: modelFilter || undefined
  });
  const jsonlUrl = api.aiUsageExportUrl('jsonl', {
    days,
    user: userFilter || undefined,
    provider: providerFilter || undefined,
    model: modelFilter || undefined
  });

  const recent = report?.recent;
  const startRow = recent && recent.total > 0 ? recent.offset + 1 : 0;
  const endRow = recent ? Math.min(recent.offset + recent.items.length, recent.total) : 0;

  return (
    <div className="space-y-4">
      <Section
        title="Token Usage Report & Analytics"
        description="Server-side token accounting across all BYOK LLM providers (with automatic estimation when a local gateway omits usage metadata)."
        actions={
          <div className="flex flex-wrap items-center gap-1.5">
            <button type="button" className="btn-ghost text-xs" onClick={() => void load()}>
              <Icon name="refreshCw" className={classNames('h-3.5 w-3.5', loading && 'animate-spin')} /> Refresh
            </button>
            <a href={csvUrl} download className="btn-ghost text-xs">
              <Icon name="fileSpreadsheet" className="h-3.5 w-3.5" /> CSV
            </a>
            <a href={jsonlUrl} download className="btn-ghost text-xs">
              <Icon name="download" className="h-3.5 w-3.5" /> JSONL
            </a>
          </div>
        }
      >
        <div className="flex flex-col gap-2.5 sm:flex-row sm:flex-wrap sm:items-center">
          <div className="inline-flex flex-wrap gap-1 rounded-lg border border-ink-700 bg-ink-900/70 p-1">
            {RANGE_OPTIONS.map((opt) => (
              <button
                key={opt.days}
                type="button"
                onClick={() => {
                  setDays(opt.days);
                  resetPage();
                }}
                className={classNames(
                  'rounded-md px-2.5 py-1 text-xs font-medium transition-colors',
                  days === opt.days
                    ? 'bg-accent-muted text-accent-soft ring-1 ring-accent-soft/40'
                    : 'text-slate-400 hover:bg-ink-800 hover:text-slate-200'
                )}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <div className="grid flex-1 grid-cols-1 gap-2 sm:grid-cols-3">
            <select
              aria-label="Filter by user"
              className="input w-full text-xs"
              value={userFilter}
              onChange={(e) => {
                setUserFilter(e.target.value);
                resetPage();
              }}
            >
              <option value="">All users</option>
              {(report?.facets.users ?? []).map((u) => (
                <option key={u} value={u}>
                  {u}
                </option>
              ))}
            </select>

            <select
              aria-label="Filter by provider"
              className="input w-full text-xs"
              value={providerFilter}
              onChange={(e) => {
                setProviderFilter(e.target.value);
                resetPage();
              }}
            >
              <option value="">All providers</option>
              {(report?.facets.providers ?? []).map((p) => (
                <option key={p} value={p}>
                  {p}
                </option>
              ))}
            </select>

            <select
              aria-label="Filter by model"
              className="input w-full text-xs"
              value={modelFilter}
              onChange={(e) => {
                setModelFilter(e.target.value);
                resetPage();
              }}
            >
              <option value="">All models</option>
              {(report?.facets.models ?? []).map((m) => (
                <option key={m} value={m}>
                  {m}
                </option>
              ))}
            </select>
          </div>
        </div>
      </Section>

      <div className="grid sm:grid-cols-2 lg:grid-cols-4">
        <StatTile
          label={`Total Tokens (${days}d)`}
          value={formatNumber(summary?.totalTokens ?? 0)}
          icon="barChart"
          hint={
            summary
              ? `In ${formatNumber(summary.promptTokens)} · Out ${formatNumber(summary.completionTokens)}${
                  summary.cachedTokens > 0 ? ` · Cached ${formatNumber(summary.cachedTokens)}` : ''
                }`
              : 'Loading…'
          }
          compact
        />
        <StatTile
          label="AI Requests"
          value={formatNumber(summary?.totalRequests ?? 0)}
          icon="bot"
          tone={summary && summary.failedRequests > 0 ? 'warn' : 'ok'}
          hint={
            summary
              ? `${summary.successfulRequests} ok · ${summary.failedRequests} failed · ${summary.avgLatencyMs}ms avg`
              : 'Loading…'
          }
          compact
        />
        <StatTile
          label="Today UTC (Org)"
          value={formatNumber(budgets?.todayOrgTokens ?? 0)}
          icon="clock"
          tone={
            budgets && budgets.dailyTokenBudgetOrg > 0 && budgets.todayOrgTokens >= budgets.dailyTokenBudgetOrg
              ? 'bad'
              : budgets && budgets.dailyTokenBudgetOrg > 0 && budgets.todayOrgTokens >= budgets.dailyTokenBudgetOrg * 0.8
                ? 'warn'
                : 'accent'
          }
          hint={
            budgets && budgets.dailyTokenBudgetOrg > 0
              ? `${Math.round((budgets.todayOrgTokens / budgets.dailyTokenBudgetOrg) * 100)}% of ${formatNumber(budgets.dailyTokenBudgetOrg)} daily cap`
              : 'No daily org cap configured'
          }
          onClick={onOpenGuardrails}
          compact
        />
        <StatTile
          label="This Month UTC"
          value={formatNumber(budgets?.monthOrgTokens ?? 0)}
          icon="gauge"
          tone={
            budgets && budgets.monthlyTokenBudgetOrg > 0 && budgets.monthOrgTokens >= budgets.monthlyTokenBudgetOrg
              ? 'bad'
              : budgets && budgets.monthlyTokenBudgetOrg > 0 && budgets.monthOrgTokens >= budgets.monthlyTokenBudgetOrg * 0.8
                ? 'warn'
                : 'violet'
          }
          hint={
            budgets && budgets.monthlyTokenBudgetOrg > 0
              ? `${Math.round((budgets.monthOrgTokens / budgets.monthlyTokenBudgetOrg) * 100)}% of ${formatNumber(budgets.monthlyTokenBudgetOrg)} monthly cap`
              : summary
                ? `${formatNumber(Math.round(summary.avgTokensPerRequest))} avg tok / req · ${summary.totalToolCalls} tools`
                : 'No monthly cap configured'
          }
          onClick={onOpenGuardrails}
          compact
        />
      </div>

      {hasAnyBudget && budgets && (
        <Section
          title="Token Budget Utilization (UTC)"
          description="Configured daily and monthly ceilings enforced server-side before each LLM call."
          actions={
            onOpenGuardrails && (
              <button type="button" className="btn-ghost text-xs" onClick={onOpenGuardrails}>
                <Icon name="sliders" className="h-3.5 w-3.5" /> Edit Budgets
              </button>
            )
          }
        >
          <div className="grid gap-3 md:grid-cols-3">
            <BudgetBar label="Org Daily Budget" used={budgets.todayOrgTokens} limit={budgets.dailyTokenBudgetOrg} />
            <BudgetBar label="Your Daily Budget" used={budgets.todayUserTokens} limit={budgets.dailyTokenBudgetPerUser} />
            <BudgetBar label="Org Monthly Budget" used={budgets.monthOrgTokens} limit={budgets.monthlyTokenBudgetOrg} />
          </div>
        </Section>
      )}

      <Section
        title={`Token Volume Over Time (${report?.granularity === 'hour' ? 'Hourly UTC' : 'Daily UTC'})`}
        description="Hover or tap any bucket to inspect total, prompt (input), and completion (output) tokens."
      >
        {!loading && summary && summary.totalRequests === 0 ? (
          <EmptyState
            icon="barChart"
            title="No AI token usage recorded in this range"
            hint="Send a message in AI Assistant (Ctrl/⌘+J) or click Test on any configured provider to record live token metrics."
          />
        ) : chartSeries.length > 0 ? (
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-3 text-[11px] text-slate-400">
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-sky-400" /> Total
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-emerald-400" /> Prompt (in)
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-violet-400" /> Completion (out)
              </span>
              {summary && summary.estimatedRequests > 0 && (
                <span className="badge border border-amber-800/60 bg-amber-950/40 text-amber-300">
                  {summary.estimatedRequests} estimated
                </span>
              )}
            </div>
            <InteractiveChart
              series={chartSeries}
              timestamps={timestamps}
              height={160}
              showAxes
              yAxisLabel="Tokens"
            />
          </div>
        ) : (
          <div className="text-xs text-slate-400">Loading token usage series…</div>
        )}
      </Section>

      <div className="grid gap-4 lg:grid-cols-2">
        <Section
          title="By Provider & Model"
          description="Token share, request counts, and average response latency per configured model."
        >
          {!report || report.byModel.length === 0 ? (
            <div className="text-xs text-slate-400">No model activity yet.</div>
          ) : (
            <div className="space-y-3">
              {report.byProvider.length > 0 && (
                <div className="space-y-2">
                  <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-400">Providers</div>
                  {report.byProvider.map((p) => {
                    const pct = Math.max(4, Math.round((p.totalTokens / maxProviderTokens) * 100));
                    return (
                      <div key={`${p.providerName}-${p.providerKind}`} className="min-w-0 space-y-1 rounded-lg border border-ink-800 bg-ink-900/50 p-2.5">
                        <div className="flex flex-wrap items-center justify-between gap-1 text-xs">
                          <span className="min-w-0 break-all font-medium text-slate-100">{p.providerName}</span>
                          <span className="font-mono text-[11px] text-accent-soft">{formatNumber(p.totalTokens)} tok</span>
                        </div>
                        <div className="h-1.5 w-full overflow-hidden rounded-full bg-ink-800">
                          <div className="h-full rounded-full bg-sky-400/80" style={{ width: `${pct}%` }} />
                        </div>
                        <div className="flex flex-wrap gap-x-3 gap-y-0.5 text-[11px] text-slate-400">
                          <span>{p.requests} reqs</span>
                          <span>In {formatNumber(p.promptTokens)}</span>
                          <span>Out {formatNumber(p.completionTokens)}</span>
                          {p.cachedTokens > 0 && <span>Cached {formatNumber(p.cachedTokens)}</span>}
                          <span>{p.avgLatencyMs}ms avg</span>
                          {p.failedRequests > 0 && <span className="text-red-300">{p.failedRequests} err</span>}
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}

              <div className="space-y-2">
                <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-400">Models</div>
                {report.byModel.map((m) => (
                  <div key={`${m.providerName}-${m.model}`} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-ink-800/80 bg-ink-950/40 px-2.5 py-2 text-xs">
                    <div className="min-w-0">
                      <div className="break-all font-mono text-[11px] text-slate-100">{m.model}</div>
                      <div className="text-[11px] text-slate-400">{m.providerName} · {m.requests} reqs · {m.avgLatencyMs}ms</div>
                    </div>
                    <div className="text-right font-mono text-[11px]">
                      <div className="text-slate-100">{formatNumber(m.totalTokens)} tok</div>
                      <div className="text-[10px] text-slate-400">
                        {formatNumber(m.promptTokens)} in / {formatNumber(m.completionTokens)} out
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </Section>

        <Section
          title="By User & Page Context"
          description="Operator consumption, MCP tool usage, and which DockManager views drive AI prompts."
        >
          {!report || report.byUser.length === 0 ? (
            <div className="text-xs text-slate-400">No operator activity yet.</div>
          ) : (
            <div className="space-y-3">
              <div className="space-y-2">
                <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-400">Operators</div>
                {report.byUser.map((u) => {
                  const pct = Math.max(4, Math.round((u.totalTokens / maxUserTokens) * 100));
                  return (
                    <div key={u.username} className="min-w-0 space-y-1 rounded-lg border border-ink-800 bg-ink-900/50 p-2.5">
                      <div className="flex flex-wrap items-center justify-between gap-1 text-xs">
                        <span className="min-w-0 break-all font-medium text-slate-100">{u.username}</span>
                        <span className="font-mono text-[11px] text-emerald-300">{formatNumber(u.totalTokens)} tok</span>
                      </div>
                      <div className="h-1.5 w-full overflow-hidden rounded-full bg-ink-800">
                        <div className="h-full rounded-full bg-emerald-400/80" style={{ width: `${pct}%` }} />
                      </div>
                      <div className="flex flex-wrap gap-x-3 gap-y-0.5 text-[11px] text-slate-400">
                        <span>{u.requests} reqs</span>
                        <span>{u.toolCalls} tools</span>
                        {u.failedRequests > 0 && <span className="text-red-300">{u.failedRequests} err</span>}
                        <span>Last {formatExactTimestamp(u.lastUsedAt)}</span>
                      </div>
                    </div>
                  );
                })}
              </div>

              {report.byView.length > 0 && (
                <div className="space-y-1.5">
                  <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-400">Views / Contexts</div>
                  <div className="flex flex-wrap gap-1.5">
                    {report.byView.map((v) => (
                      <span
                        key={v.view}
                        className="inline-flex max-w-full items-center gap-1.5 rounded-lg border border-ink-700 bg-ink-900/70 px-2.5 py-1 text-[11px] text-slate-200"
                      >
                        <span className="font-medium capitalize">{v.view}</span>
                        <span className="font-mono text-slate-400">{formatNumber(v.totalTokens)} tok</span>
                        <span className="text-[10px] text-slate-500">({v.requests})</span>
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </Section>
      </div>

      <Section
        title="Recent AI Requests"
        description={
          recent && recent.total > 0
            ? `Showing ${startRow}–${endRow} of ${recent.total} recorded requests.`
            : 'Per-request token usage ledger persisted in SQLite.'
        }
        actions={
          recent && recent.total > PAGE_SIZE ? (
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                className="btn-ghost text-xs"
                disabled={offset <= 0}
                onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
              >
                <Icon name="chevronLeft" className="h-3.5 w-3.5" /> Prev
              </button>
              <button
                type="button"
                className="btn-ghost text-xs"
                disabled={offset + PAGE_SIZE >= recent.total}
                onClick={() => setOffset(offset + PAGE_SIZE)}
              >
                Next <Icon name="chevronRight" className="h-3.5 w-3.5" />
              </button>
            </div>
          ) : undefined
        }
      >
        {!recent || recent.items.length === 0 ? (
          <div className="text-xs text-slate-400">No AI requests match the selected filters.</div>
        ) : (
          <>
            <div className="hidden overflow-x-auto md:block">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-ink-800 text-[11px] uppercase tracking-wide text-slate-400">
                    <th className="py-2 pr-3">Time</th>
                    <th className="py-2 pr-3">User</th>
                    <th className="py-2 pr-3">Provider / Model</th>
                    <th className="py-2 pr-3">Context</th>
                    <th className="py-2 pr-3 text-right">Input</th>
                    <th className="py-2 pr-3 text-right">Output</th>
                    <th className="py-2 pr-3 text-right">Total</th>
                    <th className="py-2 pr-3 text-right">Tools / Latency</th>
                    <th className="py-2">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-ink-800/70">
                  {recent.items.map((r) => (
                    <tr key={r.id} className="hover:bg-ink-900/40">
                      <td className="whitespace-nowrap py-2 pr-3 font-mono text-[11px] text-slate-300">
                        {formatExactTimestamp(r.timestamp)}
                      </td>
                      <td className="py-2 pr-3 text-slate-200">{r.username || 'system'}</td>
                      <td className="py-2 pr-3">
                        <div className="font-medium text-slate-100">{r.providerName || '—'}</div>
                        <div className="font-mono text-[11px] text-slate-400">{r.model || '—'}</div>
                      </td>
                      <td className="py-2 pr-3">
                        <span className="badge border border-ink-700 bg-ink-900 text-slate-300">{r.operation}</span>{' '}
                        <span className="text-[11px] text-slate-400">{r.view}</span>
                      </td>
                      <td className="py-2 pr-3 text-right font-mono text-slate-300">
                        {formatNumber(r.promptTokens)}
                        {r.cachedTokens > 0 && (
                          <div className="text-[10px] text-emerald-400">{formatNumber(r.cachedTokens)} cached</div>
                        )}
                      </td>
                      <td className="py-2 pr-3 text-right font-mono text-slate-300">{formatNumber(r.completionTokens)}</td>
                      <td className="py-2 pr-3 text-right font-mono font-semibold text-slate-100">
                        {formatNumber(r.totalTokens)}
                        {r.isEstimated && (
                          <span className="ml-1 rounded bg-amber-950/60 px-1 py-0.5 text-[10px] font-normal text-amber-300">
                            est.
                          </span>
                        )}
                      </td>
                      <td className="whitespace-nowrap py-2 pr-3 text-right font-mono text-[11px] text-slate-400">
                        {r.toolCalls}t · {r.llmCalls}c · {r.latencyMs}ms
                      </td>
                      <td className="py-2">
                        {r.success ? (
                          <span className="badge border border-emerald-800/60 bg-emerald-950/50 text-emerald-300">ok</span>
                        ) : (
                          <span
                            title={r.error ?? 'Failed'}
                            className="badge border border-red-800/60 bg-red-950/50 text-red-300"
                          >
                            failed
                          </span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="space-y-2 md:hidden">
              {recent.items.map((r) => (
                <div
                  key={r.id}
                  className="min-w-0 space-y-1.5 rounded-xl border border-ink-800 bg-ink-900/50 p-3 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="min-w-0 break-all font-medium text-slate-100">
                      {r.username || 'system'}
                    </span>
                    <span
                      className={classNames(
                        'badge border',
                        r.success
                          ? 'border-emerald-800/60 bg-emerald-950/50 text-emerald-300'
                          : 'border-red-800/60 bg-red-950/50 text-red-300'
                      )}
                    >
                      {r.success ? 'ok' : 'failed'}
                    </span>
                  </div>
                  <div className="break-all font-mono text-[11px] text-slate-300">
                    {r.providerName || '—'} · {r.model || '—'}
                  </div>
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] text-slate-300">
                    <span className="font-semibold text-accent-soft">
                      {formatNumber(r.totalTokens)} tok{r.isEstimated ? ' (est.)' : ''}
                    </span>
                    <span className="text-slate-400">
                      {formatNumber(r.promptTokens)} in / {formatNumber(r.completionTokens)} out
                    </span>
                    {r.cachedTokens > 0 && (
                      <span className="text-emerald-400">{formatNumber(r.cachedTokens)} cached</span>
                    )}
                  </div>
                  <div className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5 text-[11px] text-slate-400">
                    <span>{r.operation}</span>
                    <span>· {r.view}</span>
                    <span>· {r.toolCalls} tools</span>
                    <span>· {r.latencyMs}ms</span>
                  </div>
                  <div className="font-mono text-[10px] text-slate-500">{formatExactTimestamp(r.timestamp)}</div>
                  {r.error && (
                    <div className="break-words rounded bg-red-950/40 px-2 py-1 text-[11px] text-red-200">{r.error}</div>
                  )}
                </div>
              ))}
            </div>
          </>
        )}
      </Section>
    </div>
  );
}
