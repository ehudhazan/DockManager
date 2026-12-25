// File: src/eh.DockManager.Client/src/components/ScheduledCvePanel.tsx
import { useCallback, useEffect, useState } from 'react';
import { api } from '../api';
import { Icon } from '../icons';
import type { ContainerCveSummaryItem, ScheduledCveConfig } from '../types';
import { Callout, Field, Section, StatusPill, Toggle, formatRelative, type Notify } from '../ui';

export function ScheduledCvePanel({ notify }: { notify: Notify }) {
  const [cfg, setCfg] = useState<ScheduledCveConfig | null>(null);
  const [items, setItems] = useState<ContainerCveSummaryItem[]>([]);
  const [saving, setSaving] = useState(false);
  const [scanning, setScanning] = useState(false);

  const load = useCallback(() => {
    api.cveSchedule()
      .then((res) => {
        setCfg(res.config);
        setItems(res.items ?? []);
      })
      .catch(() => undefined);
  }, []);

  useEffect(load, [load]);

  if (!cfg) return null;

  return (
    <Section
      title="Scheduled Agentless CVE Scanning (Optional)"
      info="Periodically scans running containers via OSV.dev and fires cve.alert webhooks only when NEW High or Critical vulnerabilities appear. Off by default."
      actions={
        <div className="flex items-center gap-2">
          <StatusPill status={cfg.enabled ? 'running' : 'stopped'} />
          <button
            type="button"
            className="btn-ghost text-xs"
            disabled={scanning}
            onClick={async () => {
              setScanning(true);
              try {
                const res = await api.runCveScan();
                setCfg(res.config);
                setItems(res.items ?? []);
                notify(`Scanned ${res.config.lastContainersScanned} containers (${res.config.lastCriticalOrHighCount} High/Critical)`, 'success');
              } catch (e) {
                notify((e as Error).message, 'error');
              } finally {
                setScanning(false);
              }
            }}
          >
            <Icon name={scanning ? 'loader' : 'shieldAlert'} className={`h-3.5 w-3.5${scanning ? ' animate-spin' : ''}`} />
            {scanning ? 'Scanning…' : 'Scan fleet now'}
          </button>
        </div>
      }
    >
      <div className="space-y-3 text-xs">
        <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
          <label className="flex items-center gap-2 text-slate-200">
            <Toggle checked={cfg.enabled} onChange={(v) => setCfg({ ...cfg, enabled: v })} label="Enable scheduled CVE scans" />
            Enable scheduled OSV.dev scans
          </label>
          <label className="flex items-center gap-2 text-slate-300">
            <input
              type="checkbox"
              checked={cfg.notifyOnNewCriticalOrHigh}
              onChange={(e) => setCfg({ ...cfg, notifyOnNewCriticalOrHigh: e.target.checked })}
            />
            Webhook alert on new High/Critical CVEs
          </label>
        </div>
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div className="w-48">
            <Field label="Scan interval">
              <select
                className="input text-xs"
                value={cfg.intervalMinutes}
                onChange={(e) => setCfg({ ...cfg, intervalMinutes: Number(e.target.value) })}
              >
                <option value={360}>Every 6 hours</option>
                <option value={720}>Every 12 hours</option>
                <option value={1440}>Daily (24h)</option>
                <option value={10080}>Weekly (7d)</option>
              </select>
            </Field>
          </div>
          <div className="text-slate-400">
            {cfg.lastRunAt ? (
              <>
                Last scan {formatRelative(cfg.lastRunAt)} · {cfg.lastContainersScanned} containers ·{' '}
                <strong className={cfg.lastCriticalOrHighCount > 0 ? 'text-rose-300' : 'text-emerald-300'}>
                  {cfg.lastCriticalOrHighCount} High/Critical
                </strong>{' '}
                ({cfg.lastTotalVulnerabilities} total)
              </>
            ) : (
              'No fleet scan run yet.'
            )}
          </div>
          <button
            type="button"
            className="btn-primary text-xs"
            disabled={saving}
            onClick={async () => {
              setSaving(true);
              try {
                const res = await api.saveCveSchedule(cfg);
                setCfg(res.config);
                notify('CVE scan schedule saved', 'success');
              } catch (e) {
                notify((e as Error).message, 'error');
              } finally {
                setSaving(false);
              }
            }}
          >
            {saving ? 'Saving…' : 'Save CVE schedule'}
          </button>
        </div>
        {cfg.lastError && <Callout tone="bad" title="Last scan error">{cfg.lastError}</Callout>}
        {items.length > 0 && (
          <div className="divide-y divide-ink-800 rounded-xl border border-ink-800 bg-ink-950/60">
            {items.slice(0, 10).map((it) => (
              <div key={it.containerName} className="flex items-center justify-between gap-2 px-3 py-1.5">
                <span className="truncate font-mono text-slate-200">{it.containerName}</span>
                <span className="shrink-0 tabular-nums text-slate-400">
                  <strong className={it.criticalOrHigh > 0 ? 'text-rose-300' : 'text-emerald-300'}>
                    {it.criticalOrHigh} high/crit
                  </strong>{' '}
                  · {it.total} total
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
    </Section>
  );
}
