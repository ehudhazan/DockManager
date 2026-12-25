// File: src/eh.DockManager.Client/src/components/ScheduledBackupPanel.tsx
import { useCallback, useEffect, useState } from 'react';
import { api } from '../api';
import { Icon } from '../icons';
import type { ScheduledBackupConfig, ScheduledBackupFileInfo } from '../types';
import {
  Callout,
  ConfirmButton,
  Field,
  Section,
  StatusPill,
  Toggle,
  formatBytes,
  formatRelative,
  type Notify
} from '../ui';

const INTERVAL_OPTIONS: { label: string; minutes: number }[] = [
  { label: 'Every 6 hours', minutes: 360 },
  { label: 'Every 12 hours', minutes: 720 },
  { label: 'Daily (24h)', minutes: 1440 },
  { label: 'Every 3 days', minutes: 4320 },
  { label: 'Weekly (7d)', minutes: 10080 },
  { label: 'Monthly (30d)', minutes: 43200 }
];

export function ScheduledBackupPanel({ notify }: { notify: Notify }) {
  const [cfg, setCfg] = useState<ScheduledBackupConfig | null>(null);
  const [files, setFiles] = useState<ScheduledBackupFileInfo[]>([]);
  const [passphrase, setPassphrase] = useState('');
  const [s3AccessKey, setS3AccessKey] = useState('');
  const [s3SecretKey, setS3SecretKey] = useState('');
  const [saving, setSaving] = useState(false);
  const [running, setRunning] = useState(false);
  const [testingS3, setTestingS3] = useState(false);
  const [s3TestResult, setS3TestResult] = useState<{ ok: boolean; message: string } | null>(null);

  const load = useCallback(() => {
    api.backupSchedule()
      .then((res) => {
        setCfg(res.config);
        setFiles(res.files ?? []);
      })
      .catch(() => undefined);
  }, []);

  useEffect(load, [load]);

  if (!cfg) return null;

  const save = async () => {
    setSaving(true);
    try {
      const payload: Partial<ScheduledBackupConfig> = {
        ...cfg,
        backupPassphrase: passphrase.trim() || undefined,
        s3AccessKey: s3AccessKey.trim() || undefined,
        s3SecretKey: s3SecretKey.trim() || undefined
      };
      const res = await api.saveBackupSchedule(payload);
      setCfg(res.config);
      setPassphrase('');
      setS3AccessKey('');
      setS3SecretKey('');
      notify('Scheduled backup settings saved', 'success');
      load();
    } catch (e) {
      notify((e as Error).message, 'error');
    } finally {
      setSaving(false);
    }
  };

  const runNow = async () => {
    setRunning(true);
    try {
      const res = await api.runScheduledBackup();
      if (res.success) {
        notify(
          `Backup created: ${res.fileName} (${formatBytes(res.bytes)})${res.s3Key ? ' + uploaded to S3' : ''}`,
          'success'
        );
      } else {
        notify(res.error || 'Scheduled backup failed', 'error');
      }
      load();
    } catch (e) {
      notify((e as Error).message, 'error');
    } finally {
      setRunning(false);
    }
  };

  const testS3 = async () => {
    setTestingS3(true);
    setS3TestResult(null);
    try {
      const res = await api.testBackupS3({
        ...cfg,
        s3AccessKey: s3AccessKey.trim() || undefined,
        s3SecretKey: s3SecretKey.trim() || undefined
      });
      setS3TestResult(res);
      notify(res.message, res.ok ? 'success' : 'error');
    } catch (e) {
      const msg = (e as Error).message;
      setS3TestResult({ ok: false, message: msg });
      notify(msg, 'error');
    } finally {
      setTestingS3(false);
    }
  };

  return (
    <Section
      title="Scheduled & Off-Site Backups (Optional)"
      info="Opt-in automated backup schedule with local retention and optional S3-compatible off-site upload (AWS S3, Cloudflare R2, MinIO, Backblaze B2 via pure-C# SigV4). Disabled by default."
      actions={
        <div className="flex flex-wrap items-center gap-2">
          <StatusPill
            status={cfg.enabled ? (cfg.lastStatus === 'failed' ? 'error' : 'running') : 'stopped'}
          />
          <button type="button" className="btn-ghost text-xs" disabled={running} onClick={runNow}>
            <Icon name={running ? 'loader' : 'play'} className={`h-3.5 w-3.5${running ? ' animate-spin' : ''}`} />
            {running ? 'Backing up…' : 'Run backup now'}
          </button>
        </div>
      }
    >
      <div className="space-y-4">
        <div className="flex flex-wrap items-center gap-x-6 gap-y-2 text-sm">
          <label className="flex items-center gap-2">
            <Toggle
              checked={cfg.enabled}
              onChange={(v) => setCfg({ ...cfg, enabled: v })}
              label="Enable scheduled backups"
            />
            <span>Enable automated schedule</span>
          </label>
          <label className="flex items-center gap-2 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={cfg.notifyOnFailure}
              onChange={(e) => setCfg({ ...cfg, notifyOnFailure: e.target.checked })}
            />
            Webhook alert on failure
          </label>
          <label className="flex items-center gap-2 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={cfg.notifyOnSuccess}
              onChange={(e) => setCfg({ ...cfg, notifyOnSuccess: e.target.checked })}
            />
            Webhook notice on success
          </label>
        </div>

        <div className="grid gap-3 sm:grid-cols-3">
          <Field label="Schedule interval">
            <select
              className="input text-xs"
              value={cfg.intervalMinutes}
              onChange={(e) => setCfg({ ...cfg, intervalMinutes: Number(e.target.value) })}
            >
              {INTERVAL_OPTIONS.map((opt) => (
                <option key={opt.minutes} value={opt.minutes}>{opt.label}</option>
              ))}
            </select>
          </Field>
          <Field label="Local retention (files)" hint="Keep newest 1–90 scheduled archives on disk.">
            <input
              type="number"
              min={1}
              max={90}
              className="input text-xs"
              value={cfg.retentionCount}
              onChange={(e) => setCfg({ ...cfg, retentionCount: Math.max(1, Math.min(90, Number(e.target.value) || 7)) })}
            />
          </Field>
          <Field label="Local directory (optional)" hint="Blank uses /data/backups.">
            <input
              className="input font-mono text-xs"
              value={cfg.localDirectory ?? ''}
              onChange={(e) => setCfg({ ...cfg, localDirectory: e.target.value })}
              placeholder="/data/backups"
            />
          </Field>
        </div>

        <div className="rounded-xl border border-ink-800 bg-ink-900/40 p-3 space-y-2.5">
          <div className="flex flex-wrap items-center gap-4 text-xs">
            <label className="flex items-center gap-2 text-slate-200">
              <Toggle
                checked={cfg.includeVault}
                onChange={(v) => setCfg({ ...cfg, includeVault: v })}
                label="Include encrypted Vault"
              />
              Include encrypted Vault &amp; master key
            </label>
            <label className="flex items-center gap-2 text-slate-300">
              <input
                type="checkbox"
                checked={cfg.includePki}
                disabled={!cfg.includeVault}
                onChange={(e) => setCfg({ ...cfg, includePki: e.target.checked })}
              />
              Include PKI Root CA bundle
            </label>
          </div>
          {cfg.includeVault && (
            <Field
              label="Backup passphrase"
              hint={cfg.hasBackupPassphrase ? 'Saved (encrypted at rest). Leave blank to keep existing passphrase.' : 'Required when Include Vault is enabled (min 8 chars).'}
            >
              <input
                type="password"
                className="input text-xs"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                placeholder={cfg.hasBackupPassphrase ? '•••••••• (saved)' : 'Enter passphrase…'}
              />
            </Field>
          )}
        </div>

        <div className="rounded-xl border border-ink-800 bg-ink-900/40 p-3 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <label className="flex items-center gap-2 text-xs font-medium text-slate-200">
              <Toggle
                checked={cfg.s3Enabled}
                onChange={(v) => setCfg({ ...cfg, s3Enabled: v })}
                label="Enable S3 off-site backup"
              />
              Off-site S3-Compatible Upload (AWS S3 / Cloudflare R2 / MinIO / Backblaze B2)
            </label>
            {cfg.s3Enabled && (
              <button type="button" className="btn-ghost text-xs" disabled={testingS3} onClick={testS3}>
                <Icon name={testingS3 ? 'loader' : 'check'} className={`h-3.5 w-3.5${testingS3 ? ' animate-spin' : ''}`} />
                {testingS3 ? 'Testing…' : 'Test S3'}
              </button>
            )}
          </div>

          {cfg.s3Enabled && (
            <div className="space-y-3">
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <Field label="Bucket name">
                  <input
                    className="input font-mono text-xs"
                    value={cfg.s3Bucket ?? ''}
                    onChange={(e) => setCfg({ ...cfg, s3Bucket: e.target.value })}
                    placeholder="my-homelab-backups"
                  />
                </Field>
                <Field label="Region" hint="Use 'auto' for Cloudflare R2.">
                  <input
                    className="input font-mono text-xs"
                    value={cfg.s3Region}
                    onChange={(e) => setCfg({ ...cfg, s3Region: e.target.value })}
                    placeholder="us-east-1"
                  />
                </Field>
                <Field label="Custom endpoint (optional)" hint="Blank for AWS S3. Set for R2 / MinIO / B2.">
                  <input
                    className="input font-mono text-xs"
                    value={cfg.s3Endpoint ?? ''}
                    onChange={(e) => setCfg({ ...cfg, s3Endpoint: e.target.value })}
                    placeholder="https://s3.example.com"
                  />
                </Field>
                <Field label="Key prefix">
                  <input
                    className="input font-mono text-xs"
                    value={cfg.s3Prefix}
                    onChange={(e) => setCfg({ ...cfg, s3Prefix: e.target.value })}
                    placeholder="dockmanager-backups/"
                  />
                </Field>
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                <Field label="Access Key ID" hint={cfg.hasS3Credentials ? 'Saved (encrypted). Leave blank to keep.' : 'Required for S3.'}>
                  <input
                    className="input font-mono text-xs"
                    value={s3AccessKey}
                    onChange={(e) => setS3AccessKey(e.target.value)}
                    placeholder={cfg.hasS3Credentials ? '•••••••• (saved)' : 'AKIA…'}
                  />
                </Field>
                <Field label="Secret Access Key" hint={cfg.hasS3Credentials ? 'Saved (encrypted). Leave blank to keep.' : 'Required for S3.'}>
                  <input
                    type="password"
                    className="input font-mono text-xs"
                    value={s3SecretKey}
                    onChange={(e) => setS3SecretKey(e.target.value)}
                    placeholder={cfg.hasS3Credentials ? '•••••••• (saved)' : 'Secret key…'}
                  />
                </Field>
              </div>
              <label className="inline-flex items-center gap-2 text-xs text-slate-300">
                <input
                  type="checkbox"
                  checked={cfg.s3ForcePathStyle}
                  onChange={(e) => setCfg({ ...cfg, s3ForcePathStyle: e.target.checked })}
                />
                Force path-style URLs (recommended for MinIO / R2 / self-hosted S3)
              </label>
              {s3TestResult && (
                <Callout tone={s3TestResult.ok ? 'ok' : 'bad'} title={s3TestResult.ok ? 'S3 Connected' : 'S3 Test Failed'}>
                  {s3TestResult.message}
                </Callout>
              )}
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="text-xs text-slate-400">
            {cfg.lastRunAt ? (
              <>
                Last run {formatRelative(cfg.lastRunAt)} · status{' '}
                <strong className={cfg.lastStatus === 'ok' ? 'text-emerald-300' : 'text-rose-300'}>
                  {cfg.lastStatus ?? 'unknown'}
                </strong>
                {cfg.lastBytes ? ` · ${formatBytes(cfg.lastBytes)}` : ''}
                {cfg.lastS3Key ? ` · S3: ${cfg.lastS3Key}` : ''}
              </>
            ) : (
              'No scheduled backups have run yet.'
            )}
          </div>
          <button type="button" className="btn-primary text-xs" disabled={saving} onClick={save}>
            <Icon name={saving ? 'loader' : 'check'} className={`h-3.5 w-3.5${saving ? ' animate-spin' : ''}`} />
            {saving ? 'Saving…' : 'Save backup schedule'}
          </button>
        </div>

        {cfg.lastError && (
          <Callout tone="bad" title="Last scheduled backup error">{cfg.lastError}</Callout>
        )}

        {files.length > 0 && (
          <div className="space-y-1.5">
            <div className="text-xs font-semibold uppercase tracking-wide text-slate-400">
              Retained local scheduled backups ({files.length})
            </div>
            <div className="divide-y divide-ink-800 rounded-xl border border-ink-800 bg-ink-950/60">
              {files.map((f) => (
                <div key={f.name} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs">
                  <div className="min-w-0">
                    <div className="truncate font-mono text-slate-200">{f.name}</div>
                    <div className="text-[11px] text-slate-400">
                      {formatBytes(f.bytes)} · {formatRelative(f.createdAt)}
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <a className="btn-ghost px-2 py-1 text-xs" href={api.backupFileDownloadUrl(f.name)} download={f.name}>
                      <Icon name="download" className="h-3.5 w-3.5" /> Download
                    </a>
                    <ConfirmButton
                      label="Delete"
                      confirmLabel={`Delete ${f.name}`}
                      onConfirm={async () => {
                        try {
                          await api.deleteBackupFile(f.name);
                          notify(`Deleted ${f.name}`, 'success');
                          load();
                        } catch (e) {
                          notify((e as Error).message, 'error');
                        }
                      }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </Section>
  );
}
