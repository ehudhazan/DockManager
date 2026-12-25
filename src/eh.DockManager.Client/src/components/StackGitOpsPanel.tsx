// File: src/eh.DockManager.Client/src/components/StackGitOpsPanel.tsx
import { useCallback, useEffect, useState } from 'react';
import { api } from '../api';
import { Icon } from '../icons';
import type { StackGitOpsCheckResult, StackGitOpsConfig } from '../types';
import { Callout, Field, StatusPill, Toggle, formatRelative, type Notify } from '../ui';

export function StackGitOpsPanel({
  stackName,
  activeHost,
  notify,
  onSynced
}: {
  stackName: string;
  activeHost?: number;
  notify: Notify;
  onSynced: () => void;
}) {
  const [cfg, setCfg] = useState<StackGitOpsConfig | null>(null);
  const [authToken, setAuthToken] = useState('');
  const [webhookSecret, setWebhookSecret] = useState('');
  const [saving, setSaving] = useState(false);
  const [checking, setChecking] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [checkResult, setCheckResult] = useState<StackGitOpsCheckResult | null>(null);

  const load = useCallback(() => {
    setCheckResult(null);
    api.stackGitOps(stackName)
      .then((res) => {
        setCfg(res);
        setAuthToken('');
        setWebhookSecret('');
      })
      .catch(() => undefined);
  }, [stackName]);

  useEffect(load, [load]);

  if (!cfg) return null;

  const webhookUrl = typeof window !== 'undefined'
    ? `${window.location.origin}/api/stacks/${encodeURIComponent(stackName)}/gitops/webhook`
    : `/api/stacks/${encodeURIComponent(stackName)}/gitops/webhook`;

  const save = async () => {
    setSaving(true);
    try {
      const res = await api.saveStackGitOps(stackName, {
        ...cfg,
        authToken: authToken.trim() || undefined,
        webhookSecret: webhookSecret.trim() || undefined
      });
      setCfg(res.config);
      setAuthToken('');
      setWebhookSecret('');
      notify('GitOps settings saved', 'success');
    } catch (e) {
      notify((e as Error).message, 'error');
    } finally {
      setSaving(false);
    }
  };

  const checkDrift = async () => {
    setChecking(true);
    try {
      const res = await api.checkStackGitOps(stackName);
      setCheckResult(res);
      if (res.success) {
        notify(res.hasDrift ? 'Drift detected against remote Git file' : 'Local stack matches remote Git file', res.hasDrift ? 'info' : 'success');
      } else {
        notify(res.error || 'Drift check failed', 'error');
      }
      load();
    } catch (e) {
      notify((e as Error).message, 'error');
    } finally {
      setChecking(false);
    }
  };

  const sync = async (deploy: boolean) => {
    setSyncing(true);
    try {
      const res = await api.syncStackGitOps(stackName, deploy, activeHost);
      if (res.success) {
        notify(deploy ? 'Synced from Git and deployed stack' : 'Synced compose.yaml from Git', 'success');
        setCheckResult(null);
        load();
        onSynced();
      } else {
        notify(res.error || 'GitOps sync failed', 'error');
      }
    } catch (e) {
      notify((e as Error).message, 'error');
    } finally {
      setSyncing(false);
    }
  };

  return (
    <div className="space-y-3 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-3">
          <label className="flex items-center gap-2 text-slate-200">
            <Toggle
              checked={cfg.enabled}
              onChange={(v) => setCfg({ ...cfg, enabled: v })}
              label="Enable GitOps sync"
            />
            <span>Enable GitOps polling &amp; webhook</span>
          </label>
          <label className="flex items-center gap-2 text-slate-300">
            <input
              type="checkbox"
              checked={cfg.autoDeploy}
              onChange={(e) => setCfg({ ...cfg, autoDeploy: e.target.checked })}
            />
            Auto-deploy on drift
          </label>
        </div>
        <div className="flex items-center gap-1.5">
          {cfg.hasDrift && (
            <span className="badge border-amber-500/30 bg-amber-500/15 text-amber-300">Drift detected</span>
          )}
          <StatusPill status={cfg.enabled ? 'running' : 'stopped'} />
        </div>
      </div>

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <Field label="Repository or raw YAML URL" hint="GitHub, GitLab, or raw HTTPS URL.">
          <input
            className="input font-mono text-xs"
            value={cfg.repoUrl}
            onChange={(e) => setCfg({ ...cfg, repoUrl: e.target.value })}
            placeholder="https://github.com/org/homelab"
          />
        </Field>
        <Field label="Branch">
          <input
            className="input font-mono text-xs"
            value={cfg.branch}
            onChange={(e) => setCfg({ ...cfg, branch: e.target.value })}
            placeholder="main"
          />
        </Field>
        <Field label="Compose file path">
          <input
            className="input font-mono text-xs"
            value={cfg.filePath}
            onChange={(e) => setCfg({ ...cfg, filePath: e.target.value })}
            placeholder="docker-compose.yml"
          />
        </Field>
        <Field label="Poll interval (minutes)">
          <input
            type="number"
            min={1}
            max={1440}
            className="input text-xs"
            value={cfg.pollIntervalMinutes}
            onChange={(e) => setCfg({ ...cfg, pollIntervalMinutes: Math.max(1, Math.min(1440, Number(e.target.value) || 15)) })}
          />
        </Field>
      </div>

      <div className="grid gap-3 sm:grid-cols-2">
        <Field
          label="Personal Access Token (optional)"
          hint={cfg.hasAuthToken ? 'Saved (encrypted). Leave blank to keep.' : 'For private GitHub/GitLab repos.'}
        >
          <input
            type="password"
            className="input font-mono text-xs"
            value={authToken}
            onChange={(e) => setAuthToken(e.target.value)}
            placeholder={cfg.hasAuthToken ? '•••••••• (saved)' : 'ghp_… / glpat-…'}
          />
        </Field>
        <Field
          label="Inbound Webhook Secret (optional)"
          hint={cfg.hasWebhookSecret ? 'Saved (encrypted). Matches X-Hub-Signature-256 or X-Gitlab-Token.' : 'Required to accept push webhooks.'}
        >
          <input
            type="password"
            className="input font-mono text-xs"
            value={webhookSecret}
            onChange={(e) => setWebhookSecret(e.target.value)}
            placeholder={cfg.hasWebhookSecret ? '•••••••• (saved)' : 'Shared webhook secret…'}
          />
        </Field>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-ink-800 bg-ink-950/60 px-3 py-2">
        <div className="min-w-0">
          <span className="text-[11px] text-slate-400">Push webhook URL: </span>
          <code className="break-all font-mono text-[11px] text-slate-300">{webhookUrl}</code>
        </div>
        <button
          type="button"
          className="btn-ghost px-2 py-1 text-xs"
          onClick={async () => {
            try { await navigator.clipboard.writeText(webhookUrl); notify('Copied webhook URL', 'success'); }
            catch { notify('Copy failed', 'error'); }
          }}
        >
          <Icon name="copy" className="h-3.5 w-3.5" /> Copy URL
        </button>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="text-[11px] text-slate-400">
          {cfg.lastCheckedAt ? `Checked ${formatRelative(cfg.lastCheckedAt)}` : 'Never checked'}
          {cfg.lastSyncedAt ? ` · Synced ${formatRelative(cfg.lastSyncedAt)}` : ''}
          {cfg.lastRemoteHash ? ` · ${cfg.lastRemoteHash.slice(0, 12)}` : ''}
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <button type="button" className="btn-ghost text-xs" disabled={checking || !cfg.repoUrl.trim()} onClick={checkDrift}>
            <Icon name={checking ? 'loader' : 'refreshCw'} className={`h-3.5 w-3.5${checking ? ' animate-spin' : ''}`} />
            {checking ? 'Checking…' : 'Check drift'}
          </button>
          <button type="button" className="btn-ghost text-xs" disabled={syncing || !cfg.repoUrl.trim()} onClick={() => sync(false)}>
            <Icon name={syncing ? 'loader' : 'download'} className={`h-3.5 w-3.5${syncing ? ' animate-spin' : ''}`} />
            Sync YAML
          </button>
          <button type="button" className="btn-ghost text-xs" disabled={syncing || !cfg.repoUrl.trim()} onClick={() => sync(true)}>
            <Icon name={syncing ? 'loader' : 'play'} className={`h-3.5 w-3.5${syncing ? ' animate-spin' : ''}`} />
            Sync &amp; Deploy
          </button>
          <button type="button" className="btn-primary text-xs" disabled={saving} onClick={save}>
            <Icon name={saving ? 'loader' : 'check'} className={`h-3.5 w-3.5${saving ? ' animate-spin' : ''}`} />
            {saving ? 'Saving…' : 'Save GitOps'}
          </button>
        </div>
      </div>

      {cfg.lastError && <Callout tone="bad" title="GitOps error">{cfg.lastError}</Callout>}
      {checkResult && checkResult.success && checkResult.hasDrift && checkResult.remoteYaml && (
        <div className="rounded-xl border border-amber-500/30 bg-amber-500/5 p-3 space-y-2">
          <div className="flex items-center justify-between gap-2 text-xs font-medium text-amber-300">
            <span>Remote compose.yaml differs from local ({checkResult.remoteHash?.slice(0, 12)})</span>
            <button type="button" className="btn-primary px-2 py-1 text-xs" disabled={syncing} onClick={() => sync(true)}>
              Apply &amp; Deploy
            </button>
          </div>
          <pre className="max-h-56 overflow-auto rounded-lg bg-ink-950 p-2 font-mono text-[11px] text-slate-300">
            {checkResult.remoteYaml}
          </pre>
        </div>
      )}
    </div>
  );
}
