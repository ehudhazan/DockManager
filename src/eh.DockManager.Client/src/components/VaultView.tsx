// File: src/eh.DockManager.Client/src/components/VaultView.tsx
import { useCallback, useEffect, useMemo, useState } from 'react';
import { api } from '../api';
import { Icon } from '../icons';
import { InfoTip } from '../ui';
import { buildShareUrl, type VaultDrawerTab } from '../routing';
import { expiryCountdown } from './vaultHelpers';
import type {
  AuditLogEntry,
  SessionUser,
  StackSummary,
  VaultBackupConflictMode,
  VaultBackupPreviewResult,
  VaultContentValidation,
  VaultLease,
  VaultRotationHook,
  VaultSecretDetail,
  VaultSecretKind,
  VaultSecretSummary,
  VaultSettings,
  VaultStatus
} from '../types';
import {
  Callout,
  ConfirmButton,
  EmptyState,
  Field,
  Modal,
  PageHeader,
  Section,
  StatTile,
  StatusPill,
  Tabs,
  Toggle,
  classNames,
  formatBytes,
  formatExactTimestamp,
  formatRelative,
  type Notify
} from '../ui';

function downloadBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export type VaultTab = 'inventory' | 'leases' | 'operations';

export function VaultView({
  session,
  stacks,
  notify,
  onNavigateToStack,
  onOpenAudit,
  activeTab,
  onTabChange,
  requestedSecretId,
  requestedDrawerTab,
  onSecretChange
}: {
  session: SessionUser;
  stacks?: StackSummary[];
  notify: Notify;
  onNavigateToStack?: (stackName: string) => void;
  onOpenAudit?: () => void;
  activeTab?: string;
  onTabChange?: (tab: VaultTab) => void;
  requestedSecretId?: number;
  requestedDrawerTab?: VaultDrawerTab;
  onSecretChange?: (secretId: number | null, drawerTab?: VaultDrawerTab) => void;
}) {
  const canEdit = session.role === 'Admin' || !!session.canEditVault;
  const canReveal = session.role === 'Admin' || !!session.canRevealVault;
  const canDelete = session.role === 'Admin' || !!session.canDeleteVault;
  const canBackup = session.role === 'Admin' || !!session.canBackupVault;
  const canRead = session.role === 'Admin' || !!session.canReadVault || canEdit || canReveal;

  const [localTab, setLocalTab] = useState<VaultTab>('inventory');
  const validTabs: readonly VaultTab[] = ['inventory', 'leases', 'operations'];
  const tab: VaultTab = activeTab && (validTabs as readonly string[]).includes(activeTab)
    ? (activeTab as VaultTab)
    : localTab;
  const setTab = (next: VaultTab) => {
    setLocalTab(next);
    onTabChange?.(next);
  };
  const [status, setStatus] = useState<VaultStatus | null>(null);
  const [stacksList, setStacksList] = useState<StackSummary[]>(stacks ?? []);
  const [secrets, setSecrets] = useState<VaultSecretSummary[]>([]);
  const [leases, setLeases] = useState<VaultLease[]>([]);
  const [loading, setLoading] = useState(true);

  const [search, setSearch] = useState('');
  const [scopeFilter, setScopeFilter] = useState<string>('all');
  const [kindFilter, setKindFilter] = useState<string>('all');
  const [healthFilter, setHealthFilter] = useState<string>('all');

  // Detail Drawer state
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [detail, setDetail] = useState<VaultSecretDetail | null>(null);
  const [drawerTab, setDrawerTab] = useState<VaultDrawerTab>('value');
  const [secretAudit, setSecretAudit] = useState<AuditLogEntry[]>([]);
  const [revealedValue, setRevealedValue] = useState<{ value: string; version: number; secondsLeft: number } | null>(null);
  const [rotateValue, setRotateValue] = useState('');
  const [rotateNote, setRotateNote] = useState('');
  const [rotateSync, setRotateSync] = useState(true);
  const [drawerBusy, setDrawerBusy] = useState(false);
  const [deleteConfirmText, setDeleteConfirmText] = useState('');

  // Create / Generate Modal
  const [createOpen, setCreateOpen] = useState(false);
  const [newScope, setNewScope] = useState<'global' | 'stack'>('stack');
  const [newStack, setNewStack] = useState(stacks?.[0]?.name ?? '');
  const [newName, setNewName] = useState('');
  const [newKind, setNewKind] = useState<VaultSecretKind>('Text');
  const [newValue, setNewValue] = useState('');
  const [newDescription, setNewDescription] = useState('');
  const [newTags, setNewTags] = useState('');
  const [newExpiresAt, setNewExpiresAt] = useState('');
  const [newRotationDays, setNewRotationDays] = useState('');
  const [newHook, setNewHook] = useState<VaultRotationHook>('None');
  const [newKvRows, setNewKvRows] = useState<{ k: string; v: string }[]>([{ k: '', v: '' }]);
  const [validationResult, setValidationResult] = useState<VaultContentValidation | null>(null);
  const [genType, setGenType] = useState('password');
  const [genPublicKey, setGenPublicKey] = useState<string | null>(null);
  const [createBusy, setCreateBusy] = useState(false);

  // Operations state (Backup/Restore, Seal/KEK/PKI, Settings)
  const [unsealOpen, setUnsealOpen] = useState(false);
  const [unsealPass, setUnsealPass] = useState('');
  const [sealBusy, setSealBusy] = useState(false);
  const [sealModePass, setSealModePass] = useState('');
  const [kekPass, setKekPass] = useState('');
  const [graceDays, setGraceDays] = useState(7);
  const [exportPass, setExportPass] = useState('');
  const [exportScope, setExportScope] = useState<'all' | 'global' | 'stack'>('all');
  const [exportHistory, setExportHistory] = useState(true);
  const [restorePass, setRestorePass] = useState('');
  const [restoreMode, setRestoreMode] = useState<VaultBackupConflictMode>('OverwriteAsNewVersion');
  const [restoreSyncStacks, setRestoreSyncStacks] = useState(true);
  const [restoreBase64, setRestoreBase64] = useState('');
  const [restoreFileName, setRestoreFileName] = useState('');
  const [restorePreview, setRestorePreview] = useState<VaultBackupPreviewResult | null>(null);
  const [opsBusy, setOpsBusy] = useState(false);
  const [vaultSettings, setVaultSettings] = useState<VaultSettings | null>(null);

  const loadAll = useCallback(async () => {
    try {
      const [st, list] = await Promise.all([api.vault.status(), api.vault.list()]);
      setStatus(st);
      setVaultSettings(st.settings);
      setSecrets(list);
      if (!stacks || stacks.length === 0) {
        api.stacks().then(setStacksList).catch(() => undefined);
      } else {
        setStacksList(stacks);
      }
      if (canRead) {
        api.vault.leases(false).then(setLeases).catch(() => undefined);
      }
    } catch (err) {
      notify((err as Error).message, 'error');
    } finally {
      setLoading(false);
    }
  }, [canRead, notify, stacks]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const openDetail = useCallback(async (id: number, targetDrawerTab?: VaultDrawerTab, syncUrl = true) => {
    const nextDrawerTab = targetDrawerTab ?? 'value';
    setSelectedId(id);
    setRevealedValue(null);
    setRotateValue('');
    setRotateNote('');
    setDeleteConfirmText('');
    setDrawerTab(nextDrawerTab);
    if (syncUrl) onSecretChange?.(id, nextDrawerTab);
    try {
      const d = await api.vault.get(id);
      setDetail(d);
      api.vault.audit(id).then(setSecretAudit).catch(() => setSecretAudit([]));
    } catch (err) {
      notify((err as Error).message, 'error');
    }
  }, [notify, onSecretChange]);

  const closeDetail = useCallback(() => {
    setSelectedId(null);
    setDetail(null);
    onSecretChange?.(null);
  }, [onSecretChange]);

  useEffect(() => {
    if (requestedSecretId && requestedSecretId !== selectedId) {
      void openDetail(requestedSecretId, requestedDrawerTab, false);
    } else if (!requestedSecretId && selectedId !== null && onSecretChange) {
      setSelectedId(null);
      setDetail(null);
    } else if (requestedDrawerTab && requestedDrawerTab !== drawerTab && selectedId !== null) {
      setDrawerTab(requestedDrawerTab);
    }
  }, [requestedSecretId, requestedDrawerTab, selectedId, drawerTab, openDetail, onSecretChange]);

  // 30-second auto-mask countdown whenever plaintext secret is revealed
  useEffect(() => {
    if (!revealedValue) return;
    if (revealedValue.secondsLeft <= 0) {
      setRevealedValue(null);
      return;
    }
    const timer = window.setTimeout(() => {
      setRevealedValue((cur) => (cur ? { ...cur, secondsLeft: cur.secondsLeft - 1 } : null));
    }, 1000);
    return () => window.clearTimeout(timer);
  }, [revealedValue]);

  const filteredSecrets = useMemo(() => {
    const q = search.trim().toLowerCase();
    return secrets.filter((s) => {
      if (scopeFilter === 'global' && s.scope !== 'global') return false;
      if (scopeFilter.startsWith('stack:') && (s.scope !== 'stack' || s.stackName !== scopeFilter.slice(6))) return false;
      if (kindFilter !== 'all' && String(s.kind).toLowerCase() !== kindFilter.toLowerCase()) return false;
      if (healthFilter === 'drifted' && s.driftedBindingCount === 0) return false;
      if (healthFilter === 'expiring' && !s.isExpired && !s.isExpiringSoon && !s.isRotationDue) return false;
      if (healthFilter === 'unused' && s.bindingCount > 0) return false;
      if (q) {
        const usedText = (s.usedBy ?? [])
          .map((u) => `${u.stackName} ${u.serviceName} ${u.containerName}`)
          .join(' ');
        const hay = `${s.name} ${s.description ?? ''} ${s.stackName ?? ''} ${s.tags.join(' ')} ${usedText}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [secrets, scopeFilter, kindFilter, healthFilter, search]);

  const distinctStacks = useMemo(
    () => Array.from(new Set(secrets.filter((s) => s.scope === 'stack' && s.stackName).map((s) => s.stackName!))).sort(),
    [secrets]
  );

  const effectiveCreateValue = useMemo(() => {
    if (newKind === 'KeyValue') {
      return newKvRows
        .filter((r) => r.k.trim().length > 0)
        .map((r) => `${r.k.trim()}=${r.v}`)
        .join('\n');
    }
    return newValue;
  }, [newKind, newKvRows, newValue]);

  const handleGenerate = async () => {
    try {
      const res = await api.vault.generate({ kind: genType });
      const suggestedKind: VaultSecretKind = res.publicKey ? 'File' : 'Text';
      setNewKind(suggestedKind);
      setNewValue(res.value);
      setGenPublicKey(res.publicKey ?? null);
      setValidationResult(await api.vault.validate(suggestedKind, res.value));
      notify(`Generated ${res.kind}`, 'success');
    } catch (err) {
      notify((err as Error).message, 'error');
    }
  };

  const handleValidateDraft = async (kind: VaultSecretKind, val: string) => {
    if (!val.trim()) {
      setValidationResult(null);
      return;
    }
    try {
      setValidationResult(await api.vault.validate(kind, val));
    } catch {
      // ignore validation transient errors
    }
  };

  const handleCreateSecret = async () => {
    if (!newName.trim()) return;
    setCreateBusy(true);
    try {
      const tags = newTags.split(',').map((t) => t.trim()).filter(Boolean);
      await api.vault.create({
        scope: newScope,
        stackName: newScope === 'stack' ? newStack : null,
        name: newName.trim(),
        kind: newKind,
        value: effectiveCreateValue,
        description: newDescription.trim() || null,
        tags,
        expiresAt: newExpiresAt ? new Date(newExpiresAt).toISOString() : null,
        rotationIntervalDays: newRotationDays ? Number(newRotationDays) : null,
        defaultHook: newHook
      });
      setCreateOpen(false);
      setNewName('');
      setNewValue('');
      setNewDescription('');
      setGenPublicKey(null);
      setValidationResult(null);
      await loadAll();
      notify('Vault secret created cleanly with envelope encryption', 'success');
    } catch (err) {
      notify((err as Error).message, 'error');
    } finally {
      setCreateBusy(false);
    }
  };

  const handleSeal = async () => {
    setSealBusy(true);
    try {
      await api.vault.seal();
      notify('Vault sealed in RAM', 'success');
      await loadAll();
    } catch (err) {
      notify((err as Error).message, 'error');
    } finally {
      setSealBusy(false);
    }
  };

  const handleUnsealTrigger = async () => {
    if (status?.sealedMode) {
      setUnsealPass('');
      setUnsealOpen(true);
      return;
    }
    setSealBusy(true);
    try {
      await api.vault.unseal('');
      notify('Vault unsealed in RAM and active stacks re-synced', 'success');
      await loadAll();
    } catch (err) {
      notify((err as Error).message, 'error');
      setUnsealOpen(true);
    } finally {
      setSealBusy(false);
    }
  };

  const handleUnsealSubmit = async () => {
    setSealBusy(true);
    try {
      await api.vault.unseal(unsealPass);
      setUnsealOpen(false);
      setUnsealPass('');
      notify('Vault unsealed in RAM and active stacks re-synced', 'success');
      await loadAll();
    } catch (err) {
      notify((err as Error).message, 'error');
    } finally {
      setSealBusy(false);
    }
  };

  return (
    <div className="min-w-0 space-y-4">
      <PageHeader
        eyebrow="Workloads"
        title="Secret Vault"
        icon="vault"
        info="Envelope-encrypted (DEK/KEK AES-256-GCM) container secret manager with RAM tmpfs /run/secrets mounts, Tier-2 isolated mTLS pull API, and RBAC reveal isolation."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <button type="button" className="btn-ghost" onClick={() => void loadAll()}>
              <Icon name="refreshCw" className="h-4 w-4" /> Refresh
            </button>
            {status && canBackup && (
              status.sealed ? (
                <button type="button" className="btn-danger" disabled={sealBusy} onClick={() => void handleUnsealTrigger()}>
                  <Icon name={sealBusy ? 'loader' : 'unlock'} className={classNames('h-4 w-4', sealBusy && 'animate-spin')} />{' '}
                  {sealBusy ? 'Unsealing…' : 'Unseal Vault'}
                </button>
              ) : (
                <ConfirmButton
                  label="Seal Vault"
                  confirmLabel="Confirm seal"
                  busyLabel="Sealing…"
                  icon="lockKeyhole"
                  busy={sealBusy}
                  onConfirm={handleSeal}
                />
              )
            )}
            {canEdit && (
              <button
                type="button"
                className="btn-primary"
                disabled={!!status?.sealed}
                onClick={() => {
                  setNewScope('stack');
                  setNewStack(stacksList[0]?.name ?? distinctStacks[0] ?? '');
                  setCreateOpen(true);
                }}
              >
                <Icon name="plus" className="h-4 w-4" /> New secret
              </button>
            )}
          </div>
        }
      />

      {status && status.secretsDirHostMapped === false && (
        <Callout tone="warn" icon="alertTriangle" title="Vault Secret Directory Not Host-Mapped">
          Active secrets directory <code className="font-mono">{status.secretsDir}</code> is inside container-local storage
          and cannot be bind-mounted into sibling containers. Bind-mount{' '}
          <code className="font-mono">/run/ehdm-secrets</code> (owned by UID <code className="font-mono">64198</code>)
          or bind-mount <code className="font-mono">/data</code> from the host in{' '}
          <code className="font-mono">docker-compose.yml</code>.
        </Callout>
      )}

      {/* Unified Vault Lock Status Banner (single clear Seal / Unseal control for desktop & mobile) */}
      {status && (
        <div
          className={classNames(
            'card flex flex-wrap items-center justify-between gap-3 p-3.5',
            status.sealed
              ? 'border-red-700/50 bg-red-950/20'
              : 'border-ink-800'
          )}
        >
          <div className="flex min-w-0 flex-1 items-start gap-2.5 text-xs">
            <span
              className={classNames(
                'inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border',
                status.sealed
                  ? 'border-red-700/40 bg-red-500/15 text-red-300'
                  : 'border-emerald-700/40 bg-emerald-500/10 text-emerald-300'
              )}
            >
              <Icon name={status.sealed ? 'lockKeyhole' : 'unlock'} className="h-4 w-4" />
            </span>
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className={classNames('font-semibold', status.sealed ? 'text-red-200' : 'text-slate-100')}>
                  Vault {status.sealed ? 'Sealed' : 'Unsealed'}
                </span>
                <span className="badge border border-ink-700 bg-ink-900 text-[10px] text-slate-300">
                  {status.sealedMode ? 'Passphrase SealedMode' : 'AutoUnseal'}
                </span>
                <span className="hidden font-mono text-[11px] text-slate-400 sm:inline">
                  KEK {status.kekId}
                </span>
              </div>
              <div className={classNames('mt-0.5 text-[11px]', status.sealed ? 'text-red-200/80' : 'text-slate-400')}>
                {status.sealed
                  ? 'KEK cleared from memory. Secret creation, rotation, and reveal are locked until unsealed (already-materialized local stack containers can still start/stop).'
                  : 'KEK active in RAM. Use Seal Vault to immediately clear the master wrapping key from memory.'}
              </div>
            </div>
          </div>
          {canBackup && (
            <div className="flex shrink-0 flex-wrap items-center gap-2">
              {status.sealed ? (
                <button
                  type="button"
                  className="btn-danger px-3 py-1.5 text-xs"
                  disabled={sealBusy}
                  onClick={() => void handleUnsealTrigger()}
                >
                  <Icon name={sealBusy ? 'loader' : 'unlock'} className={classNames('h-3.5 w-3.5', sealBusy && 'animate-spin')} />{' '}
                  {sealBusy ? 'Unsealing…' : 'Unseal Vault'}
                </button>
              ) : (
                <ConfirmButton
                  label="Seal Vault"
                  confirmLabel="Confirm seal"
                  busyLabel="Sealing…"
                  icon="lockKeyhole"
                  busy={sealBusy}
                  onConfirm={handleSeal}
                />
              )}
            </div>
          )}
        </div>
      )}

      {/* Summary Bar */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatTile
          compact
          label="Secrets"
          value={String(status?.totalSecrets ?? secrets.length)}
          hint={status ? `${status.globalSecrets} global · ${status.stackSecrets} stack` : undefined}
          icon="vault"
        />
        <StatTile
          compact
          label="Active Bindings"
          value={String(status?.activeBindings ?? 0)}
          tone={status?.secretsDirHostMapped === false ? 'bad' : undefined}
          hint={
            status?.secretsDirHostMapped === false
              ? 'Host bind missing'
              : status?.secretsDirIsRamBacked
              ? 'RAM tmpfs verified'
              : status?.hostSecretsDir ?? status?.secretsDir ?? '/run/ehdm-secrets'
          }
          icon="link"
        />
        <StatTile
          compact
          label="Drifted / Stale"
          value={String(status?.driftedBindings ?? 0)}
          tone={(status?.driftedBindings ?? 0) > 0 ? 'warn' : 'ok'}
          icon="alertTriangle"
          onClick={() => {
            setTab('inventory');
            setHealthFilter('drifted');
          }}
        />
        <StatTile
          compact
          label="Expiring / Expired"
          value={String((status?.expiredSecrets ?? 0) + (status?.expiringSoonSecrets ?? 0))}
          tone={(status?.expiredSecrets ?? 0) > 0 ? 'bad' : (status?.expiringSoonSecrets ?? 0) > 0 ? 'warn' : 'ok'}
          icon="clock"
          onClick={() => {
            setTab('inventory');
            setHealthFilter('expiring');
          }}
        />
      </div>

      <Tabs
        value={tab}
        onChange={setTab}
        tabs={[
          { key: 'inventory', label: 'Secret Inventory', icon: 'vault', badge: secrets.length },
          { key: 'leases', label: 'Container Leases & mTLS', icon: 'fileKey', badge: leases.length },
          { key: 'operations', label: 'Security, Keys & Backups', icon: 'settings' }
        ]}
      />

      {tab === 'inventory' && (
        <div className="space-y-3">
          {/* Search & Filters */}
          <div className="card space-y-2.5">
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative w-full sm:min-w-[220px] sm:flex-1">
                <Icon name="search" className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
                <input
                  type="search"
                  data-search-input
                  className="input w-full pl-8 text-xs"
                  placeholder="Search secrets by name, stack, container, tag…"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />
              </div>
              <select
                className="input w-auto text-xs"
                value={scopeFilter}
                onChange={(e) => setScopeFilter(e.target.value)}
                aria-label="Filter by scope"
              >
                <option value="all">All scopes</option>
                <option value="global">Global</option>
                {distinctStacks.map((st) => (
                  <option key={st} value={`stack:${st}`}>Stack: {st}</option>
                ))}
              </select>
              <select
                className="input w-auto text-xs"
                value={kindFilter}
                onChange={(e) => setKindFilter(e.target.value)}
                aria-label="Filter by kind"
              >
                <option value="all">All kinds</option>
                <option value="Text">Text</option>
                <option value="File">File / Key / Cert</option>
                <option value="KeyValue">KeyValue</option>
                <option value="Template">Template</option>
              </select>
            </div>
            <div className="flex flex-wrap items-center gap-1.5 text-xs">
              {([
                ['all', 'All health'],
                ['drifted', 'Drifted'],
                ['expiring', 'Expiring / Due'],
                ['unused', 'Unused (0 bindings)']
              ] as const).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setHealthFilter(key)}
                  className={classNames(
                    'rounded-full border px-2.5 py-0.5 text-[11px] transition-colors',
                    healthFilter === key
                      ? 'border-accent-soft/60 bg-accent-muted/40 font-medium text-white'
                      : 'border-ink-800 bg-ink-900/60 text-slate-400 hover:text-slate-200'
                  )}
                >
                  {label}
                </button>
              ))}
              {onOpenAudit && (
                <button type="button" className="btn-ghost ml-auto px-2 py-0.5 text-[11px]" onClick={onOpenAudit}>
                  <Icon name="scrollText" className="h-3.5 w-3.5" /> Audit Logs
                </button>
              )}
            </div>
          </div>

          {loading ? (
            <div className="py-10 text-center text-xs text-slate-400">Loading Vault inventory…</div>
          ) : filteredSecrets.length === 0 ? (
            <EmptyState
              icon="vault"
              title="No secrets match"
              hint="Create a new secret or use Move Env Vars to Vault inside Stacks to encrypt environment credentials."
            />
          ) : (
            <div className="card overflow-hidden p-0">
              <div className="hidden overflow-x-auto md:block">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-ink-800 bg-ink-900/70 text-[10px] uppercase tracking-wide text-slate-400">
                    <tr>
                      <th className="px-3 py-2.5">Secret</th>
                      <th className="px-3 py-2.5">Scope</th>
                      <th className="px-3 py-2.5">Kind</th>
                      <th className="px-3 py-2.5">Version</th>
                      <th className="px-3 py-2.5">Used By / Sync</th>
                      <th className="px-3 py-2.5">Expiry</th>
                      <th className="px-3 py-2.5">Last Rotated</th>
                      <th className="px-3 py-2.5 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-ink-800/70">
                    {filteredSecrets.map((sec) => {
                      const exp = expiryCountdown(sec.expiresAt);
                      return (
                        <tr key={sec.id} className="hover:bg-ink-800/40">
                          <td className="px-3 py-2.5">
                            <button
                              type="button"
                              onClick={() => void openDetail(sec.id)}
                              className="font-mono font-semibold text-slate-100 hover:text-accent hover:underline"
                            >
                              {sec.name}
                            </button>
                            {sec.description && <div className="max-w-xs truncate text-[11px] text-slate-400">{sec.description}</div>}
                          </td>
                          <td className="px-3 py-2.5">
                            <span
                              className={classNames(
                                'badge border text-[10px]',
                                sec.scope === 'stack'
                                  ? 'border-cyan-800/60 bg-cyan-950/60 text-cyan-300'
                                  : 'border-ink-700 bg-ink-800 text-slate-300'
                              )}
                            >
                              {sec.scope === 'stack' ? `stack:${sec.stackName}` : 'global'}
                            </span>
                          </td>
                          <td className="px-3 py-2.5 text-slate-300">{sec.kind}</td>
                          <td className="px-3 py-2.5 font-mono text-slate-200">
                            v{sec.currentVersion}{' '}
                            <span className="ml-1.5 text-[10px] text-slate-500">{formatBytes(sec.byteLength)}</span>
                          </td>
                          <td className="px-3 py-2.5">
                            {(() => {
                              const used = sec.usedBy ?? [];
                              if (used.length === 0) {
                                return sec.bindingCount === 0 ? (
                                  <span className="text-slate-500">Unused</span>
                                ) : sec.driftedBindingCount > 0 ? (
                                  <StatusPill status={`Stale (${sec.driftedBindingCount}/${sec.bindingCount})`} dot={false} />
                                ) : (
                                  <StatusPill status={`Synced (${sec.bindingCount})`} dot={false} />
                                );
                              }
                              const visible = used.slice(0, 2);
                              const extra = used.length - visible.length;
                              return (
                                <div className="flex flex-wrap items-center gap-1">
                                  {visible.map((u) => {
                                    const label = u.containerName === u.stackName || u.containerName === `${u.stackName}-${u.serviceName}`
                                      ? `${u.stackName} / ${u.containerName}`
                                      : `${u.stackName} → ${u.containerName}`;
                                    return onNavigateToStack ? (
                                      <button
                                        key={`${u.stackName}/${u.serviceName}`}
                                        type="button"
                                        onClick={() => onNavigateToStack(u.stackName)}
                                        className="badge border border-ink-700 bg-ink-850 font-mono text-[10px] normal-case text-slate-200 hover:border-accent-soft/60 hover:text-accent"
                                        title={`Stack ${u.stackName} · Service ${u.serviceName} · Container ${u.containerName}`}
                                      >
                                        {label}
                                      </button>
                                    ) : (
                                      <span
                                        key={`${u.stackName}/${u.serviceName}`}
                                        className="badge border border-ink-700 bg-ink-850 font-mono text-[10px] normal-case text-slate-200"
                                        title={`Stack ${u.stackName} · Service ${u.serviceName} · Container ${u.containerName}`}
                                      >
                                        {label}
                                      </span>
                                    );
                                  })}
                                  {extra > 0 && (
                                    <span className="text-[10px] text-slate-400" title={used.map((u) => `${u.stackName}/${u.containerName}`).join(', ')}>
                                      +{extra} more
                                    </span>
                                  )}
                                  {sec.driftedBindingCount > 0 ? (
                                    <StatusPill status={`Stale (${sec.driftedBindingCount})`} dot={false} />
                                  ) : (
                                    <StatusPill status="Synced" dot={false} />
                                  )}
                                </div>
                              );
                            })()}
                          </td>
                          <td className="px-3 py-2.5">
                            {exp ? (
                              <StatusPill
                                status={exp}
                                dot={false}
                              />
                            ) : (
                              <span className="text-slate-500">Never</span>
                            )}
                          </td>
                          <td className="px-3 py-2.5 text-slate-400">
                            {sec.lastRotatedAt ? formatRelative(sec.lastRotatedAt) : formatRelative(sec.updatedAt)}
                          </td>
                          <td className="px-3 py-2.5 text-right">
                            <div className="inline-flex items-center gap-1">
                              <button
                                type="button"
                                className="btn-ghost px-2 py-1 text-[11px]"
                                onClick={() => void openDetail(sec.id)}
                              >
                                <Icon name={canRead ? 'eye' : 'info'} className="h-3.5 w-3.5" /> Inspect
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              {/* Mobile card list */}
              <div className="divide-y divide-ink-800/70 md:hidden">
                {filteredSecrets.map((sec) => {
                  const exp = expiryCountdown(sec.expiresAt);
                  const used = sec.usedBy ?? [];
                  return (
                    <div key={sec.id} className="space-y-1.5 p-3 text-xs hover:bg-ink-800/40">
                      <div className="flex items-center justify-between gap-2">
                        <button
                          type="button"
                          onClick={() => void openDetail(sec.id)}
                          className="min-w-0 flex-1 truncate text-left font-mono font-semibold text-slate-100 hover:text-accent hover:underline"
                        >
                          {sec.name}
                        </button>
                        <span className="shrink-0 font-mono text-[11px] text-slate-400">v{sec.currentVersion}</span>
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="badge border border-ink-700 bg-ink-800 text-[10px] text-slate-300">
                          {sec.scope === 'stack' ? `stack:${sec.stackName}` : 'global'}
                        </span>
                        <span className="badge border border-ink-800 bg-ink-900 text-[10px] text-slate-400">{sec.kind}</span>
                        {sec.driftedBindingCount > 0 ? (
                          <StatusPill status={`Drifted (${sec.driftedBindingCount})`} dot={false} />
                        ) : sec.bindingCount > 0 ? (
                          <StatusPill status={`${sec.bindingCount} synced`} dot={false} />
                        ) : null}
                        {exp && <StatusPill status={exp} dot={false} />}
                      </div>
                      {used.length > 0 && (
                        <div className="flex flex-wrap items-center gap-1 pt-0.5 text-[10px] text-slate-400">
                          <span>Used by:</span>
                          {used.slice(0, 3).map((u) => {
                            const label = `${u.stackName} → ${u.containerName}`;
                            return onNavigateToStack ? (
                              <button
                                key={`${u.stackName}/${u.serviceName}`}
                                type="button"
                                onClick={() => onNavigateToStack(u.stackName)}
                                className="badge border border-ink-700 bg-ink-850 font-mono text-[10px] normal-case text-slate-200 hover:text-accent"
                              >
                                {label}
                              </button>
                            ) : (
                              <span
                                key={`${u.stackName}/${u.serviceName}`}
                                className="badge border border-ink-700 bg-ink-850 font-mono text-[10px] normal-case text-slate-200"
                              >
                                {label}
                              </span>
                            );
                          })}
                          {used.length > 3 && <span>+{used.length - 3}</span>}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      )}

      {tab === 'leases' && (
        <Section
          title="Tier-2 Runtime Container Leases & mTLS Certificates"
          description="Short-lived service mTLS certificates (auto-renewed at 50% lifetime) and unwrapped bearer leases. Plaintext is bound strictly to the owning (stack, service)."
        >
          {leases.length === 0 ? (
            <EmptyState icon="fileKey" title="No active container leases" hint="Services using x-vault-pull: mtls or wrapped-token appear here while running." />
          ) : (
            <div className="space-y-2">
              {leases.map((l) => (
                <div
                  key={l.id}
                  className="flex flex-col gap-2 rounded-lg border border-ink-800 bg-ink-900/50 p-3 text-xs sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="min-w-0 flex-1 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono font-semibold text-slate-100">
                        {l.stackName}/{l.serviceName}
                      </span>
                      <StatusPill status={String(l.authType)} dot={false} />
                      {l.certSerial && <span className="font-mono text-[10px] text-slate-400">serial:{l.certSerial}</span>}
                    </div>
                    <div className="text-[11px] text-slate-400">
                      Lease {l.id} · Reads: {l.accessCount} · Expires {formatRelative(l.expiresAt)} ({formatExactTimestamp(l.expiresAt)})
                    </div>
                  </div>
                  {canDelete && (
                    <ConfirmButton
                      label="Revoke"
                      onConfirm={async () => {
                        try {
                          await api.vault.revokeLease(l.id);
                          notify('Lease revoked immediately.', 'success');
                          await loadAll();
                        } catch (err) {
                          notify((err as Error).message, 'error');
                        }
                      }}
                    />
                  )}
                </div>
              ))}
            </div>
          )}
        </Section>
      )}

      {tab === 'operations' && (
        <div className="grid gap-4 lg:grid-cols-2">
          <Section
            title="Portable .ehvault Backup & Cross-Host Restore"
            description="Encrypted with PBKDF2-HMAC-SHA512 (600,000 iterations) + AES-256-GCM. Safe across hosts; never exports raw /data/.master.key."
          >
            {!canBackup ? (
              <div className="text-xs text-slate-400">Requires explicit <code className="font-mono">vault:backup</code> permission.</div>
            ) : (
              <div className="space-y-4 text-xs">
                <div className="space-y-2 rounded-lg border border-ink-800 bg-ink-900/50 p-3">
                  <div className="font-semibold text-slate-200">Export Encrypted .ehvault</div>
                  <Field label="Backup passphrase (min 8 chars)">
                    <input
                      type="password"
                      className="input text-xs"
                      value={exportPass}
                      onChange={(e) => setExportPass(e.target.value)}
                      placeholder="Strong backup passphrase…"
                    />
                  </Field>
                  <div className="flex flex-wrap items-center gap-3">
                    <select
                      className="input w-auto text-xs"
                      value={exportScope}
                      onChange={(e) => setExportScope(e.target.value as 'all' | 'global' | 'stack')}
                    >
                      <option value="all">All scopes</option>
                      <option value="global">Global secrets only</option>
                      <option value="stack">Stack-scoped secrets only</option>
                    </select>
                    <label className="inline-flex cursor-pointer items-center gap-1.5 text-slate-300">
                      <input type="checkbox" checked={exportHistory} onChange={(e) => setExportHistory(e.target.checked)} />
                      Include all version history
                    </label>
                    <button
                      type="button"
                      className="btn-primary ml-auto px-3 py-1.5 text-xs"
                      disabled={opsBusy || exportPass.length < 8}
                      onClick={async () => {
                        setOpsBusy(true);
                        try {
                          const blob = await api.vault.exportBackup({
                            passphrase: exportPass,
                            scopeFilter: exportScope,
                            includeHistory: exportHistory,
                            includeBindings: true
                          });
                          downloadBlob(blob, `dockmanager-vault-${new Date().toISOString().slice(0, 10)}.ehvault`);
                          notify('Encrypted .ehvault backup downloaded', 'success');
                        } catch (err) {
                          notify((err as Error).message, 'error');
                        } finally {
                          setOpsBusy(false);
                        }
                      }}
                    >
                      <Icon name="download" className="h-3.5 w-3.5" /> Export .ehvault
                    </button>
                  </div>
                </div>

                <div className="space-y-2 rounded-lg border border-ink-800 bg-ink-900/50 p-3">
                  <div className="font-semibold text-slate-200">Import &amp; Dry-Run Preview (.ehvault)</div>
                  <input
                    type="file"
                    accept=".ehvault,.json"
                    className="block w-full text-xs text-slate-300 file:mr-3 file:rounded-lg file:border file:border-ink-700 file:bg-ink-900 file:px-3 file:py-1.5 file:text-xs"
                    onChange={(e) => {
                      const f = e.target.files?.[0];
                      setRestorePreview(null);
                      if (!f) {
                        setRestoreBase64('');
                        setRestoreFileName('');
                        return;
                      }
                      setRestoreFileName(f.name);
                      const reader = new FileReader();
                      reader.onload = () => {
                        const arr = new Uint8Array(reader.result as ArrayBuffer);
                        let bin = '';
                        for (let i = 0; i < arr.length; i += 1) bin += String.fromCharCode(arr[i]);
                        setRestoreBase64(btoa(bin));
                      };
                      reader.readAsArrayBuffer(f);
                    }}
                  />
                  {restoreFileName && <div className="text-[11px] text-slate-400">Selected: {restoreFileName}</div>}
                  <div className="grid gap-2 sm:grid-cols-2">
                    <input
                      type="password"
                      className="input text-xs"
                      value={restorePass}
                      onChange={(e) => setRestorePass(e.target.value)}
                      placeholder="Archive passphrase…"
                    />
                    <select
                      className="input text-xs"
                      value={restoreMode}
                      onChange={(e) => setRestoreMode(e.target.value as VaultBackupConflictMode)}
                    >
                      <option value="OverwriteAsNewVersion">Overwrite as new version (v+1)</option>
                      <option value="SkipExisting">Skip existing secrets</option>
                      <option value="ReplaceAll">Replace all secrets cleanly</option>
                    </select>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <label className="inline-flex cursor-pointer items-center gap-1.5 text-slate-300">
                      <input type="checkbox" checked={restoreSyncStacks} onChange={(e) => setRestoreSyncStacks(e.target.checked)} />
                      Re-sync affected stacks after restore
                    </label>
                    <button
                      type="button"
                      className="btn-ghost ml-auto px-3 py-1.5 text-xs"
                      disabled={opsBusy || !restoreBase64 || !restorePass}
                      onClick={async () => {
                        setOpsBusy(true);
                        try {
                          const p = await api.vault.previewBackup(restoreBase64, restorePass, restoreMode);
                          setRestorePreview(p);
                          if (!p.valid) notify(p.error ?? 'Preview failed', 'error');
                        } catch (err) {
                          notify((err as Error).message, 'error');
                        } finally {
                          setOpsBusy(false);
                        }
                      }}
                    >
                      Preview restore
                    </button>
                    {restorePreview?.valid && (
                      <button
                        type="button"
                        className="btn-danger px-3 py-1.5 text-xs"
                        disabled={opsBusy}
                        onClick={async () => {
                          setOpsBusy(true);
                          try {
                            const r = await api.vault.restoreBackup(restoreBase64, restorePass, restoreMode, restoreSyncStacks);
                            notify(`Restored Vault (${r.createdCount} new, ${r.updatedCount} updated, pre-snapshot ${r.preRestoreSnapshot ?? 'saved'})`, 'success');
                            setRestorePreview(null);
                            await loadAll();
                          } catch (err) {
                            notify((err as Error).message, 'error');
                          } finally {
                            setOpsBusy(false);
                          }
                        }}
                      >
                        Apply restore
                      </button>
                    )}
                  </div>
                  {restorePreview && restorePreview.valid && (
                    <div className="max-h-36 overflow-y-auto rounded border border-ink-800 bg-ink-950 p-2 text-[11px]">
                      <div className="mb-1 text-slate-300">
                        {restorePreview.secretCount} secret(s), {restorePreview.bindingCount} binding(s) from instance{' '}
                        <span className="font-mono">{restorePreview.sourceInstanceId}</span>
                      </div>
                      {restorePreview.items.map((it, idx) => (
                        <div key={idx} className="flex items-center justify-between gap-2 py-0.5 text-slate-400">
                          <span className="font-mono">{it.scope === 'stack' ? `${it.stackName}:${it.name}` : `global:${it.name}`}</span>
                          <span className="text-slate-200">{it.action}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            )}
          </Section>

          <div className="space-y-4">
            <Section
              title="Security, Master KEK & Isolated TLS / Dual-CA Rotation"
              description="Envelope KEK rotation re-wraps all DEKs atomically in one transaction with zero container restarts. Portal cert switches never alter Vault TLS."
            >
              <div className="space-y-3 text-xs">
                {status && (
                  <div className="grid gap-2 rounded-lg border border-ink-800 bg-ink-900/50 p-3 sm:grid-cols-2">
                    <div>
                      <div className="text-[10px] uppercase text-slate-500">Active KEK</div>
                      <div className="font-mono text-slate-200">{status.kekId} ({status.algorithm})</div>
                    </div>
                    <div>
                      <div className="text-[10px] uppercase text-slate-500">Vault Port &amp; Isolated TLS</div>
                      <div className="font-mono text-slate-200">
                        :{status.vaultPort} · {status.vaultTlsCertificate.thumbprint.slice(0, 12)}…
                      </div>
                    </div>
                    <div>
                      <div className="text-[10px] uppercase text-slate-500">Dual-CA Trust Status</div>
                      <div className="text-slate-300">
                        {status.caStatus.dualCaActive
                          ? `Grace window active until ${formatRelative(status.caStatus.graceExpiresAt)}`
                          : 'Single active internal Root CA'}
                      </div>
                    </div>
                    <div>
                      <div className="text-[10px] uppercase text-slate-500">RAM Secret Tree</div>
                      <div className="font-mono text-slate-300">
                        {status.secretsDir}
                        {!status.secretsDirIsRamBacked && ' (disk fallback)'}
                      </div>
                      {status.hostSecretsDir && status.hostSecretsDir !== status.secretsDir && (
                        <div className="mt-0.5 font-mono text-[11px] text-slate-400">
                          Host bind: {status.hostSecretsDir}
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {canBackup && (
                  <div className="space-y-2 rounded-lg border border-ink-800 bg-ink-900/40 p-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <input
                        type="password"
                        className="input min-w-0 flex-1 text-xs"
                        placeholder={status?.sealedMode ? 'Vault passphrase (required for Seal Mode KEK ops)' : 'Optional passphrase for enabling Seal Mode'}
                        value={sealModePass}
                        onChange={(e) => setSealModePass(e.target.value)}
                      />
                      {!status?.sealed && (
                        <button
                          type="button"
                          className="btn-ghost px-2.5 py-1.5 text-xs"
                          onClick={async () => {
                            try {
                              await api.vault.setSealMode(!status?.sealedMode, sealModePass || undefined);
                              notify(`Seal Mode ${!status?.sealedMode ? 'enabled' : 'disabled'}`, 'success');
                              setSealModePass('');
                              await loadAll();
                            } catch (err) {
                              notify((err as Error).message, 'error');
                            }
                          }}
                        >
                          {status?.sealedMode ? 'Switch to Auto-Unseal' : 'Enable Seal Mode'}
                        </button>
                      )}
                      <InfoTip label="Seal Mode">Auto-Unseal unlocks the Vault automatically on server startup. Seal Mode locks the Vault on startup and requires a passphrase to unseal the Master KEK.</InfoTip>
                      {status?.sealed ? (
                        <button
                          type="button"
                          className="btn-danger px-2.5 py-1.5 text-xs"
                          disabled={sealBusy}
                          onClick={() => void handleUnsealTrigger()}
                        >
                          <Icon name={sealBusy ? 'loader' : 'unlock'} className={classNames('h-3.5 w-3.5', sealBusy && 'animate-spin')} />{' '}
                          {sealBusy ? 'Unsealing…' : 'Unseal Vault'}
                        </button>
                      ) : (
                        <button
                          type="button"
                          className="btn-danger px-2.5 py-1.5 text-xs"
                          disabled={sealBusy}
                          onClick={() => void handleSeal()}
                        >
                          <Icon name={sealBusy ? 'loader' : 'lockKeyhole'} className={classNames('h-3.5 w-3.5', sealBusy && 'animate-spin')} /> Seal Now
                        </button>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-2 pt-1">
                      <input
                        type="password"
                        className="input min-w-0 flex-1 text-xs"
                        placeholder="Current passphrase (only if SealedMode active)"
                        value={kekPass}
                        onChange={(e) => setKekPass(e.target.value)}
                      />
                      <ConfirmButton
                        label="Rotate Master KEK"
                        confirmLabel="Re-wrap all DEKs"
                        onConfirm={async () => {
                          try {
                            const r = await api.vault.rotateMasterKek(kekPass || undefined);
                            notify(`Rotated KEK cleanly (${r.kekId})`, 'success');
                            await loadAll();
                          } catch (err) {
                            notify((err as Error).message, 'error');
                          }
                        }}
                      />
                    </div>

                    <div className="flex flex-wrap items-center gap-2 pt-1">
                      <input
                        type="number"
                        min={1}
                        max={30}
                        className="input w-20 text-xs"
                        value={graceDays}
                        onChange={(e) => setGraceDays(Number(e.target.value) || 7)}
                      />
                      <span className="text-slate-400">days grace</span>
                      <InfoTip label="Dual-CA grace window">Both the old and new Root CAs remain trusted in ca-bundle.pem during this period so running containers and remote agents stay connected while picking up new certificates.</InfoTip>
                      <ConfirmButton
                        label="Rotate Root CA + Re-sync"
                        confirmLabel="Issue new CA (dual trust)"
                        onConfirm={async () => {
                          try {
                            const r = await api.vault.rotateCa(graceDays);
                            notify(`Root CA rotated cleanly; re-synced ${r.resyncedStacks} stack(s).`, 'success');
                            await loadAll();
                          } catch (err) {
                            notify((err as Error).message, 'error');
                          }
                        }}
                      />
                      {status?.caStatus.dualCaActive && (
                        <ConfirmButton
                          label="Retire Old CA"
                          onConfirm={async () => {
                            try {
                              await api.vault.retireCa();
                              notify('Retired previous CA from ca-bundle.pem', 'success');
                              await loadAll();
                            } catch (err) {
                              notify((err as Error).message, 'error');
                            }
                          }}
                        />
                      )}
                    </div>
                  </div>
                )}

                {vaultSettings && canBackup && (
                  <div className="space-y-2 rounded-lg border border-ink-800 bg-ink-900/40 p-3">
                    <div className="font-semibold text-slate-200">Vault Audit &amp; Webhook Controls</div>
                    <label className="flex cursor-pointer items-center justify-between gap-3">
                      <span className="text-slate-300">Enable HashiCorp KV v2 compatibility shim (/v1/secret/data/*)</span>
                      <Toggle
                        checked={vaultSettings.kv2CompatEnabled}
                        onChange={(v) => setVaultSettings({ ...vaultSettings, kv2CompatEnabled: v })}
                        label="Enable HashiCorp KV v2 compatibility shim (/v1/secret/data/*)"
                      />
                    </label>
                    <label className="flex cursor-pointer items-center justify-between gap-3">
                      <span className="text-slate-300">Require TOTP step-up to reveal plaintext secrets</span>
                      <Toggle
                        checked={vaultSettings.requireTotpForReveal}
                        onChange={(v) => setVaultSettings({ ...vaultSettings, requireTotpForReveal: v })}
                        label="Require TOTP step-up to reveal plaintext secrets"
                      />
                    </label>
                    <label className="flex cursor-pointer items-center justify-between gap-3">
                      <span className="text-slate-300">Send Webhook alerts on denied container pulls</span>
                      <Toggle
                        checked={vaultSettings.webhookOnFetchDenied}
                        onChange={(v) => setVaultSettings({ ...vaultSettings, webhookOnFetchDenied: v })}
                        label="Send Webhook alerts on denied container pulls"
                      />
                    </label>
                    <label className="flex cursor-pointer items-center justify-between gap-3">
                      <span className="text-slate-300">Send Webhook alerts on every plaintext reveal</span>
                      <Toggle
                        checked={vaultSettings.webhookOnReveal}
                        onChange={(v) => setVaultSettings({ ...vaultSettings, webhookOnReveal: v })}
                        label="Send Webhook alerts on every plaintext reveal"
                      />
                    </label>
                    <div className="flex items-center justify-between pt-1">
                      <span className="text-slate-400">Fetch audit coalescing window (seconds)</span>
                      <input
                        type="number"
                        min={0}
                        max={3600}
                        className="input w-24 text-xs"
                        value={vaultSettings.fetchAuditCoalesceSeconds}
                        onChange={(e) =>
                          setVaultSettings({
                            ...vaultSettings,
                            fetchAuditCoalesceSeconds: Number(e.target.value) || 0
                          })
                        }
                      />
                    </div>
                    <div className="flex justify-end">
                      <button
                        type="button"
                        className="btn-primary px-3 py-1 text-xs"
                        onClick={async () => {
                          try {
                            setVaultSettings(await api.vault.saveSettings(vaultSettings));
                            notify('Vault policy settings saved', 'success');
                          } catch (err) {
                            notify((err as Error).message, 'error');
                          }
                        }}
                      >
                        Save policy settings
                      </button>
                    </div>
                  </div>
                )}
              </div>
            </Section>
          </div>
        </div>
      )}

      {/* Secret Detail Drawer Modal */}
      {selectedId !== null && detail && (
        <Modal title={`${detail.summary.scope === 'stack' ? `${detail.summary.stackName}:` : 'global:'}${detail.summary.name}`} onClose={closeDetail} wide>
          <div className="min-w-0 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <Tabs
                value={drawerTab}
                onChange={(next) => {
                  setDrawerTab(next);
                  onSecretChange?.(detail.summary.id, next);
                }}
                tabs={[
                  { key: 'value', label: 'Value & Rotate', icon: 'key' },
                  { key: 'versions', label: `Versions (${detail.versions.length})`, icon: 'history' },
                  { key: 'bindings', label: `Where Used (${detail.bindings.length})`, icon: 'link' },
                  { key: 'activity', label: 'Activity', icon: 'scrollText' }
                ]}
              />
              <button
                type="button"
                className="btn-ghost px-2.5 py-1 text-xs"
                title="Copy direct link to this secret"
                onClick={() => {
                  const url = buildShareUrl({
                    view: 'vault',
                    tab,
                    secret: detail.summary.id,
                    secretTab: drawerTab
                  });
                  void navigator.clipboard?.writeText(url);
                  notify('Direct link copied', 'success');
                }}
              >
                <Icon name="link" className="h-3.5 w-3.5" /> Copy link
              </button>
            </div>

            {drawerTab === 'value' && (
              <div className="space-y-3 text-xs">
                <div className="rounded-lg border border-ink-800 bg-ink-900/60 p-3">
                  <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                    <span className="text-slate-300">
                      Active version <strong className="font-mono">v{detail.summary.currentVersion}</strong> · SHA256{' '}
                      <code className="font-mono text-slate-400">{detail.summary.valueSha256Prefix}…</code>
                    </span>
                    {canReveal && (
                      <div className="flex flex-wrap items-center gap-2">
                        {revealedValue ? (
                          <>
                            <span className="font-mono text-amber-300">Auto-masks in {revealedValue.secondsLeft}s</span>
                            <button
                              type="button"
                              className="btn-ghost px-2 py-1 text-[11px]"
                              onClick={() => {
                                void navigator.clipboard?.writeText(revealedValue.value);
                                void api.vault.logCopy(detail.summary.id).catch(() => undefined);
                                notify('Copied secret plaintext to clipboard', 'success');
                              }}
                            >
                              <Icon name="copy" className="h-3.5 w-3.5" /> Copy
                            </button>
                            <button type="button" className="btn-ghost px-2 py-1 text-[11px]" onClick={() => setRevealedValue(null)}>
                              <Icon name="eyeOff" className="h-3.5 w-3.5" /> Hide
                            </button>
                          </>
                        ) : (
                          <button
                            type="button"
                            className="btn-primary px-2.5 py-1 text-[11px]"
                            disabled={drawerBusy}
                            onClick={async () => {
                              setDrawerBusy(true);
                              try {
                                const r = await api.vault.reveal(detail.summary.id);
                                setRevealedValue({ value: r.value, version: r.version, secondsLeft: 30 });
                              } catch (err) {
                                notify((err as Error).message, 'error');
                              } finally {
                                setDrawerBusy(false);
                              }
                            }}
                          >
                            <Icon name="eye" className="h-3.5 w-3.5" /> Reveal Plaintext
                          </button>
                        )}
                      </div>
                    )}
                  </div>
                  <pre className="max-h-48 overflow-auto rounded border border-ink-800 bg-ink-950 p-2.5 font-mono text-xs text-slate-200">
                    {revealedValue ? revealedValue.value : '•••••••••••••••••••••••••••••••• (masked — never fetched until explicitly revealed)'}
                  </pre>
                </div>

                {canEdit && (
                  <div className="space-y-2 rounded-lg border border-ink-800 bg-ink-900/40 p-3">
                    <div className="font-semibold text-slate-200">Rotate Secret (creates v{detail.summary.currentVersion + 1})</div>
                    <textarea
                      className="input h-24 font-mono text-xs"
                      value={rotateValue}
                      onChange={(e) => setRotateValue(e.target.value)}
                      placeholder="Paste replacement secret plaintext…"
                    />
                    <div className="flex flex-wrap items-center gap-2">
                      <input
                        className="input min-w-0 flex-1 text-xs"
                        placeholder="Change note (optional)"
                        value={rotateNote}
                        onChange={(e) => setRotateNote(e.target.value)}
                      />
                      <label className="inline-flex cursor-pointer items-center gap-1.5 text-slate-300">
                        <input type="checkbox" checked={rotateSync} onChange={(e) => setRotateSync(e.target.checked)} />
                        Sync running containers now
                      </label>
                      <button
                        type="button"
                        className="btn-primary px-3 py-1.5 text-xs"
                        disabled={drawerBusy || !rotateValue}
                        onClick={async () => {
                          setDrawerBusy(true);
                          try {
                            const r = await api.vault.update(detail.summary.id, {
                              value: rotateValue,
                              changeNote: rotateNote || null,
                              syncNow: rotateSync
                            });
                            setDetail(r.detail);
                            setRotateValue('');
                            setRotateNote('');
                            setRevealedValue(null);
                            await loadAll();
                            notify(`Rotated to v${r.detail.summary.currentVersion}`, 'success');
                          } catch (err) {
                            notify((err as Error).message, 'error');
                          } finally {
                            setDrawerBusy(false);
                          }
                        }}
                      >
                        {drawerBusy && <Icon name="loader" className="h-3.5 w-3.5 animate-spin" />}
                        {drawerBusy ? 'Rotating…' : `Rotate to v${detail.summary.currentVersion + 1}`}
                      </button>
                    </div>
                  </div>
                )}

                {canDelete && (
                  <div className="flex flex-wrap items-center gap-2 rounded-lg border border-red-900/40 bg-red-950/20 p-3">
                    <span className="text-red-300">
                      Type <code className="font-mono">{detail.summary.name}</code> to delete permanently:
                    </span>
                    <input
                      className="input w-full py-1 font-mono text-xs sm:w-44"
                      value={deleteConfirmText}
                      onChange={(e) => setDeleteConfirmText(e.target.value)}
                    />
                    <ConfirmButton
                      label="Delete Secret"
                      onConfirm={async () => {
                        if (deleteConfirmText.trim() !== detail.summary.name) {
                          notify('Type the exact secret name first.', 'error');
                          return;
                        }
                        try {
                          await api.vault.delete(detail.summary.id, detail.bindings.length > 0);
                          closeDetail();
                          await loadAll();
                          notify('Vault secret deleted', 'success');
                        } catch (err) {
                          notify((err as Error).message, 'error');
                        }
                      }}
                    />
                  </div>
                )}
              </div>
            )}

            {drawerTab === 'versions' && (
              <div className="space-y-2 text-xs">
                <div className="max-h-72 space-y-2 overflow-y-auto">
                  {detail.versions.map((v) => (
                    <div key={v.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-ink-800 bg-ink-900/50 p-2.5">
                      <div>
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono font-semibold text-slate-100">v{v.version}</span>
                          {v.isCurrent && <StatusPill status="Active" dot={false} />}
                          <span className="font-mono text-[10px] text-slate-500">sha256:{v.valueSha256Prefix}…</span>
                        </div>
                        <div className="text-[11px] text-slate-400">
                          {v.changeNote ?? 'Version recorded'} · by {v.createdBy ?? 'system'} · {formatExactTimestamp(v.createdAt)}
                        </div>
                      </div>
                      {!v.isCurrent && canEdit && (
                        <ConfirmButton
                          label="Rollback"
                          confirmLabel={`Promote v${v.version} as v${detail.summary.currentVersion + 1}`}
                          onConfirm={async () => {
                            try {
                              const r = await api.vault.rollback(detail.summary.id, v.version, true);
                              setDetail(r.detail);
                              await loadAll();
                              notify(`Promoted v${v.version} to v${r.detail.summary.currentVersion}`, 'success');
                            } catch (err) {
                              notify((err as Error).message, 'error');
                            }
                          }}
                        />
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {drawerTab === 'bindings' && (
              <div className="space-y-2 text-xs">
                {detail.bindings.length === 0 ? (
                  <EmptyState icon="link" title="Not bound to any service" hint="Reference this secret in a stack's compose secrets: block or Move Env Vars to Vault." />
                ) : (
                  detail.bindings.map((b) => (
                    <div key={b.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-ink-800 bg-ink-900/50 p-2.5">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="min-w-0 break-all font-mono font-semibold text-slate-100">
                            {b.stackName}/{b.serviceName}
                          </span>
                          <span className="badge border border-ink-700 bg-ink-800 text-[10px] text-slate-300">{String(b.deliveryTier)}</span>
                          {b.drifted ? (
                            <StatusPill status={`Running v${b.syncedVersion} (stale)`} dot={false} />
                          ) : (
                            <StatusPill status={`Synced v${b.syncedVersion}`} dot={false} />
                          )}
                        </div>
                        <div className="font-mono text-[11px] text-slate-400">
                          {b.targetPath} · mode {b.fileMode} {b.envVarName ? `· env ${b.envVarName}` : ''}
                        </div>
                      </div>
                      <div className="flex items-center gap-1.5">
                        {canEdit && (
                          <button
                            type="button"
                            className="btn-primary px-2.5 py-1 text-[11px]"
                            onClick={async () => {
                              try {
                                await api.vault.syncStack(b.stackName, b.lastHostId ?? undefined);
                                notify(`Re-synced stack ${b.stackName}`, 'success');
                                await openDetail(detail.summary.id);
                                await loadAll();
                              } catch (err) {
                                notify((err as Error).message, 'error');
                              }
                            }}
                          >
                            <Icon name="refreshCw" className="h-3 w-3" /> Re-sync Now
                          </button>
                        )}
                        {onNavigateToStack && (
                          <button
                            type="button"
                            className="btn-ghost px-2.5 py-1 text-[11px]"
                            onClick={() => {
                              closeDetail();
                              onNavigateToStack(b.stackName);
                            }}
                          >
                            Open Stack
                          </button>
                        )}
                      </div>
                    </div>
                  ))
                )}
              </div>
            )}

            {drawerTab === 'activity' && (
              <div className="max-h-72 space-y-1.5 overflow-y-auto text-xs">
                {secretAudit.length === 0 ? (
                  <div className="py-6 text-center text-slate-400">No recorded Vault events yet for this secret.</div>
                ) : (
                  secretAudit.map((a) => (
                    <div key={a.id} className="rounded border border-ink-800 bg-ink-900/50 p-2">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-slate-200">{a.title ?? a.action}</span>
                        <span className="text-[10px] text-slate-500">{formatExactTimestamp(a.timestamp)}</span>
                      </div>
                      <div className="text-[11px] text-slate-400">{a.explanation ?? `${a.actor} ${a.actorDetail ?? ''}`}</div>
                    </div>
                  ))
                )}
              </div>
            )}
          </div>
        </Modal>
      )}

      {/* Unseal Modal */}
      {unsealOpen && (
        <Modal title="Unseal Vault" onClose={() => setUnsealOpen(false)}>
          <form
            className="space-y-3"
            onSubmit={(e) => {
              e.preventDefault();
              void handleUnsealSubmit();
            }}
          >
            {status?.sealedMode ? (
              <Field label="Vault Passphrase">
                <input
                  type="password"
                  className="input"
                  value={unsealPass}
                  onChange={(e) => setUnsealPass(e.target.value)}
                  placeholder="Enter SealedMode passphrase…"
                  autoFocus
                />
              </Field>
            ) : (
              <p className="text-xs text-slate-300">
                AutoUnseal is enabled on this Vault. Click Unseal to unwrap the KEK from the host master key into RAM and re-sync active stacks.
              </p>
            )}
            <div className="flex justify-end gap-2">
              <button type="button" className="btn-ghost" onClick={() => setUnsealOpen(false)}>Cancel</button>
              <button
                type="submit"
                className="btn-primary"
                disabled={sealBusy || (!!status?.sealedMode && !unsealPass)}
              >
                <Icon name={sealBusy ? 'loader' : 'unlock'} className={classNames('h-3.5 w-3.5', sealBusy && 'animate-spin')} />{' '}
                {sealBusy ? 'Unsealing…' : 'Unseal'}
              </button>
            </div>
          </form>
        </Modal>
      )}

      {/* Create Secret Modal */}
      {createOpen && (
        <Modal title="New Encrypted Vault Secret" onClose={() => setCreateOpen(false)} wide>
          <div className="space-y-3 text-xs">
            <div className="grid gap-2 sm:grid-cols-3">
              <Field label="Scope">
                <select className="input text-xs" value={newScope} onChange={(e) => setNewScope(e.target.value as 'global' | 'stack')}>
                  <option value="stack">Stack-scoped</option>
                  <option value="global">Global (shared)</option>
                </select>
              </Field>
              {newScope === 'stack' && (
                <Field label="Owner Stack">
                  <select className="input text-xs" value={newStack} onChange={(e) => setNewStack(e.target.value)}>
                    {stacksList.map((s) => (
                      <option key={s.name} value={s.name}>{s.name}</option>
                    ))}
                  </select>
                </Field>
              )}
              <Field label="Kind">
                <select className="input text-xs" value={newKind} onChange={(e) => setNewKind(e.target.value as VaultSecretKind)}>
                  <option value="Text">Text / Password / Token</option>
                  <option value="File">File / Cert / Private Key</option>
                  <option value="KeyValue">KeyValue Pairs</option>
                  <option value="Template">Config Template</option>
                </select>
              </Field>
            </div>

            <div className="grid gap-2 sm:grid-cols-2">
              <Field label="Secret Name" hint="Letters, digits, underscores, dots, dashes.">
                <input
                  className="input font-mono text-xs"
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                  placeholder="db_password"
                />
              </Field>
              <Field label="Post-Rotation Hook">
                <select className="input text-xs" value={newHook} onChange={(e) => setNewHook(e.target.value as VaultRotationHook)}>
                  <option value="None">None (atomic RAM tmpfs update only)</option>
                  <option value="SigHup">Signal SIGHUP</option>
                  <option value="Restart">Restart container</option>
                  <option value="Recreate">Recreate stack</option>
                </select>
              </Field>
            </div>

            {/* Built-in Generator Bar */}
            <div className="flex flex-wrap items-center gap-2 rounded-lg border border-ink-800 bg-ink-900/50 p-2">
              <span className="font-medium text-slate-300">Generate:</span>
              <select className="input w-auto py-1 text-xs" value={genType} onChange={(e) => setGenType(e.target.value)}>
                <option value="password">Password (32 chars)</option>
                <option value="token">URL-safe Token</option>
                <option value="hex">256-bit Hex</option>
                <option value="base64">256-bit Base64</option>
                <option value="uuid">UUID v7</option>
                <option value="ecdsa-p256">ECDSA P-256 Key (PEM)</option>
                <option value="ecdsa-p384">ECDSA P-384 Key (PEM)</option>
                <option value="rsa-2048">RSA 2048 Key (PEM)</option>
                <option value="rsa-4096">RSA 4096 Key (PEM)</option>
              </select>
              <button type="button" className="btn-ghost px-2.5 py-1 text-xs" onClick={() => void handleGenerate()}>
                <Icon name="wand" className="h-3.5 w-3.5" /> Generate
              </button>
              {newKind === 'File' && (
                <label className="btn-ghost ml-auto cursor-pointer px-2.5 py-1 text-xs">
                  <Icon name="upload" className="h-3.5 w-3.5" /> Upload file
                  <input
                    type="file"
                    className="hidden"
                    onChange={(e) => {
                      const f = e.target.files?.[0];
                      if (!f) return;
                      const r = new FileReader();
                      r.onload = () => {
                        const text = String(r.result ?? '');
                        setNewValue(text);
                        void handleValidateDraft(newKind, text);
                      };
                      r.readAsText(f);
                    }}
                  />
                </label>
              )}
            </div>

            {newKind === 'KeyValue' ? (
              <div className="space-y-1.5">
                {newKvRows.map((row, idx) => (
                  <div key={idx} className="flex gap-2">
                    <input
                      className="input flex-1 font-mono text-xs"
                      placeholder="KEY"
                      value={row.k}
                      onChange={(e) => setNewKvRows((p) => p.map((r, i) => (i === idx ? { ...r, k: e.target.value } : r)))}
                    />
                    <input
                      className="input flex-1 font-mono text-xs"
                      placeholder="VALUE"
                      value={row.v}
                      onChange={(e) => setNewKvRows((p) => p.map((r, i) => (i === idx ? { ...r, v: e.target.value } : r)))}
                    />
                  </div>
                ))}
                <button
                  type="button"
                  className="btn-ghost px-2 py-0.5 text-[11px]"
                  onClick={() => setNewKvRows((p) => [...p, { k: '', v: '' }])}
                >
                  + Add pair
                </button>
              </div>
            ) : (
              <Field
                label={newKind === 'Template' ? 'Template Content (use {{ vault "SECRET_NAME" }})' : 'Secret Value'}
              >
                <textarea
                  className="input h-32 font-mono text-xs"
                  value={newValue}
                  onChange={(e) => setNewValue(e.target.value)}
                  onBlur={() => void handleValidateDraft(newKind, newValue)}
                  placeholder={newKind === 'Template' ? 'password={{ vault "db_password" }}' : 'Enter secret value…'}
                />
              </Field>
            )}

            {genPublicKey && (
              <div className="rounded border border-ink-800 bg-ink-950 p-2">
                <div className="mb-1 flex items-center justify-between text-[10px] uppercase text-slate-400">
                  <span>Generated Public Key (copy safely)</span>
                  <button
                    type="button"
                    className="text-accent hover:underline"
                    onClick={() => {
                      void navigator.clipboard?.writeText(genPublicKey);
                      notify('Copied public key', 'success');
                    }}
                  >
                    Copy public key
                  </button>
                </div>
                <pre className="max-h-20 overflow-auto font-mono text-[10px] text-slate-300">{genPublicKey}</pre>
              </div>
            )}

            {validationResult && (
              <div className="rounded border border-ink-800 bg-ink-900/50 p-2 text-[11px]">
                {validationResult.errors.map((e, idx) => (
                  <div key={idx} className="text-red-300">{e}</div>
                ))}
                {validationResult.warnings.map((w, idx) => (
                  <div key={idx} className="text-amber-300">{w}</div>
                ))}
                {validationResult.certificate?.isCertificate && (
                  <div className="text-emerald-300">
                    X.509 Certificate: {validationResult.certificate.subject} (expires {formatExactTimestamp(validationResult.certificate.notAfter ?? '')})
                  </div>
                )}
              </div>
            )}

            <div className="grid gap-2 sm:grid-cols-3">
              <Field label="Description">
                <input className="input text-xs" value={newDescription} onChange={(e) => setNewDescription(e.target.value)} />
              </Field>
              <Field label="Tags (comma separated)">
                <input className="input text-xs" value={newTags} onChange={(e) => setNewTags(e.target.value)} placeholder="prod, db" />
              </Field>
              <Field label="Expiry Date (optional)">
                <input type="date" className="input text-xs" value={newExpiresAt} onChange={(e) => setNewExpiresAt(e.target.value)} />
              </Field>
            </div>
            <Field label="Rotation Reminder Interval (days, optional)">
              <input
                type="number"
                className="input w-36 text-xs"
                value={newRotationDays}
                onChange={(e) => setNewRotationDays(e.target.value)}
                placeholder="90"
              />
            </Field>

            <div className="flex justify-end gap-2 pt-2">
              <button type="button" className="btn-ghost" onClick={() => setCreateOpen(false)}>Cancel</button>
              <button
                type="button"
                className="btn-primary"
                disabled={createBusy || !newName.trim() || !effectiveCreateValue}
                onClick={() => void handleCreateSecret()}
              >
                {createBusy && <Icon name="loader" className="h-3.5 w-3.5 animate-spin" />}
                {createBusy ? 'Saving…' : 'Create Encrypted Secret'}
              </button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
}
