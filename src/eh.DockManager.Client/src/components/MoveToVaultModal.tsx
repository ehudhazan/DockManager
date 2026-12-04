// File: src/eh.DockManager.Client/src/components/MoveToVaultModal.tsx
import { useCallback, useEffect, useMemo, useState } from 'react';
import { api } from '../api';
import { Icon } from '../icons';
import type {
  AnalyzedEnvVar,
  StackAnalyzeResult,
  StackMigrateItemRequest,
  StackMigrateResult
} from '../types';
import { Modal, StatusPill, classNames, type Notify } from '../ui';
import { detectPlaintextEnvHints } from './vaultHelpers';

export { detectPlaintextEnvHints };

interface DraftMigrationRow {
  item: AnalyzedEnvVar;
  selected: boolean;
  vaultAction: 'create' | 'link_existing';
  secretName: string;
  scope: 'stack' | 'global';
  existingSecretId: number | null;
  mode: 'file_env' | 'mount' | 'env_bridge';
  fileEnvKey: string;
  targetPath: string;
  envVarName: string;
}

export function MoveToVaultModal({
  open,
  onClose,
  initialStackName,
  isExistingStack,
  initialYaml,
  initialEnv,
  onApplied,
  notify
}: {
  open: boolean;
  onClose: () => void;
  initialStackName?: string;
  isExistingStack: boolean;
  initialYaml: string;
  initialEnv?: string;
  onApplied: (res: StackMigrateResult) => void;
  notify: Notify;
}) {
  const [loading, setLoading] = useState(false);
  const [analysis, setAnalysis] = useState<StackAnalyzeResult | null>(null);
  const [rows, setRows] = useState<DraftMigrationRow[]>([]);
  const [showNonSecret, setShowNonSecret] = useState(false);
  const [preview, setPreview] = useState<StackMigrateResult | null>(null);
  const [previewBusy, setPreviewBusy] = useState(false);
  const [applyBusy, setApplyBusy] = useState(false);
  const [deployNow, setDeployNow] = useState(false);
  const [diffTab, setDiffTab] = useState<'yaml' | 'env'>('yaml');

  const loadAnalysis = useCallback(async () => {
    setLoading(true);
    setPreview(null);
    try {
      const res = await api.vault.analyzeStack({
        stackName: initialStackName,
        yaml: initialYaml,
        envContent: initialEnv ?? null
      });
      setAnalysis(res);
      setRows(
        res.items.map((item) => ({
          item,
          selected: item.isLikelySecret || item.isLegacyVaultRef,
          vaultAction: item.alreadyInVault && item.existingSecretId ? 'link_existing' : 'create',
          secretName: item.suggestedSecretName,
          scope: (item.suggestedScope === 'global' ? 'global' : 'stack') as 'stack' | 'global',
          existingSecretId: item.existingSecretId ?? null,
          mode: (item.suggestedMode === 'file_env' || item.suggestedMode === 'env_bridge'
            ? item.suggestedMode
            : 'mount') as 'file_env' | 'mount' | 'env_bridge',
          fileEnvKey: item.fileEnvKey ?? `${item.key}_FILE`,
          targetPath: item.suggestedTargetPath,
          envVarName: item.key
        }))
      );
    } catch (err) {
      notify((err as Error).message, 'error');
    } finally {
      setLoading(false);
    }
  }, [initialStackName, initialYaml, initialEnv, notify]);

  useEffect(() => {
    if (open) void loadAnalysis();
  }, [open, loadAnalysis]);

  const visibleRows = useMemo(
    () => rows.filter((r) => showNonSecret || r.item.isLikelySecret || r.item.isLegacyVaultRef || r.selected),
    [rows, showNonSecret]
  );

  const selectedCount = useMemo(() => rows.filter((r) => r.selected).length, [rows]);

  const buildRequestItems = (): StackMigrateItemRequest[] =>
    rows
      .filter((r) => r.selected)
      .map((r) => ({
        serviceName: r.item.serviceName,
        key: r.item.key,
        sourceLocation: r.item.sourceLocation,
        mode: r.mode,
        vaultAction: r.vaultAction,
        secretName: r.secretName.trim() || r.item.suggestedSecretName,
        scope: r.scope,
        existingSecretId: r.vaultAction === 'link_existing' ? r.existingSecretId : null,
        fileEnvKey: r.mode === 'file_env' ? r.fileEnvKey : null,
        targetPath: r.targetPath,
        envVarName: r.mode === 'env_bridge' ? r.envVarName : null
      }));

  const runPreview = async () => {
    if (selectedCount === 0) return;
    setPreviewBusy(true);
    try {
      const res = await api.vault.migrateStack({
        stackName: analysis?.stackName || initialStackName,
        isExistingStack,
        yaml: initialYaml,
        envContent: initialEnv,
        previewOnly: true,
        deployNow: false,
        items: buildRequestItems()
      });
      setPreview(res);
    } catch (err) {
      notify((err as Error).message, 'error');
    } finally {
      setPreviewBusy(false);
    }
  };

  const applyMigration = async () => {
    if (selectedCount === 0) return;
    setApplyBusy(true);
    try {
      const res = await api.vault.migrateStack({
        stackName: analysis?.stackName || initialStackName,
        isExistingStack,
        yaml: initialYaml,
        envContent: initialEnv,
        previewOnly: false,
        deployNow: isExistingStack && deployNow,
        items: buildRequestItems()
      });
      notify(
        `Migrated ${selectedCount} env var(s): ${res.secretsCreated} created, ${res.secretsLinked} linked, ${res.bindingsWritten} binding(s).`,
        'success'
      );
      onApplied(res);
      onClose();
    } catch (err) {
      notify((err as Error).message, 'error');
    } finally {
      setApplyBusy(false);
    }
  };

  if (!open) return null;

  return (
    <Modal title="Move Env Vars to Vault" onClose={onClose} wide>
      <div className="min-w-0 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-ink-800 bg-ink-900/60 px-3 py-2 text-xs">
          <div className="min-w-0">
            <span className="font-semibold text-slate-100">
              {analysis?.stackName || initialStackName || 'Draft stack'}
            </span>
            <span className="text-slate-400">
              {' '}· {rows.filter((r) => r.item.isLikelySecret).length} probable secret(s) detected out of {rows.length}{' '}
              env var(s)
            </span>
          </div>
          <label className="inline-flex cursor-pointer items-center gap-1.5 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={showNonSecret}
              onChange={(e) => setShowNonSecret(e.target.checked)}
            />
            Show non-secret env vars
          </label>
        </div>

        {analysis?.vaultSealed && (
          <div className="rounded-lg border border-red-800/60 bg-red-950/40 px-3 py-2 text-xs text-red-200">
            <Icon name="lockKeyhole" className="mr-1.5 inline h-3.5 w-3.5" /> Vault is currently sealed. Unseal it in{' '}
            <code>#vault</code> before applying migrations.
          </div>
        )}

        {loading ? (
          <div className="py-8 text-center text-xs text-slate-400">Scanning Compose YAML and .env variables…</div>
        ) : visibleRows.length === 0 ? (
          <div className="rounded-lg border border-ink-800 bg-ink-950/60 p-6 text-center text-xs text-slate-400">
            No candidate plaintext secret environment variables detected. Toggle "Show non-secret env vars" above to
            migrate any variable anyway.
          </div>
        ) : (
          <div className="max-h-72 space-y-2 overflow-y-auto pr-1">
            {rows.map((row, idx) => {
              const visible = showNonSecret || row.item.isLikelySecret || row.item.isLegacyVaultRef || row.selected;
              if (!visible) return null;
              const updateRow = (patch: Partial<DraftMigrationRow>) =>
                setRows((prev) => prev.map((r, i) => (i === idx ? { ...r, ...patch } : r)));

              return (
                <div
                  key={`${row.item.serviceName}:${row.item.key}:${idx}`}
                  className={classNames(
                    'rounded-lg border p-2.5 text-xs transition-colors',
                    row.selected
                      ? 'border-accent/40 bg-ink-900/80'
                      : 'border-ink-800/80 bg-ink-950/40 opacity-75'
                  )}
                >
                  <div className="flex flex-wrap items-start gap-2">
                    <input
                      type="checkbox"
                      className="mt-0.5"
                      checked={row.selected}
                      onChange={(e) => updateRow({ selected: e.target.checked })}
                      aria-label={`Select ${row.item.key}`}
                    />
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <code className="font-mono font-semibold text-slate-100">{row.item.key}</code>
                        <span className="badge border border-ink-700 bg-ink-800 text-[10px] text-slate-300">
                          {row.item.serviceName}
                        </span>
                        {row.item.isLegacyVaultRef && <StatusPill status="Legacy VAULT ref" dot={false} />}
                        {row.item.alreadyInVault && <StatusPill status="In Vault" dot={false} />}
                        <span className="font-mono text-[10px] text-slate-500">{row.item.maskedPreview}</span>
                      </div>
                      <div className="text-[11px] text-slate-400">{row.item.classificationReason}</div>
                    </div>
                  </div>

                  {row.selected && (
                    <div className="mt-2 grid gap-2 pl-6 sm:grid-cols-2 lg:grid-cols-4">
                      <div>
                        <label className="mb-0.5 block text-[10px] uppercase text-slate-400">Vault Action</label>
                        <select
                          className="input py-1 text-xs"
                          value={row.vaultAction}
                          onChange={(e) => updateRow({ vaultAction: e.target.value as 'create' | 'link_existing' })}
                        >
                          <option value="create">Create new secret</option>
                          <option value="link_existing">Link existing secret</option>
                        </select>
                      </div>

                      {row.vaultAction === 'create' ? (
                        <div>
                          <label className="mb-0.5 block text-[10px] uppercase text-slate-400">Secret Name &amp; Scope</label>
                          <div className="flex gap-1">
                            <input
                              className="input min-w-0 flex-1 py-1 font-mono text-xs"
                              value={row.secretName}
                              onChange={(e) => updateRow({ secretName: e.target.value })}
                            />
                            <select
                              className="input w-20 py-1 text-xs"
                              value={row.scope}
                              onChange={(e) => updateRow({ scope: e.target.value as 'stack' | 'global' })}
                            >
                              <option value="stack">Stack</option>
                              <option value="global">Global</option>
                            </select>
                          </div>
                        </div>
                      ) : (
                        <div>
                          <label className="mb-0.5 block text-[10px] uppercase text-slate-400">Existing Vault Secret</label>
                          <select
                            className="input py-1 text-xs"
                            value={row.existingSecretId ?? ''}
                            onChange={(e) => {
                              const id = Number(e.target.value) || null;
                              const found = analysis?.existingVaultSecrets.find((s) => s.id === id);
                              updateRow({
                                existingSecretId: id,
                                secretName: found?.name ?? row.secretName,
                                scope: found?.scope === 'global' ? 'global' : 'stack'
                              });
                            }}
                          >
                            <option value="">Select secret…</option>
                            {(analysis?.existingVaultSecrets ?? []).map((s) => (
                              <option key={s.id} value={s.id}>
                                {s.scope === 'global' ? `global:${s.name}` : `${s.stackName}:${s.name}`}
                              </option>
                            ))}
                          </select>
                        </div>
                      )}

                      <div>
                        <label className="mb-0.5 block text-[10px] uppercase text-slate-400">Delivery Mode</label>
                        <select
                          className="input py-1 text-xs"
                          value={row.mode}
                          onChange={(e) => updateRow({ mode: e.target.value as 'file_env' | 'mount' | 'env_bridge' })}
                        >
                          <option value="file_env">*_FILE convention ({row.fileEnvKey})</option>
                          <option value="env_bridge">--vault-exec bridge ({row.item.key})</option>
                          <option value="mount">Secret file mount only</option>
                        </select>
                      </div>

                      <div>
                        <label className="mb-0.5 block text-[10px] uppercase text-slate-400">
                          {row.mode === 'file_env' ? '*_FILE Env Key' : 'Target Mount Path'}
                        </label>
                        <input
                          className="input py-1 font-mono text-xs"
                          value={row.mode === 'file_env' ? row.fileEnvKey : row.targetPath}
                          onChange={(e) =>
                            row.mode === 'file_env'
                              ? updateRow({ fileEnvKey: e.target.value })
                              : updateRow({ targetPath: e.target.value })
                          }
                        />
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}

        <div className="flex flex-wrap items-center gap-2 border-t border-ink-800 pt-3">
          <button
            type="button"
            className="btn-ghost px-3 py-1.5 text-xs"
            disabled={selectedCount === 0 || previewBusy}
            onClick={() => void runPreview()}
          >
            <Icon name="eye" className="h-3.5 w-3.5" /> {previewBusy ? 'Generating diff…' : 'Preview diff'}
          </button>

          {isExistingStack && (
            <label className="inline-flex cursor-pointer items-center gap-1.5 text-xs text-slate-300">
              <input type="checkbox" checked={deployNow} onChange={(e) => setDeployNow(e.target.checked)} />
              Deploy / Recreate affected containers immediately
            </label>
          )}

          <div className="ml-auto flex items-center gap-2">
            <button type="button" className="btn-ghost px-3 py-1.5 text-xs" onClick={onClose}>
              Cancel
            </button>
            <button
              type="button"
              className="btn-primary px-3 py-1.5 text-xs"
              disabled={selectedCount === 0 || applyBusy || !!analysis?.vaultSealed}
              onClick={() => void applyMigration()}
            >
              <Icon name="wand" className="h-3.5 w-3.5" />{' '}
              {applyBusy ? 'Migrating…' : `Move ${selectedCount} secret(s) to Vault`}
            </button>
          </div>
        </div>

        {preview && (
          <div className="space-y-2 rounded-lg border border-ink-800 bg-ink-950 p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
                <button
                  type="button"
                  onClick={() => setDiffTab('yaml')}
                  className={classNames(
                    'rounded px-2 py-0.5',
                    diffTab === 'yaml' ? 'bg-accent-muted text-white' : 'text-slate-400 hover:text-slate-200'
                  )}
                >
                  compose.yaml diff
                </button>
                <button
                  type="button"
                  onClick={() => setDiffTab('env')}
                  className={classNames(
                    'rounded px-2 py-0.5',
                    diffTab === 'env' ? 'bg-accent-muted text-white' : 'text-slate-400 hover:text-slate-200'
                  )}
                >
                  .env diff
                </button>
              </div>
              {preview.validationIssues.length > 0 && (
                <span className="text-[11px] text-amber-300">
                  {preview.validationIssues.length} schema note(s)
                </span>
              )}
            </div>
            <div className="grid gap-2 sm:grid-cols-2">
              <div className="min-w-0">
                <div className="mb-1 text-[10px] uppercase text-slate-500">Before</div>
                <pre className="max-h-52 overflow-auto rounded border border-ink-800 bg-ink-900/60 p-2 font-mono text-[11px] text-slate-400">
                  {(diffTab === 'yaml' ? preview.beforeYaml : preview.beforeEnv) || '(empty)'}
                </pre>
              </div>
              <div className="min-w-0">
                <div className="mb-1 text-[10px] uppercase text-emerald-400">After (Vault-secured)</div>
                <pre className="max-h-52 overflow-auto rounded border border-emerald-900/50 bg-ink-900/80 p-2 font-mono text-[11px] text-emerald-200">
                  {(diffTab === 'yaml' ? preview.afterYaml : preview.afterEnv) || '(empty)'}
                </pre>
              </div>
            </div>
          </div>
        )}
      </div>
    </Modal>
  );
}
