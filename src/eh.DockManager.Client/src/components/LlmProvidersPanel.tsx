// File: src/eh.DockManager.Client/src/components/LlmProvidersPanel.tsx
import { useCallback, useEffect, useMemo, useState } from 'react';
import { api } from '../api';
import { Icon } from '../icons';
import type { AiModelOption, AiProviderTestResult, LlmProviderInfo, LlmProviderKind } from '../types';
import {
  Callout,
  classNames,
  ConfirmButton,
  EmptyState,
  Field,
  Modal,
  Section,
  StatusPill,
  Toggle,
  type Notify
} from '../ui';
import { ScopeMatrixEditor } from './ScopeMatrixEditor';
import { splitScopeTokens } from './scopeUtils';

interface ProviderMeta {
  kind: LlmProviderKind;
  label: string;
  tagline: string;
  defaultBaseUrl: string;
  modelPlaceholder: string;
  keylessModels?: boolean;
}

const PROVIDER_CATALOG: ProviderMeta[] = [
  {
    kind: 'Anthropic',
    label: 'Anthropic',
    tagline: 'Claude models via x-api-key',
    defaultBaseUrl: 'https://api.anthropic.com',
    modelPlaceholder: 'e.g. claude-sonnet-5-5'
  },
  {
    kind: 'OpenAI',
    label: 'OpenAI',
    tagline: 'OpenAI API or compatible endpoint',
    defaultBaseUrl: 'https://api.openai.com/v1',
    modelPlaceholder: 'e.g. gpt-6.2-sol'
  },
  {
    kind: 'Gemini',
    label: 'Google Gemini',
    tagline: 'Google AI Studio / Gemini REST API',
    defaultBaseUrl: 'https://generativelanguage.googleapis.com',
    modelPlaceholder: 'e.g. gemini-3.8-flash'
  },
  {
    kind: 'OpenRouter',
    label: 'OpenRouter',
    tagline: 'Unified multi-model routing gateway',
    defaultBaseUrl: 'https://openrouter.ai/api/v1',
    modelPlaceholder: 'e.g. anthropic/claude-sonnet-5-5',
    keylessModels: true
  },
  {
    kind: 'Bedrock',
    label: 'Amazon Bedrock',
    tagline: 'AWS IAM SigV4 or Bedrock API Key',
    defaultBaseUrl: '',
    modelPlaceholder: 'e.g. global.anthropic.claude-sonnet-5-5'
  },
  {
    kind: 'Ollama',
    label: 'Ollama',
    tagline: 'Local or LAN self-hosted models',
    defaultBaseUrl: 'http://localhost:11434',
    modelPlaceholder: 'e.g. llama3.2',
    keylessModels: true
  },
  {
    kind: 'LiteLLM',
    label: 'LiteLLM',
    tagline: 'Self-hosted OpenAI-compatible proxy',
    defaultBaseUrl: 'http://localhost:4000/v1',
    modelPlaceholder: 'e.g. claude-sonnet-5-5'
  }
];

const PROVIDER_MAP = Object.fromEntries(PROVIDER_CATALOG.map((p) => [p.kind, p])) as Record<LlmProviderKind, ProviderMeta>;

const COMMON_AWS_REGIONS = [
  'us-east-1',
  'us-west-2',
  'eu-west-1',
  'eu-central-1',
  'ap-southeast-1',
  'ap-northeast-1'
];

function formatContextLength(ctx?: number | null): string | null {
  if (!ctx || ctx <= 0) return null;
  if (ctx >= 1_000_000) return `${(ctx / 1_000_000).toFixed(ctx % 1_000_000 === 0 ? 0 : 1)}M ctx`;
  if (ctx >= 1_000) return `${Math.round(ctx / 1_000)}k ctx`;
  return `${ctx} ctx`;
}

export function LlmProvidersPanel({
  notify,
  showMcpSnippet = true,
  createSignal = 0,
  onProvidersChanged
}: {
  notify: Notify;
  showMcpSnippet?: boolean;
  createSignal?: number;
  onProvidersChanged?: (providers: LlmProviderInfo[]) => void;
}) {
  const [providers, setProviders] = useState<LlmProviderInfo[]>([]);
  const [loading, setLoading] = useState(true);
  const [testingId, setTestingId] = useState<number | null>(null);
  const [defaultBusyId, setDefaultBusyId] = useState<number | null>(null);
  const [testResults, setTestResults] = useState<Record<number, AiProviderTestResult>>({});
  const [editorState, setEditorState] = useState<{ open: boolean; provider: LlmProviderInfo | null }>({
    open: false,
    provider: null
  });

  const load = useCallback(async () => {
    try {
      const list = await api.aiProviders();
      setProviders(list);
      onProvidersChanged?.(list);
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      setLoading(false);
    }
  }, [notify, onProvidersChanged]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (createSignal > 0) {
      setEditorState({ open: true, provider: null });
    }
  }, [createSignal]);

  const testProvider = async (id: number) => {
    setTestingId(id);
    try {
      const res = await api.testAiProvider(id);
      setTestResults((prev) => ({ ...prev, [id]: res }));
      notify(`${res.message} (${res.latencyMs}ms)`, res.ok ? 'success' : 'error');
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      setTestingId(null);
    }
  };

  const setAsDefault = async (p: LlmProviderInfo) => {
    setDefaultBusyId(p.id);
    try {
      await api.saveAiProvider({
        id: p.id,
        name: p.name,
        kind: p.kind,
        baseUrl: p.baseUrl ?? null,
        model: p.model,
        region: p.region ?? null,
        accessKeyId: p.accessKeyId ?? null,
        isDefault: true,
        enabled: true,
        allowToolExecution: p.allowToolExecution,
        mcpScopeCap: p.mcpScopeCap ?? '*:read',
        maxToolSteps: p.maxToolSteps ?? 5
      });
      notify(`${p.name} set as default provider.`, 'success');
      await load();
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      setDefaultBusyId(null);
    }
  };

  const origin = typeof window !== 'undefined' ? window.location.origin : 'https://dock.lan';
  const mcpSnippet = JSON.stringify(
    {
      mcpServers: {
        dockmanager: {
          type: 'http',
          url: `${origin}/mcp`,
          headers: { Authorization: 'Bearer ehdm_YOUR_SCOPED_TOKEN' }
        }
      }
    },
    null,
    2
  );

  return (
    <div className="space-y-4">
      <Section
        title="AI & LLM Connections (BYOK)"
        description="Connect Anthropic, OpenAI, Google Gemini, OpenRouter, Amazon Bedrock, Ollama, or LiteLLM. All API keys and AWS secrets are encrypted with AES-256-GCM at rest."
        actions={
          <button
            type="button"
            className="btn-primary text-xs"
            onClick={() => setEditorState({ open: true, provider: null })}
          >
            <Icon name="plus" className="h-3.5 w-3.5" /> Add Provider
          </button>
        }
      >
        {loading ? (
          <div className="text-xs text-slate-400">Loading AI providers…</div>
        ) : providers.length === 0 ? (
          <EmptyState
            icon="bot"
            title="No LLM providers connected"
            hint="Connect Anthropic, OpenAI, Google Gemini, OpenRouter, Amazon Bedrock, Ollama, or LiteLLM to power DockManager's contextual AI Assistant."
            action={
              <button
                type="button"
                className="btn-primary text-xs"
                onClick={() => setEditorState({ open: true, provider: null })}
              >
                <Icon name="plus" className="h-4 w-4" /> Add LLM Provider
              </button>
            }
          />
        ) : (
          <div className="grid gap-3 xl:grid-cols-2">
            {providers.map((p) => {
              const lastTest = testResults[p.id];
              const scopeTokens = splitScopeTokens(p.mcpScopeCap ?? '*:read');
              return (
                <div
                  key={p.id}
                  className="flex min-w-0 flex-col justify-between gap-3 rounded-xl border border-ink-700 bg-ink-900/50 p-3.5 text-xs"
                >
                  <div className="min-w-0 space-y-2">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                        <span className="truncate text-sm font-semibold text-slate-100">{p.name}</span>
                        <StatusPill status={p.kind} dot={false} />
                        {p.isDefault && <StatusPill status="Default" dot={false} />}
                        <StatusPill status={p.enabled ? 'Active' : 'Disabled'} />
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5">
                        {!p.isDefault && (
                          <button
                            type="button"
                            disabled={defaultBusyId === p.id}
                            onClick={() => void setAsDefault(p)}
                            className="btn-ghost px-2 py-1 text-[11px]"
                            title="Set as default provider"
                          >
                            {defaultBusyId === p.id && <Icon name="loader" className="h-3 w-3 animate-spin" />}
                            {defaultBusyId === p.id ? 'Saving…' : 'Set Default'}
                          </button>
                        )}
                        <button
                          type="button"
                          disabled={testingId === p.id}
                          onClick={() => void testProvider(p.id)}
                          className="btn-ghost px-2 py-1 text-[11px]"
                        >
                          <Icon name={testingId === p.id ? 'refreshCw' : 'zap'} className={classNames('h-3.5 w-3.5', testingId === p.id && 'animate-spin')} />
                          {testingId === p.id ? 'Testing…' : 'Test'}
                        </button>
                        <button
                          type="button"
                          onClick={() => setEditorState({ open: true, provider: p })}
                          className="btn-ghost px-2 py-1 text-[11px]"
                        >
                          <Icon name="pencil" className="h-3.5 w-3.5" /> Edit
                        </button>
                        <ConfirmButton
                          label="Delete"
                          onConfirm={async () => {
                            try {
                              await api.deleteAiProvider(p.id);
                              notify(`Deleted provider ${p.name}.`, 'info');
                              await load();
                            } catch (err) {
                              notify(err instanceof Error ? err.message : String(err), 'error');
                            }
                          }}
                        />
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-slate-400">
                      <span className="min-w-0 break-all">
                        Model:{' '}
                        <code className="rounded bg-ink-950/70 px-1.5 py-0.5 font-mono text-slate-100">{p.model}</code>
                      </span>
                      {p.region && (
                        <span>
                          Region: <code className="font-mono text-slate-300">{p.region}</code>
                        </span>
                      )}
                      {p.baseUrl && (
                        <span className="min-w-0 break-all">
                          Endpoint: <code className="font-mono text-slate-300">{p.baseUrl}</code>
                        </span>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                      <span
                        className={classNames(
                          'inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px]',
                          p.hasApiKey || p.hasSecretKey
                            ? 'border-emerald-800/60 bg-emerald-950/40 text-emerald-300'
                            : 'border-ink-700 bg-ink-950/40 text-slate-400'
                        )}
                      >
                        <Icon name="lock" className="h-3 w-3" />
                        {p.hasApiKey || p.hasSecretKey ? 'Credentials encrypted' : 'No secret stored'}
                      </span>
                      <span className="rounded border border-ink-700 bg-ink-950/40 px-1.5 py-0.5 text-[10px] text-slate-300">
                        {p.allowToolExecution ? `MCP tools · max ${p.maxToolSteps ?? 5} steps` : 'Chat only (no tools)'}
                      </span>
                      {p.allowToolExecution &&
                        scopeTokens.slice(0, 4).map((tok) => (
                          <span
                            key={tok}
                            className="max-w-full break-all rounded bg-ink-950/80 px-1.5 py-0.5 font-mono text-[10px] text-accent"
                          >
                            {tok}
                          </span>
                        ))}
                      {p.allowToolExecution && scopeTokens.length > 4 && (
                        <span className="text-[10px] text-slate-400">+{scopeTokens.length - 4} more</span>
                      )}
                    </div>

                    {lastTest && (
                      <div
                        className={classNames(
                          'rounded-lg border px-2.5 py-1.5 text-[11px] break-words',
                          lastTest.ok
                            ? 'border-emerald-800/60 bg-emerald-950/30 text-emerald-200'
                            : 'border-red-900/60 bg-red-950/30 text-red-200'
                        )}
                      >
                        {lastTest.message} ({lastTest.latencyMs}ms)
                      </div>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </Section>

      {showMcpSnippet && (
        <Section
          title="External MCP Client Setup"
          description="Connect external coding or operations agents directly to DockManager's JSON-RPC 2.0 Streamable HTTP MCP server using a scoped Bearer token."
        >
          <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
            <pre className="min-w-0 w-full flex-1 overflow-x-auto rounded-lg border border-ink-700 bg-ink-950/70 p-3 font-mono text-[11px] text-slate-200">
              {mcpSnippet}
            </pre>
            <button
              type="button"
              onClick={() => {
                void navigator.clipboard?.writeText(mcpSnippet);
                notify('MCP client config copied to clipboard.', 'success');
              }}
              className="btn-ghost shrink-0 text-xs"
            >
              <Icon name="copy" className="h-3.5 w-3.5" /> Copy
            </button>
          </div>
        </Section>
      )}

      {editorState.open && (
        <ProviderEditorModal
          provider={editorState.provider}
          hasExistingProviders={providers.length > 0}
          notify={notify}
          onClose={() => setEditorState({ open: false, provider: null })}
          onSaved={async () => {
            setEditorState({ open: false, provider: null });
            await load();
          }}
        />
      )}
    </div>
  );
}

function ProviderEditorModal({
  provider,
  hasExistingProviders,
  notify,
  onClose,
  onSaved
}: {
  provider: LlmProviderInfo | null;
  hasExistingProviders: boolean;
  notify: Notify;
  onClose: () => void;
  onSaved: () => Promise<void>;
}) {
  const initialKind: LlmProviderKind =
    provider && (provider.kind as LlmProviderKind) in PROVIDER_MAP
      ? (provider.kind as LlmProviderKind)
      : 'Anthropic';

  const [kind, setKind] = useState<LlmProviderKind>(initialKind);
  const [name, setName] = useState(provider?.name ?? '');
  const [baseUrl, setBaseUrl] = useState(provider?.baseUrl ?? PROVIDER_MAP[initialKind].defaultBaseUrl);
  const [region, setRegion] = useState(provider?.region ?? 'us-east-1');
  const [bedrockAuthMode, setBedrockAuthMode] = useState<'sigv4' | 'bearer'>(
    provider?.hasApiKey && !provider?.accessKeyId && !provider?.hasSecretKey ? 'bearer' : 'sigv4'
  );
  const [accessKeyId, setAccessKeyId] = useState(provider?.accessKeyId ?? '');
  const [secretKey, setSecretKey] = useState('');
  const [sessionToken, setSessionToken] = useState('');
  const [apiKey, setApiKey] = useState('');
  const [showApiKey, setShowApiKey] = useState(false);
  const [showSecretKey, setShowSecretKey] = useState(false);

  const [model, setModel] = useState(provider?.model ?? '');
  const [models, setModels] = useState<AiModelOption[]>([]);
  const [modelsSource, setModelsSource] = useState<string | null>(null);
  const [modelsError, setModelsError] = useState<string | null>(null);
  const [loadingModels, setLoadingModels] = useState(false);
  const [modelSearch, setModelSearch] = useState('');
  const [highlightedIdx, setHighlightedIdx] = useState(0);

  const [enabled, setEnabled] = useState(provider?.enabled ?? true);
  const [isDefault, setIsDefault] = useState(provider?.isDefault ?? !hasExistingProviders);
  const [allowToolExecution, setAllowToolExecution] = useState(provider?.allowToolExecution ?? true);
  const [mcpScopeCap, setMcpScopeCap] = useState(provider?.mcpScopeCap ?? '*:read');
  const [maxToolSteps, setMaxToolSteps] = useState(provider?.maxToolSteps ?? 5);

  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<AiProviderTestResult | null>(null);
  const [saving, setSaving] = useState(false);

  const meta = PROVIDER_MAP[kind];
  const isEditing = Boolean(provider?.id);

  const handleSelectKind = (nextKind: LlmProviderKind) => {
    const prevDefault = PROVIDER_MAP[kind].defaultBaseUrl;
    setKind(nextKind);
    if (!baseUrl.trim() || baseUrl === prevDefault) {
      setBaseUrl(PROVIDER_MAP[nextKind].defaultBaseUrl);
    }
    setModels([]);
    setModelsError(null);
    setModelsSource(null);
    setModelSearch('');
    setTestResult(null);
  };

  const buildProbePayload = useCallback(() => ({
    id: provider?.id ?? null,
    kind,
    baseUrl: baseUrl.trim() || null,
    model: model.trim() || null,
    region: kind === 'Bedrock' ? region.trim() : null,
    accessKeyId: kind === 'Bedrock' && bedrockAuthMode === 'sigv4' ? accessKeyId.trim() || null : null,
    apiKey:
      kind === 'Bedrock'
        ? bedrockAuthMode === 'bearer'
          ? apiKey.trim() || null
          : null
        : apiKey.trim() || null,
    secretKey: kind === 'Bedrock' && bedrockAuthMode === 'sigv4' ? secretKey.trim() || null : null,
    sessionToken: kind === 'Bedrock' && bedrockAuthMode === 'sigv4' ? sessionToken.trim() || null : null
  }), [provider?.id, kind, baseUrl, model, region, bedrockAuthMode, accessKeyId, apiKey, secretKey, sessionToken]);

  const loadModels = useCallback(async () => {
    setLoadingModels(true);
    setModelsError(null);
    try {
      const res = await api.listAiModels(buildProbePayload());
      if (res.ok) {
        setModels(res.models);
        setModelsSource(res.source ?? null);
        setHighlightedIdx(0);
        if (res.models.length === 0) {
          setModelsError('Provider returned 0 models. Enter a Model ID manually or check your filters/URL.');
        }
      } else {
        setModels([]);
        setModelsError(res.error ?? 'Failed to load models from provider.');
      }
    } catch (err) {
      setModels([]);
      setModelsError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoadingModels(false);
    }
  }, [buildProbePayload]);

  // Auto-load models when editing the initial saved provider or when selecting a keyless catalog provider (OpenRouter/Ollama).
  useEffect(() => {
    if ((isEditing && kind === initialKind) || PROVIDER_MAP[kind].keylessModels) {
      void loadModels();
    }
    // Intentionally triggered on initial mount or kind change only when keyless/editing
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [kind, isEditing, initialKind]);

  const filteredModels = useMemo(() => {
    const tokens = modelSearch
      .trim()
      .toLowerCase()
      .split(/\s+/)
      .filter(Boolean);
    if (tokens.length === 0) return models;
    return models.filter((m) => {
      const hay = `${m.id} ${m.displayName ?? ''} ${m.ownedBy ?? ''} ${m.details ?? ''}`.toLowerCase();
      return tokens.every((t) => hay.includes(t));
    });
  }, [models, modelSearch]);

  const runDraftTest = async () => {
    if (!model.trim()) {
      notify('Select or enter a Model ID before testing connection.', 'error');
      return;
    }
    setTesting(true);
    setTestResult(null);
    try {
      const res = await api.testAiProviderDraft(buildProbePayload());
      setTestResult(res);
      notify(`${res.message} (${res.latencyMs}ms)`, res.ok ? 'success' : 'error');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setTestResult({ ok: false, latencyMs: 0, model: model.trim(), message: msg });
      notify(msg, 'error');
    } finally {
      setTesting(false);
    }
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) {
      notify('Enter a display name for this provider.', 'error');
      return;
    }
    if (!model.trim()) {
      notify('Select a model from the list or enter a Model ID.', 'error');
      return;
    }
    setSaving(true);
    try {
      await api.saveAiProvider({
        id: provider?.id ?? null,
        name: name.trim(),
        kind,
        baseUrl: baseUrl.trim() || null,
        model: model.trim(),
        region: kind === 'Bedrock' ? region.trim() || 'us-east-1' : null,
        accessKeyId: kind === 'Bedrock' && bedrockAuthMode === 'sigv4' ? accessKeyId.trim() || null : null,
        apiKey:
          kind === 'Bedrock'
            ? bedrockAuthMode === 'bearer'
              ? apiKey.trim() || null
              : null
            : apiKey.trim() || null,
        secretKey: kind === 'Bedrock' && bedrockAuthMode === 'sigv4' ? secretKey.trim() || null : null,
        sessionToken: kind === 'Bedrock' && bedrockAuthMode === 'sigv4' ? sessionToken.trim() || null : null,
        isDefault,
        enabled,
        allowToolExecution,
        mcpScopeCap: mcpScopeCap.trim() || '*:read',
        maxToolSteps
      });
      notify(
        isEditing ? `Updated provider ${name.trim()}.` : `Saved provider ${name.trim()} (secrets encrypted at rest).`,
        'success'
      );
      await onSaved();
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal
      title={isEditing ? `Edit LLM Provider · ${provider?.name}` : 'Add LLM Provider'}
      wide
      onClose={onClose}
    >
      <form onSubmit={handleSave} className="space-y-4">
        {/* Step 1: Provider & Identity */}
        <div className="space-y-2.5 rounded-xl border border-ink-800 bg-ink-900/40 p-3.5">
          <div className="text-xs font-semibold text-slate-100">1. Provider &amp; Identity</div>
          <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-3 lg:grid-cols-4">
            {PROVIDER_CATALOG.map((item) => {
              const selected = kind === item.kind;
              return (
                <button
                  key={item.kind}
                  type="button"
                  onClick={() => handleSelectKind(item.kind)}
                  className={classNames(
                    'flex min-w-0 flex-col items-start rounded-lg border px-2.5 py-2 text-left transition-colors',
                    selected
                      ? 'border-accent bg-accent-muted/35 text-slate-100'
                      : 'border-ink-800 bg-ink-950/60 text-slate-300 hover:border-ink-600 hover:bg-ink-900'
                  )}
                >
                  <span className="truncate text-xs font-semibold">{item.label}</span>
                  <span className="mt-0.5 line-clamp-2 text-[10px] text-slate-400">{item.tagline}</span>
                </button>
              );
            })}
          </div>
          <Field label="Display Name" hint="Label shown in the AI Assistant drawer and usage reports.">
            <input
              className="input text-xs"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={`e.g. Production ${meta.label}`}
              required
            />
          </Field>
        </div>

        {/* Step 2: Connection & Credentials (MUST precede Model ID) */}
        <div className="space-y-3 rounded-xl border border-ink-800 bg-ink-900/40 p-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="text-xs font-semibold text-slate-100">2. Connection &amp; Credentials</div>
              <div className="text-[11px] text-slate-400">
                Configure endpoint and authentication first so DockManager can fetch your live model catalog below.
              </div>
            </div>
            {(provider?.hasApiKey || provider?.hasSecretKey) && (
              <span className="inline-flex items-center gap-1 rounded border border-emerald-800/60 bg-emerald-950/40 px-2 py-0.5 text-[10px] text-emerald-300">
                <Icon name="lock" className="h-3 w-3" /> Encrypted credentials stored
              </span>
            )}
          </div>

          {kind === 'Bedrock' ? (
            <div className="space-y-3">
              <div className="grid gap-2.5 sm:grid-cols-2">
                <Field label="AWS Region">
                  <div className="flex gap-1.5">
                    <select
                      aria-label="Quick AWS Region"
                      className="input w-36 text-xs"
                      value={COMMON_AWS_REGIONS.includes(region) ? region : 'custom'}
                      onChange={(e) => {
                        if (e.target.value !== 'custom') setRegion(e.target.value);
                      }}
                    >
                      {COMMON_AWS_REGIONS.map((r) => (
                        <option key={r} value={r}>
                          {r}
                        </option>
                      ))}
                      <option value="custom">Custom…</option>
                    </select>
                    <input
                      className="input min-w-0 flex-1 font-mono text-xs"
                      value={region}
                      onChange={(e) => setRegion(e.target.value)}
                      placeholder="us-east-1"
                    />
                  </div>
                </Field>

                <div>
                  <div className="mb-1 text-xs font-medium text-slate-300">Bedrock Authentication</div>
                  <div className="inline-flex w-full rounded-lg border border-ink-700 bg-ink-950/70 p-0.5 text-xs">
                    <button
                      type="button"
                      onClick={() => setBedrockAuthMode('sigv4')}
                      className={classNames(
                        'flex-1 rounded-md px-2.5 py-1.5 font-medium transition-colors',
                        bedrockAuthMode === 'sigv4'
                          ? 'bg-accent-muted text-accent-soft'
                          : 'text-slate-400 hover:text-slate-200'
                      )}
                    >
                      IAM Keys (SigV4)
                    </button>
                    <button
                      type="button"
                      onClick={() => setBedrockAuthMode('bearer')}
                      className={classNames(
                        'flex-1 rounded-md px-2.5 py-1.5 font-medium transition-colors',
                        bedrockAuthMode === 'bearer'
                          ? 'bg-accent-muted text-accent-soft'
                          : 'text-slate-400 hover:text-slate-200'
                      )}
                    >
                      Bedrock API Key
                    </button>
                  </div>
                </div>
              </div>

              {bedrockAuthMode === 'sigv4' ? (
                <div className="grid gap-2.5 sm:grid-cols-2">
                  <Field label="AWS Access Key ID">
                    <input
                      className="input font-mono text-xs"
                      value={accessKeyId}
                      onChange={(e) => setAccessKeyId(e.target.value)}
                      placeholder="AKIA…"
                      autoComplete="off"
                    />
                  </Field>
                  <Field
                    label="AWS Secret Access Key"
                    hint={isEditing && provider?.hasSecretKey ? 'Leave blank to keep stored secret' : undefined}
                  >
                    <div className="relative">
                      <input
                        type={showSecretKey ? 'text' : 'password'}
                        className="input pr-9 font-mono text-xs"
                        value={secretKey}
                        onChange={(e) => setSecretKey(e.target.value)}
                        placeholder={isEditing && provider?.hasSecretKey ? '•••••••• (saved encrypted)' : ''}
                        autoComplete="new-password"
                      />
                      <button
                        type="button"
                        onClick={() => setShowSecretKey((s) => !s)}
                        className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200"
                        aria-label={showSecretKey ? 'Hide secret key' : 'Show secret key'}
                      >
                        <Icon name={showSecretKey ? 'eyeOff' : 'eye'} className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </Field>
                  <div className="sm:col-span-2">
                    <Field label="AWS Session Token (STS, optional)">
                      <input
                        type="password"
                        className="input font-mono text-xs"
                        value={sessionToken}
                        onChange={(e) => setSessionToken(e.target.value)}
                        autoComplete="new-password"
                      />
                    </Field>
                  </div>
                </div>
              ) : (
                <Field
                  label="Bedrock Bearer API Key"
                  hint={isEditing && provider?.hasApiKey ? 'Leave blank to keep stored key' : undefined}
                >
                  <div className="relative">
                    <input
                      type={showApiKey ? 'text' : 'password'}
                      className="input pr-9 font-mono text-xs"
                      value={apiKey}
                      onChange={(e) => setApiKey(e.target.value)}
                      placeholder={isEditing && provider?.hasApiKey ? '•••••••• (saved encrypted)' : 'ABSK…'}
                      autoComplete="new-password"
                    />
                    <button
                      type="button"
                      onClick={() => setShowApiKey((s) => !s)}
                      className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200"
                      aria-label={showApiKey ? 'Hide API key' : 'Show API key'}
                    >
                      <Icon name={showApiKey ? 'eyeOff' : 'eye'} className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </Field>
              )}

              <details className="rounded-lg border border-ink-800/80 bg-ink-950/40 px-3 py-2 text-xs">
                <summary className="cursor-pointer font-medium text-slate-300">
                  Custom Bedrock Endpoint URL (optional)
                </summary>
                <div className="mt-2">
                  <Field label="Base URL Override" hint="Leave blank for standard AWS regional endpoints.">
                    <input
                      className="input font-mono text-xs"
                      value={baseUrl}
                      onChange={(e) => setBaseUrl(e.target.value)}
                      placeholder={`https://bedrock-runtime.${region || 'us-east-1'}.amazonaws.com`}
                    />
                  </Field>
                </div>
              </details>
            </div>
          ) : (
            <div className="grid gap-2.5 sm:grid-cols-2">
              <Field
                label="Base URL"
                hint={
                  baseUrl !== meta.defaultBaseUrl ? (
                    <button
                      type="button"
                      onClick={() => setBaseUrl(meta.defaultBaseUrl)}
                      className="text-accent hover:underline"
                    >
                      Reset to {meta.defaultBaseUrl}
                    </button>
                  ) : undefined
                }
              >
                <input
                  className="input font-mono text-xs"
                  value={baseUrl}
                  onChange={(e) => setBaseUrl(e.target.value)}
                  placeholder={meta.defaultBaseUrl}
                />
              </Field>

              <Field
                label="API Key"
                hint={
                  isEditing && provider?.hasApiKey
                    ? 'Saved encrypted — leave blank to keep'
                    : kind === 'Ollama'
                      ? 'Optional for local Ollama'
                      : undefined
                }
              >
                <div className="relative">
                  <input
                    type={showApiKey ? 'text' : 'password'}
                    className="input pr-9 font-mono text-xs"
                    value={apiKey}
                    onChange={(e) => setApiKey(e.target.value)}
                    placeholder={
                      isEditing && provider?.hasApiKey
                        ? '•••••••• (saved encrypted)'
                        : kind === 'Ollama'
                          ? '(optional)'
                          : 'Paste provider API key…'
                    }
                    autoComplete="new-password"
                  />
                  <button
                    type="button"
                    onClick={() => setShowApiKey((s) => !s)}
                    className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200"
                    aria-label={showApiKey ? 'Hide API key' : 'Show API key'}
                  >
                    <Icon name={showApiKey ? 'eyeOff' : 'eye'} className="h-3.5 w-3.5" />
                  </button>
                </div>
              </Field>
            </div>
          )}
        </div>

        {/* Step 3: Model Selection (AFTER connection & credential settings!) */}
        <div className="space-y-2.5 rounded-xl border border-ink-800 bg-ink-900/40 p-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="text-xs font-semibold text-slate-100">3. Model Selection</div>
              <div className="text-[11px] text-slate-400">
                Fetch live models using the connection above, search by ID or name, or enter a custom Model ID.
              </div>
            </div>
            <button
              type="button"
              disabled={loadingModels}
              onClick={() => void loadModels()}
              className="btn-ghost px-2.5 py-1.5 text-xs"
            >
              <Icon name="refreshCw" className={classNames('h-3.5 w-3.5', loadingModels && 'animate-spin')} />
              {loadingModels ? 'Loading models…' : 'Load Models'}
            </button>
          </div>

          <Field label="Selected / Custom Model ID">
            <input
              className="input font-mono text-xs"
              value={model}
              onChange={(e) => setModel(e.target.value)}
              placeholder={meta.modelPlaceholder}
              required
            />
          </Field>

          {modelsError && (
            <Callout tone="warn" title="Model catalog unavailable">
              {modelsError} Fix credentials/URL above and click <strong>Load Models</strong>, or enter any Model ID directly above.
            </Callout>
          )}

          {models.length > 0 && (
            <div className="space-y-2 rounded-lg border border-ink-800 bg-ink-950/60 p-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="relative min-w-0 flex-1">
                  <Icon
                    name="search"
                    className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400"
                  />
                  <input
                    className="input pl-8 text-xs"
                    placeholder="Search models by ID, name, or provider…"
                    value={modelSearch}
                    onChange={(e) => {
                      setModelSearch(e.target.value);
                      setHighlightedIdx(0);
                    }}
                    onKeyDown={(e) => {
                      if (filteredModels.length === 0) return;
                      if (e.key === 'ArrowDown') {
                        e.preventDefault();
                        setHighlightedIdx((i) => Math.min(filteredModels.length - 1, i + 1));
                      } else if (e.key === 'ArrowUp') {
                        e.preventDefault();
                        setHighlightedIdx((i) => Math.max(0, i - 1));
                      } else if (e.key === 'Enter') {
                        e.preventDefault();
                        const chosen = filteredModels[highlightedIdx] ?? filteredModels[0];
                        if (chosen) setModel(chosen.id);
                      }
                    }}
                    aria-label="Search loaded models"
                  />
                </div>
                <span className="text-[11px] text-slate-400">
                  {filteredModels.length} / {models.length} models
                </span>
              </div>

              <div className="max-h-56 space-y-1 overflow-y-auto pr-0.5">
                {filteredModels.length === 0 ? (
                  <div className="py-4 text-center text-xs text-slate-400">
                    No models match "{modelSearch}".
                  </div>
                ) : (
                  filteredModels.map((m, idx) => {
                    const isSelected = model.trim() === m.id;
                    const isHighlighted = idx === highlightedIdx;
                    const ctxLabel = formatContextLength(m.contextLength);
                    return (
                      <button
                        key={m.id}
                        type="button"
                        onClick={() => setModel(m.id)}
                        className={classNames(
                          'flex w-full items-start justify-between gap-2 rounded-lg border px-2.5 py-2 text-left text-xs transition-colors',
                          isSelected
                            ? 'border-accent bg-accent-muted/35 text-slate-100'
                            : isHighlighted
                              ? 'border-ink-600 bg-ink-900/90 text-slate-200'
                              : 'border-transparent bg-ink-900/40 text-slate-300 hover:border-ink-700 hover:bg-ink-900'
                        )}
                      >
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-1.5">
                            {m.displayName && (
                              <span className="font-semibold text-slate-100">{m.displayName}</span>
                            )}
                            <code className="break-all font-mono text-[11px] text-accent">{m.id}</code>
                          </div>
                          {(m.ownedBy || ctxLabel || m.details) && (
                            <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[10px] text-slate-400">
                              {m.ownedBy && <span>{m.ownedBy}</span>}
                              {ctxLabel && (
                                <span className="rounded bg-ink-950/70 px-1.5 py-0.5 font-mono text-slate-300">
                                  {ctxLabel}
                                </span>
                              )}
                              {m.details && <span>{m.details}</span>}
                            </div>
                          )}
                        </div>
                        {isSelected && <Icon name="check" className="mt-0.5 h-4 w-4 shrink-0 text-accent" />}
                      </button>
                    );
                  })
                )}
              </div>

              {modelsSource && (
                <div className="truncate font-mono text-[10px] text-slate-500" title={modelsSource}>
                  Loaded from: {modelsSource}
                </div>
              )}
            </div>
          )}
        </div>

        {/* Step 4: Tool Permissions & Activation */}
        <div className="space-y-3 rounded-xl border border-ink-800 bg-ink-900/40 p-3.5">
          <div className="text-xs font-semibold text-slate-100">4. Tool Permissions &amp; Activation</div>
          <div className="flex flex-wrap gap-4 text-xs text-slate-200">
            <label className="flex cursor-pointer items-center gap-2">
              <Toggle checked={enabled} onChange={setEnabled} label="Enabled" />
              <span>Enabled</span>
            </label>
            <label className="flex cursor-pointer items-center gap-2">
              <Toggle checked={isDefault} onChange={setIsDefault} label="Default provider" />
              <span>Default provider</span>
            </label>
            <label className="flex cursor-pointer items-center gap-2">
              <Toggle checked={allowToolExecution} onChange={setAllowToolExecution} label="Allow MCP tools" />
              <span>Allow MCP tools</span>
            </label>
          </div>

          {allowToolExecution && (
            <div className="space-y-3 pt-1">
              <Field label="Max Tool Steps (1–10)" hint="Bounded by the organization cap in Guardrails & Limitations.">
                <input
                  type="number"
                  min={1}
                  max={10}
                  className="input w-32 text-xs"
                  value={maxToolSteps}
                  onChange={(e) => setMaxToolSteps(Math.max(1, Math.min(10, Number(e.target.value) || 5)))}
                />
              </Field>
              <ScopeMatrixEditor
                value={mcpScopeCap}
                onChange={setMcpScopeCap}
                includeVault={false}
                compact
                label="MCP Tool Scope Cap"
                hint="Upper permission ceiling for tool calls initiated through this LLM connection."
              />
            </div>
          )}
        </div>

        {testResult && (
          <div
            className={classNames(
              'rounded-xl border px-3 py-2 text-xs break-words',
              testResult.ok
                ? 'border-emerald-800/60 bg-emerald-950/35 text-emerald-200'
                : 'border-red-900/60 bg-red-950/35 text-red-200'
            )}
          >
            <strong>{testResult.ok ? 'Connection OK:' : 'Connection Failed:'}</strong> {testResult.message}
            {testResult.latencyMs > 0 ? ` (${testResult.latencyMs}ms)` : ''}
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-ink-800 pt-3">
          <button
            type="button"
            disabled={testing || !model.trim()}
            onClick={() => void runDraftTest()}
            className="btn-ghost text-xs"
          >
            <Icon name={testing ? 'refreshCw' : 'zap'} className={classNames('h-3.5 w-3.5', testing && 'animate-spin')} />
            {testing ? 'Testing…' : 'Test Connection'}
          </button>
          <div className="flex items-center gap-2">
            <button type="button" onClick={onClose} className="btn-ghost text-xs">
              Cancel
            </button>
            <button type="submit" disabled={saving} className="btn-primary text-xs">
              <Icon name={saving ? 'loader' : 'check'} className={classNames('h-3.5 w-3.5', saving && 'animate-spin')} />
              {saving ? 'Saving…' : isEditing ? 'Update Provider' : 'Save Provider'}
            </button>
          </div>
        </div>
      </form>
    </Modal>
  );
}
