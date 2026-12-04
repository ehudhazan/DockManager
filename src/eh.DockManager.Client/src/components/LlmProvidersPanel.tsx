// File: src/eh.DockManager.Client/src/components/LlmProvidersPanel.tsx
import { useCallback, useEffect, useState } from 'react';
import { api } from '../api';
import { Icon } from '../icons';
import type { LlmProviderInfo, LlmProviderKind } from '../types';
import { ConfirmButton, EmptyState, Field, Section, StatusPill, Toggle, type Notify } from '../ui';

const PROVIDER_DEFAULTS: Record<LlmProviderKind, { baseUrl: string; model: string }> = {
  OpenAI: { baseUrl: 'https://api.openai.com/v1', model: 'gpt-4o-mini' },
  Anthropic: { baseUrl: 'https://api.anthropic.com/v1', model: 'claude-3-5-sonnet-latest' },
  Gemini: { baseUrl: 'https://generativelanguage.googleapis.com/v1beta', model: 'gemini-2.5-flash' },
  OpenRouter: { baseUrl: 'https://openrouter.ai/api/v1', model: 'openai/gpt-4o-mini' },
  LiteLLM: { baseUrl: 'http://localhost:4000/v1', model: 'gpt-4o-mini' },
  Ollama: { baseUrl: 'http://localhost:11434', model: 'llama3.1' },
  Bedrock: { baseUrl: '', model: 'anthropic.claude-3-5-sonnet-20241022-v2:0' }
};

export function LlmProvidersPanel({
  notify,
  showMcpSnippet = true
}: {
  notify: Notify;
  showMcpSnippet?: boolean;
}) {
  const [providers, setProviders] = useState<LlmProviderInfo[]>([]);
  const [loading, setLoading] = useState(true);
  const [editingId, setEditingId] = useState<number | null>(null);
  const [name, setName] = useState('Default AI');
  const [kind, setKind] = useState<LlmProviderKind>('OpenAI');
  const [baseUrl, setBaseUrl] = useState(PROVIDER_DEFAULTS.OpenAI.baseUrl);
  const [model, setModel] = useState(PROVIDER_DEFAULTS.OpenAI.model);
  const [region, setRegion] = useState('us-east-1');
  const [accessKeyId, setAccessKeyId] = useState('');
  const [secretKey, setSecretKey] = useState('');
  const [sessionToken, setSessionToken] = useState('');
  const [apiKey, setApiKey] = useState('');
  const [isDefault, setIsDefault] = useState(true);
  const [enabled, setEnabled] = useState(true);
  const [allowToolExecution, setAllowToolExecution] = useState(true);
  const [mcpScopeCap, setMcpScopeCap] = useState('*:read');
  const [maxToolSteps, setMaxToolSteps] = useState(5);
  const [saving, setSaving] = useState(false);
  const [testingId, setTestingId] = useState<number | null>(null);

  const load = useCallback(async () => {
    try {
      setProviders(await api.aiProviders());
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      setLoading(false);
    }
  }, [notify]);

  useEffect(() => {
    void load();
  }, [load]);

  const resetForm = (nextKind: LlmProviderKind = 'OpenAI') => {
    setEditingId(null);
    setName(nextKind);
    setKind(nextKind);
    setBaseUrl(PROVIDER_DEFAULTS[nextKind].baseUrl);
    setModel(PROVIDER_DEFAULTS[nextKind].model);
    setRegion('us-east-1');
    setAccessKeyId('');
    setSecretKey('');
    setSessionToken('');
    setApiKey('');
    setIsDefault(providers.length === 0);
    setEnabled(true);
    setAllowToolExecution(true);
    setMcpScopeCap('*:read');
    setMaxToolSteps(5);
  };

  const editProvider = (p: LlmProviderInfo) => {
    const k = (p.kind as LlmProviderKind) in PROVIDER_DEFAULTS ? (p.kind as LlmProviderKind) : 'OpenAI';
    setEditingId(p.id);
    setName(p.name);
    setKind(k);
    setBaseUrl(p.baseUrl ?? PROVIDER_DEFAULTS[k].baseUrl);
    setModel(p.model);
    setRegion(p.region ?? 'us-east-1');
    setAccessKeyId(p.accessKeyId ?? '');
    setSecretKey('');
    setSessionToken('');
    setApiKey('');
    setIsDefault(p.isDefault);
    setEnabled(p.enabled);
    setAllowToolExecution(p.allowToolExecution);
    setMcpScopeCap(p.mcpScopeCap ?? '*:read');
    setMaxToolSteps(p.maxToolSteps ?? 5);
  };

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      await api.saveAiProvider({
        id: editingId,
        name: name.trim(),
        kind,
        baseUrl: baseUrl.trim() || null,
        model: model.trim(),
        region: kind === 'Bedrock' ? region.trim() : null,
        accessKeyId: kind === 'Bedrock' ? accessKeyId.trim() || null : null,
        apiKey: apiKey.trim() || null,
        secretKey: kind === 'Bedrock' ? secretKey.trim() || null : null,
        sessionToken: kind === 'Bedrock' ? sessionToken.trim() || null : null,
        isDefault,
        enabled,
        allowToolExecution,
        mcpScopeCap: mcpScopeCap.trim() || '*:read',
        maxToolSteps
      });
      notify('AI provider saved (secrets encrypted at rest).', 'success');
      resetForm(kind);
      await load();
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      setSaving(false);
    }
  };

  const testProvider = async (id: number) => {
    setTestingId(id);
    try {
      const res = await api.testAiProvider(id);
      notify(`${res.message} (${res.latencyMs}ms)`, res.ok ? 'success' : 'error');
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      setTestingId(null);
    }
  };

  const origin = typeof window !== 'undefined' ? window.location.origin : 'https://dock.lan';
  const claudeSnippet = JSON.stringify(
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
        description="Configure cloud, self-hosted, or AWS Bedrock models for the built-in contextual AI assistant (Ctrl/⌘+J). All API keys and AWS secrets are encrypted with AES-256-GCM at rest."
      >
        <div className="grid gap-4 lg:grid-cols-2">
          <div className="space-y-2">
            {loading ? (
              <div className="text-xs text-slate-400">Loading AI providers…</div>
            ) : providers.length === 0 ? (
              <EmptyState
                icon="bot"
                title="No LLM providers connected"
                hint="Add OpenAI, Anthropic, Gemini, OpenRouter, LiteLLM, Ollama, or Amazon Bedrock on the right."
              />
            ) : (
              providers.map((p) => (
                <div key={p.id} className="rounded-lg border border-ink-700 bg-ink-900/50 p-3 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-slate-100">{p.name}</span>
                      <StatusPill status={p.kind} dot={false} />
                      {p.isDefault && <StatusPill status="Default" dot={false} />}
                      <StatusPill status={p.enabled ? 'Active' : 'Disabled'} />
                    </div>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        disabled={testingId === p.id}
                        onClick={() => void testProvider(p.id)}
                        className="btn-ghost px-2 py-1 text-[11px]"
                      >
                        {testingId === p.id ? 'Testing…' : 'Test'}
                      </button>
                      <button type="button" onClick={() => editProvider(p)} className="btn-ghost px-2 py-1 text-[11px]">
                        Edit
                      </button>
                      <ConfirmButton
                        label="Delete"
                        onConfirm={async () => {
                          await api.deleteAiProvider(p.id);
                          notify(`Deleted provider ${p.name}.`, 'info');
                          await load();
                        }}
                      />
                    </div>
                  </div>
                  <div className="mt-1.5 flex flex-wrap gap-x-3 gap-y-1 text-[11px] text-slate-400">
                    <span className="min-w-0 break-all">Model: <span className="font-mono text-slate-200">{p.model}</span></span>
                    {p.region && <span>Region: <span className="font-mono">{p.region}</span></span>}
                    <span className="min-w-0 break-all">MCP cap: <span className="font-mono">{p.mcpScopeCap}</span></span>
                    <span>{p.hasApiKey || p.hasSecretKey ? 'Credentials encrypted ✓' : 'No secret stored'}</span>
                  </div>
                </div>
              ))
            )}
          </div>

          <form onSubmit={save} className="space-y-3 rounded-lg border border-ink-700 bg-ink-900/40 p-3">
            <div className="flex items-center justify-between">
              <div className="text-xs font-semibold text-slate-200">
                {editingId ? `Edit Provider #${editingId}` : 'Add LLM Connection'}
              </div>
              {editingId && (
                <button type="button" onClick={() => resetForm()} className="text-[11px] text-accent hover:underline">
                  New provider
                </button>
              )}
            </div>

            <div className="grid gap-2 sm:grid-cols-2">
              <Field label="Provider Kind">
                <select
                  value={kind}
                  onChange={(e) => {
                    const next = e.target.value as LlmProviderKind;
                    setKind(next);
                    if (!editingId) {
                      setBaseUrl(PROVIDER_DEFAULTS[next].baseUrl);
                      setModel(PROVIDER_DEFAULTS[next].model);
                      setName(next);
                    }
                  }}
                  className="input text-xs"
                >
                  {(Object.keys(PROVIDER_DEFAULTS) as LlmProviderKind[]).map((k) => (
                    <option key={k} value={k}>
                      {k}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="Display Name">
                <input className="input text-xs" value={name} onChange={(e) => setName(e.target.value)} required />
              </Field>
            </div>

            <div className="grid gap-2 sm:grid-cols-2">
              <Field label="Model ID">
                <input className="input font-mono text-xs" value={model} onChange={(e) => setModel(e.target.value)} required />
              </Field>
              {kind === 'Bedrock' ? (
                <Field label="AWS Region">
                  <input className="input font-mono text-xs" value={region} onChange={(e) => setRegion(e.target.value)} placeholder="us-east-1" />
                </Field>
              ) : (
                <Field label="Base URL">
                  <input className="input font-mono text-xs" value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} />
                </Field>
              )}
            </div>

            {kind === 'Bedrock' ? (
              <div className="grid gap-2 sm:grid-cols-2">
                <Field label="AWS Access Key ID" hint="Leave blank if using Bedrock Bearer API Key">
                  <input className="input font-mono text-xs" value={accessKeyId} onChange={(e) => setAccessKeyId(e.target.value)} placeholder="AKIA…" />
                </Field>
                <Field label="AWS Secret Access Key" hint={editingId ? 'Blank keeps existing' : undefined}>
                  <input type="password" className="input font-mono text-xs" value={secretKey} onChange={(e) => setSecretKey(e.target.value)} />
                </Field>
                <Field label="Bedrock Bearer API Key (optional)" hint="Alternative to IAM SigV4">
                  <input type="password" className="input font-mono text-xs" value={apiKey} onChange={(e) => setApiKey(e.target.value)} />
                </Field>
                <Field label="AWS Session Token (STS, optional)">
                  <input type="password" className="input font-mono text-xs" value={sessionToken} onChange={(e) => setSessionToken(e.target.value)} />
                </Field>
              </div>
            ) : (
              <Field label="API Key" hint={editingId ? 'Leave blank to keep stored key' : kind === 'Ollama' ? 'Optional for local Ollama' : undefined}>
                <input type="password" className="input font-mono text-xs" value={apiKey} onChange={(e) => setApiKey(e.target.value)} />
              </Field>
            )}

            <div className="grid gap-2 sm:grid-cols-2">
              <Field label="MCP Tool Scope Cap" hint="e.g. *:read or stacks:read,stacks:write">
                <input className="input font-mono text-xs" value={mcpScopeCap} onChange={(e) => setMcpScopeCap(e.target.value)} />
              </Field>
              <Field label="Max Tool Steps (1-10)">
                <input
                  type="number"
                  min={1}
                  max={10}
                  className="input text-xs"
                  value={maxToolSteps}
                  onChange={(e) => setMaxToolSteps(Math.max(1, Math.min(10, Number(e.target.value) || 5)))}
                />
              </Field>
            </div>

            <div className="flex flex-wrap gap-4 pt-1 text-xs text-slate-300">
              <label className="flex cursor-pointer items-center gap-2">
                <Toggle checked={enabled} onChange={setEnabled} label="Enabled" />
                <span>Enabled</span>
              </label>
              <label className="flex cursor-pointer items-center gap-2">
                <Toggle checked={isDefault} onChange={setIsDefault} label="Default model" />
                <span>Default model</span>
              </label>
              <label className="flex cursor-pointer items-center gap-2">
                <Toggle checked={allowToolExecution} onChange={setAllowToolExecution} label="Allow MCP tools" />
                <span>Allow MCP tools</span>
              </label>
            </div>

            <button type="submit" disabled={saving} className="btn-primary text-xs">
              {saving ? 'Saving…' : editingId ? 'Update Provider' : 'Save Provider'}
            </button>
          </form>
        </div>
      </Section>

      {showMcpSnippet && (
        <Section
          title="External MCP Client Setup"
          description="Connect Claude Desktop, Cursor, VS Code Copilot, or any Streamable HTTP MCP agent using a scoped Bearer token from MCP API Keys above."
        >
          <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
            <pre className="min-w-0 w-full flex-1 overflow-x-auto rounded-lg border border-ink-700 bg-ink-950/70 p-3 font-mono text-[11px] text-slate-200">
              {claudeSnippet}
            </pre>
            <button
              type="button"
              onClick={() => {
                void navigator.clipboard?.writeText(claudeSnippet);
                notify('MCP client config copied to clipboard.', 'success');
              }}
              className="btn-ghost shrink-0 text-xs"
            >
              <Icon name="copy" className="h-3.5 w-3.5" />
              Copy
            </button>
          </div>
        </Section>
      )}
    </div>
  );
}
