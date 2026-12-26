// File: src/eh.DockManager.Client/src/components/AiSettingsView.tsx
import { useCallback, useEffect, useMemo, useState } from 'react';
import { api } from '../api';
import { Icon } from '../icons';
import type { AiGuardrailsConfig, AiToolDescriptor, AiUsageSummary, LlmProviderInfo, ViewKey } from '../types';
import { Callout, classNames, Field, formatNumber, PageHeader, Section, StatTile, Tabs, Toggle, type Notify } from '../ui';
import { AiUsagePanel } from './AiUsagePanel';
import { LlmProvidersPanel } from './LlmProvidersPanel';

const COMMON_HIGH_IMPACT_TOOLS = [
  'exec_command',
  'rollback_stack',
  'rollback_self_update',
  'restore_backup',
  'regenerate_certificate',
  'signal_host_process',
  'prune_unused_images',
  'prune_volumes',
  'remove_image',
  'remove_volume',
  'remove_network',
  'stack_action'
];

const FALLBACK_TOOLS: AiToolDescriptor[] = COMMON_HIGH_IMPACT_TOOLS.map((name) => ({
  name,
  resource: name.includes('stack') ? 'stack' : name.includes('exec') ? 'exec' : 'system',
  action: name.includes('remove') || name.includes('prune') || name.includes('restore') ? 'delete' : 'write',
  isDestructive: true,
  description: 'High-impact control-plane operation'
}));

const DEFAULT_GUARDRAILS: AiGuardrailsConfig = {
  enabled: true,
  allowNonAdminUsers: false,
  readOnlyMode: false,
  blockDestructiveTools: false,
  requireApprovalForWrites: true,
  requireTotpForDestructive: true,
  redactSecretsInPrompts: true,
  maxToolStepsCap: 5,
  maxMessagesPerConversation: 16,
  maxPromptChars: 8000,
  maxOutputTokensPerCall: 2048,
  dailyTokenBudgetOrg: 0,
  dailyTokenBudgetPerUser: 0,
  monthlyTokenBudgetOrg: 0,
  blockedTools: [],
  customSystemInstructions: null,
  blockCloudMetadataSsrf: true
};

export type AiSettingsTab = 'guardrails' | 'usage' | 'providers' | 'mcp';

export function AiSettingsView({
  notify,
  onNavigate,
  onOpenAi,
  onOpenAudit,
  activeTab,
  onTabChange
}: {
  notify: Notify;
  onNavigate: (view: ViewKey, extra?: { tab?: string }) => void;
  onOpenAi: (prompt?: string) => void;
  onOpenAudit: (opts?: { target?: string; category?: string; tab?: 'audit' | 'updates' }) => void;
  activeTab?: string;
  onTabChange?: (tab: AiSettingsTab) => void;
}) {
  const [localTab, setLocalTab] = useState<AiSettingsTab>('guardrails');
  const validTabs: readonly AiSettingsTab[] = ['guardrails', 'usage', 'providers', 'mcp'];
  const tab: AiSettingsTab = activeTab && (validTabs as readonly string[]).includes(activeTab)
    ? (activeTab as AiSettingsTab)
    : localTab;
  const setTab = (next: AiSettingsTab) => {
    setLocalTab(next);
    onTabChange?.(next);
  };
  const [guardrails, setGuardrails] = useState<AiGuardrailsConfig>(DEFAULT_GUARDRAILS);
  const [savedSnapshot, setSavedSnapshot] = useState<string>(JSON.stringify(DEFAULT_GUARDRAILS));
  const [providers, setProviders] = useState<LlmProviderInfo[]>([]);
  const [usageSummary, setUsageSummary] = useState<AiUsageSummary | null>(null);
  const [toolCatalog, setToolCatalog] = useState<AiToolDescriptor[]>(FALLBACK_TOOLS);
  const [toolFilter, setToolFilter] = useState<'highImpact' | 'all' | 'blocked'>('highImpact');
  const [toolSearch, setToolSearch] = useState('');
  const [customBlockedTool, setCustomBlockedTool] = useState('');
  const [createProviderSignal, setCreateProviderSignal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [g, p, u, t] = await Promise.all([
        api.aiGuardrails(),
        api.aiProviders(),
        api.aiUsage({ days: 30, limit: 1 }).catch(() => null),
        api.aiTools().catch(() => FALLBACK_TOOLS)
      ]);
      const normalized = { ...DEFAULT_GUARDRAILS, ...g, blockedTools: g.blockedTools ?? [] };
      setGuardrails(normalized);
      setSavedSnapshot(JSON.stringify(normalized));
      setProviders(p ?? []);
      setUsageSummary(u?.summary ?? null);
      if (t && t.length > 0) setToolCatalog(t);
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      setLoading(false);
    }
  }, [notify]);

  useEffect(() => {
    void load();
  }, [load]);

  const hasUnsavedChanges = useMemo(
    () => JSON.stringify(guardrails) !== savedSnapshot,
    [guardrails, savedSnapshot]
  );

  const toggleBlockedTool = (toolName: string) => {
    setGuardrails((prev) => {
      const exists = prev.blockedTools.some((t) => t.toLowerCase() === toolName.toLowerCase());
      const next = exists
        ? prev.blockedTools.filter((t) => t.toLowerCase() !== toolName.toLowerCase())
        : [...prev.blockedTools, toolName].sort((a, b) => a.localeCompare(b));
      return { ...prev, blockedTools: next };
    });
  };

  const addCustomTool = () => {
    const clean = customBlockedTool.trim();
    if (!clean) return;
    if (!guardrails.blockedTools.some((t) => t.toLowerCase() === clean.toLowerCase())) {
      setGuardrails((prev) => ({
        ...prev,
        blockedTools: [...prev.blockedTools, clean].sort((a, b) => a.localeCompare(b))
      }));
    }
    setCustomBlockedTool('');
  };

  const saveGuardrails = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      const saved = await api.saveAiGuardrails(guardrails);
      const normalized = { ...DEFAULT_GUARDRAILS, ...saved, blockedTools: saved.blockedTools ?? [] };
      setGuardrails(normalized);
      setSavedSnapshot(JSON.stringify(normalized));
      notify('AI guardrails & limitations saved (audited).', 'success');
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      setSaving(false);
    }
  };

  const filteredTools = useMemo(() => {
    const blockedSet = new Set(guardrails.blockedTools.map((t) => t.toLowerCase()));
    const highImpactSet = new Set(COMMON_HIGH_IMPACT_TOOLS.map((t) => t.toLowerCase()));
    const q = toolSearch.trim().toLowerCase();

    return toolCatalog.filter((tool) => {
      if (toolFilter === 'blocked' && !blockedSet.has(tool.name.toLowerCase())) return false;
      if (toolFilter === 'highImpact' && !tool.isDestructive && !highImpactSet.has(tool.name.toLowerCase())) return false;
      if (!q) return true;
      return `${tool.name} ${tool.resource} ${tool.action} ${tool.description}`.toLowerCase().includes(q);
    });
  }, [toolCatalog, toolFilter, toolSearch, guardrails.blockedTools]);

  const openAddProvider = () => {
    setTab('providers');
    setCreateProviderSignal((n) => n + 1);
  };

  const activeProviders = providers.filter((p) => p.enabled).length;
  const origin = typeof window !== 'undefined' ? window.location.origin : 'https://dock.lan';
  const mcpClientSnippet = JSON.stringify(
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
      <PageHeader
        eyebrow="Configure"
        title="AI Settings, Limitations & Guardrails"
        icon="sparkles"
        subtitle="Control organization-wide LLM safety guardrails, secret redaction, tool caps, BYOK model providers, and MCP client access."
        info="Every AI Assistant call enforces these server-side limits regardless of model prompts: master switch, RBAC role gating, read-only lock, destructive tool blocks, TOTP step-up, secret redaction, and hard step/character caps."
        actions={
          <>
            <button type="button" className="btn-primary text-xs" onClick={openAddProvider}>
              <Icon name="plus" className="h-4 w-4" /> Add Provider
            </button>
            <button type="button" className="btn-ghost text-xs" onClick={() => void load()}>
              <Icon name="refreshCw" className="h-4 w-4" /> Refresh
            </button>
          </>
        }
      />

      <div className="grid sm:grid-cols-2 lg:grid-cols-4">
        <StatTile
          label="AI Assistant Status"
          value={!guardrails.enabled ? 'Disabled' : guardrails.readOnlyMode ? 'Read-Only' : 'Active'}
          icon={!guardrails.enabled ? 'ban' : 'bot'}
          tone={!guardrails.enabled ? 'bad' : guardrails.readOnlyMode ? 'warn' : 'ok'}
          hint={guardrails.allowNonAdminUsers ? 'Admins & authorized Viewers' : 'Admins only'}
          onClick={() => setTab('guardrails')}
          compact
        />
        <StatTile
          label="Connected Providers"
          value={`${activeProviders} / ${providers.length}`}
          icon="plug"
          hint="Click to manage or add providers"
          onClick={() => setTab('providers')}
          compact
        />
        <StatTile
          label="30d Token Usage"
          value={usageSummary ? formatNumber(usageSummary.totalTokens) : '—'}
          icon="barChart"
          hint={
            usageSummary
              ? `${formatNumber(usageSummary.totalRequests)} reqs · ${formatNumber(usageSummary.promptTokens)} in / ${formatNumber(usageSummary.completionTokens)} out`
              : 'Click for usage report & CSV'
          }
          onClick={() => setTab('usage')}
          compact
        />
        <StatTile
          label="Safety & Limits"
          value={`${guardrails.blockedTools.length} blocked`}
          icon="shieldCheck"
          tone={guardrails.redactSecretsInPrompts ? 'ok' : 'warn'}
          hint={`${guardrails.maxToolStepsCap} steps · ${guardrails.maxOutputTokensPerCall.toLocaleString()} out tok`}
          onClick={() => setTab('guardrails')}
          compact
        />
      </div>

      <Tabs
        value={tab}
        onChange={setTab}
        tabs={[
          { key: 'guardrails', label: 'Guardrails & Limitations', icon: 'shieldCheck' },
          { key: 'usage', label: 'Usage & Tokens', icon: 'barChart' },
          {
            key: 'providers',
            label: 'LLM Providers (BYOK)',
            icon: 'bot',
            badge: <span className="badge border border-transparent bg-ink-800 text-slate-300">{providers.length}</span>
          },
          { key: 'mcp', label: 'External MCP & Audit', icon: 'keyRound' }
        ]}
      />

      {tab === 'guardrails' && (
        <form onSubmit={saveGuardrails} className="space-y-4">
          {!loading && providers.length === 0 && (
            <Callout tone="info" title="No LLM provider configured yet">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span>
                  Connect Anthropic, OpenAI, Google Gemini, OpenRouter, Amazon Bedrock, Ollama, or LiteLLM to enable the built-in AI Assistant.
                </span>
                <button type="button" onClick={openAddProvider} className="btn-primary px-2.5 py-1 text-xs">
                  <Icon name="plus" className="h-3.5 w-3.5" /> Add LLM Provider
                </button>
              </div>
            </Callout>
          )}

          <Section
            title="Execution Safety & Access Guardrails"
            description="Server-enforced boundaries evaluated before calling any external/local LLM and before running or queuing MCP tools."
          >
            {loading ? (
              <div className="text-xs text-slate-400">Loading AI guardrail policy…</div>
            ) : (
              <div className="grid gap-3 md:grid-cols-2">
                <label className="flex items-start justify-between gap-3 rounded-xl border border-ink-800 bg-ink-900/50 p-3">
                  <div>
                    <div className="text-xs font-semibold text-slate-100">Enable AI Assistant (Master Switch)</div>
                    <div className="text-[11px] text-slate-400">
                      Turn off to block all chat completions server-wide while keeping provider config intact.
                    </div>
                  </div>
                  <Toggle
                    checked={guardrails.enabled}
                    onChange={(v) => setGuardrails({ ...guardrails, enabled: v })}
                    label="Enable AI Assistant"
                  />
                </label>

                <label className="flex items-start justify-between gap-3 rounded-xl border border-ink-800 bg-ink-900/50 p-3">
                  <div>
                    <div className="text-xs font-semibold text-slate-100">Allow Non-Admin Users</div>
                    <div className="text-[11px] text-slate-400">
                      When off, only Admin accounts may chat; when on, Viewers are still bounded by their RBAC scopes.
                    </div>
                  </div>
                  <Toggle
                    checked={guardrails.allowNonAdminUsers}
                    onChange={(v) => setGuardrails({ ...guardrails, allowNonAdminUsers: v })}
                    label="Allow Non-Admin Users"
                  />
                </label>

                <label className="flex items-start justify-between gap-3 rounded-xl border border-ink-800 bg-ink-900/50 p-3">
                  <div>
                    <div className="text-xs font-semibold text-slate-100">Global Read-Only Lock</div>
                    <div className="text-[11px] text-slate-400">
                      Force all AI tool calls to strictly read/list operations; disables writes and deletes globally.
                    </div>
                  </div>
                  <Toggle
                    checked={guardrails.readOnlyMode}
                    onChange={(v) => setGuardrails({ ...guardrails, readOnlyMode: v })}
                    label="Global Read-Only Lock"
                  />
                </label>

                <label className="flex items-start justify-between gap-3 rounded-xl border border-ink-800 bg-ink-900/50 p-3">
                  <div>
                    <div className="text-xs font-semibold text-slate-100">Block Destructive Tools</div>
                    <div className="text-[11px] text-slate-400">
                      Hide and block delete operations, shell exec, stack/self rollbacks, restore_backup, and certificate regeneration.
                    </div>
                  </div>
                  <Toggle
                    checked={guardrails.blockDestructiveTools}
                    onChange={(v) => setGuardrails({ ...guardrails, blockDestructiveTools: v })}
                    label="Block Destructive Tools"
                  />
                </label>

                <label className="flex items-start justify-between gap-3 rounded-xl border border-ink-800 bg-ink-900/50 p-3">
                  <div>
                    <div className="text-xs font-semibold text-slate-100">Require Confirmation for Writes</div>
                    <div className="text-[11px] text-slate-400">
                      Pause every state-changing tool call for explicit human approval in the AI drawer.
                    </div>
                  </div>
                  <Toggle
                    checked={guardrails.requireApprovalForWrites}
                    onChange={(v) => setGuardrails({ ...guardrails, requireApprovalForWrites: v })}
                    label="Require Confirmation for Writes"
                  />
                </label>

                <label className="flex items-start justify-between gap-3 rounded-xl border border-ink-800 bg-ink-900/50 p-3">
                  <div>
                    <div className="text-xs font-semibold text-slate-100">Require 2FA TOTP Step-Up on Destructive Actions</div>
                    <div className="text-[11px] text-slate-400">
                      Demand a fresh 6-digit TOTP code before executing destructive AI-proposed actions.
                    </div>
                  </div>
                  <Toggle
                    checked={guardrails.requireTotpForDestructive}
                    onChange={(v) => setGuardrails({ ...guardrails, requireTotpForDestructive: v })}
                    label="Require TOTP Step-Up"
                  />
                </label>

                <label className="flex items-start justify-between gap-3 rounded-xl border border-ink-800 bg-ink-900/50 p-3">
                  <div>
                    <div className="text-xs font-semibold text-slate-100">Redact Secrets Before Sending to LLM</div>
                    <div className="text-[11px] text-slate-400">
                      Automatically scrub <code>ehdm_…</code>, API keys, <code>AKIA…</code>, Bearer headers, and PEM private keys from prompts and tool outputs.
                    </div>
                  </div>
                  <Toggle
                    checked={guardrails.redactSecretsInPrompts}
                    onChange={(v) => setGuardrails({ ...guardrails, redactSecretsInPrompts: v })}
                    label="Redact Secrets Before Sending"
                  />
                </label>

                <div className="flex items-start justify-between gap-3 rounded-xl border border-emerald-800/50 bg-emerald-950/20 p-3">
                  <div>
                    <div className="flex items-center gap-1.5 text-xs font-semibold text-emerald-300">
                      <Icon name="lock" className="h-3.5 w-3.5" /> Cloud Metadata SSRF Block
                    </div>
                    <div className="text-[11px] text-slate-400">
                      Mandatory protection: 169.254.x.x, link-local, and metadata.google.internal URLs are always blocked.
                    </div>
                  </div>
                  <span className="badge border border-emerald-700/60 bg-emerald-950/60 text-emerald-300">Always On</span>
                </div>
              </div>
            )}
          </Section>

          <Section
            title="Rate, Step & Context Limitations"
            description="Prevent runaway agent loops, token overspend, and oversized prompts."
          >
            <div className="grid gap-3 sm:grid-cols-3">
              <Field label="Max Tool Steps Cap (1–10)" hint="Upper cap overriding per-provider Max Tool Steps">
                <input
                  type="number"
                  min={1}
                  max={10}
                  className="input text-xs"
                  value={guardrails.maxToolStepsCap}
                  onChange={(e) =>
                    setGuardrails({
                      ...guardrails,
                      maxToolStepsCap: Math.max(1, Math.min(10, Number(e.target.value) || 5))
                    })
                  }
                />
              </Field>
              <Field label="Max Prompt Length (500–32,000 chars)" hint="Messages exceeding this limit are rejected">
                <input
                  type="number"
                  min={500}
                  max={32000}
                  step={500}
                  className="input text-xs"
                  value={guardrails.maxPromptChars}
                  onChange={(e) =>
                    setGuardrails({
                      ...guardrails,
                      maxPromptChars: Math.max(500, Math.min(32000, Number(e.target.value) || 8000))
                    })
                  }
                />
              </Field>
              <Field label="Conversation Window (4–40 turns)" hint="Recent messages kept per AI request">
                <input
                  type="number"
                  min={4}
                  max={40}
                  className="input text-xs"
                  value={guardrails.maxMessagesPerConversation}
                  onChange={(e) =>
                    setGuardrails({
                      ...guardrails,
                      maxMessagesPerConversation: Math.max(4, Math.min(40, Number(e.target.value) || 16))
                    })
                  }
                />
              </Field>
              <Field label="Max Output Tokens / Call (256–16,384)" hint="Completion cap sent to all LLM providers">
                <select
                  className="input text-xs"
                  value={guardrails.maxOutputTokensPerCall}
                  onChange={(e) =>
                    setGuardrails({
                      ...guardrails,
                      maxOutputTokensPerCall: Number(e.target.value) || 2048
                    })
                  }
                >
                  {[256, 512, 1024, 2048, 4096, 8192, 16384].includes(guardrails.maxOutputTokensPerCall) ? null : (
                    <option value={guardrails.maxOutputTokensPerCall}>
                      {guardrails.maxOutputTokensPerCall.toLocaleString()} tokens
                    </option>
                  )}
                  {[256, 512, 1024, 2048, 4096, 8192, 16384].map((v) => (
                    <option key={v} value={v}>
                      {v.toLocaleString()} tokens{v === 2048 ? ' (default)' : ''}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="Daily Org Token Budget (0 = unlimited)" hint="UTC-day ceiling across all users">
                <input
                  type="number"
                  min={0}
                  max={500000000}
                  step={10000}
                  className="input text-xs"
                  value={guardrails.dailyTokenBudgetOrg}
                  onChange={(e) =>
                    setGuardrails({
                      ...guardrails,
                      dailyTokenBudgetOrg: Math.max(0, Number(e.target.value) || 0)
                    })
                  }
                />
              </Field>
              <Field label="Daily Per-User Token Budget (0 = unlimited)" hint="UTC-day ceiling per signed-in operator">
                <input
                  type="number"
                  min={0}
                  max={100000000}
                  step={5000}
                  className="input text-xs"
                  value={guardrails.dailyTokenBudgetPerUser}
                  onChange={(e) =>
                    setGuardrails({
                      ...guardrails,
                      dailyTokenBudgetPerUser: Math.max(0, Number(e.target.value) || 0)
                    })
                  }
                />
              </Field>
              <Field label="Monthly Org Token Budget (0 = unlimited)" hint="UTC calendar-month ceiling org-wide">
                <input
                  type="number"
                  min={0}
                  max={5000000000}
                  step={50000}
                  className="input text-xs"
                  value={guardrails.monthlyTokenBudgetOrg}
                  onChange={(e) =>
                    setGuardrails({
                      ...guardrails,
                      monthlyTokenBudgetOrg: Math.max(0, Number(e.target.value) || 0)
                    })
                  }
                />
              </Field>
            </div>
          </Section>

          <Section
            title="Tool Blocklist & Organization System Policy"
            description="Search and block individual MCP tools from the built-in AI Assistant and append mandatory org compliance instructions."
          >
            <div className="space-y-3">
              <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                <div className="inline-flex flex-wrap gap-1 rounded-lg border border-ink-800 bg-ink-950/60 p-1 text-xs">
                  {(
                    [
                      { id: 'highImpact', label: 'High-Impact' },
                      { id: 'all', label: `All Tools (${toolCatalog.length})` },
                      { id: 'blocked', label: `Blocked (${guardrails.blockedTools.length})` }
                    ] as const
                  ).map((opt) => (
                    <button
                      key={opt.id}
                      type="button"
                      onClick={() => setToolFilter(opt.id)}
                      className={classNames(
                        'rounded-md px-2.5 py-1 text-[11px] font-medium transition-colors',
                        toolFilter === opt.id
                          ? 'bg-accent-muted text-accent-soft'
                          : 'text-slate-400 hover:text-slate-200'
                      )}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>

                <div className="relative w-full sm:w-64">
                  <Icon name="search" className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
                  <input
                    type="search"
                    className="input w-full pl-8 text-xs"
                    placeholder="Search MCP tools…"
                    value={toolSearch}
                    onChange={(e) => setToolSearch(e.target.value)}
                    aria-label="Search MCP tools"
                  />
                </div>
              </div>

              <div className="max-h-60 space-y-1 overflow-y-auto rounded-xl border border-ink-800 bg-ink-950/50 p-2">
                {filteredTools.length === 0 ? (
                  <div className="py-4 text-center text-xs text-slate-400">No tools match the selected filter.</div>
                ) : (
                  filteredTools.map((tool) => {
                    const blocked = guardrails.blockedTools.some(
                      (t) => t.toLowerCase() === tool.name.toLowerCase()
                    );
                    return (
                      <button
                        key={tool.name}
                        type="button"
                        onClick={() => toggleBlockedTool(tool.name)}
                        className={classNames(
                          'flex w-full items-start justify-between gap-2 rounded-lg border px-2.5 py-1.5 text-left text-xs transition-colors',
                          blocked
                            ? 'border-red-800/70 bg-red-950/45 text-red-100'
                            : 'border-ink-800/60 bg-ink-900/50 text-slate-200 hover:border-ink-700 hover:bg-ink-900'
                        )}
                      >
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <Icon name={blocked ? 'ban' : 'check'} className={classNames('h-3.5 w-3.5 shrink-0', blocked ? 'text-red-300' : 'text-emerald-400')} />
                            <code className="font-mono text-[11px] font-semibold">{tool.name}</code>
                            <span className="rounded bg-ink-950/70 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                              {tool.resource}:{tool.action}
                            </span>
                            {tool.isDestructive && (
                              <span className="rounded border border-amber-800/60 bg-amber-950/40 px-1.5 py-0.5 text-[10px] text-amber-300">
                                destructive
                              </span>
                            )}
                          </div>
                          {tool.description && (
                            <div className="mt-0.5 line-clamp-1 text-[11px] text-slate-400">{tool.description}</div>
                          )}
                        </div>
                        <span className="shrink-0 text-[10px] font-medium uppercase">
                          {blocked ? 'Blocked' : 'Allowed'}
                        </span>
                      </button>
                    );
                  })
                )}
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <input
                  className="input min-w-[10rem] flex-1 font-mono text-xs"
                  placeholder="Block another MCP tool name manually (e.g. pull_image)…"
                  value={customBlockedTool}
                  onChange={(e) => setCustomBlockedTool(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      e.preventDefault();
                      addCustomTool();
                    }
                  }}
                />
                <button type="button" className="btn-ghost text-xs" onClick={addCustomTool}>
                  <Icon name="plus" className="h-3.5 w-3.5" /> Add tool block
                </button>
              </div>

              {guardrails.blockedTools.length > 0 && (
                <div className="flex flex-wrap items-center gap-1.5 text-xs">
                  <span className="text-slate-400">Blocked:</span>
                  {guardrails.blockedTools.map((t) => (
                    <span
                      key={t}
                      className="inline-flex items-center gap-1 rounded-md border border-red-900/60 bg-red-950/40 px-2 py-0.5 font-mono text-[11px] text-red-200"
                    >
                      {t}
                      <button
                        type="button"
                        onClick={() => toggleBlockedTool(t)}
                        aria-label={`Unblock ${t}`}
                        className="hover:text-white"
                      >
                        <Icon name="x" className="h-3 w-3" />
                      </button>
                    </span>
                  ))}
                </div>
              )}

              <Field
                label="Organization System Policy Instructions (optional, max 2,000 chars)"
                hint="Appended to the AI Assistant system prompt across every chat turn."
              >
                <textarea
                  rows={3}
                  maxLength={2000}
                  className="input text-xs"
                  placeholder="e.g. Always verify production stack backup status before suggesting upgrades. Never advise exposing ports directly without TLS."
                  value={guardrails.customSystemInstructions ?? ''}
                  onChange={(e) =>
                    setGuardrails({
                      ...guardrails,
                      customSystemInstructions: e.target.value
                    })
                  }
                />
              </Field>

              <div className="flex flex-wrap items-center gap-3">
                <button type="submit" disabled={saving} className="btn-primary text-xs">
                  <Icon name="check" className="h-4 w-4" />
                  {saving ? 'Saving guardrails…' : 'Save Guardrails & Limitations'}
                </button>
                {hasUnsavedChanges && (
                  <span className="text-[11px] text-amber-300">Unsaved changes</span>
                )}
              </div>
            </div>
          </Section>
        </form>
      )}

      {tab === 'usage' && <AiUsagePanel notify={notify} onOpenGuardrails={() => setTab('guardrails')} />}

      {tab === 'providers' && (
        <LlmProvidersPanel
          notify={notify}
          showMcpSnippet={false}
          createSignal={createProviderSignal}
          onProvidersChanged={setProviders}
        />
      )}

      {tab === 'mcp' && (
        <div className="space-y-4">
          <Section
            title="External MCP Agents (Claude Desktop, Cursor, VS Code)"
            description="Connect external AI coding or SRE agents directly to DockManager's JSON-RPC 2.0 Streamable HTTP MCP server."
          >
            <div className="flex flex-col gap-3 sm:flex-row sm:items-start">
              <pre className="min-w-0 w-full max-w-full flex-1 overflow-x-auto rounded-xl border border-ink-700 bg-ink-950/75 p-3 font-mono text-[11px] text-slate-200">
                {mcpClientSnippet}
              </pre>
              <button
                type="button"
                onClick={() => {
                  void navigator.clipboard?.writeText(mcpClientSnippet);
                  notify('MCP client config copied to clipboard.', 'success');
                }}
                className="btn-ghost shrink-0 text-xs"
              >
                <Icon name="copy" className="h-3.5 w-3.5" /> Copy Config
              </button>
            </div>
            <div className="mt-3 flex flex-wrap gap-2">
              <button type="button" className="btn-primary text-xs" onClick={() => onNavigate('access', { tab: 'mcp' })}>
                <Icon name="key" className="h-3.5 w-3.5" /> Manage MCP API Keys
              </button>
              <button
                type="button"
                className="btn-ghost text-xs"
                onClick={() => onOpenAudit({ category: 'AI & MCP' })}
              >
                <Icon name="scrollText" className="h-3.5 w-3.5" /> View AI &amp; MCP Audit Logs
              </button>
            </div>
          </Section>

          <Callout tone="info" title="AI & MCP Security Boundary">
            External MCP tokens cannot access WebUI session controls, RBAC role mutations, AI provider credentials,
            or these AI Guardrail settings — preventing prompt-injected agents from weakening safety limits.
          </Callout>
        </div>
      )}
    </div>
  );
}
