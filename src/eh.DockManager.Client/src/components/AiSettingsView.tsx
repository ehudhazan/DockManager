// File: src/eh.DockManager.Client/src/components/AiSettingsView.tsx
import { useCallback, useEffect, useState } from 'react';
import { api } from '../api';
import { Icon } from '../icons';
import type { AiGuardrailsConfig, AiUsageSummary, LlmProviderInfo, ViewKey } from '../types';
import { Callout, Field, formatNumber, PageHeader, Section, StatTile, Tabs, Toggle, type Notify } from '../ui';
import { AiUsagePanel } from './AiUsagePanel';
import { LlmProvidersPanel } from './LlmProvidersPanel';

const COMMON_RESTRICTABLE_TOOLS = [
  { name: 'exec_command', label: 'exec_command (Container Shell)' },
  { name: 'rollback_stack', label: 'rollback_stack (Stack Rollback)' },
  { name: 'rollback_self_update', label: 'rollback_self_update (Self Rollback)' },
  { name: 'restore_backup', label: 'restore_backup (System Restore)' },
  { name: 'regenerate_certificate', label: 'regenerate_certificate (TLS Regen)' },
  { name: 'signal_host_process', label: 'signal_host_process (Kill Process)' },
  { name: 'prune_unused_images', label: 'prune_unused_images' },
  { name: 'prune_volumes', label: 'prune_volumes' },
  { name: 'remove_image', label: 'remove_image' },
  { name: 'remove_volume', label: 'remove_volume' },
  { name: 'remove_network', label: 'remove_network' },
  { name: 'stack_action', label: 'stack_action (Up/Down/Restart)' }
];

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

export function AiSettingsView({
  notify,
  onNavigate,
  onOpenAi,
  onOpenAudit
}: {
  notify: Notify;
  onNavigate: (view: ViewKey) => void;
  onOpenAi: (prompt?: string) => void;
  onOpenAudit: (opts?: { target?: string; category?: string; tab?: 'audit' | 'updates' }) => void;
}) {
  const [tab, setTab] = useState<'guardrails' | 'usage' | 'providers' | 'mcp'>('guardrails');
  const [guardrails, setGuardrails] = useState<AiGuardrailsConfig>(DEFAULT_GUARDRAILS);
  const [providers, setProviders] = useState<LlmProviderInfo[]>([]);
  const [usageSummary, setUsageSummary] = useState<AiUsageSummary | null>(null);
  const [customBlockedTool, setCustomBlockedTool] = useState('');
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [g, p, u] = await Promise.all([
        api.aiGuardrails(),
        api.aiProviders(),
        api.aiUsage({ days: 30, limit: 1 }).catch(() => null)
      ]);
      setGuardrails({ ...DEFAULT_GUARDRAILS, ...g, blockedTools: g.blockedTools ?? [] });
      setProviders(p ?? []);
      setUsageSummary(u?.summary ?? null);
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      setLoading(false);
    }
  }, [notify]);

  useEffect(() => {
    void load();
  }, [load]);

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
      setGuardrails({ ...DEFAULT_GUARDRAILS, ...saved, blockedTools: saved.blockedTools ?? [] });
      notify('AI guardrails & limitations saved (audited).', 'success');
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      setSaving(false);
    }
  };

  const activeProviders = providers.filter((p) => p.enabled).length;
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
      <PageHeader
        eyebrow="Configure"
        title="AI Settings, Limitations & Guardrails"
        icon="sparkles"
        subtitle="Control organization-wide LLM safety guardrails, secret redaction, tool caps, BYOK model providers, and MCP client access."
        info="Every AI Copilot call enforces these server-side limits regardless of model prompts: master switch, RBAC role gating, read-only lock, destructive tool blocks, TOTP step-up, secret redaction, and hard step/character caps."
        actions={
          <>
            <button type="button" className="btn-primary text-xs" onClick={() => onOpenAi()}>
              <Icon name="bot" className="h-4 w-4" /> Open AI Copilot
            </button>
            <button type="button" className="btn-ghost text-xs" onClick={() => void load()}>
              <Icon name="refreshCw" className="h-4 w-4" /> Refresh
            </button>
          </>
        }
      />

      <div className="grid sm:grid-cols-2 lg:grid-cols-4">
        <StatTile
          label="AI Copilot Status"
          value={!guardrails.enabled ? 'Disabled' : guardrails.readOnlyMode ? 'Read-Only' : 'Active'}
          icon={!guardrails.enabled ? 'ban' : 'bot'}
          tone={!guardrails.enabled ? 'bad' : guardrails.readOnlyMode ? 'warn' : 'ok'}
          hint={guardrails.allowNonAdminUsers ? 'Admins & authorized Viewers' : 'Admins only'}
          compact
        />
        <StatTile
          label="Connected Providers"
          value={`${activeProviders} / ${providers.length}`}
          icon="plug"
          hint="AES-256-GCM encrypted keys"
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
                    <div className="text-xs font-semibold text-slate-100">Enable AI Copilot (Master Switch)</div>
                    <div className="text-[11px] text-slate-400">
                      Turn off to block all chat completions server-wide while keeping provider config intact.
                    </div>
                  </div>
                  <Toggle
                    checked={guardrails.enabled}
                    onChange={(v) => setGuardrails({ ...guardrails, enabled: v })}
                    label="Enable AI Copilot"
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
                      Mandatory hardware protection: 169.254.x.x, link-local, and metadata.google.internal URLs are always blocked.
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
                <input
                  type="number"
                  min={256}
                  max={16384}
                  step={256}
                  className="input text-xs"
                  value={guardrails.maxOutputTokensPerCall}
                  onChange={(e) =>
                    setGuardrails({
                      ...guardrails,
                      maxOutputTokensPerCall: Math.max(256, Math.min(16384, Number(e.target.value) || 2048))
                    })
                  }
                />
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
            description="Explicitly deny individual MCP tools to the built-in AI assistant and append mandatory org compliance instructions."
          >
            <div className="space-y-4">
              <div>
                <div className="mb-2 text-xs font-medium text-slate-300">Quick-block high-impact tools</div>
                <div className="flex flex-wrap gap-1.5">
                  {COMMON_RESTRICTABLE_TOOLS.map((tool) => {
                    const blocked = guardrails.blockedTools.some(
                      (t) => t.toLowerCase() === tool.name.toLowerCase()
                    );
                    return (
                      <button
                        key={tool.name}
                        type="button"
                        onClick={() => toggleBlockedTool(tool.name)}
                        className={
                          blocked
                            ? 'inline-flex max-w-full items-center gap-1 rounded-lg border border-red-800/70 bg-red-950/50 px-2.5 py-1 text-left text-xs font-medium text-red-200 break-words'
                            : 'inline-flex max-w-full items-center gap-1 rounded-lg border border-ink-700 bg-ink-900/60 px-2.5 py-1 text-left text-xs text-slate-300 break-words hover:bg-ink-800'
                        }
                      >
                        <Icon name={blocked ? 'ban' : 'check'} className="h-3 w-3" />
                        {tool.label}
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <input
                  className="input min-w-[14rem] flex-1 font-mono text-xs"
                  placeholder="Block another MCP tool name (e.g. pull_image)…"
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
                hint="Appended to the AI Copilot system prompt across every chat turn."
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

              <div className="flex flex-wrap items-center gap-2">
                <button type="submit" disabled={saving} className="btn-primary text-xs">
                  <Icon name="check" className="h-4 w-4" />
                  {saving ? 'Saving guardrails…' : 'Save Guardrails & Limitations'}
                </button>
              </div>
            </div>
          </Section>
        </form>
      )}

      {tab === 'usage' && <AiUsagePanel notify={notify} onOpenGuardrails={() => setTab('guardrails')} />}

      {tab === 'providers' && <LlmProvidersPanel notify={notify} showMcpSnippet={false} />}

      {tab === 'mcp' && (
        <div className="space-y-4">
          <Section
            title="External MCP Agents (Claude Desktop, Cursor, VS Code)"
            description="Connect external AI coding or SRE agents directly to DockManager's JSON-RPC 2.0 Streamable HTTP MCP server."
          >
            <div className="flex flex-col gap-3 sm:flex-row sm:items-start">
              <pre className="min-w-0 w-full max-w-full flex-1 overflow-x-auto rounded-xl border border-ink-700 bg-ink-950/75 p-3 font-mono text-[11px] text-slate-200">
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
                <Icon name="copy" className="h-3.5 w-3.5" /> Copy Config
              </button>
            </div>
            <div className="mt-3 flex flex-wrap gap-2">
              <button type="button" className="btn-primary text-xs" onClick={() => onNavigate('security')}>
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
