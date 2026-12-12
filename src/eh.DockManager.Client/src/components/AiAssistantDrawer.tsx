// File: src/eh.DockManager.Client/src/components/AiAssistantDrawer.tsx
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { api } from '../api';
import { Icon } from '../icons';
import { parseMarkdownBlocks, sanitizeAiDisplayText, type MdBlock, type MdInline } from './aiMessageFormat';
import type {
  AiGuardrailsConfig,
  AiInputMessage,
  AiPageContext,
  AiPendingToolCall,
  AiToolTraceItem,
  AiTurnUsage,
  LlmProviderInfo,
  ViewKey
} from '../types';
import { classNames, useDialogA11y, type Notify } from '../ui';

interface ChatTurn {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  provider?: string | null;
  model?: string | null;
  toolTrace?: AiToolTraceItem[];
  pendingToolCall?: AiPendingToolCall | null;
  error?: string | null;
  usage?: AiTurnUsage | null;
  stepLimitReached?: boolean;
}

function InlineList({ inlines }: { inlines: MdInline[] }) {
  return (
    <>
      {inlines.map((node, idx) => {
        switch (node.type) {
          case 'code':
            return (
              <code
                key={idx}
                className="rounded bg-ink-950/85 px-1 py-0.5 font-mono text-[11px] text-accent break-all"
              >
                {node.text}
              </code>
            );
          case 'bold':
            return (
              <strong key={idx} className="font-semibold text-slate-100">
                <InlineList inlines={node.children} />
              </strong>
            );
          case 'italic':
            return (
              <em key={idx} className="italic text-slate-200">
                <InlineList inlines={node.children} />
              </em>
            );
          case 'link':
            return (
              <a
                key={idx}
                href={node.href}
                target="_blank"
                rel="noopener noreferrer"
                className="text-accent underline underline-offset-2 hover:brightness-110 break-all"
              >
                {node.label}
              </a>
            );
          default:
            return <span key={idx}>{node.text}</span>;
        }
      })}
    </>
  );
}

function CodeBlock({ lang, code }: { lang: string; code: string }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard?.writeText(code);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      /* clipboard may be unavailable in insecure contexts */
    }
  };

  return (
    <div className="my-1.5 min-w-0 max-w-full overflow-hidden rounded-lg border border-ink-700 bg-ink-950/85">
      <div className="flex items-center justify-between gap-2 border-b border-ink-800 bg-ink-900/80 px-2.5 py-1 text-[10px] text-slate-400">
        <span className="truncate font-mono uppercase tracking-wide">{lang || 'code'}</span>
        <button
          type="button"
          onClick={() => void handleCopy()}
          className="inline-flex shrink-0 items-center gap-1 rounded px-1 py-0.5 text-slate-300 hover:bg-ink-800 hover:text-accent"
        >
          <Icon name={copied ? 'check' : 'copy'} className="h-3 w-3" />
          <span>{copied ? 'Copied' : 'Copy'}</span>
        </button>
      </div>
      <pre className="overflow-x-auto p-2.5 font-mono text-[11px] leading-relaxed text-slate-200">
        <code>{code}</code>
      </pre>
    </div>
  );
}

function renderMdBlock(block: MdBlock, key: number) {
  switch (block.type) {
    case 'heading': {
      const cls =
        block.level <= 2
          ? 'mt-2 first:mt-0 text-[13px] font-semibold text-slate-100'
          : 'mt-1.5 first:mt-0 text-xs font-semibold text-slate-200';
      return block.level <= 2 ? (
        <h3 key={key} className={cls}>
          <InlineList inlines={block.children} />
        </h3>
      ) : (
        <h4 key={key} className={cls}>
          <InlineList inlines={block.children} />
        </h4>
      );
    }
    case 'code':
      return <CodeBlock key={key} lang={block.lang} code={block.code} />;
    case 'hr':
      return <hr key={key} className="my-1.5 border-ink-700" />;
    case 'blockquote':
      return (
        <blockquote
          key={key}
          className="space-y-1 border-l-2 border-accent-soft/60 pl-2.5 text-slate-300"
        >
          {block.lines.map((line, li) => (
            <div key={li}>
              <InlineList inlines={line} />
            </div>
          ))}
        </blockquote>
      );
    case 'ul':
      return (
        <ul key={key} className="list-disc space-y-1 pl-4">
          {block.items.map((item, ii) => (
            <li key={ii}>
              <InlineList inlines={item} />
            </li>
          ))}
        </ul>
      );
    case 'ol':
      return (
        <ol key={key} className="list-decimal space-y-1 pl-4">
          {block.items.map((item, ii) => (
            <li key={ii}>
              <InlineList inlines={item} />
            </li>
          ))}
        </ol>
      );
    case 'table':
      return (
        <div key={key} className="my-1.5 min-w-0 max-w-full overflow-x-auto rounded-lg border border-ink-700">
          <table className="w-full border-collapse text-left text-[11px]">
            <thead className="bg-ink-950/70 text-slate-300">
              <tr>
                {block.headers.map((hdr, hi) => (
                  <th key={hi} className="border-b border-ink-700 px-2 py-1 font-semibold">
                    <InlineList inlines={hdr} />
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {block.rows.map((row, ri) => (
                <tr key={ri} className="border-b border-ink-800/70 last:border-b-0">
                  {row.map((cell, ci) => (
                    <td key={ci} className="px-2 py-1 align-top text-slate-200">
                      <InlineList inlines={cell} />
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      );
    default:
      return (
        <p key={key} className="leading-relaxed">
          {block.lines.map((line, li) => (
            <span key={li}>
              {li > 0 && <br />}
              <InlineList inlines={line} />
            </span>
          ))}
        </p>
      );
  }
}

function AiMessageContent({ content }: { content: string }) {
  const blocks = useMemo(() => parseMarkdownBlocks(content), [content]);
  if (blocks.length === 0) {
    return <span className="text-slate-400">(empty reply)</span>;
  }
  return <div className="min-w-0 space-y-1.5">{blocks.map((b, i) => renderMdBlock(b, i))}</div>;
}

const CONTEXT_PROMPTS: Record<string, string[]> = {
  monitor: [
    'Summarize host bottlenecks and check if any alerts are firing.',
    'Explain what each top KPI metric means on this host.'
  ],
  stacks: [
    'Check if this stack has pending updates or retained rollback images.',
    'Explain recent stack update and cleanup events.'
  ],
  containers: [
    'Inspect this container status, resource limits, and recent errors.',
    'Check if there are contextual recommendations for this container.'
  ],
  audit: [
    'Summarize recent failures, rollbacks, and auto-updater events.',
    'Explain who changed critical settings in the last 24 hours.'
  ],
  updates: [
    'Check whether a DockManager update is available and list rollback snapshots.',
    'Review recent self-update history and image retention.'
  ],
  resources: [
    'Find unused images, dangling volumes, or idle custom networks safe to prune.',
    'Explain how image tags, volumes, and bridge networks are linked across stacks.'
  ],
  access: [
    'Audit enabled SSO providers, RBAC roles, active sessions, and MCP API keys.',
    'Recommend least-privilege scopes for our MCP keys and non-admin teams.'
  ],
  account: [
    'Check my current MFA posture (Passkeys and TOTP 2FA) and active sessions.',
    'Explain why Passkeys require a trusted TLS certificate.'
  ],
  security: [
    'Audit enabled authentication, RBAC roles, and session posture.',
    'Suggest enterprise hardening improvements for this instance.'
  ]
};

const AI_CHAT_STORAGE_KEY = 'ehdm_ai_chat_history_v1';
const MAX_SAVED_CONTEXTS = 20;
const MAX_SAVED_TURNS = 20;

type SavedChatEntry = {
  updatedAt: number;
  turns: ChatTurn[];
};

function getContextKey(context: AiPageContext): string {
  return context.view;
}

function loadSavedTurns(contextKey: string): ChatTurn[] {
  try {
    const raw = localStorage.getItem(AI_CHAT_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as Record<string, SavedChatEntry>;
    const entry = parsed?.[contextKey];
    if (!entry || !Array.isArray(entry.turns)) return [];
    return entry.turns.slice(-MAX_SAVED_TURNS);
  } catch {
    return [];
  }
}

function saveTurnsForContext(contextKey: string, turns: ChatTurn[]): void {
  try {
    const raw = localStorage.getItem(AI_CHAT_STORAGE_KEY);
    const parsed: Record<string, SavedChatEntry> = raw ? (JSON.parse(raw) as Record<string, SavedChatEntry>) : {};
    if (turns.length === 0) {
      delete parsed[contextKey];
    } else {
      parsed[contextKey] = {
        updatedAt: Date.now(),
        turns: turns.slice(-MAX_SAVED_TURNS).map(({ id, role, content, toolTrace, usage }) => ({
          id,
          role,
          content,
          ...(toolTrace ? { toolTrace } : {}),
          ...(usage ? { usage } : {})
        }))
      };
      const keys = Object.keys(parsed);
      if (keys.length > MAX_SAVED_CONTEXTS) {
        keys
          .sort((a, b) => (parsed[a]?.updatedAt ?? 0) - (parsed[b]?.updatedAt ?? 0))
          .slice(0, keys.length - MAX_SAVED_CONTEXTS)
          .forEach((k) => delete parsed[k]);
      }
    }
    localStorage.setItem(AI_CHAT_STORAGE_KEY, JSON.stringify(parsed));
  } catch {
    // Ignore storage quota or private-mode errors
  }
}

const AI_ARCHIVE_STORAGE_KEY = 'ehdm_ai_chat_archive_v1';
const MAX_ARCHIVED_SESSIONS = 10;

type ArchivedSession = { archivedAt: number; turns: ChatTurn[] };

function loadArchive(contextKey: string): ArchivedSession[] {
  try {
    const raw = localStorage.getItem(AI_ARCHIVE_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as Record<string, ArchivedSession[]>;
    const list = parsed?.[contextKey];
    return Array.isArray(list) ? list.filter((s) => Array.isArray(s.turns) && s.turns.length > 0) : [];
  } catch {
    return [];
  }
}

function saveArchive(contextKey: string, sessions: ArchivedSession[]): void {
  try {
    const raw = localStorage.getItem(AI_ARCHIVE_STORAGE_KEY);
    const parsed: Record<string, ArchivedSession[]> = raw ? (JSON.parse(raw) as Record<string, ArchivedSession[]>) : {};
    if (sessions.length === 0) delete parsed[contextKey];
    else parsed[contextKey] = sessions.slice(0, MAX_ARCHIVED_SESSIONS);
    localStorage.setItem(AI_ARCHIVE_STORAGE_KEY, JSON.stringify(parsed));
  } catch {
    // Ignore storage quota or private-mode errors
  }
}

export function AiAssistantDrawer({
  open,
  onClose,
  context,
  initialPrompt,
  onConsumedInitialPrompt,
  onNavigate,
  notify
}: {
  open: boolean;
  onClose: () => void;
  context: AiPageContext;
  initialPrompt?: string | null;
  onConsumedInitialPrompt?: () => void;
  onNavigate?: (view: ViewKey) => void;
  notify: Notify;
}) {
  const contextKey = getContextKey(context);
  const [providers, setProviders] = useState<LlmProviderInfo[]>([]);
  const [guardrails, setGuardrails] = useState<AiGuardrailsConfig | null>(null);
  const [providerId, setProviderId] = useState<number | ''>('');
  const [turns, setTurns] = useState<ChatTurn[]>(() => loadSavedTurns(contextKey));
  const [draft, setDraft] = useState('');
  const [busy, setBusy] = useState(false);
  const [confirmBusy, setConfirmBusy] = useState(false);
  const listRef = useRef<HTMLDivElement | null>(null);
  const [showHistory, setShowHistory] = useState(false);
  const [archive, setArchive] = useState<ArchivedSession[]>(() => loadArchive(contextKey));

  useEffect(() => {
    setTurns(loadSavedTurns(contextKey));
    setArchive(loadArchive(contextKey));
    setShowHistory(false);
  }, [contextKey]);

  const archiveCurrent = (current: ChatTurn[]): ArchivedSession[] => {
    if (current.length === 0) return archive;
    const next = [{ archivedAt: Date.now(), turns: current.slice(-MAX_SAVED_TURNS) }, ...archive].slice(
      0,
      MAX_ARCHIVED_SESSIONS
    );
    saveArchive(contextKey, next);
    return next;
  };

  const clearChat = () => {
    setArchive(archiveCurrent(turns));
    setTurns([]);
  };

  const restoreSession = (index: number) => {
    const target = archive[index];
    if (!target) return;
    const withCurrent = archiveCurrent(turns);
    const remaining = withCurrent.filter((s) => s.archivedAt !== target.archivedAt);
    saveArchive(contextKey, remaining);
    setArchive(remaining);
    setTurns(target.turns);
    setShowHistory(false);
  };

  useEffect(() => {
    saveTurnsForContext(contextKey, turns);
  }, [contextKey, turns]);

  const loadProviders = useCallback(async () => {
    try {
      const [list, g] = await Promise.all([
        api.aiProviders(),
        api.aiGuardrails().catch(() => null)
      ]);
      setProviders(list.filter((p) => p.enabled));
      if (g) setGuardrails(g);
      const def = list.find((p) => p.enabled && p.isDefault) ?? list.find((p) => p.enabled);
      if (def) setProviderId((prev) => (prev === '' ? def.id : prev));
    } catch {
      setProviders([]);
    }
  }, []);

  useEffect(() => {
    if (open) void loadProviders();
  }, [open, loadProviders]);

  useEffect(() => {
    listRef.current?.scrollTo({ top: listRef.current.scrollHeight, behavior: 'smooth' });
  }, [turns, busy]);

  const sendMessage = useCallback(
    async (text: string) => {
      const trimmed = text.trim();
      if (!trimmed || busy) return;
      const userTurn: ChatTurn = {
        id: `${Date.now()}-u`,
        role: 'user',
        content: trimmed
      };
      const historyPayload: AiInputMessage[] = [...turns, userTurn]
        .map((t) => ({
          role: t.role,
          content: t.role === 'assistant' ? sanitizeAiDisplayText(t.content) : t.content.trim()
        }))
        .filter((t) => t.content.length > 0)
        .slice(-16);

      setTurns((prev) => [...prev, userTurn]);
      setDraft('');
      setBusy(true);
      try {
        const res = await api.aiChat({
          providerId: providerId === '' ? null : Number(providerId),
          messages: historyPayload,
          context
        });
        const cleanReply = sanitizeAiDisplayText(res.reply ?? '');
        const content = res.ok
          ? cleanReply || 'Completed checks, but no narrative summary was returned. Expand "MCP tools used" below for details.'
          : res.error || cleanReply || 'AI request failed.';
        setTurns((prev) => [
          ...prev,
          {
            id: `${Date.now()}-a`,
            role: 'assistant',
            content,
            provider: res.providerName,
            model: res.model,
            toolTrace: res.toolTrace,
            pendingToolCall: res.pendingToolCall,
            error: res.ok ? null : res.error,
            usage: res.usage,
            stepLimitReached: Boolean(res.stepLimitReached)
          }
        ]);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        setTurns((prev) => [
          ...prev,
          { id: `${Date.now()}-e`, role: 'assistant', content: msg, error: msg }
        ]);
      } finally {
        setBusy(false);
      }
    },
    [busy, turns, providerId, context]
  );

  useEffect(() => {
    if (open && initialPrompt) {
      void sendMessage(initialPrompt);
      onConsumedInitialPrompt?.();
    }
  }, [open, initialPrompt, sendMessage, onConsumedInitialPrompt]);

  const handleConfirm = async (turnId: string, token: string, approved: boolean) => {
    setConfirmBusy(true);
    try {
      const res = await api.aiConfirm(token, approved);
      const cleanReply = sanitizeAiDisplayText(res.reply ?? '');
      const content = res.ok
        ? cleanReply || (approved ? 'Executed action.' : 'Cancelled action.')
        : res.error || cleanReply || 'AI action confirmation failed.';
      setTurns((prev) =>
        prev.map((t) => (t.id === turnId ? { ...t, pendingToolCall: null } : t)).concat({
          id: `${Date.now()}-confirm`,
          role: 'assistant',
          content,
          provider: res.providerName,
          model: res.model,
          toolTrace: res.toolTrace,
          pendingToolCall: res.pendingToolCall,
          error: res.ok ? null : res.error,
          usage: res.usage,
          stepLimitReached: Boolean(res.stepLimitReached)
        })
      );
      if (approved && res.ok) notify('AI-proposed MCP action completed.', 'success');
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      setConfirmBusy(false);
    }
  };

  const quickPrompts = useMemo(
    () => CONTEXT_PROMPTS[context.view] ?? CONTEXT_PROMPTS.access,
    [context.view]
  );

  const panelRef = useRef<HTMLDivElement | null>(null);
  useDialogA11y(panelRef, onClose, open);

  if (!open) return null;

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/55 backdrop-blur-[1px]" onClick={onClose}>
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-label="DockManager AI Assistant"
        tabIndex={-1}
        onClick={(e) => e.stopPropagation()}
        className="flex h-full w-full max-w-[460px] flex-col border-l border-ink-700 bg-ink-950 shadow-2xl outline-none"
      >
        {/* Header */}
        <div className="flex items-center justify-between gap-2 border-b border-ink-700 bg-ink-900/90 px-4 py-3">
          <div className="flex min-w-0 flex-1 items-center gap-2">
            <span className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-accent-soft/40 bg-accent-muted/40 text-accent">
              <Icon name="bot" className="h-4 w-4" />
            </span>
            <div className="min-w-0 flex-1">
              <div className="truncate text-sm font-semibold">AI Assistant</div>
              <div className="truncate text-[11px] text-slate-400">
                Contextual · Read tools auto-run · Writes require approval
              </div>
            </div>
          </div>
          <div className="flex shrink-0 items-center gap-1">
            <button
              type="button"
              onClick={() => setShowHistory((v) => !v)}
              className="btn-ghost px-2 py-1 text-xs"
              title="Previous chat sessions"
            >
              History{archive.length > 0 ? ` (${archive.length})` : ''}
            </button>
            <button
              type="button"
              onClick={clearChat}
              className="btn-ghost px-2 py-1 text-xs"
              title="Clear conversation (saved to History)"
            >
              Clear
            </button>
            <button type="button" onClick={onClose} aria-label="Close AI Assistant" className="btn-ghost p-1.5">
              <Icon name="x" className="h-4 w-4" />
            </button>
          </div>
        </div>

        {showHistory && (
          <div className="max-h-56 space-y-1 overflow-y-auto border-b border-ink-800 bg-ink-900/70 px-4 py-2 text-xs">
            {archive.length === 0 ? (
              <div className="text-slate-400">No previous sessions for this page.</div>
            ) : (
              archive.map((s, i) => (
                <button
                  key={s.archivedAt}
                  type="button"
                  onClick={() => restoreSession(i)}
                  className="block w-full rounded bg-ink-800 px-2 py-1.5 text-left hover:bg-ink-700"
                >
                  <div className="text-[10px] text-slate-400">
                    {new Date(s.archivedAt).toLocaleString()} · {s.turns.length} messages
                  </div>
                  <div className="truncate">
                    {(s.turns.find((t) => t.role === 'user')?.content ?? s.turns[0]?.content ?? '').slice(0, 100)}
                  </div>
                </button>
              ))
            )}
          </div>
        )}

        {/* Active context + Guardrails summary + Provider selector */}
        <div className="space-y-2 border-b border-ink-800 bg-ink-900/50 px-4 py-2.5 text-xs">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="rounded bg-ink-800 px-1.5 py-0.5 font-mono text-[10px] text-accent">
              view:{context.view}
            </span>
            {context.selectedStack && (
              <span className="rounded bg-ink-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                stack:{context.selectedStack}
              </span>
            )}
            {context.selectedContainer && (
              <span className="rounded bg-ink-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                container:{context.selectedContainer.slice(0, 12)}
              </span>
            )}
            {context.monitorTab && (
              <span className="rounded bg-ink-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                tab:{context.monitorTab}
              </span>
            )}
            {guardrails && (
              <span
                className={classNames(
                  'rounded px-1.5 py-0.5 text-[10px] font-medium',
                  !guardrails.enabled
                    ? 'bg-red-950/60 text-red-300'
                    : guardrails.readOnlyMode
                      ? 'bg-amber-950/60 text-amber-300'
                      : 'bg-emerald-950/60 text-emerald-300'
                )}
              >
                {!guardrails.enabled
                  ? 'Disabled by policy'
                  : guardrails.readOnlyMode
                    ? 'Read-only guardrail'
                    : `Max ${guardrails.maxToolStepsCap} steps`}
              </span>
            )}
            {guardrails?.redactSecretsInPrompts && (
              <span className="rounded bg-ink-800 px-1.5 py-0.5 text-[10px] text-slate-400">
                Secrets redacted
              </span>
            )}
          </div>
          {providers.length > 0 && (
            <div className="flex items-center gap-2">
              <label className="text-[11px] text-slate-400">Model:</label>
              <select
                value={providerId}
                onChange={(e) => setProviderId(e.target.value ? Number(e.target.value) : '')}
                className="input flex-1 py-1 text-xs"
              >
                {providers.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name} ({p.kind} · {p.model})
                  </option>
                ))}
              </select>
            </div>
          )}
        </div>

        {/* Body */}
        <div ref={listRef} className="flex-1 space-y-3 overflow-y-auto p-4 text-xs">
          {providers.length === 0 ? (
            <div className="rounded-xl border border-dashed border-ink-700 bg-ink-900/50 p-4 text-center">
              <Icon name="bot" className="mx-auto h-7 w-7 text-slate-400" />
              <div className="mt-2 text-sm font-semibold text-slate-200">No LLM Provider Configured</div>
              <p className="mt-1 text-xs text-slate-400">
                Connect OpenAI, Anthropic, Gemini, OpenRouter, LiteLLM, Ollama, or Amazon Bedrock under AI &amp; Guardrails.
              </p>
              {onNavigate && (
                <button
                  type="button"
                  onClick={() => {
                    onNavigate('ai');
                    onClose();
                  }}
                  className="btn-primary mt-3 text-xs"
                >
                  Open AI &amp; Guardrails
                </button>
              )}
            </div>
          ) : turns.length === 0 ? (
            <div className="space-y-3">
              <p className="text-slate-400">
                Ask anything about the current view. Read-only MCP tools are queried automatically; state-changing actions pause here for your explicit approval.
              </p>
              <div className="space-y-1.5">
                <div className="text-[10px] font-semibold uppercase tracking-wide text-slate-500">
                  Suggested for {context.view}
                </div>
                {quickPrompts.map((q) => (
                  <button
                    key={q}
                    type="button"
                    onClick={() => void sendMessage(q)}
                    className="block w-full rounded-lg border border-ink-700 bg-ink-900/60 px-3 py-2 text-left text-xs text-slate-200 hover:border-accent-soft/60 hover:bg-ink-850"
                  >
                    {q}
                  </button>
                ))}
              </div>
            </div>
          ) : (
            turns.map((t) => (
              <div key={t.id} className={classNames('flex flex-col gap-1.5', t.role === 'user' ? 'items-end' : 'items-start')}>
                <div
                  className={classNames(
                    'min-w-0 max-w-[92%] rounded-xl border px-3 py-2 leading-relaxed break-words',
                    t.role === 'user'
                      ? 'whitespace-pre-wrap border-accent-soft/40 bg-accent-muted/35 text-slate-100'
                      : t.error
                        ? 'whitespace-pre-wrap border-red-900/60 bg-red-950/40 text-red-200'
                        : 'border-ink-700 bg-ink-900/80 text-slate-200'
                  )}
                >
                  {t.role === 'assistant' && !t.error ? (
                    <AiMessageContent content={t.content} />
                  ) : (
                    t.content
                  )}
                </div>

                {t.stepLimitReached && (
                  <div className="inline-flex max-w-[92%] items-center gap-1.5 rounded-md border border-amber-800/60 bg-amber-950/40 px-2 py-0.5 text-[10px] font-medium text-amber-300">
                    <Icon name="alertTriangle" className="h-3 w-3 shrink-0" />
                    <span>Step limit reached · summary based on checks run so far</span>
                  </div>
                )}

                {t.toolTrace && t.toolTrace.length > 0 && (
                  <details className="w-full max-w-[92%] rounded-lg border border-ink-700 bg-ink-900/50 px-2.5 py-1.5 text-[11px] text-slate-300">
                    <summary className="cursor-pointer font-medium text-slate-400">
                      MCP tools used ({t.toolTrace.length})
                    </summary>
                    <div className="mt-1.5 space-y-1.5">
                      {t.toolTrace.map((call, idx) => (
                        <div key={`${call.name}-${idx}`} className="rounded bg-ink-950/70 p-1.5 font-mono text-[10px]">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-semibold text-accent">{call.name}</span>
                            <span className={call.isError ? 'text-red-400' : 'text-emerald-400'}>
                              {call.approvedByUser ? 'approved' : 'auto'} · {call.isError ? 'error' : 'ok'}
                            </span>
                          </div>
                          <div className="mt-0.5 truncate text-slate-400">{call.argumentsJson}</div>
                          <div className="mt-0.5 line-clamp-2 text-slate-300">{call.outputPreview}</div>
                        </div>
                      ))}
                    </div>
                  </details>
                )}

                {t.pendingToolCall && (
                  <div className="w-full max-w-[92%] rounded-xl border border-amber-700/70 bg-amber-950/40 p-3 text-xs text-amber-100">
                    <div className="flex items-center gap-1.5 font-semibold">
                      <Icon name="alertTriangle" className="h-4 w-4 text-amber-300" />
                      Confirm MCP Write Action: {t.pendingToolCall.toolName}
                    </div>
                    <p className="mt-1 text-[11px] opacity-90">{t.pendingToolCall.summary}</p>
                    <pre className="mt-1.5 max-h-28 overflow-auto rounded bg-ink-950/70 p-2 font-mono text-[10px] text-slate-200">
                      {t.pendingToolCall.argumentsJson}
                    </pre>
                    {t.pendingToolCall.isDestructive && (
                      <div className="mt-1 text-[10px] font-medium text-amber-300">
                        Destructive action: your TOTP step-up code will be prompted if 2FA is enabled.
                      </div>
                    )}
                    <div className="mt-2.5 flex items-center gap-2">
                      <button
                        type="button"
                        disabled={confirmBusy}
                        onClick={() => void handleConfirm(t.id, t.pendingToolCall!.token, true)}
                        className="btn-primary px-2.5 py-1 text-xs"
                      >
                        Approve &amp; Run
                      </button>
                      <button
                        type="button"
                        disabled={confirmBusy}
                        onClick={() => void handleConfirm(t.id, t.pendingToolCall!.token, false)}
                        className="btn-ghost px-2.5 py-1 text-xs"
                      >
                        Cancel
                      </button>
                    </div>
                  </div>
                )}

                {t.provider && (
                  <span className="px-1 text-[10px] text-slate-500">
                    {t.provider} ({t.model})
                    {t.usage && t.usage.totalTokens > 0 && (
                      <>
                        {' · '}
                        {t.usage.totalTokens.toLocaleString()} tok ({t.usage.promptTokens.toLocaleString()} in /{' '}
                        {t.usage.completionTokens.toLocaleString()} out{t.usage.isEstimated ? ', est.' : ''}) ·{' '}
                        {t.usage.latencyMs}ms
                      </>
                    )}
                  </span>
                )}
              </div>
            ))
          )}
          {busy && (
            <div className="flex items-center gap-2 text-xs text-slate-400">
              <Icon name="refreshCw" className="h-3.5 w-3.5 animate-spin text-accent" />
              Thinking &amp; querying context tools…
            </div>
          )}
        </div>

        {/* Input */}
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void sendMessage(draft);
          }}
          className="border-t border-ink-700 bg-ink-900/90 p-3"
        >
          <div className="flex items-end gap-2">
            <textarea
              rows={2}
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              onKeyDown={(e) => {
                const isMobileTouch =
                  typeof window !== 'undefined' &&
                  typeof window.matchMedia === 'function' &&
                  window.matchMedia('(pointer: coarse)').matches;
                if (e.key === 'Enter' && !e.shiftKey && !isMobileTouch) {
                  e.preventDefault();
                  void sendMessage(draft);
                }
              }}
              placeholder={providers.length === 0 ? 'Configure an LLM provider first…' : 'Ask about this page, logs, containers, stacks, or security…'}
              disabled={providers.length === 0 || busy}
              className="input min-h-[42px] resize-none text-xs"
            />
            <button
              type="submit"
              disabled={providers.length === 0 || busy || !draft.trim()}
              className="btn-primary h-[42px] shrink-0 px-3"
              aria-label="Send message"
            >
              <Icon name="send" className="h-4 w-4" />
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
