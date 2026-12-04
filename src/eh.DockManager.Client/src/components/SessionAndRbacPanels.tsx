// File: src/eh.DockManager.Client/src/components/SessionAndRbacPanels.tsx
import { useCallback, useEffect, useState } from 'react';
import { api } from '../api';
import type { CustomRoleInfo, TeamInfo, UserInfo, UserSessionInfo } from '../types';
import { ConfirmButton, EmptyState, Field, Section, StatusPill, formatExactTimestamp, formatRelative, type Notify } from '../ui';

const COMMON_SCOPES = [
  '*:read',
  'stacks:read',
  'stacks:write',
  'containers:read',
  'containers:write',
  'containers:exec',
  'images:read',
  'images:write',
  'clusters:read',
  'clusters:write',
  'system:read',
  'system:write',
  'users:read',
  'users:write'
];

export function MySessionsPanel({ notify }: { notify: Notify }) {
  const [sessions, setSessions] = useState<UserSessionInfo[]>([]);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    try {
      setSessions(await api.mySessions());
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      setLoading(false);
    }
  }, [notify]);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <Section
      title="My Active Login Sessions"
      description="Inspect active browser cookies across devices and immediately revoke any lost or unrecognized session."
      actions={
        <button type="button" onClick={() => void load()} className="btn-ghost text-xs">
          Refresh
        </button>
      }
    >
      {loading ? (
        <div className="text-xs text-slate-400">Loading active sessions…</div>
      ) : sessions.length === 0 ? (
        <EmptyState icon="keyRound" title="No tracked sessions" hint="Sign in again to track active browser sessions." />
      ) : (
        <div className="space-y-2">
          {sessions.map((s) => (
            <div key={s.sessionId} className="flex flex-col gap-2 rounded-lg border border-ink-700 bg-ink-900/50 p-2.5 text-xs sm:flex-row sm:items-center sm:justify-between">
              <div className="min-w-0 flex-1 space-y-0.5">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-[11px] font-semibold text-slate-200">{s.sessionId.slice(0, 12)}</span>
                  <StatusPill status={s.authMethod} dot={false} />
                  {s.current && <StatusPill status="Current session" />}
                </div>
                <div className="break-words text-[11px] text-slate-400">
                  IP: {s.ipAddress ?? 'unknown'} · Last active {formatRelative(s.lastSeenAt)} ({formatExactTimestamp(s.lastSeenAt)})
                </div>
                {s.userAgent && <div className="break-all text-[10px] text-slate-500 line-clamp-2">{s.userAgent}</div>}
              </div>
              <div className="self-end sm:self-center">
                <ConfirmButton
                  label="Revoke"
                  onConfirm={async () => {
                    await api.revokeMySession(s.sessionId);
                    notify('Session revoked.', 'info');
                    await load();
                  }}
                />
              </div>
            </div>
          ))}
        </div>
      )}
    </Section>
  );
}

export function RbacManagementPanel({ users, notify }: { users: UserInfo[]; notify: Notify }) {
  const [roles, setRoles] = useState<CustomRoleInfo[]>([]);
  const [teams, setTeams] = useState<TeamInfo[]>([]);
  const [roleName, setRoleName] = useState('');
  const [roleDesc, setRoleDesc] = useState('');
  const [roleScopes, setRoleScopes] = useState('*:read');
  const [teamName, setTeamName] = useState('');
  const [teamDesc, setTeamDesc] = useState('');
  const [teamRoleId, setTeamRoleId] = useState<number | ''>('');
  const [teamScopes, setTeamScopes] = useState('');
  const [teamExtGroup, setTeamExtGroup] = useState('');
  const [teamMembers, setTeamMembers] = useState<number[]>([]);
  const [selectedUserId, setSelectedUserId] = useState<number | ''>('');
  const [userSessions, setUserSessions] = useState<UserSessionInfo[]>([]);

  const load = useCallback(async () => {
    try {
      const [r, t] = await Promise.all([api.rbacRoles(), api.rbacTeams()]);
      setRoles(r);
      setTeams(t);
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), 'error');
    }
  }, [notify]);

  useEffect(() => {
    void load();
  }, [load]);

  const loadSessions = useCallback(async (uid: number) => {
    try {
      setUserSessions(await api.userSessions(uid));
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), 'error');
    }
  }, [notify]);

  const toggleScopeChip = (scope: string) => {
    const parts = roleScopes.split(',').map((s) => s.trim()).filter(Boolean);
    const has = parts.includes(scope);
    const next = has ? parts.filter((s) => s !== scope) : [...parts, scope];
    setRoleScopes(next.join(','));
  };

  return (
    <div className="space-y-4">
      <div className="grid gap-4 lg:grid-cols-2">
        <Section title="Enterprise Custom RBAC Roles" description="Define reusable granular scope sets assigned to users or teams.">
          <div className="space-y-2 mb-3">
            {roles.map((r) => {
              const scopeTokens = (r.scopes ?? '').split(/[;,]/).map((s) => s.trim()).filter(Boolean);
              return (
                <div key={r.id} className="flex flex-col gap-2 rounded-lg border border-ink-700 bg-ink-900/50 p-2.5 text-xs sm:flex-row sm:items-start sm:justify-between">
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-slate-100">{r.name}</span>
                      {r.isBuiltIn && <StatusPill status="Built-in" dot={false} />}
                    </div>
                    {r.description && <div className="break-words text-[11px] text-slate-400">{r.description}</div>}
                    <div className="flex flex-wrap gap-1 pt-0.5">
                      {scopeTokens.map((tok) => (
                        <span key={tok} className="max-w-full break-all rounded bg-ink-950/70 px-1.5 py-0.5 font-mono text-[10px] text-accent">
                          {tok}
                        </span>
                      ))}
                    </div>
                  </div>
                  {!r.isBuiltIn && (
                    <div className="self-end sm:self-center">
                      <ConfirmButton
                        label="Delete"
                        onConfirm={async () => {
                          await api.deleteRbacRole(r.id);
                          notify(`Deleted role ${r.name}.`, 'info');
                          await load();
                        }}
                      />
                    </div>
                  )}
                </div>
              );
            })}
          </div>
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              if (!roleName.trim()) return;
              await api.createRbacRole({ name: roleName.trim(), description: roleDesc.trim(), scopes: roleScopes.trim() });
              setRoleName('');
              setRoleDesc('');
              notify('Custom RBAC role created.', 'success');
              await load();
            }}
            className="space-y-2 rounded-lg border border-ink-700 bg-ink-900/40 p-3"
          >
            <div className="text-xs font-semibold text-slate-200">Create Custom Role</div>
            <div className="grid gap-2 sm:grid-cols-2">
              <Field label="Role Name">
                <input className="input text-xs" value={roleName} onChange={(e) => setRoleName(e.target.value)} required placeholder="DeployEngineer" />
              </Field>
              <Field label="Description">
                <input className="input text-xs" value={roleDesc} onChange={(e) => setRoleDesc(e.target.value)} placeholder="Can inspect and deploy stacks" />
              </Field>
            </div>
            <Field label="Scopes">
              <input className="input font-mono text-xs" value={roleScopes} onChange={(e) => setRoleScopes(e.target.value)} />
            </Field>
            <div className="flex flex-wrap gap-1">
              {COMMON_SCOPES.map((sc) => {
                const active = roleScopes.split(',').map((x) => x.trim()).includes(sc);
                return (
                  <button
                    key={sc}
                    type="button"
                    onClick={() => toggleScopeChip(sc)}
                    className={`rounded border px-1.5 py-0.5 font-mono text-[10px] ${
                      active ? 'border-accent bg-accent-muted/40 text-accent' : 'border-ink-700 bg-ink-900 text-slate-400'
                    }`}
                  >
                    {sc}
                  </button>
                );
              })}
            </div>
            <button type="submit" className="btn-primary w-full text-xs sm:w-auto">
              Save Role
            </button>
          </form>
        </Section>

        <Section title="Teams & External Group Mapping" description="Group users into teams with inherited roles and optional OIDC/SAML group bindings.">
          <div className="space-y-2 mb-3">
            {teams.length === 0 ? (
              <EmptyState icon="users" title="No teams yet" hint="Create a team below to assign group scopes." />
            ) : (
              teams.map((t) => (
                <div key={t.id} className="flex flex-col gap-2 rounded-lg border border-ink-700 bg-ink-900/50 p-2.5 text-xs sm:flex-row sm:items-center sm:justify-between">
                  <div className="min-w-0 flex-1 space-y-0.5">
                    <div className="truncate font-semibold text-slate-100">{t.name}</div>
                    <div className="break-words text-[11px] text-slate-400">
                      Members: {t.memberIds.length} {t.externalGroup ? `· SSO Group: ${t.externalGroup}` : ''}
                    </div>
                    {t.scopes && (
                      <div className="break-all font-mono text-[10px] text-accent">{t.scopes}</div>
                    )}
                  </div>
                  <div className="self-end sm:self-center">
                    <ConfirmButton
                      label="Delete"
                      onConfirm={async () => {
                        await api.deleteRbacTeam(t.id);
                        notify(`Deleted team ${t.name}.`, 'info');
                        await load();
                      }}
                    />
                  </div>
                </div>
              ))
            )}
          </div>

          <form
            onSubmit={async (e) => {
              e.preventDefault();
              if (!teamName.trim()) return;
              await api.createRbacTeam({
                name: teamName.trim(),
                description: teamDesc.trim(),
                roleId: teamRoleId === '' ? null : Number(teamRoleId),
                scopes: teamScopes.trim(),
                externalGroup: teamExtGroup.trim() || undefined,
                memberIds: teamMembers
              });
              setTeamName('');
              setTeamDesc('');
              setTeamScopes('');
              setTeamExtGroup('');
              setTeamMembers([]);
              notify('Team created.', 'success');
              await load();
            }}
            className="space-y-2 rounded-lg border border-ink-700 bg-ink-900/40 p-3"
          >
            <div className="text-xs font-semibold text-slate-200">Create Team</div>
            <div className="grid gap-2 sm:grid-cols-2">
              <Field label="Team Name">
                <input className="input text-xs" value={teamName} onChange={(e) => setTeamName(e.target.value)} required placeholder="PlatformOps" />
              </Field>
              <Field label="SSO Group (optional)">
                <input className="input text-xs" value={teamExtGroup} onChange={(e) => setTeamExtGroup(e.target.value)} placeholder="cn=platform-ops" />
              </Field>
            </div>
            <div className="grid gap-2 sm:grid-cols-2">
              <Field label="Inherited Custom Role">
                <select
                  value={teamRoleId}
                  onChange={(e) => setTeamRoleId(e.target.value ? Number(e.target.value) : '')}
                  className="input text-xs"
                >
                  <option value="">None</option>
                  {roles.map((r) => (
                    <option key={r.id} value={r.id}>
                      {r.name}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="Extra Scopes">
                <input className="input font-mono text-xs" value={teamScopes} onChange={(e) => setTeamScopes(e.target.value)} placeholder="stacks:write" />
              </Field>
            </div>
            <div className="flex flex-wrap gap-2">
              {users.map((u) => {
                const checked = teamMembers.includes(u.id);
                return (
                  <label key={u.id} className="inline-flex max-w-full min-w-0 cursor-pointer items-center gap-1.5 rounded border border-ink-700 px-2 py-1 text-[11px]">
                    <input
                      type="checkbox"
                      className="shrink-0"
                      checked={checked}
                      onChange={() =>
                        setTeamMembers((prev) => (checked ? prev.filter((x) => x !== u.id) : [...prev, u.id]))
                      }
                    />
                    <span className="min-w-0 break-all">{u.username}</span>
                  </label>
                );
              })}
            </div>
            <button type="submit" className="btn-primary w-full text-xs sm:w-auto">
              Create Team
            </button>
          </form>
        </Section>
      </div>

      <Section title="Inspect & Revoke User Sessions" description="View live sessions for any user account and force-revoke access immediately.">
        <div className="flex flex-wrap items-center gap-2">
          <select
            value={selectedUserId}
            onChange={(e) => {
              const id = e.target.value ? Number(e.target.value) : '';
              setSelectedUserId(id);
              if (id !== '') void loadSessions(id);
              else setUserSessions([]);
            }}
            className="input w-full text-xs sm:max-w-xs"
          >
            <option value="">Select user account…</option>
            {users.map((u) => (
              <option key={u.id} value={u.id}>
                {u.username} ({u.role})
              </option>
            ))}
          </select>
          {selectedUserId !== '' && (
            <ConfirmButton
              label="Force sign-out all sessions"
              onConfirm={async () => {
                const res = await api.revokeAllUserSessions(Number(selectedUserId));
                notify(`Revoked ${res.revoked} active session(s).`, 'info');
                await loadSessions(Number(selectedUserId));
              }}
            />
          )}
        </div>
        {userSessions.length > 0 && (
          <div className="mt-3 space-y-1.5">
            {userSessions.map((s) => (
              <div key={s.sessionId} className="flex flex-col gap-2 rounded border border-ink-700 bg-ink-900/50 p-2 text-xs sm:flex-row sm:items-center sm:justify-between">
                <div className="min-w-0 flex-1 break-words">
                  <span className="font-mono font-semibold">{s.sessionId.slice(0, 12)}</span> · {s.authMethod} · IP {s.ipAddress ?? '—'} · Last seen{' '}
                  {formatExactTimestamp(s.lastSeenAt)}
                </div>
                <button
                  type="button"
                  onClick={async () => {
                    await api.revokeUserSession(Number(selectedUserId), s.sessionId);
                    await loadSessions(Number(selectedUserId));
                  }}
                  className="btn-danger self-end px-2 py-0.5 text-[11px] sm:self-center"
                >
                  Revoke
                </button>
              </div>
            ))}
          </div>
        )}
      </Section>
    </div>
  );
}
