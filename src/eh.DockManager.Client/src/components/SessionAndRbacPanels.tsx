// File: src/eh.DockManager.Client/src/components/SessionAndRbacPanels.tsx
import { useCallback, useEffect, useMemo, useState } from 'react';
import { api } from '../api';
import { Icon } from '../icons';
import type { CustomRoleInfo, TeamInfo, UserInfo, UserSessionInfo } from '../types';
import {
  classNames,
  ConfirmButton,
  EmptyState,
  Field,
  formatExactTimestamp,
  formatRelative,
  Modal,
  Section,
  StatusPill,
  type Notify
} from '../ui';
import { ScopeMatrixEditor } from './ScopeMatrixEditor';
import { splitScopeTokens } from './scopeUtils';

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
          <Icon name="refreshCw" className="h-3.5 w-3.5" /> Refresh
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
            <div
              key={s.sessionId}
              className="flex flex-col gap-2 rounded-lg border border-ink-700 bg-ink-900/50 p-2.5 text-xs sm:flex-row sm:items-center sm:justify-between"
            >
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
                    try {
                      await api.revokeMySession(s.sessionId);
                      notify('Session revoked.', 'info');
                      await load();
                    } catch (err) {
                      notify(err instanceof Error ? err.message : String(err), 'error');
                    }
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

export function RbacRolesPanel({
  roles,
  users,
  teams,
  onChanged,
  notify,
  createSignal = 0
}: {
  roles: CustomRoleInfo[];
  users: UserInfo[];
  teams: TeamInfo[];
  onChanged: () => Promise<void> | void;
  notify: Notify;
  createSignal?: number;
}) {
  const [search, setSearch] = useState('');
  const [kindFilter, setKindFilter] = useState<'all' | 'custom' | 'builtin'>('all');
  const [modalState, setModalState] = useState<{
    open: boolean;
    role: CustomRoleInfo | null;
    seed?: { name: string; description: string; scopes: string };
  }>({ open: false, role: null });

  useEffect(() => {
    if (createSignal > 0) {
      setModalState({ open: true, role: null });
    }
  }, [createSignal]);

  const userCountsByRole = useMemo(() => {
    const map = new Map<number, number>();
    for (const u of users) {
      if (u.customRoleId) map.set(u.customRoleId, (map.get(u.customRoleId) ?? 0) + 1);
    }
    return map;
  }, [users]);

  const teamCountsByRole = useMemo(() => {
    const map = new Map<number, number>();
    for (const t of teams) {
      if (t.roleId) map.set(t.roleId, (map.get(t.roleId) ?? 0) + 1);
    }
    return map;
  }, [teams]);

  const customCount = roles.filter((r) => !r.isBuiltIn).length;
  const builtInCount = roles.filter((r) => r.isBuiltIn).length;

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return roles.filter((r) => {
      if (kindFilter === 'custom' && r.isBuiltIn) return false;
      if (kindFilter === 'builtin' && !r.isBuiltIn) return false;
      if (!q) return true;
      return `${r.name} ${r.description} ${r.scopes}`.toLowerCase().includes(q);
    });
  }, [roles, kindFilter, search]);

  return (
    <div className="space-y-4">
      <Section
        title="Enterprise Custom RBAC Roles"
        description="Define reusable granular scope bundles assigned directly to Viewer accounts or inherited via Teams. Built-in roles can be cloned into custom roles."
        actions={
          <button
            type="button"
            className="btn-primary text-xs"
            onClick={() => setModalState({ open: true, role: null })}
          >
            <Icon name="plus" className="h-3.5 w-3.5" /> Create Role
          </button>
        }
      >
        <div className="mb-3 flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div className="inline-flex flex-wrap gap-1 rounded-lg border border-ink-800 bg-ink-950/60 p-1 text-xs">
            {(
              [
                { key: 'all', label: `All (${roles.length})` },
                { key: 'custom', label: `Custom (${customCount})` },
                { key: 'builtin', label: `Built-in (${builtInCount})` }
              ] as const
            ).map((opt) => (
              <button
                key={opt.key}
                type="button"
                onClick={() => setKindFilter(opt.key)}
                className={classNames(
                  'rounded-md px-2.5 py-1 text-[11px] font-medium transition-colors',
                  kindFilter === opt.key
                    ? 'bg-accent-muted text-accent-soft'
                    : 'text-slate-400 hover:text-slate-200'
                )}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <div className="relative min-w-0 sm:w-72">
            <Icon name="search" className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
            <input
              className="input pl-8 text-xs"
              placeholder="Search roles or scopes…"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              aria-label="Search RBAC roles"
            />
          </div>
        </div>

        {filtered.length === 0 ? (
          <EmptyState
            icon="shieldCheck"
            title={roles.length === 0 ? 'No RBAC roles defined' : 'No matching RBAC roles'}
            hint="Create a custom RBAC role with granular stack, container, cluster, or Secret Vault permissions."
            action={
              <button
                type="button"
                className="btn-primary text-xs"
                onClick={() => setModalState({ open: true, role: null })}
              >
                <Icon name="plus" className="h-4 w-4" /> Create Role
              </button>
            }
          />
        ) : (
          <div className="grid gap-3 xl:grid-cols-2">
            {filtered.map((r) => {
              const scopeTokens = splitScopeTokens(r.scopes ?? '');
              const assignedUsers = userCountsByRole.get(r.id) ?? 0;
              const assignedTeams = teamCountsByRole.get(r.id) ?? 0;
              return (
                <div
                  key={r.id}
                  className="flex min-w-0 flex-col justify-between gap-2.5 rounded-xl border border-ink-700 bg-ink-900/50 p-3.5 text-xs"
                >
                  <div className="min-w-0 space-y-2">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                        <span className="truncate text-sm font-semibold text-slate-100">{r.name}</span>
                        <StatusPill status={r.isBuiltIn ? 'Built-in' : 'Custom'} dot={false} />
                        {assignedUsers > 0 && (
                          <span className="rounded border border-ink-700 bg-ink-950/60 px-1.5 py-0.5 text-[10px] text-slate-300">
                            {assignedUsers} user{assignedUsers === 1 ? '' : 's'}
                          </span>
                        )}
                        {assignedTeams > 0 && (
                          <span className="rounded border border-ink-700 bg-ink-950/60 px-1.5 py-0.5 text-[10px] text-slate-300">
                            {assignedTeams} team{assignedTeams === 1 ? '' : 's'}
                          </span>
                        )}
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() =>
                            setModalState({
                              open: true,
                              role: null,
                              seed: {
                                name: `${r.name} Copy`,
                                description: r.description,
                                scopes: r.scopes
                              }
                            })
                          }
                          className="btn-ghost px-2 py-1 text-[11px]"
                          title="Duplicate into a new custom role"
                        >
                          <Icon name="copy" className="h-3.5 w-3.5" /> Clone
                        </button>
                        {!r.isBuiltIn && (
                          <>
                            <button
                              type="button"
                              onClick={() => setModalState({ open: true, role: r })}
                              className="btn-ghost px-2 py-1 text-[11px]"
                            >
                              <Icon name="pencil" className="h-3.5 w-3.5" /> Edit
                            </button>
                            <ConfirmButton
                              label="Delete"
                              onConfirm={async () => {
                                try {
                                  await api.deleteRbacRole(r.id);
                                  notify(`Deleted role ${r.name}.`, 'info');
                                  await onChanged();
                                } catch (err) {
                                  notify(err instanceof Error ? err.message : String(err), 'error');
                                }
                              }}
                            />
                          </>
                        )}
                      </div>
                    </div>

                    {r.description && <div className="break-words text-[11px] text-slate-400">{r.description}</div>}

                    <div className="flex flex-wrap gap-1">
                      {scopeTokens.length === 0 ? (
                        <span className="text-[11px] text-slate-500">No scopes</span>
                      ) : (
                        scopeTokens.map((tok) => (
                          <span
                            key={tok}
                            className="max-w-full break-all rounded border border-ink-800 bg-ink-950/75 px-1.5 py-0.5 font-mono text-[10px] text-accent"
                          >
                            {tok}
                          </span>
                        ))
                      )}
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </Section>

      {modalState.open && (
        <RoleEditorModal
          role={modalState.role}
          seed={modalState.seed}
          notify={notify}
          onClose={() => setModalState({ open: false, role: null })}
          onSaved={async () => {
            setModalState({ open: false, role: null });
            await onChanged();
          }}
        />
      )}
    </div>
  );
}

function RoleEditorModal({
  role,
  seed,
  notify,
  onClose,
  onSaved
}: {
  role: CustomRoleInfo | null;
  seed?: { name: string; description: string; scopes: string };
  notify: Notify;
  onClose: () => void;
  onSaved: () => Promise<void>;
}) {
  const [name, setName] = useState(role?.name ?? seed?.name ?? '');
  const [description, setDescription] = useState(role?.description ?? seed?.description ?? '');
  const [scopes, setScopes] = useState(role?.scopes ?? seed?.scopes ?? '*:read');
  const [saving, setSaving] = useState(false);

  const isEditing = Boolean(role?.id);

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) {
      notify('Role name is required.', 'error');
      return;
    }
    setSaving(true);
    try {
      if (role) {
        await api.updateRbacRole(role.id, {
          name: name.trim(),
          description: description.trim(),
          scopes: scopes.trim()
        });
        notify(`Updated RBAC role ${name.trim()}.`, 'success');
      } else {
        await api.createRbacRole({
          name: name.trim(),
          description: description.trim(),
          scopes: scopes.trim()
        });
        notify(`Created RBAC role ${name.trim()}.`, 'success');
      }
      await onSaved();
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal title={isEditing ? `Edit RBAC Role · ${role?.name}` : 'Create Custom RBAC Role'} wide onClose={onClose}>
      <form onSubmit={save} className="space-y-4">
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Role Name" hint="Unique name shown in Users & Teams dropdowns.">
            <input
              className="input text-xs"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. DeployEngineer"
              required
            />
          </Field>
          <Field label="Description" hint="Explain what this role permits.">
            <input
              className="input text-xs"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Can inspect workloads and deploy Compose stacks"
            />
          </Field>
        </div>

        <ScopeMatrixEditor
          value={scopes}
          onChange={setScopes}
          includeVault={true}
          label="Role Permissions & Scopes"
          hint="Uses DockManager's canonical singular resource grammar (resource:action+action separated by ;)."
        />

        <div className="flex flex-wrap items-center justify-end gap-2 border-t border-ink-800 pt-3">
          <button type="button" onClick={onClose} className="btn-ghost text-xs">
            Cancel
          </button>
          <button type="submit" disabled={saving} className="btn-primary text-xs">
            <Icon name={saving ? 'loader' : 'check'} className={classNames('h-3.5 w-3.5', saving && 'animate-spin')} />
            {saving ? 'Saving…' : isEditing ? 'Update Role' : 'Create Role'}
          </button>
        </div>
      </form>
    </Modal>
  );
}

export function RbacTeamsPanel({
  teams,
  roles,
  users,
  onChanged,
  notify,
  createSignal = 0
}: {
  teams: TeamInfo[];
  roles: CustomRoleInfo[];
  users: UserInfo[];
  onChanged: () => Promise<void> | void;
  notify: Notify;
  createSignal?: number;
}) {
  const [search, setSearch] = useState('');
  const [modalState, setModalState] = useState<{ open: boolean; team: TeamInfo | null }>({
    open: false,
    team: null
  });

  useEffect(() => {
    if (createSignal > 0) {
      setModalState({ open: true, team: null });
    }
  }, [createSignal]);

  const roleMap = useMemo(() => new Map(roles.map((r) => [r.id, r])), [roles]);
  const userMap = useMemo(() => new Map(users.map((u) => [u.id, u])), [users]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return teams;
    return teams.filter((t) => {
      const memberNames = t.memberIds.map((id) => userMap.get(id)?.username ?? '').join(' ');
      const roleName = t.roleId ? (roleMap.get(t.roleId)?.name ?? '') : '';
      return `${t.name} ${t.description} ${t.externalGroup ?? ''} ${t.scopes} ${roleName} ${memberNames}`
        .toLowerCase()
        .includes(q);
    });
  }, [teams, search, userMap, roleMap]);

  return (
    <div className="space-y-4">
      <Section
        title="Teams & External Group Mapping"
        description="Group users into teams with an inherited RBAC role, optional additive scopes, and OIDC/SAML external group bindings."
        actions={
          <button
            type="button"
            className="btn-primary text-xs"
            onClick={() => setModalState({ open: true, team: null })}
          >
            <Icon name="plus" className="h-3.5 w-3.5" /> Create Team
          </button>
        }
      >
        {teams.length > 0 && (
          <div className="mb-3 flex justify-end">
            <div className="relative w-full sm:w-72">
              <Icon name="search" className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
              <input
                className="input pl-8 text-xs"
                placeholder="Search teams, SSO groups, or members…"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                aria-label="Search RBAC teams"
              />
            </div>
          </div>
        )}

        {filtered.length === 0 ? (
          <EmptyState
            icon="users"
            title={teams.length === 0 ? 'No teams created yet' : 'No matching teams'}
            hint="Create a team to assign shared RBAC roles, additive scopes, and SSO group mappings across users."
            action={
              <button
                type="button"
                className="btn-primary text-xs"
                onClick={() => setModalState({ open: true, team: null })}
              >
                <Icon name="plus" className="h-4 w-4" /> Create Team
              </button>
            }
          />
        ) : (
          <div className="grid gap-3 xl:grid-cols-2">
            {filtered.map((t) => {
              const inheritedRole = t.roleId ? roleMap.get(t.roleId) : undefined;
              const extraTokens = splitScopeTokens(t.scopes ?? '');
              const memberNames = t.memberIds
                .map((id) => userMap.get(id)?.username)
                .filter((v): v is string => Boolean(v));
              return (
                <div
                  key={t.id}
                  className="flex min-w-0 flex-col justify-between gap-2.5 rounded-xl border border-ink-700 bg-ink-900/50 p-3.5 text-xs"
                >
                  <div className="min-w-0 space-y-2">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                        <span className="truncate text-sm font-semibold text-slate-100">{t.name}</span>
                        {inheritedRole && <StatusPill status={`Role: ${inheritedRole.name}`} dot={false} />}
                        {t.externalGroup && (
                          <span className="max-w-full break-all rounded border border-ink-700 bg-ink-950/60 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                            SSO: {t.externalGroup}
                          </span>
                        )}
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => setModalState({ open: true, team: t })}
                          className="btn-ghost px-2 py-1 text-[11px]"
                        >
                          <Icon name="pencil" className="h-3.5 w-3.5" /> Edit
                        </button>
                        <ConfirmButton
                          label="Delete"
                          onConfirm={async () => {
                            try {
                              await api.deleteRbacTeam(t.id);
                              notify(`Deleted team ${t.name}.`, 'info');
                              await onChanged();
                            } catch (err) {
                              notify(err instanceof Error ? err.message : String(err), 'error');
                            }
                          }}
                        />
                      </div>
                    </div>

                    {t.description && <div className="break-words text-[11px] text-slate-400">{t.description}</div>}

                    <div className="flex flex-wrap items-center gap-1">
                      <span className="mr-1 text-[11px] text-slate-400">
                        Members ({t.memberIds.length}):
                      </span>
                      {memberNames.length === 0 ? (
                        <span className="text-[11px] text-slate-500">None assigned</span>
                      ) : (
                        <>
                          {memberNames.slice(0, 6).map((uname) => (
                            <span
                              key={uname}
                              className="max-w-full break-all rounded border border-ink-700 bg-ink-950/60 px-1.5 py-0.5 text-[10px] text-slate-200"
                            >
                              {uname}
                            </span>
                          ))}
                          {memberNames.length > 6 && (
                            <span className="text-[10px] text-slate-400">+{memberNames.length - 6} more</span>
                          )}
                        </>
                      )}
                    </div>

                    {extraTokens.length > 0 && (
                      <div className="flex flex-wrap items-center gap-1">
                        <span className="mr-1 text-[11px] text-slate-400">Extra scopes:</span>
                        {extraTokens.map((tok) => (
                          <span
                            key={tok}
                            className="max-w-full break-all rounded border border-ink-800 bg-ink-950/75 px-1.5 py-0.5 font-mono text-[10px] text-accent"
                          >
                            {tok}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </Section>

      {modalState.open && (
        <TeamEditorModal
          team={modalState.team}
          roles={roles}
          users={users}
          notify={notify}
          onClose={() => setModalState({ open: false, team: null })}
          onSaved={async () => {
            setModalState({ open: false, team: null });
            await onChanged();
          }}
        />
      )}
    </div>
  );
}

function TeamEditorModal({
  team,
  roles,
  users,
  notify,
  onClose,
  onSaved
}: {
  team: TeamInfo | null;
  roles: CustomRoleInfo[];
  users: UserInfo[];
  notify: Notify;
  onClose: () => void;
  onSaved: () => Promise<void>;
}) {
  const [name, setName] = useState(team?.name ?? '');
  const [description, setDescription] = useState(team?.description ?? '');
  const [externalGroup, setExternalGroup] = useState(team?.externalGroup ?? '');
  const [roleId, setRoleId] = useState<number | ''>(team?.roleId ?? '');
  const [scopes, setScopes] = useState(team?.scopes ?? '');
  const [memberIds, setMemberIds] = useState<number[]>(team?.memberIds ?? []);
  const [memberSearch, setMemberSearch] = useState('');
  const [saving, setSaving] = useState(false);

  const isEditing = Boolean(team?.id);
  const selectedRole = useMemo(
    () => (roleId !== '' ? roles.find((r) => r.id === Number(roleId)) : undefined),
    [roleId, roles]
  );

  const filteredUsers = useMemo(() => {
    const q = memberSearch.trim().toLowerCase();
    if (!q) return users;
    return users.filter((u) => `${u.username} ${u.email} ${u.role}`.toLowerCase().includes(q));
  }, [users, memberSearch]);

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) {
      notify('Team name is required.', 'error');
      return;
    }
    setSaving(true);
    try {
      const payload = {
        name: name.trim(),
        description: description.trim(),
        roleId: roleId === '' ? null : Number(roleId),
        scopes: scopes.trim(),
        externalGroup: externalGroup.trim() || undefined,
        memberIds
      };
      if (team) {
        await api.updateRbacTeam(team.id, payload);
        notify(`Updated team ${name.trim()}.`, 'success');
      } else {
        await api.createRbacTeam(payload);
        notify(`Created team ${name.trim()}.`, 'success');
      }
      await onSaved();
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal title={isEditing ? `Edit Team · ${team?.name}` : 'Create Team'} wide onClose={onClose}>
      <form onSubmit={save} className="space-y-4">
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Team Name">
            <input
              className="input text-xs"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. PlatformOps"
              required
            />
          </Field>
          <Field label="External SSO Group (optional)" hint="Matched against OIDC/SAML group claims">
            <input
              className="input font-mono text-xs"
              value={externalGroup}
              onChange={(e) => setExternalGroup(e.target.value)}
              placeholder="cn=platform-ops,ou=groups"
            />
          </Field>
          <div className="sm:col-span-2">
            <Field label="Description">
              <input
                className="input text-xs"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="On-call platform engineers managing staging & production stacks"
              />
            </Field>
          </div>
          <div className="sm:col-span-2">
            <Field label="Inherited Custom RBAC Role">
              <select
                value={roleId}
                onChange={(e) => setRoleId(e.target.value ? Number(e.target.value) : '')}
                className="input text-xs"
              >
                <option value="">None (use only extra scopes below)</option>
                {roles.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.name} {r.isBuiltIn ? '(Built-in)' : '(Custom)'}
                  </option>
                ))}
              </select>
            </Field>
            {selectedRole && (
              <div className="mt-1.5 flex flex-wrap items-center gap-1 rounded-lg border border-ink-800 bg-ink-950/60 px-2.5 py-1.5 text-[11px]">
                <span className="text-slate-400">Inherits:</span>
                {splitScopeTokens(selectedRole.scopes).map((tok) => (
                  <span key={tok} className="rounded bg-ink-900 px-1.5 py-0.5 font-mono text-[10px] text-accent">
                    {tok}
                  </span>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Members picker */}
        <div className="space-y-2 rounded-xl border border-ink-800 bg-ink-900/40 p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-medium text-slate-200">
              Team Members ({memberIds.length} selected)
            </span>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => setMemberIds(users.map((u) => u.id))}
                className="btn-ghost px-2 py-0.5 text-[11px]"
              >
                Select all
              </button>
              <button
                type="button"
                onClick={() => setMemberIds([])}
                className="btn-ghost px-2 py-0.5 text-[11px]"
              >
                Clear
              </button>
            </div>
          </div>

          {users.length > 6 && (
            <div className="relative">
              <Icon name="search" className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
              <input
                className="input pl-8 text-xs"
                placeholder="Filter users…"
                value={memberSearch}
                onChange={(e) => setMemberSearch(e.target.value)}
                aria-label="Filter team members"
              />
            </div>
          )}

          {filteredUsers.length === 0 ? (
            <div className="text-xs text-slate-400">No users found.</div>
          ) : (
            <div className="flex max-h-40 flex-wrap gap-1.5 overflow-y-auto pt-0.5">
              {filteredUsers.map((u) => {
                const checked = memberIds.includes(u.id);
                return (
                  <label
                    key={u.id}
                    className={classNames(
                      'inline-flex max-w-full min-w-0 cursor-pointer items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs',
                      checked
                        ? 'border-accent bg-accent-muted/35 text-slate-100'
                        : 'border-ink-700 bg-ink-950/50 text-slate-300'
                    )}
                  >
                    <input
                      type="checkbox"
                      className="shrink-0"
                      checked={checked}
                      onChange={() =>
                        setMemberIds((prev) =>
                          checked ? prev.filter((x) => x !== u.id) : [...prev, u.id]
                        )
                      }
                    />
                    <span className="min-w-0 break-all">{u.username}</span>
                    <span className="shrink-0 text-[10px] text-slate-400">({u.role})</span>
                  </label>
                );
              })}
            </div>
          )}
        </div>

        <ScopeMatrixEditor
          value={scopes}
          onChange={setScopes}
          includeVault={true}
          compact
          label="Extra Team Scopes (additive)"
          hint="Combined with any inherited Custom RBAC Role above."
        />

        <div className="flex flex-wrap items-center justify-end gap-2 border-t border-ink-800 pt-3">
          <button type="button" onClick={onClose} className="btn-ghost text-xs">
            Cancel
          </button>
          <button type="submit" disabled={saving} className="btn-primary text-xs">
            <Icon name={saving ? 'loader' : 'check'} className={classNames('h-3.5 w-3.5', saving && 'animate-spin')} />
            {saving ? 'Saving…' : isEditing ? 'Update Team' : 'Create Team'}
          </button>
        </div>
      </form>
    </Modal>
  );
}

export function AdminUserSessionsPanel({ users, notify }: { users: UserInfo[]; notify: Notify }) {
  const [selectedUserId, setSelectedUserId] = useState<number | ''>('');
  const [userSessions, setUserSessions] = useState<UserSessionInfo[]>([]);
  const [loading, setLoading] = useState(false);

  const loadSessions = useCallback(
    async (uid: number) => {
      setLoading(true);
      try {
        setUserSessions(await api.userSessions(uid));
      } catch (err) {
        notify(err instanceof Error ? err.message : String(err), 'error');
      } finally {
        setLoading(false);
      }
    },
    [notify]
  );

  return (
    <Section
      title="Inspect & Revoke User Sessions"
      description="View active cookie-backed browser sessions for any user account and force-revoke access immediately."
    >
      <div className="flex flex-wrap items-center gap-2">
        <select
          aria-label="Inspect sessions for user"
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
          <>
            <button
              type="button"
              onClick={() => void loadSessions(Number(selectedUserId))}
              className="btn-ghost text-xs"
            >
              <Icon name="refreshCw" className={classNames('h-3.5 w-3.5', loading && 'animate-spin')} /> Refresh
            </button>
            <ConfirmButton
              label="Force sign-out all sessions"
              onConfirm={async () => {
                try {
                  const res = await api.revokeAllUserSessions(Number(selectedUserId));
                  notify(`Revoked ${res.revoked} active session(s).`, 'info');
                  await loadSessions(Number(selectedUserId));
                } catch (err) {
                  notify(err instanceof Error ? err.message : String(err), 'error');
                }
              }}
            />
          </>
        )}
      </div>

      {selectedUserId === '' ? (
        <div className="mt-3 text-xs text-slate-400">Select a user account above to inspect active sessions.</div>
      ) : loading ? (
        <div className="mt-3 text-xs text-slate-400">Loading active sessions…</div>
      ) : userSessions.length === 0 ? (
        <div className="mt-3 text-xs text-slate-400">No active sessions recorded for this user.</div>
      ) : (
        <div className="mt-3 space-y-1.5">
          {userSessions.map((s) => (
            <div
              key={s.sessionId}
              className="flex flex-col gap-2 rounded-lg border border-ink-700 bg-ink-900/50 p-2.5 text-xs sm:flex-row sm:items-center sm:justify-between"
            >
              <div className="min-w-0 flex-1 space-y-0.5 break-words">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono font-semibold text-slate-100">{s.sessionId.slice(0, 12)}</span>
                  <StatusPill status={s.authMethod} dot={false} />
                </div>
                <div className="text-[11px] text-slate-400">
                  IP {s.ipAddress ?? '—'} · Last seen {formatRelative(s.lastSeenAt)} ({formatExactTimestamp(s.lastSeenAt)})
                </div>
                {s.userAgent && <div className="break-all text-[10px] text-slate-500 line-clamp-1">{s.userAgent}</div>}
              </div>
              <div className="self-end sm:self-center">
                <ConfirmButton
                  label="Revoke"
                  onConfirm={async () => {
                    try {
                      await api.revokeUserSession(Number(selectedUserId), s.sessionId);
                      notify('User session revoked.', 'info');
                      await loadSessions(Number(selectedUserId));
                    } catch (err) {
                      notify(err instanceof Error ? err.message : String(err), 'error');
                    }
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

  return (
    <div className="space-y-4">
      <div className="grid gap-4 lg:grid-cols-2">
        <RbacRolesPanel roles={roles} users={users} teams={teams} onChanged={load} notify={notify} />
        <RbacTeamsPanel teams={teams} roles={roles} users={users} onChanged={load} notify={notify} />
      </div>
      <AdminUserSessionsPanel users={users} notify={notify} />
    </div>
  );
}
