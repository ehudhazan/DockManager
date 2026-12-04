// File: src/eh.DockManager.Client/src/components/scopeUtils.ts
export type StandardScopeAction = 'list' | 'read' | 'write' | 'delete';
export type ScopeAction = StandardScopeAction | 'reveal' | 'backup';

export const STANDARD_SCOPE_ACTIONS: StandardScopeAction[] = ['list', 'read', 'write', 'delete'];
export const ALL_SCOPE_ACTIONS: ScopeAction[] = ['list', 'read', 'reveal', 'write', 'delete', 'backup'];

export interface ScopeResourceDef {
  key: string;
  label: string;
  hint: string;
  category: 'Workloads' | 'Infrastructure' | 'Portal & Automation' | 'Security & System';
  actions: ScopeAction[];
}

/**
 * Canonical singular resource definitions matching `McpScopes` (`McpAndWebhookEngine.cs`)
 * and `RbacService` (`RbacService.cs`).
 */
export const SCOPE_RESOURCES: ScopeResourceDef[] = [
  {
    key: 'stack',
    label: 'Stacks',
    hint: 'Deploy, start/stop/restart/down, edit YAML, settings, auto-update, stack secrets, and delete.',
    category: 'Workloads',
    actions: ['list', 'read', 'write', 'delete']
  },
  {
    key: 'container',
    label: 'Containers',
    hint: 'List, inspect, start/stop/restart/pause, logs, files, CVE scan, recreate, and remove.',
    category: 'Workloads',
    actions: ['list', 'read', 'write', 'delete']
  },
  {
    key: 'exec',
    label: 'Container Exec',
    hint: 'Execute interactive shells or commands inside running containers.',
    category: 'Workloads',
    actions: ['write']
  },
  {
    key: 'image',
    label: 'Images',
    hint: 'List, build, tag, push, pull, remove, and prune unused images.',
    category: 'Workloads',
    actions: ['list', 'read', 'write', 'delete']
  },
  {
    key: 'volume',
    label: 'Volumes',
    hint: 'List, inspect, create, remove, and prune Docker persistent volumes.',
    category: 'Workloads',
    actions: ['list', 'read', 'write', 'delete']
  },
  {
    key: 'network',
    label: 'Networks',
    hint: 'List, inspect, create, connect/disconnect containers, and remove Docker networks.',
    category: 'Workloads',
    actions: ['list', 'read', 'write', 'delete']
  },
  {
    key: 'registry',
    label: 'Registries',
    hint: 'Manage private container registry credentials.',
    category: 'Infrastructure',
    actions: ['list', 'write', 'delete']
  },
  {
    key: 'host',
    label: 'Docker Hosts',
    hint: 'View hosts, host telemetry, alert rules, test connectivity, Wake-on-LAN, and delete remote hosts.',
    category: 'Infrastructure',
    actions: ['list', 'read', 'write', 'delete']
  },
  {
    key: 'cluster',
    label: 'Kubernetes',
    hint: 'Namespaces, pods, deployments, services, scale, rollout restart, manifest apply, and delete.',
    category: 'Infrastructure',
    actions: ['list', 'read', 'write', 'delete']
  },
  {
    key: 'portal',
    label: 'Portal Apps',
    hint: 'List, edit, hide, reorder, read proxy logs, delete, and rediscover published reverse-proxy apps.',
    category: 'Portal & Automation',
    actions: ['list', 'read', 'write', 'delete']
  },
  {
    key: 'webhook',
    label: 'Webhooks',
    hint: 'Configure and test outbound webhook notification endpoints.',
    category: 'Portal & Automation',
    actions: ['list', 'write', 'delete']
  },
  {
    key: 'convert',
    label: 'Converters',
    hint: 'Convert between docker run, Compose YAML, and Kubernetes manifests.',
    category: 'Portal & Automation',
    actions: ['read', 'write']
  },
  {
    key: 'vault',
    label: 'Secret Vault',
    hint: 'Inspect secret metadata, reveal plaintext, edit/rotate/bind secrets, delete, and backup/restore.',
    category: 'Security & System',
    actions: ['list', 'read', 'reveal', 'write', 'delete', 'backup']
  },
  {
    key: 'user',
    label: 'Users',
    hint: 'Inspect or manage non-admin user accounts.',
    category: 'Security & System',
    actions: ['list', 'read', 'write']
  },
  {
    key: 'system',
    label: 'System Settings',
    hint: 'Portal domain, TLS/ACME certificates, self-update, and system backup/restore.',
    category: 'Security & System',
    actions: ['read', 'write']
  },
  {
    key: 'audit',
    label: 'Audit & Events',
    hint: 'Read activity audit logs and live system event history.',
    category: 'Security & System',
    actions: ['list', 'read']
  }
];

export interface ParsedScopes {
  wildcardAll: boolean;
  grants: Record<string, ScopeAction[]>;
  extraTokens: string[];
}

export function getScopeResources(includeVault: boolean): ScopeResourceDef[] {
  return includeVault ? SCOPE_RESOURCES : SCOPE_RESOURCES.filter((r) => r.key !== 'vault');
}

export function splitScopeTokens(raw: string): string[] {
  const text = (raw ?? '').trim();
  if (!text) return [];
  const entries = text.includes(';') ? text.split(';') : text.split(',');
  return entries.map((e) => e.trim()).filter(Boolean);
}

export function parseScopes(raw: string, includeVault = true): ParsedScopes {
  const resources = getScopeResources(includeVault);
  const resourceMap = new Map(resources.map((r) => [r.key, r]));
  const grantsMap = new Map<string, Set<ScopeAction>>();
  const extraTokens: string[] = [];
  let wildcardAll = false;

  for (const token of splitScopeTokens(raw)) {
    if (token === '*' || token === '*:*') {
      wildcardAll = true;
      continue;
    }

    if (!token.includes(':')) {
      const act = token.toLowerCase();
      if (act === 'read' || act === 'write' || act === 'list' || act === 'delete') {
        for (const res of resources) {
          if (res.actions.includes(act as ScopeAction)) {
            const set = grantsMap.get(res.key) ?? new Set<ScopeAction>();
            set.add(act as ScopeAction);
            grantsMap.set(res.key, set);
          }
        }
      } else {
        extraTokens.push(token);
      }
      continue;
    }

    const parts = token.split(':');
    const resKey = (parts[0] || '*').trim().toLowerCase();
    const actionPart = (parts[1] || '*').trim().toLowerCase();
    const targetPart = parts.slice(2).join(':').trim();

    if (targetPart && targetPart !== '*') {
      extraTokens.push(token);
      continue;
    }

    const parsedActions = actionPart
      .split('+')
      .map((a) => a.trim())
      .filter(Boolean);

    if (resKey === '*') {
      if (parsedActions.includes('*')) {
        wildcardAll = true;
        continue;
      }
      for (const res of resources) {
        const set = grantsMap.get(res.key) ?? new Set<ScopeAction>();
        for (const a of parsedActions) {
          if (res.actions.includes(a as ScopeAction)) set.add(a as ScopeAction);
        }
        if (set.size > 0) grantsMap.set(res.key, set);
      }
      continue;
    }

    const def = resourceMap.get(resKey);
    if (!def) {
      extraTokens.push(token);
      continue;
    }

    const set = grantsMap.get(def.key) ?? new Set<ScopeAction>();
    if (parsedActions.includes('*')) {
      for (const a of def.actions) set.add(a);
    } else {
      for (const a of parsedActions) {
        if (def.actions.includes(a as ScopeAction)) {
          set.add(a as ScopeAction);
        } else {
          extraTokens.push(`${def.key}:${a}`);
        }
      }
    }
    if (set.size > 0) grantsMap.set(def.key, set);
  }

  const grants: Record<string, ScopeAction[]> = {};
  for (const res of resources) {
    const set = grantsMap.get(res.key);
    if (set && set.size > 0) {
      grants[res.key] = ALL_SCOPE_ACTIONS.filter((a) => set.has(a) && res.actions.includes(a));
    }
  }

  return {
    wildcardAll,
    grants,
    extraTokens: Array.from(new Set(extraTokens))
  };
}

export function serializeScopes(parsed: ParsedScopes, includeVault = true): string {
  if (parsed.wildcardAll) return '*:*';

  const resources = getScopeResources(includeVault);
  const readCapable = resources.filter((r) => r.actions.includes('read'));
  const isPureWildcardRead =
    parsed.extraTokens.length === 0 &&
    readCapable.length > 0 &&
    resources.every((r) => {
      const sel = parsed.grants[r.key] ?? [];
      if (!r.actions.includes('read')) return sel.length === 0;
      return sel.length === 1 && sel[0] === 'read';
    });

  if (isPureWildcardRead) return '*:read';

  const out: string[] = [];
  for (const res of resources) {
    const sel = parsed.grants[res.key];
    if (!sel || sel.length === 0) continue;
    const ordered = ALL_SCOPE_ACTIONS.filter((a) => sel.includes(a) && res.actions.includes(a));
    if (ordered.length > 0) {
      out.push(`${res.key}:${ordered.join('+')}`);
    }
  }
  for (const extra of parsed.extraTokens) {
    const trimmed = extra.trim();
    if (trimmed) out.push(trimmed);
  }
  return out.join(';');
}

export type ScopePresetKind = 'readonly' | 'operator' | 'stackManager' | 'full' | 'none';

export function applyScopePreset(preset: ScopePresetKind, includeVault = true): string {
  switch (preset) {
    case 'readonly':
      return '*:read';
    case 'operator':
      return 'stack:write;container:write;exec:write;image:write;volume:write;network:write;host:read;cluster:write;portal:read;audit:read;convert:write';
    case 'stackManager':
      return 'stack:write;container:read;image:read;portal:read;audit:read;convert:write';
    case 'full': {
      if (includeVault) return '*:*';
      const resources = getScopeResources(false);
      return resources.map((r) => `${r.key}:${r.actions.join('+')}`).join(';');
    }
    case 'none':
    default:
      return '';
  }
}
