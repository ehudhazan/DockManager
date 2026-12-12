// File: src/eh.DockManager.Client/src/routing.ts
import type { CanonicalViewKey, LegacyViewKey, ViewKey } from './types';

export type InspectorTab = 'overview' | 'stats' | 'logs' | 'files';
export type VaultDrawerTab = 'value' | 'versions' | 'bindings' | 'activity';

export const CANONICAL_VIEWS: readonly CanonicalViewKey[] = [
  'portal',
  'dashboard',
  'stacks',
  'containers',
  'kubernetes',
  'resources',
  'vault',
  'monitor',
  'audit',
  'hosts',
  'access',
  'ai',
  'settings',
  'account'
];

export const LEGACY_VIEW_ALIASES: Record<LegacyViewKey, { view: CanonicalViewKey; tab?: string }> = {
  images: { view: 'resources', tab: 'images' },
  volumes: { view: 'resources', tab: 'volumes' },
  networks: { view: 'resources', tab: 'networks' },
  updates: { view: 'audit', tab: 'self-update' },
  webhooks: { view: 'settings', tab: 'webhooks' },
  users: { view: 'access', tab: 'users' },
  security: { view: 'access', tab: 'sso' }
};

export interface RouteState {
  view: CanonicalViewKey;
  tab?: string;
  host?: number;
  inspect?: string;
  inspectTab?: InspectorTab;
  stack?: string;
  secret?: number;
  secretTab?: VaultDrawerTab;
  category?: string;
  target?: string;
}

const INSPECTOR_TABS: readonly InspectorTab[] = ['overview', 'stats', 'logs', 'files'];
const SECRET_TABS: readonly VaultDrawerTab[] = ['value', 'versions', 'bindings', 'activity'];

function parsePositiveInt(raw: string | null): number | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) return undefined;
  const parsed = Number(trimmed);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : undefined;
}

function cleanStr(raw: string | null | undefined): string | undefined {
  const trimmed = raw?.trim();
  return trimmed ? trimmed : undefined;
}

function resolveViewAndAlias(rawView: string): { view: CanonicalViewKey; aliasTab?: string } {
  const normalized = rawView.trim().toLowerCase();
  if ((CANONICAL_VIEWS as readonly string[]).includes(normalized)) {
    return { view: normalized as CanonicalViewKey };
  }
  if (Object.prototype.hasOwnProperty.call(LEGACY_VIEW_ALIASES, normalized)) {
    const alias = LEGACY_VIEW_ALIASES[normalized as LegacyViewKey];
    return { view: alias.view, aliasTab: alias.tab };
  }
  return { view: 'portal' };
}

/**
 * Parses a hash string (`#containers?host=2&inspect=abc&tab=logs` or `#images`) into a canonical `RouteState`.
 */
export function parseHashRoute(hash: string): RouteState {
  const stripped = (hash ?? '').trim().replace(/^#/, '').replace(/^\/+/, '');
  const qIndex = stripped.indexOf('?');
  const viewSegment = qIndex >= 0 ? stripped.slice(0, qIndex) : stripped;
  const querySegment = qIndex >= 0 ? stripped.slice(qIndex + 1) : '';

  const { view, aliasTab } = resolveViewAndAlias(viewSegment);
  const params = new URLSearchParams(querySegment);

  const explicitTab = cleanStr(params.get('tab'));
  const tab = explicitTab ?? aliasTab;
  const host = parsePositiveInt(params.get('host'));
  const inspect = cleanStr(params.get('inspect'));
  const rawInspectTab = cleanStr(params.get('inspectTab'));
  const inspectTab = rawInspectTab && (INSPECTOR_TABS as readonly string[]).includes(rawInspectTab)
    ? (rawInspectTab as InspectorTab)
    : undefined;
  const stack = cleanStr(params.get('stack'));
  const secret = parsePositiveInt(params.get('secret'));
  const rawSecretTab = cleanStr(params.get('secretTab'));
  const secretTab = rawSecretTab && (SECRET_TABS as readonly string[]).includes(rawSecretTab)
    ? (rawSecretTab as VaultDrawerTab)
    : undefined;
  const category = cleanStr(params.get('category'));
  const target = cleanStr(params.get('target'));

  const state: RouteState = { view };
  if (tab !== undefined) state.tab = tab;
  if (host !== undefined) state.host = host;
  if (inspect !== undefined) state.inspect = inspect;
  if (inspectTab !== undefined) state.inspectTab = inspectTab;
  if (stack !== undefined) state.stack = stack;
  if (secret !== undefined) state.secret = secret;
  if (secretTab !== undefined) state.secretTab = secretTab;
  if (category !== undefined) state.category = category;
  if (target !== undefined) state.target = target;
  return state;
}

/**
 * Serializes a `RouteState` back into a clean canonical hash string (`#view` or `#view?k=v`).
 */
export function serializeHashRoute(route: RouteState): string {
  const params = new URLSearchParams();
  const tab = cleanStr(route.tab);
  if (tab) params.set('tab', tab);
  if (typeof route.host === 'number' && Number.isSafeInteger(route.host) && route.host > 0) {
    params.set('host', String(route.host));
  }
  const inspect = cleanStr(route.inspect);
  if (inspect) params.set('inspect', inspect);
  if (route.inspectTab && INSPECTOR_TABS.includes(route.inspectTab)) {
    params.set('inspectTab', route.inspectTab);
  }
  const stack = cleanStr(route.stack);
  if (stack) params.set('stack', stack);
  if (typeof route.secret === 'number' && Number.isSafeInteger(route.secret) && route.secret > 0) {
    params.set('secret', String(route.secret));
  }
  if (route.secretTab && SECRET_TABS.includes(route.secretTab)) {
    params.set('secretTab', route.secretTab);
  }
  const category = cleanStr(route.category);
  if (category) params.set('category', category);
  const target = cleanStr(route.target);
  if (target) params.set('target', target);

  const qs = params.toString();
  return qs ? `#${route.view}?${qs}` : `#${route.view}`;
}

/**
 * Resolves a canonical or legacy view key plus optional extra parameters into a canonical `RouteState`.
 */
export function resolveViewTarget(
  target: ViewKey | string,
  extra?: Partial<Omit<RouteState, 'view'>>
): RouteState {
  const { view, aliasTab } = resolveViewAndAlias(String(target ?? ''));
  const resolved: RouteState = { view };
  const tab = cleanStr(extra?.tab !== undefined ? extra.tab : aliasTab);
  if (tab !== undefined) resolved.tab = tab;
  if (typeof extra?.host === 'number' && Number.isSafeInteger(extra.host) && extra.host > 0) {
    resolved.host = extra.host;
  }
  const inspect = cleanStr(extra?.inspect);
  if (inspect !== undefined) resolved.inspect = inspect;
  if (extra?.inspectTab && INSPECTOR_TABS.includes(extra.inspectTab)) {
    resolved.inspectTab = extra.inspectTab;
  }
  const stack = cleanStr(extra?.stack);
  if (stack !== undefined) resolved.stack = stack;
  if (typeof extra?.secret === 'number' && Number.isSafeInteger(extra.secret) && extra.secret > 0) {
    resolved.secret = extra.secret;
  }
  if (extra?.secretTab && SECRET_TABS.includes(extra.secretTab)) {
    resolved.secretTab = extra.secretTab;
  }
  const category = cleanStr(extra?.category);
  if (category !== undefined) resolved.category = category;
  const targetFilter = cleanStr(extra?.target);
  if (targetFilter !== undefined) resolved.target = targetFilter;
  return resolved;
}

/**
 * Builds a shareable absolute URL for the current origin + pathname + serialized hash route.
 */
export function buildShareUrl(route: RouteState): string {
  const hash = serializeHashRoute(route);
  if (typeof window === 'undefined') return hash;
  return `${window.location.origin}${window.location.pathname}${hash}`;
}
