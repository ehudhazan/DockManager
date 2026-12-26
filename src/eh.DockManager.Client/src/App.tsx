// File: src/eh.DockManager.Client/src/App.tsx
import { Fragment, Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import '@xterm/xterm/css/xterm.css';
import { api, setStepUpHandler } from './api';
import { Icon, type IconName } from './icons';
import { useTheme, type ThemeMode } from './theme';
import { ErrorBoundary } from './components/ErrorBoundary';
import { ToastStack, type ToastItem } from './components/ToastStack';
import {
  buildShareUrl,
  parseHashRoute,
  resolveViewTarget,
  serializeHashRoute,
  type InspectorTab,
  type RouteState
} from './routing';
import { UpdateTimeline } from './components/UpdateTimeline';
import { RecommendationsBar } from './components/RecommendationsBar';
import { MoveToVaultModal, detectPlaintextEnvHints } from './components/MoveToVaultModal';
import { StackYamlHistoryPanel } from './components/StackYamlHistoryPanel';
import { VolumesView, NetworksView } from './components/VolumesAndNetworksViews';
import { MySessionsPanel, RbacRolesPanel, RbacTeamsPanel, AdminUserSessionsPanel } from './components/SessionAndRbacPanels';
import { splitScopeTokens } from './components/scopeUtils';
import {
  Callout,
  ConfirmButton,
  DonutGauge,
  EmptyState,
  Field,
  InfoTip,
  InteractiveChart,
  Modal,
  PageHeader,
  RoleBadge,
  Section,
  Skeleton,
  Sparkline,
  StatTile,
  StatusPill,
  Tabs,
  Toggle,
  YamlEditor,
  classNames,
  Expand,
  MetricRow,
  NetworkPair,
  PortalAppIcon,
  RefreshControl,
  TrafficChart,
  counterRate,
  formatBytes,
  formatDuration,
  formatExactTimestamp,
  formatNumber,
  formatPercent,
  formatRate,
  formatRelative,
  intervalLabel,
  roleBlurb,
  useDialogA11y,
  useMediaQuery,
  usePageVisible,
  usePersistentState
} from './ui';
import type { Notify, OpenTerminal } from './ui';
import { lintEnums, mergeIssues, type YamlIssue } from './yaml';
import { dedupeStrings, downloadTextFile, exceededDragThreshold, formatPullEvent, getPortalOpenMeta, isSensitiveEnvKey, parseAnsiSegments } from './utils';
import type {
  AcmeSettings,
  AiPageContext,
  AuditLogEntry,
  CertificateInfo,
  ContainerNetworkHistory,
  ContainerTopResult,
  CustomRoleInfo,
  CveFinding,
  CveScanResult,
  DashboardContainerInfo,
  DashboardResponse,
  ExtendedContainerMetric,
  GitHubChangelogResponse,
  HealthInfo,
  NetworkSummary,
  RetainedImageInfo,
  SelfRollbackImageInfo,
  StackSecretMeta,
  StackStats,
  DockerContainerSummary,
  DockerHostInfo,
  DockerImageSummary,
  HostAlertRules,
  HostHistoryPoint,
  HostHistoryRange,
  HostMetricsSample,
  KubeClusterInfo,
  LandingResponse,
  McpKeyInfo,
  MetricSample,
  PasskeyInfo,
  PortalApp,
  PortalAppInput,
  PortalCandidate,
  PortalProxyLogEntry,
  RecentEventItem,
  RegistryInfo,
  SelfUpdateStatus,
  SessionUser,
  StackSummary,
  StackUpdateCheckResult,
  StackYamlRevision,
  SystemInfo,
  SystemMenuStatus,
  SystemSettings,
  TarEntryInfo,
  TeamInfo,
  TerminalSessionCreateRequest,
  UpdateHistoryEntry,
  UserInfo,
  ViewKey,
  WebhookInfo,
  CanonicalViewKey
} from './types';

const AiAssistantDrawer = lazy(() =>
  import('./components/AiAssistantDrawer').then((m) => ({ default: m.AiAssistantDrawer }))
);
const AiSettingsView = lazy(() =>
  import('./components/AiSettingsView').then((m) => ({ default: m.AiSettingsView }))
);
const VaultView = lazy(() =>
  import('./components/VaultView').then((m) => ({ default: m.VaultView }))
);
const ScheduledBackupPanel = lazy(() =>
  import('./components/ScheduledBackupPanel').then((m) => ({ default: m.ScheduledBackupPanel }))
);
const StackGitOpsPanel = lazy(() =>
  import('./components/StackGitOpsPanel').then((m) => ({ default: m.StackGitOpsPanel }))
);
const StackLogsModal = lazy(() =>
  import('./components/StackLogsModal').then((m) => ({ default: m.StackLogsModal }))
);
const AppTemplatesModal = lazy(() =>
  import('./components/AppTemplatesModal').then((m) => ({ default: m.AppTemplatesModal }))
);
const ScheduledCvePanel = lazy(() =>
  import('./components/ScheduledCvePanel').then((m) => ({ default: m.ScheduledCvePanel }))
);
const TopologyView = lazy(() =>
  import('./components/TopologyView').then((m) => ({ default: m.TopologyView }))
);
const KeyboardShortcutsModal = lazy(() =>
  import('./components/KeyboardShortcutsModal').then((m) => ({ default: m.KeyboardShortcutsModal }))
);

interface AuditFilterRequest {
  target?: string;
  category?: string;
  tab?: 'audit' | 'updates' | 'self-update' | 'changelog';
}

// ────────────────────────────────────────────────────────────────────────────
// Navigation model
// ────────────────────────────────────────────────────────────────────────────
type NavGroup = 'Workspace' | 'Workloads' | 'Observability' | 'Platform';
const NAV_GROUPS: NavGroup[] = ['Workspace', 'Workloads', 'Observability', 'Platform'];

interface NavItem {
  key: CanonicalViewKey;
  label: string;
  icon: IconName;
  group: NavGroup | 'Account';
  adminOnly: boolean;
  blurb: string;
}

const NAV: NavItem[] = [
  { key: 'portal', label: 'App Portal', icon: 'layoutGrid', group: 'Workspace', adminOnly: false,
    blurb: 'Published application launcher and port 443 reverse proxy.' },
  { key: 'dashboard', label: 'Dashboard', icon: 'gauge', group: 'Workspace', adminOnly: false,
    blurb: 'Live host summary, containers, traffic and vulnerability posture.' },
  { key: 'stacks', label: 'Stacks', icon: 'layers', group: 'Workloads', adminOnly: true,
    blurb: 'Compose stacks on disk: YAML editor, .env, deploy and auto-update.' },
  { key: 'containers', label: 'Containers', icon: 'box', group: 'Workloads', adminOnly: true,
    blurb: 'Run, inspect, exec into, browse files and scan containers.' },
  { key: 'kubernetes', label: 'Kubernetes', icon: 'hexagon', group: 'Workloads', adminOnly: true,
    blurb: 'Multi-cluster pods, deployments, services, HTTPRoutes and YAML.' },
  { key: 'resources', label: 'Resources', icon: 'hardDrive', group: 'Workloads', adminOnly: true,
    blurb: 'Images, private registries, persistent volumes and Docker networks.' },
  { key: 'vault', label: 'Secret Vault', icon: 'vault', group: 'Workloads', adminOnly: true,
    blurb: 'Envelope-encrypted container secrets, bindings, leases and backups.' },
  { key: 'monitor', label: 'Monitor', icon: 'activity', group: 'Observability', adminOnly: true,
    blurb: 'Host-level CPU, memory, disk, network, sensors, processes and history.' },
  { key: 'audit', label: 'Activity Log', icon: 'scrollText', group: 'Observability', adminOnly: true,
    blurb: 'Audit log across Web UI, MCP agents, auto-updater and CLI.' },
  { key: 'hosts', label: 'Hosts', icon: 'server', group: 'Platform', adminOnly: true,
    blurb: 'Local and remote mTLS Docker hosts and Wake-on-LAN.' },
  { key: 'access', label: 'Access & SSO', icon: 'shieldCheck', group: 'Platform', adminOnly: true,
    blurb: 'Users, RBAC roles, teams, sessions, OIDC/SAML SSO and MCP API keys.' },
  { key: 'ai', label: 'AI & Guardrails', icon: 'sparkles', group: 'Platform', adminOnly: true,
    blurb: 'BYOK LLM providers, token budgets, secret redaction and tool guardrails.' },
  { key: 'updates', label: 'Updates', icon: 'download', group: 'Platform', adminOnly: true,
    blurb: 'Check & install DockManager updates, live GitHub changelog, and rollback history.' },
  { key: 'settings', label: 'Settings', icon: 'settings', group: 'Platform', adminOnly: true,
    blurb: 'Domain, TLS, Let’s Encrypt, push notifications, backup/restore and system info.' }
];

const ACCOUNT_NAV_META: NavItem = {
  key: 'account',
  label: 'My Account',
  icon: 'user',
  group: 'Account',
  adminOnly: false,
  blurb: 'Personal password, hardware passkeys, TOTP 2FA and active browser sessions.'
};

const PRIMARY_MOBILE: CanonicalViewKey[] = ['portal', 'dashboard', 'containers', 'stacks'];
const navByKey = (key: CanonicalViewKey): NavItem | undefined =>
  NAV.find((item) => item.key === key) ?? (key === 'account' ? ACCOUNT_NAV_META : undefined);

interface TerminalTab {
  id: string;
  title: string;
  url: string;
  nonce?: number;
}

/** Chrome/Edge fire this when the PWA can be installed; not in the TS DOM lib. */
interface BeforeInstallPromptEvent extends Event {
  prompt: () => Promise<void>;
  userChoice: Promise<{ outcome: 'accepted' | 'dismissed' }>;
}

// ────────────────────────────────────────────────────────────────────────────
// Root application
// ────────────────────────────────────────────────────────────────────────────
export default function App() {
  const [route, setRoute] = useState<RouteState>(() => parseHashRoute(location.hash));
  const [inspectorName, setInspectorName] = useState<string | undefined>(undefined);
  const [session, setSession] = useState<SessionUser | null>(null);
  const [loading, setLoading] = useState(true);
  const [commandOpen, setCommandOpen] = useState(false);
  const [hosts, setHosts] = useState<DockerHostInfo[]>([]);
  const [terminals, setTerminals] = useState<TerminalTab[]>([]);
  const [terminalOpen, setTerminalOpen] = useState(false);
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const toastId = useRef(0);
  const [stepUpPrompt, setStepUpPrompt] = useState<{ action?: string; error?: string } | null>(null);
  const stepUpResolverRef = useRef<((code: string | null) => void) | null>(null);

  const view = route.view;
  const activeHost = route.host;
  const inspector = route.inspect
    ? { id: route.inspect, name: inspectorName, tab: route.inspectTab }
    : null;

  const commitRoute = useCallback((next: RouteState, replace = false) => {
    setRoute(next);
    const nextHash = serializeHashRoute(next);
    if (location.hash !== nextHash) {
      if (replace) window.history.replaceState(null, '', nextHash);
      else window.history.pushState(null, '', nextHash);
    }
  }, []);

  const navigate = useCallback(
    (target: ViewKey | string, extra?: Partial<Omit<RouteState, 'view'>>, opts?: { replace?: boolean }) => {
      const currentHost = route.host;
      const mergedExtra: Partial<Omit<RouteState, 'view'>> = {
        ...(currentHost !== undefined ? { host: currentHost } : {}),
        ...extra
      };
      const next = resolveViewTarget(target, mergedExtra);
      if (!next.inspect) setInspectorName(undefined);
      commitRoute(next, Boolean(opts?.replace));
    },
    [route.host, commitRoute]
  );

  const patchRoute = useCallback(
    (patch: Partial<RouteState>, opts?: { replace?: boolean }) => {
      setRoute((prev) => {
        const candidate: RouteState = { ...prev, ...patch };
        const cleaned = resolveViewTarget(candidate.view, candidate);
        const nextHash = serializeHashRoute(cleaned);
        if (location.hash !== nextHash) {
          if (opts?.replace !== false) window.history.replaceState(null, '', nextHash);
          else window.history.pushState(null, '', nextHash);
        }
        return cleaned;
      });
    },
    []
  );

  const setActiveHost = useCallback(
    (hostId?: number) => {
      patchRoute({ host: hostId }, { replace: true });
    },
    [patchRoute]
  );

  useEffect(() => {
    setStepUpHandler((context) => new Promise<string | null>((resolve) => {
      stepUpResolverRef.current = resolve;
      setStepUpPrompt(context);
    }));
    return () => {
      setStepUpHandler(null);
      stepUpResolverRef.current?.(null);
      stepUpResolverRef.current = null;
    };
  }, []);

  const resolveStepUp = useCallback((code: string | null) => {
    const resolver = stepUpResolverRef.current;
    stepUpResolverRef.current = null;
    setStepUpPrompt(null);
    resolver?.(code);
  }, []);

  const [installPrompt, setInstallPrompt] = useState<BeforeInstallPromptEvent | null>(null);
  const [eventsOpen, setEventsOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const [systemAlerts, setSystemAlerts] = useState<import('./types').SystemAlertItem[]>([]);
  const [menuStatus, setMenuStatus] = useState<SystemMenuStatus | null>(null);
  const [readAlertSigs, setReadAlertSigs] = usePersistentState<string[]>('ehdm.alerts.read', []);
  const [devicePush] = usePersistentState<DevicePushPrefs>('ehdm.push.device', DEFAULT_DEVICE_PUSH_PREFS);
  const [serverDefaults, setServerDefaults] = useState<{ theme?: ThemeMode }>({});
  const { mode: themeMode, setMode: setThemeMode } = useTheme(serverDefaults.theme);
  const [sidebarCollapsed, setSidebarCollapsed] = usePersistentState<boolean>('ehdm.sidebar.collapsed', false);
  const [aiOpen, setAiOpen] = useState(false);
  const [aiPrompt, setAiPrompt] = useState<string | null>(null);

  // ── Server connection + version watch ───────────────────────────────────────
  // Polls the anonymous health endpoint: a failed poll raises the "disconnected" banner,
  // and a returning server whose app version changed (a redeploy) triggers a reload with a
  // service-worker refresh so the shell and the pre-built static resources never go stale.
  const [serverDown, setServerDown] = useState(false);
  const [serverVersion, setServerVersion] = useState<string | null>(null);
  const [appUpdate, setAppUpdate] = useState<string | null>(null);
  const pageVisible = usePageVisible();
  const pageVisibleRef = useRef(pageVisible);
  pageVisibleRef.current = pageVisible;
  const baseVersionRef = useRef<string | null>(null);

  useEffect(() => {
    if (!pageVisible) return undefined;
    let cancelled = false;
    let reloadTimer: number | null = null;
    const check = async () => {
      try {
        const health = await api.health();
        if (cancelled) return;
        setServerDown(false);
        if (baseVersionRef.current === null) {
          baseVersionRef.current = health.appVersion;
          setServerVersion(health.version ?? health.appVersion);
        } else if (health.appVersion && health.appVersion !== baseVersionRef.current) {
          // A redeploy changed the served assets: show a note, refresh the worker, and reload
          // after a short grace period so the notice is actually readable.
          baseVersionRef.current = health.appVersion;
          setServerVersion(health.version ?? health.appVersion);
          setAppUpdate(health.version ?? health.appVersion);
          void refreshServiceWorker();
          if (reloadTimer === null) {
            reloadTimer = window.setTimeout(() => window.location.reload(), 5000);
          }
        }
      } catch {
        if (!cancelled) setServerDown(true);
      }
    };
    void check();
    const timer = window.setInterval(check, 15000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
      if (reloadTimer !== null) window.clearTimeout(reloadTimer);
    };
  }, [pageVisible]);

  // Returning to a view always starts at the top (a stale scroll offset made deep pages
  // such as Images look broken after navigation, e.g. from an image's detail link).
  useEffect(() => {
    window.scrollTo({ top: 0 });
    document.querySelector('main')?.scrollTo({ top: 0 });
  }, [view]);

  const notify = useCallback<Notify>((message, tone = 'info', durationMs) => {
    const now = Date.now();
    setToasts((prev) => {
      const recentDuplicate = prev.some(
        (t) => t.text === message && t.tone === tone && now - t.createdAt < 1500
      );
      if (recentDuplicate) return prev;
      toastId.current += 1;
      return [...prev, { id: toastId.current, text: message, tone, durationMs, createdAt: now }].slice(-4);
    });
  }, []);
  const dismissToast = useCallback((id: number) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  useEffect(() => {
    const onPrompt = (event: Event) => {
      event.preventDefault();
      setInstallPrompt(event as BeforeInstallPromptEvent);
    };
    const onInstalled = () => setInstallPrompt(null);
    window.addEventListener('beforeinstallprompt', onPrompt);
    window.addEventListener('appinstalled', onInstalled);
    return () => {
      window.removeEventListener('beforeinstallprompt', onPrompt);
      window.removeEventListener('appinstalled', onInstalled);
    };
  }, []);

  const standalone = typeof window !== 'undefined' && window.matchMedia('(display-mode: standalone)').matches;
  const [menuPrefs] = usePersistentState<MenuIndicatorPrefs>('ehdm.menu.indicators', DEFAULT_MENU_INDICATOR_PREFS);

  const installApp = useCallback(async () => {
    if (installPrompt) {
      await installPrompt.prompt();
      await installPrompt.userChoice;
      setInstallPrompt(null);
      return;
    }
    const ua = navigator.userAgent;
    const isIos = /iPad|iPhone|iPod/.test(ua)
      || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
    notify(
      isIos
        ? 'On iPhone/iPad: tap Share → “Add to Home Screen”. The site must use a certificate the device trusts — install ca.crt from Settings → TLS certificate, or enable Let’s Encrypt.'
        : 'Install from the browser menu: Chrome/Edge → “Install app”, or the install icon in the address bar. If that option is missing, the site’s certificate is not trusted yet — install ca.crt from Settings → TLS certificate, or enable Let’s Encrypt.',
      'info',
      0
    );
  }, [installPrompt, notify]);

  const isAdmin = session?.role === 'Admin';
  const canAccessVault = isAdmin || Boolean(session?.canAccessVault);
  const visibleNav = useMemo(
    () => NAV.filter((item) => (item.key === 'vault' ? canAccessVault : !item.adminOnly || isAdmin)),
    [isAdmin, canAccessVault]
  );

  const refreshSession = useCallback(async () => {
    try {
      const me = await api.me();
      setSession(me);
    } catch {
      setSession({ authenticated: false });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshSession();
  }, [refreshSession]);

  useEffect(() => {
    const canonical = serializeHashRoute(route);
    if (!location.hash || location.hash === '#') {
      window.history.replaceState(null, '', canonical);
    }
  }, [route]);

  useEffect(() => {
    const onSyncRoute = () => {
      setRoute(parseHashRoute(location.hash));
    };
    window.addEventListener('hashchange', onSyncRoute);
    window.addEventListener('popstate', onSyncRoute);
    return () => {
      window.removeEventListener('hashchange', onSyncRoute);
      window.removeEventListener('popstate', onSyncRoute);
    };
  }, []);

  useEffect(() => {
    if (
      session?.authenticated &&
      !isAdmin &&
      !(view === 'vault' && canAccessVault) &&
      view !== 'account' &&
      navByKey(view)?.adminOnly
    ) {
      navigate('portal', undefined, { replace: true });
    }
  }, [session?.authenticated, isAdmin, canAccessVault, view, navigate]);

  useEffect(() => {
    let gPending = false;
    let gTimer: number | null = null;
    const onKey = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        setCommandOpen((open) => !open);
        return;
      }
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'j') {
        event.preventDefault();
        setAiOpen((open) => !open);
        return;
      }
      const target = event.target as HTMLElement | null;
      const tag = target?.tagName;
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || target?.isContentEditable) return;

      if (event.key === '/' && !event.ctrlKey && !event.metaKey && !event.altKey) {
        const search = document.querySelector<HTMLInputElement>('[data-search-input]');
        if (search) {
          event.preventDefault();
          search.focus();
          search.select();
        }
        return;
      }
      if (event.key === '?' && !event.ctrlKey && !event.metaKey && !event.altKey) {
        event.preventDefault();
        setShortcutsOpen((v) => !v);
        return;
      }
      if (!event.ctrlKey && !event.metaKey && !event.altKey) {
        const k = event.key.toLowerCase();
        if (gPending) {
          gPending = false;
          if (gTimer !== null) window.clearTimeout(gTimer);
          const jumpMap: Record<string, CanonicalViewKey> = {
            p: 'portal',
            d: 'dashboard',
            c: 'containers',
            s: 'stacks',
            r: 'resources',
            v: 'vault',
            m: 'monitor',
            a: 'audit',
            u: 'updates'
          };
          if (k === 'n') {
            event.preventDefault();
            navigate('settings', { tab: 'webhooks' });
          } else if (jumpMap[k]) {
            event.preventDefault();
            navigate(jumpMap[k]);
          }
          return;
        }
        if (k === 'g') {
          gPending = true;
          gTimer = window.setTimeout(() => { gPending = false; }, 900);
        }
      }
    };
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('keydown', onKey);
      if (gTimer !== null) window.clearTimeout(gTimer);
    };
  }, [navigate]);

  useEffect(() => {
    if (!isAdmin) return;
    let cancelled = false;
    api.hosts().then((h) => { if (!cancelled) setHosts(h); }).catch(() => { if (!cancelled) setHosts([]); });
    api.systemSettings()
      .then((s) => { if (!cancelled) setServerDefaults({ theme: s.defaultTheme }); })
      .catch(() => undefined);
    const loadAlerts = () => {
      if (!pageVisibleRef.current) return;
      api.systemAlerts()
        .then((r) => {
          if (cancelled) return;
          const next = r.alerts ?? [];
          setSystemAlerts((prev) =>
            prev.length === next.length && JSON.stringify(prev) === JSON.stringify(next) ? prev : next
          );
          if (r.status) {
            setMenuStatus((prev) => (JSON.stringify(prev) === JSON.stringify(r.status) ? prev : r.status!));
          }
        })
        .catch(() => undefined);
    };
    loadAlerts();
    const timer = window.setInterval(loadAlerts, 60_000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [isAdmin]);

  const alertSig = useCallback((a: import('./types').SystemAlertItem) => `${a.id}|${a.title}|${a.detail}`, []);
  const readAlertSet = useMemo(() => new Set(readAlertSigs), [readAlertSigs]);
  const unreadAlertCount = useMemo(
    () => systemAlerts.filter((a) => !readAlertSet.has(alertSig(a))).length,
    [systemAlerts, readAlertSet, alertSig]
  );
  const toggleAlertRead = useCallback((a: import('./types').SystemAlertItem) => {
    const sig = alertSig(a);
    setReadAlertSigs((prev) => (prev.includes(sig) ? prev.filter((s) => s !== sig) : [...prev, sig]));
  }, [alertSig, setReadAlertSigs]);
  const markAllAlertsRead = useCallback(() => {
    setReadAlertSigs(systemAlerts.map(alertSig));
  }, [systemAlerts, alertSig, setReadAlertSigs]);

  useEffect(() => {
    if (!isAdmin || !devicePush.enabled) return undefined;
    if (typeof window === 'undefined' || !('Notification' in window) || Notification.permission !== 'granted') {
      return undefined;
    }
    const allowed = new Set(devicePush.events);
    const es = new EventSource('/api/events/stream', { withCredentials: true });
    const onPush = (ev: MessageEvent) => {
      try {
        const data = JSON.parse(ev.data) as { eventType?: string; title?: string; message?: string };
        if (!data.eventType || !allowed.has(data.eventType)) return;
        if (devicePush.onlyWhenHidden && typeof document !== 'undefined' && !document.hidden) return;
        void showBrowserPushNotification(
          data.title || 'eh.DockManager',
          data.message || data.eventType,
          data.eventType
        );
      } catch {
        /* ignore malformed push payload */
      }
    };
    es.addEventListener('push', onPush as EventListener);
    return () => {
      es.removeEventListener('push', onPush as EventListener);
      es.close();
    };
  }, [isAdmin, devicePush.enabled, devicePush.events, devicePush.onlyWhenHidden]);

  const openTerminal = useCallback<OpenTerminal>((title, url) => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    setTerminals((tabs) => [...tabs, { id, title, url, nonce: 0 }]);
    setTerminalOpen(true);
  }, []);

  const reconnectTerminal = useCallback((id: string) => {
    setTerminals((tabs) => tabs.map((tab) => (tab.id === id ? { ...tab, nonce: (tab.nonce ?? 0) + 1 } : tab)));
  }, []);

  const openInspector = useCallback(
    (id: string, name?: string, tab?: InspectorTab) => {
      setInspectorName(name);
      patchRoute({ inspect: id, inspectTab: tab ?? 'overview' }, { replace: false });
    },
    [patchRoute]
  );

  const closeInspector = useCallback(() => {
    setInspectorName(undefined);
    patchRoute({ inspect: undefined, inspectTab: undefined }, { replace: true });
  }, [patchRoute]);

  const openStackByName = useCallback(
    (name: string) => {
      navigate('stacks', { stack: name });
    },
    [navigate]
  );

  const openAskAi = useCallback((prompt?: string) => {
    setAiPrompt(prompt ?? null);
    setAiOpen(true);
  }, []);

  const openAuditWithFilter = useCallback(
    (opts?: AuditFilterRequest) => {
      navigate('audit', {
        tab: opts?.tab ?? 'audit',
        category: opts?.category,
        target: opts?.target
      });
    },
    [navigate]
  );

  const aiContext = useMemo<AiPageContext>(
    () => ({
      view,
      hostId: activeHost ?? null,
      selectedStack: route.stack ?? undefined,
      selectedContainer: route.inspect ?? undefined
    }),
    [view, activeHost, route.stack, route.inspect]
  );

  const logout = useCallback(async () => {
    await api.logout();
    await refreshSession();
  }, [refreshSession]);

  if (loading) return <Splash message="Starting eh.DockManager…" />;
  if (!session?.authenticated) return <LoginView onAuthenticated={refreshSession} notify={notify} />;

  return (
    <div className="flex min-h-[100dvh] bg-ink-950 text-fg-primary">
      <a
        href="#dm-main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-[80] focus:rounded-lg focus:bg-accent focus:px-3 focus:py-2 focus:text-xs focus:font-semibold focus:text-slate-950 focus:shadow-lg"
      >
        Skip to main content
      </a>

      <Sidebar
        view={view}
        setView={(v) => navigate(v)}
        nav={visibleNav}
        session={session}
        isAdmin={isAdmin}
        appVersion={serverVersion}
        collapsed={sidebarCollapsed}
        onToggleCollapse={() => setSidebarCollapsed(!sidebarCollapsed)}
        onOpenSelfUpdate={() => navigate('updates')}
        menuStatus={menuStatus}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        <TopBar
          view={view}
          session={session}
          hosts={hosts}
          activeHost={activeHost}
          setActiveHost={setActiveHost}
          isAdmin={isAdmin}
          onCommand={() => setCommandOpen(true)}
          onInstall={installApp}
          canInstall={!standalone}
          terminalsCount={terminals.length}
          terminalOpen={terminalOpen}
          onOpenTerminals={() => setTerminalOpen(true)}
          onOpenEvents={() => setEventsOpen(true)}
          alertCount={unreadAlertCount}
          themeMode={themeMode}
          onSetTheme={setThemeMode}
          onOpenAi={() => setAiOpen((o) => !o)}
          onNavigate={(v, extra) => navigate(v, extra)}
          onLogout={logout}
        />

        {serverDown && <ConnectionBanner version={serverVersion} />}
        {appUpdate && !serverDown && <UpdateBanner version={appUpdate} />}

        {/* `overflow-x-clip`: nothing in a view is meant to be wider than the viewport
            (tables and tab strips carry their own scroll containers), so clip horizontally
            without breaking `position: sticky` headers inside `<main>`. */}
        <main id="dm-main-content" tabIndex={-1} className="dm-main min-h-0 flex-1 overflow-x-clip pb-24 outline-none sm:pb-28 md:pb-8">
          <ErrorBoundary
            scope="view"
            resetKey={`${view}:${route.tab ?? ''}:${activeHost ?? 'local'}`}
            onBackHome={() => navigate('dashboard')}
          >
            {view === 'portal' && <PortalLandingView notify={notify} openTerminal={openTerminal} isAdmin={isAdmin} />}
            {view === 'dashboard' && (
              <DashboardView
                activeHost={activeHost}
                setActiveHost={setActiveHost}
                notify={notify}
                setView={(v, extra) => navigate(v, extra)}
                isAdmin={isAdmin}
                session={session}
                inspect={openInspector}
                openTerminal={openTerminal}
                onAskAi={openAskAi}
              />
            )}
            {view === 'monitor' && isAdmin && (
              <MonitorView
                hosts={hosts}
                activeHost={activeHost}
                setActiveHost={setActiveHost}
                notify={notify}
                inspect={openInspector}
                onNavigate={(v, extra) => navigate(v, extra)}
                onAskAi={openAskAi}
                activeTab={route.tab}
                onTabChange={(nextTab) => patchRoute({ tab: nextTab }, { replace: true })}
              />
            )}
            {view === 'audit' && isAdmin && (
              <AuditLogsView
                notify={notify}
                activeTab={route.tab}
                onTabChange={(nextTab) => patchRoute({ tab: nextTab }, { replace: true })}
                routeCategory={route.category}
                routeTarget={route.target}
                onFilterRouteChange={(category, target) => patchRoute({ category, target }, { replace: true })}
                onAskAi={openAskAi}
                onOpenUpdates={(tab) => navigate('updates', tab ? { tab } : undefined)}
              />
            )}
            {view === 'updates' && isAdmin && (
              <UpdatesView
                notify={notify}
                activeTab={route.tab}
                onTabChange={(nextTab) => patchRoute({ tab: nextTab }, { replace: true })}
                onNavigate={(v, extra) => navigate(v, extra)}
                onAskAi={openAskAi}
              />
            )}
            {view === 'stacks' && isAdmin && (
              <StacksView
                activeHost={activeHost}
                notify={notify}
                inspect={openInspector}
                openTerminal={openTerminal}
                requestedStack={route.stack ?? null}
                onStackSelected={(name) => patchRoute({ stack: name ?? undefined }, { replace: true })}
                onNavigate={(v, extra) => navigate(v, extra)}
                onAskAi={openAskAi}
                onOpenAudit={openAuditWithFilter}
              />
            )}
            {view === 'vault' && canAccessVault && (
              <Suspense fallback={<Splash message="Loading Secret Vault…" />}>
              <VaultView
                session={session}
                notify={notify}
                onNavigateToStack={openStackByName}
                onOpenAudit={() => openAuditWithFilter({ category: 'Vault & Secrets' })}
                activeTab={route.tab}
                onTabChange={(nextTab) => patchRoute({ tab: nextTab }, { replace: true })}
                requestedSecretId={route.secret}
                requestedDrawerTab={route.secretTab}
                onSecretChange={(secretId, secretTab) =>
                  patchRoute(
                    { secret: secretId ?? undefined, secretTab: secretId ? secretTab : undefined },
                    { replace: secretId === null }
                  )
                }
              />
              </Suspense>
            )}
            {view === 'containers' && isAdmin && (
              <ContainersView
                activeHost={activeHost}
                notify={notify}
                openTerminal={openTerminal}
                inspect={openInspector}
                setView={(v, extra) => navigate(v, extra)}
              />
            )}
            {view === 'kubernetes' && isAdmin && <KubernetesView notify={notify} openTerminal={openTerminal} />}
            {view === 'resources' && isAdmin && (
              <ResourcesView
                activeHost={activeHost}
                notify={notify}
                setView={(v, extra) => navigate(v, extra)}
                onAskAi={openAskAi}
                activeTab={route.tab}
                onTabChange={(nextTab) => patchRoute({ tab: nextTab }, { replace: true })}
              />
            )}
            {view === 'hosts' && isAdmin && (
              <HostsView
                notify={notify}
                refreshHosts={() => api.hosts().then(setHosts).catch(() => undefined)}
                onNavigate={(v, extra) => navigate(v, extra)}
              />
            )}
            {view === 'access' && isAdmin && (
              <AccessAndSsoView
                notify={notify}
                session={session}
                activeTab={route.tab}
                onTabChange={(nextTab) => patchRoute({ tab: nextTab }, { replace: true })}
                onNavigate={(v, extra) => navigate(v, extra)}
              />
            )}
            {view === 'ai' && isAdmin && (
              <Suspense fallback={<Splash message="Loading AI & Guardrails…" />}>
              <AiSettingsView
                notify={notify}
                onNavigate={(v, extra) => navigate(v, extra)}
                onOpenAi={openAskAi}
                onOpenAudit={openAuditWithFilter}
                activeTab={route.tab}
                onTabChange={(nextTab) => patchRoute({ tab: nextTab }, { replace: true })}
              />
              </Suspense>
            )}
            {view === 'settings' && isAdmin && (
              <SettingsView
                notify={notify}
                activeTab={route.tab}
                onTabChange={(nextTab) => patchRoute({ tab: nextTab }, { replace: true })}
                onServerDefaultsUpdated={(theme) => setServerDefaults({ theme })}
              />
            )}
            {view === 'account' && (
              <MyAccountView
                session={session}
                notify={notify}
                onNavigate={(v, extra) => navigate(v, extra)}
              />
            )}
          </ErrorBoundary>
        </main>
      </div>

      <BottomNav
        view={view}
        setView={(v) => navigate(v)}
        nav={visibleNav}
        session={session}
        hosts={hosts}
        activeHost={activeHost}
        setActiveHost={setActiveHost}
        isAdmin={isAdmin}
        onInstall={installApp}
        appVersion={serverVersion}
        themeMode={themeMode}
        onSetTheme={setThemeMode}
        onOpenAi={() => setAiOpen(true)}
        menuStatus={menuStatus}
      />

      {commandOpen && (
        <CommandPalette
          nav={visibleNav}
          isAdmin={isAdmin}
          hosts={hosts}
          activeHost={activeHost}
          setActiveHost={setActiveHost}
          inspect={openInspector}
          openTerminal={openTerminal}
          openStack={openStackByName}
          themeMode={themeMode}
          onSetTheme={setThemeMode}
          onClose={() => setCommandOpen(false)}
          onNavigate={(target, extra) => {
            navigate(target, extra);
            setCommandOpen(false);
          }}
          actions={[
            { label: 'Open the public portal', icon: 'externalLink', run: () => { location.href = '/'; } },
            {
              label: 'Refresh portal discovery',
              icon: 'refreshCw',
              run: async () => {
                await api.refreshPortal();
                notify('Portal discovery refreshed', 'success');
              }
            },
            { label: 'Toggle terminal drawer', icon: 'terminal', run: () => setTerminalOpen((o) => !o) },
            { label: 'Keyboard shortcuts (?)', icon: 'keyboard', run: () => setShortcutsOpen(true) }
          ]}
        />
      )}

      {shortcutsOpen && (
        <Suspense fallback={null}>
          <KeyboardShortcutsModal onClose={() => setShortcutsOpen(false)} />
        </Suspense>
      )}

      {inspector && (
        <ContainerInspector
          id={inspector.id}
          name={inspector.name}
          initialTab={inspector.tab}
          hostId={activeHost}
          onTabChange={(nextTab) => patchRoute({ inspectTab: nextTab }, { replace: true })}
          onClose={closeInspector}
          notify={notify}
          openTerminal={openTerminal}
          onOpenStack={(stackName) => {
            setInspectorName(undefined);
            openStackByName(stackName);
          }}
          onNavigate={(targetView, extra) => {
            setInspectorName(undefined);
            navigate(targetView, extra);
          }}
          onAskAi={(prompt) => openAskAi(prompt)}
          onOpenAudit={(opts) => {
            setInspectorName(undefined);
            openAuditWithFilter(opts);
          }}
        />
      )}

      {aiOpen && (
        <Suspense fallback={null}>
          <AiAssistantDrawer
            open={aiOpen}
            onClose={() => setAiOpen(false)}
            context={aiContext}
            initialPrompt={aiPrompt}
            onConsumedInitialPrompt={() => setAiPrompt(null)}
            onNavigate={(v) => navigate(v)}
            notify={notify}
          />
        </Suspense>
      )}

      {stepUpPrompt && (
        <StepUpTotpModal
          action={stepUpPrompt.action}
          error={stepUpPrompt.error}
          onSubmit={(code) => resolveStepUp(code)}
          onCancel={() => resolveStepUp(null)}
        />
      )}

      <TerminalDrawer
        tabs={terminals}
        open={terminalOpen}
        onOpenChange={setTerminalOpen}
        onClose={(id) => setTerminals((tabs) => tabs.filter((t) => t.id !== id))}
        onReconnect={reconnectTerminal}
        sidebarCollapsed={sidebarCollapsed}
      />

      {eventsOpen && (
        <EventsDrawerModal
          onClose={() => setEventsOpen(false)}
          notify={notify}
          alerts={systemAlerts}
          readSignatures={readAlertSet}
          alertSignature={alertSig}
          onToggleRead={toggleAlertRead}
          onMarkAllRead={markAllAlertsRead}
          onNavigate={navigate}
          onAskAi={(prompt) => openAskAi(prompt)}
          onOpenAudit={() => {
            setEventsOpen(false);
            navigate('audit', { tab: 'audit' });
          }}
        />
      )}

      <ToastStack toasts={toasts} onDismiss={dismissToast} />
    </div>
  );
}

/** Step-up TOTP confirmation dialog triggered automatically when a destructive call requires 2FA verification. */
function StepUpTotpModal({
  action,
  error,
  onSubmit,
  onCancel
}: {
  action?: string;
  error?: string;
  onSubmit: (code: string) => void;
  onCancel: () => void;
}) {
  const [code, setCode] = useState('');
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    setCode('');
    inputRef.current?.focus();
  }, [action, error]);

  const submit = () => {
    const trimmed = code.trim();
    if (trimmed.length === 6) onSubmit(trimmed);
  };

  return (
    <Modal title="Confirm destructive action" onClose={onCancel}>
      <form
        className="space-y-4"
        onSubmit={(event) => {
          event.preventDefault();
          submit();
        }}
      >
        <p className="text-xs leading-relaxed text-slate-300">
          Enter your current 6-digit authenticator code to confirm{' '}
          <strong className="text-slate-100">{action || 'this destructive action'}</strong>.
          Verification stays active for 2 minutes so follow-up actions complete smoothly.
        </p>
        {error && <Callout tone="bad">{error}</Callout>}
        <Field label="Authenticator code (6 digits)">
          <input
            ref={inputRef}
            className="input tracking-[0.4em]"
            placeholder="000000"
            value={code}
            onChange={(e) => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
            inputMode="numeric"
            autoComplete="one-time-code"
          />
        </Field>
        <div className="flex justify-end gap-2">
          <button type="button" className="btn-ghost" onClick={onCancel}>Cancel</button>
          <button type="submit" className="btn-danger" disabled={code.trim().length !== 6}>
            <Icon name="shieldCheck" className="h-4 w-4" /> Verify &amp; continue
          </button>
        </div>
      </form>
    </Modal>
  );
}

/** Non-blocking banner shown while the server is unreachable. */
function ConnectionBanner({ version }: { version: string | null }) {
  return (
    <div role="alert" aria-live="assertive" className="flex items-center gap-2 border-b border-amber-800/60 bg-amber-950/40 px-3 py-2 text-xs text-amber-200 sm:px-5">
      <Icon name="alertTriangle" className="h-4 w-4 shrink-0" />
      <span className="min-w-0 flex-1">
        <strong>Server disconnected.</strong> Retrying automatically — changes are paused until the connection returns.
        {version && <span className="ml-1 text-amber-300/80">(last known version {version})</span>}
      </span>
      <button type="button" className="btn-ghost px-2 py-1 text-xs" onClick={() => window.location.reload()}>
        Reload
      </button>
    </div>
  );
}

/** Non-blocking banner shown when a redeploy changed the served app version. */
function UpdateBanner({ version }: { version: string }) {
  return (
    <div role="status" aria-live="polite" className="flex items-center gap-2 border-b border-emerald-800/60 bg-emerald-950/40 px-3 py-2 text-xs text-emerald-200 sm:px-5">
      <Icon name="refreshCw" className="h-4 w-4 shrink-0" />
      <span className="min-w-0 flex-1">
        <strong>App upgraded to v{version}.</strong> Reloading automatically to load the new version…
      </span>
      <button type="button" className="btn-ghost px-2 py-1 text-xs" onClick={() => window.location.reload()}>
        Reload now
      </button>
    </div>
  );
}

/** Asks the browser to update the registered service worker before a reload. */
async function refreshServiceWorker(): Promise<void> {
  try {
    if ('serviceWorker' in navigator) {
      const registration = await navigator.serviceWorker.getRegistration();
      await registration?.update();
    }
  } catch {
    /* installability is best-effort */
  }
}

function Splash({ message }: { message: string }) {
  return (
    <div className="flex min-h-[100dvh] items-center justify-center bg-ink-950 text-fg-muted">
      <div className="flex flex-col items-center gap-3">
        <span className="inline-flex h-12 w-12 items-center justify-center rounded-2xl border border-ink-700 bg-ink-900 text-accent">
          <Icon name="box" className="h-6 w-6" />
        </span>
        <div className="animate-pulseSoft text-sm">{message}</div>
      </div>
    </div>
  );
}

interface MenuIndicatorPrefs {
  stateAndIssues: boolean;
  counters: boolean;
  liveResources: boolean;
}

const DEFAULT_MENU_INDICATOR_PREFS: MenuIndicatorPrefs = {
  stateAndIssues: true,
  counters: false,
  liveResources: false
};

interface NavStateBadge {
  label: string;
  tone: 'ok' | 'warn' | 'bad' | 'info' | 'muted';
  icon?: IconName;
  title: string;
}

function getNavStateBadge(
  key: CanonicalViewKey,
  status?: SystemMenuStatus | null,
  prefs: MenuIndicatorPrefs = DEFAULT_MENU_INDICATOR_PREFS
): NavStateBadge | null {
  if (!status) return null;

  if (key === 'vault' && prefs.stateAndIssues) {
    return status.vaultSealed
      ? { label: 'Sealed', tone: 'warn', icon: 'lock', title: 'Secret Vault is sealed (locked)' }
      : { label: 'Open', tone: 'ok', icon: 'unlock', title: 'Secret Vault is unsealed' };
  }

  if (key === 'updates' && prefs.stateAndIssues && status.updateAvailable) {
    return { label: 'New', tone: 'info', title: 'A newer DockManager version is available' };
  }

  if (key === 'stacks') {
    if (prefs.stateAndIssues && status.degradedStacks > 0) {
      return { label: String(status.degradedStacks), tone: 'bad', title: `${status.degradedStacks} stack(s) need attention` };
    }
    if (prefs.counters && typeof status.totalStacks === 'number' && status.totalStacks > 0) {
      return { label: String(status.totalStacks), tone: 'muted', title: `${status.totalStacks} Compose stack(s)` };
    }
  }

  if (key === 'portal') {
    if (prefs.stateAndIssues && status.downApps > 0) {
      return { label: String(status.downApps), tone: 'bad', title: `${status.downApps} portal app(s) down` };
    }
    if (prefs.counters && typeof status.portalApps === 'number' && status.portalApps > 0) {
      return { label: String(status.portalApps), tone: 'muted', title: `${status.portalApps} published portal app(s)` };
    }
  }

  if (key === 'containers' && prefs.counters && typeof status.runningContainers === 'number') {
    return { label: String(status.runningContainers), tone: 'muted', title: `${status.runningContainers} running container(s)` };
  }

  if (key === 'monitor') {
    const cpu = status.hostCpuPercent;
    const mem = status.hostMemPercent;
    const summary = cpu != null && mem != null ? `Host CPU ${cpu.toFixed(0)}% · RAM ${mem.toFixed(0)}%` : 'Host telemetry';
    if (prefs.stateAndIssues && status.hostHighLoad) {
      return {
        label: cpu != null ? `${Math.round(cpu)}%` : 'High',
        tone: 'warn',
        title: `High host load — ${summary}`
      };
    }
    if (prefs.liveResources && cpu != null) {
      return { label: `${Math.round(cpu)}%`, tone: 'muted', title: summary };
    }
  }

  if (key === 'hosts') {
    if (prefs.stateAndIssues && (status.errorHosts ?? 0) > 0) {
      return { label: '!', tone: 'warn', title: `${status.errorHosts} Docker host(s) reporting an error` };
    }
    if (prefs.counters && typeof status.totalHosts === 'number' && status.totalHosts > 0) {
      return { label: String(status.totalHosts), tone: 'muted', title: `${status.totalHosts} enabled Docker host(s)` };
    }
  }

  if (key === 'access' && prefs.stateAndIssues && status.pendingUsers > 0) {
    return { label: String(status.pendingUsers), tone: 'info', title: `${status.pendingUsers} pending user(s) awaiting approval` };
  }

  if (key === 'settings' && prefs.stateAndIssues && status.certExpiringSoon) {
    return { label: 'TLS', tone: 'warn', title: 'TLS certificate expires soon' };
  }

  return null;
}

function navBadgeToneClass(tone: NavStateBadge['tone']): string {
  if (tone === 'bad') return 'border-rose-500/40 bg-rose-500/15 text-rose-300';
  if (tone === 'warn') return 'border-amber-500/40 bg-amber-500/15 text-amber-300';
  if (tone === 'ok') return 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300';
  if (tone === 'muted') return 'border-ink-700/80 bg-ink-900/70 text-slate-400';
  return 'border-sky-500/40 bg-sky-500/15 text-sky-300';
}

function navDotToneClass(tone: NavStateBadge['tone']): string {
  if (tone === 'bad') return 'bg-rose-400';
  if (tone === 'warn') return 'bg-amber-400';
  if (tone === 'ok') return 'bg-emerald-400';
  if (tone === 'muted') return 'bg-slate-500';
  return 'bg-sky-400';
}

function Sidebar({
  view,
  setView,
  nav,
  session,
  isAdmin,
  appVersion,
  collapsed,
  onToggleCollapse,
  onOpenSelfUpdate,
  menuStatus
}: {
  view: CanonicalViewKey;
  setView: (v: CanonicalViewKey) => void;
  nav: NavItem[];
  session: SessionUser;
  isAdmin: boolean;
  appVersion?: string | null;
  collapsed: boolean;
  onToggleCollapse: () => void;
  onOpenSelfUpdate: () => void;
  menuStatus?: SystemMenuStatus | null;
}) {
  const [menuPrefs] = usePersistentState<MenuIndicatorPrefs>('ehdm.menu.indicators', DEFAULT_MENU_INDICATOR_PREFS);
  return (
    <aside
      className={classNames(
        'dm-sidebar glass-chrome sticky top-0 hidden h-[100dvh] shrink-0 flex-col border-r p-3 transition-[width] duration-150 md:flex',
        collapsed ? 'w-16 items-center px-2' : 'w-60'
      )}
    >
      <div className={classNames('mb-4 flex items-center gap-2.5', collapsed ? 'flex-col' : 'px-1')}>
        <span className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-sky-400/30 bg-gradient-to-br from-sky-500/25 via-indigo-500/20 to-violet-500/25 text-accent shadow-[0_0_16px_rgba(56,189,248,0.2)]">
          <Icon name="box" className="h-5 w-5" />
        </span>
        {!collapsed && (
          <div className="min-w-0 flex-1">
            <div className="truncate text-sm font-semibold tracking-tight text-fg-primary">eh.DockManager</div>
            <div className="text-[10px] font-medium uppercase tracking-wider text-fg-muted">Control Plane</div>
          </div>
        )}
        <button
          type="button"
          onClick={onToggleCollapse}
          title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-lg text-fg-muted hover:bg-ink-800 hover:text-fg-primary"
        >
          <Icon name={collapsed ? 'panelLeftOpen' : 'panelLeftClose'} className="h-4 w-4" />
        </button>
      </div>

      <nav aria-label="Primary navigation" className="flex w-full flex-1 flex-col gap-3.5 overflow-y-auto">
        {NAV_GROUPS.map((group, groupIdx) => {
          const items = nav.filter((item) => item.group === group);
          if (items.length === 0) return null;
          return (
            <div key={group} className={classNames('flex flex-col gap-0.5', collapsed && groupIdx > 0 && 'border-t border-ink-800/80 pt-2')}>
              {!collapsed && (
                <div className="px-3 pb-1 text-[10px] font-semibold uppercase tracking-wider text-fg-subtle">{group}</div>
              )}
              {items.map((item) => {
                const badge = getNavStateBadge(item.key, menuStatus, menuPrefs);
                return (
                  <button
                    key={item.key}
                    type="button"
                    onClick={() => setView(item.key)}
                    aria-current={view === item.key ? 'page' : undefined}
                    title={collapsed ? (badge ? `${item.label} — ${badge.title}` : item.label) : badge?.title}
                    className={classNames(
                      'relative flex items-center rounded-xl border border-transparent py-2 text-sm transition-all duration-150',
                      collapsed ? 'justify-center px-2' : 'gap-3 px-3',
                      view === item.key ? 'dm-nav-active font-medium text-fg-primary' : 'text-fg-muted hover:bg-ink-800/55 hover:text-fg-primary'
                    )}
                  >
                    <Icon name={item.icon} className="h-4 w-4 shrink-0" />
                    {!collapsed && <span className="min-w-0 flex-1 truncate text-left">{item.label}</span>}
                    {!collapsed && badge && (
                      <span
                        className={classNames(
                          'inline-flex shrink-0 items-center gap-1 rounded-full border px-1.5 py-0.5 text-[10px] font-semibold leading-none',
                          navBadgeToneClass(badge.tone)
                        )}
                      >
                        {badge.icon && <Icon name={badge.icon} className="h-2.5 w-2.5" />}
                        {badge.label}
                      </span>
                    )}
                    {collapsed && badge && (
                      <span
                        className={classNames('absolute right-1.5 top-1.5 h-2 w-2 rounded-full', navDotToneClass(badge.tone))}
                        aria-hidden="true"
                      />
                    )}
                  </button>
                );
              })}
            </div>
          );
        })}
      </nav>

      <div className={classNames('mt-3 w-full overflow-hidden rounded-xl border border-ink-800 bg-ink-950/60', collapsed && 'border-0 bg-transparent')}>
        <button
          type="button"
          onClick={() => setView('account')}
          title="My Account & Security"
          className={classNames(
            'flex w-full items-center gap-2 text-left transition-colors hover:bg-ink-800/60',
            collapsed ? 'justify-center rounded-lg p-1.5' : 'p-2.5',
            view === 'account' && 'bg-ink-800/60'
          )}
        >
          <span className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-ink-700 bg-ink-850 text-fg-secondary">
            <Icon name="user" className="h-4 w-4" />
          </span>
          {!collapsed && (
            <div className="min-w-0 flex-1">
              <div className="flex min-w-0 items-center gap-2">
                <span className="min-w-0 truncate text-xs font-medium text-fg-primary">{session.username}</span>
                <span className="shrink-0">
                  <RoleBadge role={session.role} withLabel={false} />
                </span>
              </div>
              <div className="truncate text-[10px] text-fg-muted">Account &amp; MFA</div>
            </div>
          )}
        </button>
        {!collapsed && appVersion && (
          isAdmin ? (
            <button
              type="button"
              onClick={onOpenSelfUpdate}
              className="w-full border-t border-ink-800 px-2.5 py-1.5 text-center font-mono text-[10px] text-fg-muted transition-colors hover:bg-ink-800/50 hover:text-accent"
              title={`Application version (build): ${appVersion} — click to view updates`}
            >
              v{appVersion}
            </button>
          ) : (
            <div
              className="border-t border-ink-800 px-2.5 py-1.5 text-center font-mono text-[10px] text-fg-muted"
              title={`Application version (build): ${appVersion}`}
            >
              v{appVersion}
            </div>
          )
        )}
      </div>
    </aside>
  );
}

function TopBar({
  view,
  session,
  hosts,
  activeHost,
  setActiveHost,
  isAdmin,
  onCommand,
  onInstall,
  canInstall,
  terminalsCount,
  terminalOpen,
  onOpenTerminals,
  onOpenEvents,
  alertCount = 0,
  themeMode,
  onSetTheme,
  onOpenAi,
  onNavigate,
  onLogout
}: {
  view: CanonicalViewKey;
  session: SessionUser;
  hosts: DockerHostInfo[];
  activeHost?: number;
  setActiveHost: (id?: number) => void;
  isAdmin: boolean;
  onCommand: () => void;
  onInstall: () => void;
  canInstall: boolean;
  terminalsCount: number;
  terminalOpen: boolean;
  onOpenTerminals: () => void;
  onOpenEvents: () => void;
  alertCount?: number;
  themeMode: ThemeMode;
  onSetTheme: (mode: ThemeMode) => void;
  onOpenAi: () => void;
  onNavigate: (v: ViewKey, extra?: Partial<Omit<RouteState, 'view'>>) => void;
  onLogout: () => void;
}) {
  const current = navByKey(view);
  const [menuOpen, setMenuOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement | null>(null);
  const menuBtnRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    if (!menuOpen) return undefined;
    const onDown = (event: PointerEvent) => {
      if (menuRef.current && !menuRef.current.contains(event.target as Node)) setMenuOpen(false);
    };
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        setMenuOpen(false);
        menuBtnRef.current?.focus();
      }
    };
    document.addEventListener('pointerdown', onDown);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('pointerdown', onDown);
      document.removeEventListener('keydown', onKey);
    };
  }, [menuOpen]);

  return (
    <header className="glass-chrome sticky top-0 z-30 flex h-[54px] items-center gap-2 border-b px-3 sm:px-5">
      <span className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-xl border border-sky-400/30 bg-gradient-to-br from-sky-500/25 to-violet-500/25 text-accent shadow-[0_0_12px_rgba(56,189,248,0.18)] md:hidden">
        <Icon name="box" className="h-4 w-4" />
      </span>
      <div className="min-w-0 flex-1 md:hidden">
        <div className="truncate text-sm font-semibold text-fg-primary">{current?.label ?? 'eh.DockManager'}</div>
      </div>

      <div className="hidden min-w-0 flex-1 items-center gap-2 md:flex">
        {current && (
          <div className="flex min-w-0 items-center gap-1.5 text-xs">
            <span className="hidden shrink-0 text-fg-subtle xl:inline">{current.group}</span>
            <span className="hidden shrink-0 text-fg-subtle xl:inline">/</span>
            <span className="truncate font-medium text-fg-primary">{current.label}</span>
          </div>
        )}
        {isAdmin && (
          <div className="ml-1 flex min-w-0 max-w-[9.5rem] items-center gap-1.5 rounded-lg border border-ink-700/80 bg-ink-950/60 px-2 py-0.5 lg:max-w-[12.5rem]">
            <Icon name="server" className="h-3.5 w-3.5 shrink-0 text-fg-muted" />
            <select
              id="host-switch"
              aria-label="Docker host"
              className="w-full min-w-0 truncate bg-transparent py-1 pr-1 text-xs font-medium text-fg-primary outline-none"
              value={activeHost ?? ''}
              onChange={(event) => setActiveHost(event.target.value ? Number(event.target.value) : undefined)}
            >
              <option value="" className="bg-ink-900 text-fg-primary">Local (default)</option>
              {hosts.map((host) => (
                <option key={host.id} value={host.id} className="bg-ink-900 text-fg-primary">
                  {host.name} · {host.kind}
                </option>
              ))}
            </select>
          </div>
        )}
      </div>

      <div className="ml-auto flex shrink-0 items-center gap-1.5">
        {terminalsCount > 0 && !terminalOpen && (
          <button
            type="button"
            className="btn-ghost border-accent-soft/40 bg-accent-muted/30 px-2 py-1 text-xs text-accent lg:px-2.5"
            onClick={onOpenTerminals}
            title={`Show ${terminalsCount} running terminal session${terminalsCount === 1 ? '' : 's'}`}
            aria-label={`Show ${terminalsCount} open terminals`}
          >
            <Icon name="terminal" className="h-4 w-4" />
            <span className="hidden lg:inline">Terminals</span>
            <span className="badge border border-accent-soft/40 bg-ink-900 px-1.5 py-0 text-[10px] text-accent">{terminalsCount}</span>
          </button>
        )}

        <button
          type="button"
          className="btn-ghost min-w-0 justify-between px-2 py-1 text-xs lg:w-44 lg:px-2.5 xl:w-60"
          onClick={onCommand}
          title="Command palette — jump to any view, container, stack or action (Ctrl/⌘+K)"
          aria-label="Search or jump to command"
        >
          <span className="flex min-w-0 items-center gap-1.5">
            <Icon name="search" className="h-3.5 w-3.5 shrink-0 text-fg-muted" />
            <span className="hidden truncate text-fg-muted lg:inline">Search or jump…</span>
          </span>
          <kbd className="hidden rounded border border-ink-700 bg-ink-950/70 px-1 py-0.5 text-[10px] text-fg-muted lg:inline">⌘K</kbd>
        </button>

        <button
          type="button"
          className="btn-ghost border-violet-400/30 bg-gradient-to-r from-sky-500/15 to-violet-500/15 px-2.5 py-1 text-xs text-sky-200 hover:border-sky-400/50 lg:px-3"
          onClick={onOpenAi}
          title="Contextual AI Assistant (Ctrl/⌘+J)"
          aria-label="Open AI Assistant"
        >
          <Icon name="bot" className="h-4 w-4 text-accent" />
          <span className="hidden lg:inline">Ask AI</span>
        </button>

        {isAdmin && (
          <button
            type="button"
            className="btn-ghost relative px-2 py-1 text-xs"
            onClick={onOpenEvents}
            title={alertCount > 0 ? `${alertCount} active alert(s) & recent events` : 'Recent events & alerts'}
            aria-label={alertCount > 0 ? `${alertCount} active alerts` : 'Recent events'}
          >
            <Icon name="bell" className="h-4 w-4" />
            {alertCount > 0 && (
              <span className="absolute -right-0.5 -top-0.5 inline-flex h-4 min-w-[1rem] items-center justify-center rounded-full bg-rose-500 px-1 text-[9px] font-bold text-white shadow">
                {alertCount > 9 ? '9+' : alertCount}
              </span>
            )}
          </button>
        )}

        <div className="relative" ref={menuRef}>
          <button
            ref={menuBtnRef}
            type="button"
            className="flex items-center gap-2 rounded-lg border border-ink-700/80 bg-ink-800/60 px-2 py-1.5 text-xs hover:bg-ink-800"
            onClick={() => setMenuOpen((value) => !value)}
            aria-haspopup="menu"
            aria-expanded={menuOpen}
          >
            <span className="hidden max-w-[7rem] truncate text-fg-primary xl:inline">{session.username}</span>
            <RoleBadge role={session.role} withLabel={false} />
            <Icon name="chevronDown" className="h-3.5 w-3.5 text-fg-muted" />
          </button>
          {menuOpen && (
            <div role="menu" className="absolute right-0 z-50 mt-2 w-64 max-w-[calc(100vw-1.5rem)] overflow-hidden rounded-xl border border-ink-700 bg-ink-850 shadow-2xl">
              <div className="border-b border-ink-800 p-3">
                <div className="truncate text-sm font-semibold text-fg-primary" title={session.username}>{session.username}</div>
                {session.email && <div className="truncate text-xs text-fg-muted">{session.email}</div>}
                <div className="mt-1.5 flex items-center gap-2"><RoleBadge role={session.role} /></div>
                <p className="mt-1.5 text-[11px] leading-relaxed text-fg-muted">{roleBlurb(session.role)}</p>
              </div>
              <div className="p-1">
                <button
                  type="button"
                  role="menuitem"
                  className="flex w-full items-center gap-2 rounded-lg px-3 py-2 text-left text-sm text-fg-secondary hover:bg-ink-800 hover:text-fg-primary"
                  onClick={() => { onNavigate('account'); setMenuOpen(false); }}
                >
                  <Icon name="user" className="h-4 w-4" /> My Account &amp; Security
                </button>
                {isAdmin && (
                  <>
                    <button
                      type="button"
                      role="menuitem"
                      className="flex w-full items-center gap-2 rounded-lg px-3 py-2 text-left text-sm text-fg-secondary hover:bg-ink-800 hover:text-fg-primary"
                      onClick={() => { onNavigate('access'); setMenuOpen(false); }}
                    >
                      <Icon name="shieldCheck" className="h-4 w-4" /> Access &amp; SSO
                    </button>
                    <button
                      type="button"
                      role="menuitem"
                      className="flex w-full items-center gap-2 rounded-lg px-3 py-2 text-left text-sm text-fg-secondary hover:bg-ink-800 hover:text-fg-primary"
                      onClick={() => { onNavigate('ai'); setMenuOpen(false); }}
                    >
                      <Icon name="sparkles" className="h-4 w-4 text-accent" /> AI &amp; Guardrails
                    </button>
                    <button
                      type="button"
                      role="menuitem"
                      className="flex w-full items-center gap-2 rounded-lg px-3 py-2 text-left text-sm text-fg-secondary hover:bg-ink-800 hover:text-fg-primary"
                      onClick={() => { onNavigate('settings'); setMenuOpen(false); }}
                    >
                      <Icon name="settings" className="h-4 w-4" /> Settings
                    </button>
                  </>
                )}
              </div>
              <div className="border-t border-ink-800 p-2">
                <div className="mb-1.5 px-1 text-[10px] font-semibold uppercase tracking-wider text-fg-subtle">Theme</div>
                <div className="grid grid-cols-3 gap-1 rounded-lg border border-ink-800 bg-ink-900 p-0.5">
                  {(['dark', 'light', 'system'] as ThemeMode[]).map((t) => (
                    <button
                      key={t}
                      type="button"
                      role="menuitemradio"
                      aria-checked={themeMode === t}
                      onClick={() => onSetTheme(t)}
                      className={classNames(
                        'flex items-center justify-center gap-1 rounded-md py-1 text-[11px] capitalize transition-colors',
                        themeMode === t
                          ? 'bg-ink-800 font-semibold text-accent shadow-sm'
                          : 'text-fg-muted hover:text-fg-primary'
                      )}
                    >
                      <Icon name={t === 'light' ? 'sun' : t === 'system' ? 'monitor' : 'moon'} className="h-3 w-3" />
                      {t}
                    </button>
                  ))}
                </div>
              </div>
              {canInstall && (
                <div className="border-t border-ink-800 p-1">
                  <button
                    type="button"
                    role="menuitem"
                    className="flex w-full items-center gap-2 rounded-lg px-3 py-2 text-left text-sm text-fg-secondary hover:bg-ink-800 hover:text-fg-primary"
                    onClick={() => { setMenuOpen(false); onInstall(); }}
                  >
                    <Icon name="download" className="h-4 w-4" /> Install app (PWA)
                  </button>
                </div>
              )}
              <div className="border-t border-ink-800 p-1">
                <button
                  type="button"
                  role="menuitem"
                  className="flex w-full items-center gap-2 rounded-lg px-3 py-2 text-left text-sm text-red-300 hover:bg-red-950/40"
                  onClick={() => { setMenuOpen(false); onLogout(); }}
                >
                  <Icon name="logOut" className="h-4 w-4" /> Sign out
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </header>
  );
}

function BottomNav({
  view,
  setView,
  nav,
  session,
  hosts,
  activeHost,
  setActiveHost,
  isAdmin,
  onInstall,
  appVersion,
  themeMode,
  onSetTheme,
  onOpenAi,
  menuStatus
}: {
  view: CanonicalViewKey;
  setView: (v: CanonicalViewKey) => void;
  nav: NavItem[];
  session: SessionUser;
  hosts: DockerHostInfo[];
  activeHost?: number;
  setActiveHost: (id?: number) => void;
  isAdmin: boolean;
  onInstall: () => void;
  appVersion?: string | null;
  themeMode: ThemeMode;
  onSetTheme: (m: ThemeMode) => void;
  onOpenAi: () => void;
  menuStatus?: SystemMenuStatus | null;
}) {
  const [moreOpen, setMoreOpen] = useState(false);
  const primary = PRIMARY_MOBILE.map((key) => nav.find((item) => item.key === key)).filter(Boolean) as NavItem[];
  return (
    <>
      <nav aria-label="Mobile navigation" className="glass-chrome fixed inset-x-2.5 bottom-2 z-40 flex items-center gap-1 rounded-2xl border p-1 shadow-[0_12px_32px_rgba(2,6,23,0.55)] pb-[calc(0.25rem+env(safe-area-inset-bottom))] md:hidden">
        {primary.map((item) => {
          const active = view === item.key;
          return (
            <button
              key={item.key}
              type="button"
              onClick={() => setView(item.key)}
              aria-current={active ? 'page' : undefined}
              className={classNames(
                'flex min-h-[48px] min-w-0 flex-1 flex-col items-center justify-center gap-0.5 rounded-xl px-1 text-[10px] font-medium transition-all',
                active
                  ? 'bg-gradient-to-b from-sky-500/20 to-violet-500/15 text-accent shadow-[inset_0_1px_0_rgba(255,255,255,0.12)]'
                  : 'text-fg-muted hover:text-fg-primary'
              )}
            >
              <Icon name={item.icon} className="h-5 w-5" />
              <span className="max-w-full truncate">{item.key === 'portal' ? 'Portal' : item.label}</span>
            </button>
          );
        })}
        <button
          type="button"
          onClick={() => setMoreOpen(true)}
          aria-expanded={moreOpen}
          className={classNames(
            'flex min-h-[48px] min-w-0 flex-1 flex-col items-center justify-center gap-0.5 rounded-xl px-1 text-[10px] font-medium transition-all',
            primary.some((p) => p.key === view)
              ? 'text-fg-muted hover:text-fg-primary'
              : 'bg-gradient-to-b from-sky-500/20 to-violet-500/15 text-accent shadow-[inset_0_1px_0_rgba(255,255,255,0.12)]'
          )}
        >
          <Icon name="moreHorizontal" className="h-5 w-5" />
          More
        </button>
      </nav>
      {moreOpen && (
        <MoreSheet
          nav={nav}
          view={view}
          session={session}
          hosts={hosts}
          activeHost={activeHost}
          setActiveHost={setActiveHost}
          isAdmin={isAdmin}
          onClose={() => setMoreOpen(false)}
          onNavigate={(key) => { setView(key); setMoreOpen(false); }}
          onInstall={onInstall}
          appVersion={appVersion}
          themeMode={themeMode}
          onSetTheme={onSetTheme}
          onOpenAi={() => { setMoreOpen(false); onOpenAi(); }}
          menuStatus={menuStatus}
        />
      )}
    </>
  );
}

function MoreSheet({
  nav,
  view,
  session,
  hosts,
  activeHost,
  setActiveHost,
  isAdmin,
  onClose,
  onNavigate,
  onInstall,
  appVersion,
  themeMode,
  onSetTheme,
  onOpenAi,
  menuStatus
}: {
  nav: NavItem[];
  view: CanonicalViewKey;
  session: SessionUser;
  hosts: DockerHostInfo[];
  activeHost?: number;
  setActiveHost: (id?: number) => void;
  isAdmin: boolean;
  onClose: () => void;
  onNavigate: (key: CanonicalViewKey) => void;
  onInstall: () => void;
  appVersion?: string | null;
  themeMode: ThemeMode;
  onSetTheme: (m: ThemeMode) => void;
  onOpenAi: () => void;
  menuStatus?: SystemMenuStatus | null;
}) {
  const standalone = typeof window !== 'undefined' && window.matchMedia('(display-mode: standalone)').matches;
  const [menuPrefs] = usePersistentState<MenuIndicatorPrefs>('ehdm.menu.indicators', DEFAULT_MENU_INDICATOR_PREFS);
  const sheetRef = useRef<HTMLDivElement | null>(null);
  useDialogA11y(sheetRef, onClose);

  return (
    <div className="fixed inset-0 z-50 flex items-end bg-black/60 backdrop-blur-[1px] md:hidden" onClick={onClose}>
      <div
        ref={sheetRef}
        role="dialog"
        aria-modal="true"
        aria-label="All views"
        tabIndex={-1}
        className="max-h-[85dvh] w-full overflow-y-auto rounded-t-2xl border-t border-ink-700 bg-ink-900 p-4 pb-[calc(1rem+env(safe-area-inset-bottom))] outline-none"
        onClick={(event) => event.stopPropagation()}
      >
        <div className="mb-3 flex items-center gap-2">
          <div className="min-w-0 flex-1">
            <div className="text-sm font-semibold text-fg-primary">All views</div>
            <div className="truncate text-[11px] text-fg-muted">Signed in as {session.username} · {session.role}</div>
          </div>
          <button type="button" className="btn-ghost px-2 py-1" onClick={onClose} aria-label="Close menu">
            <Icon name="x" className="h-4 w-4" />
          </button>
        </div>

        {isAdmin && hosts.length > 0 && (
          <div className="mb-3 rounded-xl border border-ink-800 bg-ink-850/60 p-2.5">
            <label htmlFor="mobile-host-switch" className="mb-1 flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-fg-subtle">
              <Icon name="server" className="h-3 w-3" /> Active Docker host
            </label>
            <select
              id="mobile-host-switch"
              className="input w-full text-xs"
              value={activeHost ?? ''}
              onChange={(event) => setActiveHost(event.target.value ? Number(event.target.value) : undefined)}
            >
              <option value="">Local (default)</option>
              {hosts.map((host) => (
                <option key={host.id} value={host.id}>
                  {host.name} · {host.kind}
                </option>
              ))}
            </select>
          </div>
        )}

        <div className="space-y-3">
          {NAV_GROUPS.map((group) => {
            const items = nav.filter((item) => item.group === group);
            if (items.length === 0) return null;
            return (
              <div key={group}>
                <div className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-fg-subtle">{group}</div>
                <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
                  {items.map((item) => {
                    const badge = getNavStateBadge(item.key, menuStatus, menuPrefs);
                    return (
                      <button
                        key={item.key}
                        type="button"
                        onClick={() => onNavigate(item.key)}
                        className={classNames(
                          'relative flex flex-col items-center gap-1.5 rounded-xl border p-2.5 text-center text-[11px]',
                          view === item.key ? 'border-accent-soft/50 bg-accent-muted/40 text-fg-primary' : 'border-ink-800 bg-ink-850/60 text-fg-secondary'
                        )}
                      >
                        {badge && (
                          <span
                            className={classNames(
                              'absolute right-1.5 top-1.5 inline-flex items-center gap-0.5 rounded-full border px-1.5 py-0.5 text-[9px] font-semibold leading-none',
                              navBadgeToneClass(badge.tone)
                            )}
                            title={badge.title}
                          >
                            {badge.icon && <Icon name={badge.icon} className="h-2.5 w-2.5" />}
                            {badge.label}
                          </span>
                        )}
                        <Icon name={item.icon} className="h-5 w-5" />
                        <span className="line-clamp-2 max-w-full leading-tight">{item.label}</span>
                      </button>
                    );
                  })}
                </div>
              </div>
            );
          })}
        </div>

        <div className="mt-3 grid grid-cols-2 gap-2 border-t border-ink-800 pt-3">
          <button type="button" onClick={onOpenAi} className="btn-primary text-xs">
            <Icon name="bot" className="h-4 w-4" /> Ask AI
          </button>
          <button
            type="button"
            onClick={() => onNavigate('account')}
            className={classNames('btn-ghost text-xs', view === 'account' && 'border-accent-soft/60 text-accent')}
          >
            <Icon name="user" className="h-4 w-4" /> My Account
          </button>
        </div>
        <div className="mt-2 grid grid-cols-3 gap-1.5">
          {(['dark', 'light', 'system'] as ThemeMode[]).map((t) => (
            <button
              key={t}
              type="button"
              onClick={() => onSetTheme(t)}
              className={classNames(
                'flex items-center justify-center gap-1.5 rounded-lg border py-2 text-xs capitalize',
                themeMode === t ? 'border-accent-soft bg-accent-muted/40 font-semibold text-accent' : 'border-ink-800 bg-ink-850/60 text-fg-muted'
              )}
            >
              <Icon name={t === 'light' ? 'sun' : t === 'system' ? 'monitor' : 'moon'} className="h-3.5 w-3.5" />
              {t}
            </button>
          ))}
        </div>

        {!standalone && (
          <button type="button" className="btn-ghost mt-3 w-full" onClick={onInstall}>
            <Icon name="download" className="h-4 w-4" /> Install app (PWA)
          </button>
        )}
        <div className="mt-3 flex items-center justify-between border-t border-ink-800 pt-3 text-[11px] text-fg-muted">
          <span className="font-semibold text-fg-secondary">eh.DockManager</span>
          {appVersion && (
            <span className="font-mono" title={`Application version (build): ${appVersion}`}>v{appVersion}</span>
          )}
        </div>
      </div>
    </div>
  );
}

function CommandPalette({
  nav,
  isAdmin,
  hosts,
  activeHost,
  setActiveHost,
  inspect,
  openTerminal,
  openStack,
  themeMode,
  onSetTheme,
  onClose,
  onNavigate,
  actions
}: {
  nav: NavItem[];
  isAdmin: boolean;
  hosts: DockerHostInfo[];
  activeHost?: number;
  setActiveHost: (id?: number) => void;
  inspect: (id: string, name?: string, tab?: InspectorTab) => void;
  openTerminal: OpenTerminal;
  openStack: (name: string) => void;
  themeMode: ThemeMode;
  onSetTheme: (m: ThemeMode) => void;
  onClose: () => void;
  onNavigate: (target: ViewKey, extra?: Partial<Omit<RouteState, 'view'>>) => void;
  actions: { label: string; icon: IconName; run: () => void | Promise<void> }[];
}) {
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);
  const [portalApps, setPortalApps] = useState<PortalApp[]>([]);
  const [containers, setContainers] = useState<DockerContainerSummary[]>([]);
  const [stacks, setStacks] = useState<StackSummary[]>([]);
  const listRef = useRef<HTMLDivElement | null>(null);
  const panelRef = useRef<HTMLDivElement | null>(null);
  useDialogA11y(panelRef, onClose);

  useEffect(() => {
    let cancelled = false;
    api.landing(false).then((r) => { if (!cancelled) setPortalApps(r.apps ?? []); }).catch(() => undefined);
    if (isAdmin) {
      api.containers(activeHost).then((list) => { if (!cancelled) setContainers(list); }).catch(() => undefined);
      api.stacks().then((list) => { if (!cancelled) setStacks(list); }).catch(() => undefined);
    }
    return () => { cancelled = true; };
  }, [isAdmin, activeHost]);

  const items = useMemo(() => {
    const out: { key: string; label: string; icon: IconName; hint: string; group: string; run: () => void | Promise<void> }[] = [
      ...nav.map((n) => ({ key: `nav-${n.key}`, label: `Go to ${n.label}`, icon: n.icon, hint: n.blurb, group: 'Views', run: () => onNavigate(n.key) })),
      {
        key: 'nav-account',
        label: 'Go to My Account & Security',
        icon: 'user',
        hint: ACCOUNT_NAV_META.blurb,
        group: 'Views',
        run: () => onNavigate('account')
      },
      ...(isAdmin
        ? [
            { key: 'tab-images', label: 'Resources → Images & Registries', icon: 'disc' as IconName, hint: 'Pull, build, push and prune local images', group: 'Views', run: () => onNavigate('resources', { tab: 'images' }) },
            { key: 'tab-volumes', label: 'Resources → Volumes', icon: 'hardDrive' as IconName, hint: 'Persistent Docker volumes & dangling prune', group: 'Views', run: () => onNavigate('resources', { tab: 'volumes' }) },
            { key: 'tab-networks', label: 'Resources → Networks', icon: 'network' as IconName, hint: 'Bridge, overlay and macvlan Docker networks', group: 'Views', run: () => onNavigate('resources', { tab: 'networks' }) },
            { key: 'tab-self-update', label: 'Updates → App Update & Rollback', icon: 'download' as IconName, hint: 'Check for DockManager updates, schedule & 1-click rollback', group: 'Views', run: () => onNavigate('updates', { tab: 'update' }) },
            { key: 'tab-changelog', label: 'Updates → Changelog (GitHub)', icon: 'gitBranch' as IconName, hint: 'Live commits & releases synced automatically from GitHub', group: 'Views', run: () => onNavigate('updates', { tab: 'changelog' }) },
            { key: 'tab-update-history', label: 'Updates → Update History', icon: 'history' as IconName, hint: 'Complete update & rollback timeline across stacks and DockManager', group: 'Views', run: () => onNavigate('updates', { tab: 'history' }) },
            { key: 'tab-sso', label: 'Access & SSO → SSO Providers (OIDC & SAML)', icon: 'shield' as IconName, hint: 'Google/Microsoft OIDC and SAML 2.0 SP/IdP', group: 'Views', run: () => onNavigate('access', { tab: 'sso' }) },
            { key: 'tab-mcp', label: 'Access & SSO → MCP API Keys', icon: 'key' as IconName, hint: 'Scoped bearer tokens for external MCP clients', group: 'Views', run: () => onNavigate('access', { tab: 'mcp' }) },
            { key: 'tab-webhooks', label: 'Settings → Notifications & Webhooks', icon: 'bell' as IconName, hint: 'Telegram, ntfy, Gotify, Discord, Slack & HMAC push alerts', group: 'Views', run: () => onNavigate('settings', { tab: 'webhooks' }) }
          ]
        : []),
      ...actions.map((a) => ({ key: `act-${a.label}`, label: a.label, icon: a.icon, hint: '', group: 'Actions', run: a.run })),
      ...(['dark', 'light', 'system'] as ThemeMode[]).map((mode) => ({
        key: `theme-${mode}`,
        label: `Switch theme → ${mode[0].toUpperCase()}${mode.slice(1)}`,
        icon: (mode === 'light' ? 'sun' : mode === 'system' ? 'monitor' : 'moon') as IconName,
        hint: themeMode === mode ? 'Currently active' : 'Apply appearance preference',
        group: 'Preferences',
        run: () => onSetTheme(mode)
      }))
    ];
    if (isAdmin && hosts.length > 0) {
      out.push({
        key: 'host-local',
        label: 'Switch host → Local (default)',
        icon: 'plug',
        hint: activeHost === undefined ? 'Currently active' : 'Use the local Docker socket',
        group: 'Hosts',
        run: () => setActiveHost(undefined)
      });
      for (const h of hosts) {
        out.push({
          key: `host-${h.id}`,
          label: `Switch host → ${h.name}`,
          icon: h.kind === 'UnixSocket' ? 'plug' : 'server',
          hint: `${h.kind} · ${h.endpoint}${activeHost === h.id ? ' (active)' : ''}`,
          group: 'Hosts',
          run: () => setActiveHost(h.id)
        });
      }
    }
    for (const app of portalApps) {
      const target = app.url ?? '';
      if (!/^https?:\/\//i.test(target)) continue;
      out.push({
        key: `portal-${app.subdomain}`,
        label: `Open ${app.name}`,
        icon: 'externalLink',
        hint: `${app.category} · ${app.subdomain}`,
        group: 'Portal apps',
        run: () => { window.open(target, '_blank', 'noopener,noreferrer'); }
      });
    }
    for (const st of stacks) {
      out.push({
        key: `stack-${st.name}`,
        label: `Edit stack ${st.name}`,
        icon: 'layers',
        hint: `Compose stack · ${st.state}`,
        group: 'Stacks',
        run: () => openStack(st.name)
      });
    }
    for (const c of containers) {
      const name = containerName(c);
      out.push({
        key: `inspect-${c.Id}`,
        label: `Inspect ${name}`,
        icon: 'panels',
        hint: `${c.State} · ${c.Image}`,
        group: 'Containers',
        run: () => inspect(c.Id, name)
      });
      if (c.State === 'running') {
        out.push({
          key: `exec-${c.Id}`,
          label: `Exec shell in ${name}`,
          icon: 'terminal',
          hint: c.Image,
          group: 'Containers',
          run: () => openTerminal(name, api.execUrl(c.Id, '/bin/sh', activeHost))
        });
      }
    }
    return out;
  }, [nav, actions, onNavigate, isAdmin, hosts, activeHost, setActiveHost, portalApps, stacks, containers, inspect, openTerminal, openStack, themeMode, onSetTheme]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items.slice(0, 24);
    return items.filter((item) => `${item.label} ${item.hint} ${item.group}`.toLowerCase().includes(q)).slice(0, 40);
  }, [items, query]);

  useEffect(() => {
    setActiveIndex(0);
  }, [query]);

  useEffect(() => {
    const el = listRef.current?.querySelector<HTMLElement>(`[data-cmd-idx="${activeIndex}"]`);
    el?.scrollIntoView({ block: 'nearest' });
  }, [activeIndex, filtered.length]);

  const execute = (item: (typeof filtered)[number] | undefined) => {
    if (!item) return;
    void item.run();
    onClose();
  };

  return (
    <div className="fixed inset-0 z-[60] flex items-start justify-center bg-black/60 p-4 pt-16 backdrop-blur-[2px] sm:pt-24" onClick={onClose}>
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-label="Command palette"
        tabIndex={-1}
        className="card w-full max-w-lg overflow-hidden outline-none"
        onClick={(event) => event.stopPropagation()}
      >
        <div className="flex items-center gap-2 border-b border-ink-700 px-4 py-3">
          <Icon name="search" className="h-4 w-4 text-fg-muted" />
          <input
            autoFocus
            className="w-full bg-transparent text-sm text-fg-primary outline-none"
            placeholder="Type a command or search…"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === 'ArrowDown') {
                event.preventDefault();
                setActiveIndex((i) => (filtered.length ? (i + 1) % filtered.length : 0));
              } else if (event.key === 'ArrowUp') {
                event.preventDefault();
                setActiveIndex((i) => (filtered.length ? (i - 1 + filtered.length) % filtered.length : 0));
              } else if (event.key === 'Enter') {
                event.preventDefault();
                execute(filtered[activeIndex]);
              }
            }}
          />
          <kbd className="rounded border border-ink-600 px-1 text-[10px] text-fg-muted">Esc</kbd>
        </div>
        <p className="border-b border-ink-700 px-4 py-1.5 text-[11px] text-fg-muted">
          Use <kbd className="rounded border border-ink-600 px-1 text-[10px]">↑</kbd>{' '}
          <kbd className="rounded border border-ink-600 px-1 text-[10px]">↓</kbd> and{' '}
          <kbd className="rounded border border-ink-600 px-1 text-[10px]">Enter</kbd> to jump to views,
          containers, stacks, portal apps or hosts. Press{' '}
          <kbd className="mx-0.5 rounded border border-ink-600 px-1 text-[10px]">Ctrl/⌘ K</kbd>{' '}
          anywhere to toggle.
        </p>
        <div ref={listRef} className="max-h-80 overflow-y-auto p-1" role="listbox">
          {filtered.map((item, idx) => (
            <button
              key={item.key}
              data-cmd-idx={idx}
              role="option"
              aria-selected={idx === activeIndex}
              type="button"
              className={classNames(
                'flex w-full items-center gap-3 rounded-lg px-3 py-2 text-left',
                idx === activeIndex ? 'bg-accent-muted/40 text-fg-primary' : 'hover:bg-ink-800'
              )}
              onMouseEnter={() => setActiveIndex(idx)}
              onClick={() => execute(item)}
            >
              <Icon name={item.icon} className="h-4 w-4 shrink-0 text-fg-muted" />
              <span className="min-w-0 flex-1">
                <span className="block truncate text-sm text-fg-primary">{item.label}</span>
                {item.hint && <span className="block truncate text-[11px] text-fg-muted">{item.hint}</span>}
              </span>
              <span className="shrink-0 text-[10px] text-fg-subtle">{item.group}</span>
            </button>
          ))}
          {filtered.length === 0 && <div className="px-4 py-6 text-center text-sm text-fg-muted">No matches</div>}
        </div>
      </div>
    </div>
  );
}

// ────────────────────────────────────────────────────────────────────────────
// Login
// ────────────────────────────────────────────────────────────────────────────
function LoginView({ onAuthenticated, notify }: { onAuthenticated: () => void; notify: Notify }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [totp, setTotp] = useState('');
  const [needsTotp, setNeedsTotp] = useState(false);
  const [busy, setBusy] = useState(false);
  const [providers, setProviders] = useState({ google: false, microsoft: false });
  const passwordRef = useRef<HTMLInputElement | null>(null);
  const totpRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    api.oidcProviders().then(setProviders).catch(() => setProviders({ google: false, microsoft: false }));
  }, []);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setBusy(true);
    try {
      const result = await api.login(username, password, needsTotp ? totp : undefined);
      if (result.requiresTotp) {
        setNeedsTotp(true);
        notify('Enter the 6-digit code from your authenticator app');
      } else {
        await onAuthenticated();
      }
    } catch (error) {
      notify((error as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };

  const passkeyLogin = async () => {
    try {
      const begin = await api.passkeyLoginBegin(username || undefined);
      const credential = await navigator.credentials.get({ publicKey: decodePublicKeyRequestOptions(begin.options) });
      if (!credential) return;
      await api.passkeyLoginComplete(begin.flowId, encodeCredential(credential as PublicKeyCredential));
      await onAuthenticated();
    } catch (error) {
      notify((error as Error).message, 'error');
    }
  };

  return (
    <div className="flex min-h-[100dvh] items-center justify-center p-4">
      <div className="grid w-full max-w-4xl gap-6 lg:grid-cols-2">
        <form onSubmit={submit} className="card w-full space-y-4 p-6">
          <div className="flex items-center gap-2.5">
            <span className="inline-flex h-10 w-10 items-center justify-center rounded-xl border border-ink-700 bg-ink-850 text-accent">
              <Icon name="box" className="h-5 w-5" />
            </span>
            <div>
              <h1 className="text-lg font-semibold">eh.DockManager</h1>
              <p className="text-xs text-slate-400">Sign in to the control plane</p>
            </div>
          </div>

          <Field label="Username">
            <input
              className="input"
              type="text"
              name="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault();
                  passwordRef.current?.focus();
                }
              }}
              enterKeyHint="next"
              autoComplete="username"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              inputMode="text"
            />
          </Field>
          <Field label="Password">
            <input
              ref={passwordRef}
              className="input"
              type="password"
              name="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && needsTotp) {
                  e.preventDefault();
                  totpRef.current?.focus();
                }
              }}
              enterKeyHint={needsTotp ? 'next' : 'go'}
              autoComplete="current-password"
            />
          </Field>
          {needsTotp && (
            <Field label="Authenticator code" hint="6 digits, refreshes every 30 seconds.">
              <input
                ref={totpRef}
                className="input tracking-[0.4em]"
                name="totp"
                value={totp}
                onChange={(e) => setTotp(e.target.value)}
                enterKeyHint="go"
                inputMode="numeric"
                autoComplete="one-time-code"
              />
            </Field>
          )}

          <button className="btn-primary w-full" disabled={busy} type="submit">
            <Icon name="lock" className="h-4 w-4" />
            {busy ? 'Signing in…' : 'Sign in'}
          </button>
          <button className="btn-ghost w-full" type="button" onClick={passkeyLogin}>
            <Icon name="key" className="h-4 w-4" /> Sign in with a passkey
          </button>

          {(providers.google || providers.microsoft) && (
            <div className="grid grid-cols-2 gap-2">
              {providers.google && (
                <a className="btn-ghost" href="/api/auth/oidc/google/challenge"><Icon name="globe" className="h-4 w-4" /> Google</a>
              )}
              {providers.microsoft && (
                <a className="btn-ghost" href="/api/auth/oidc/microsoft/challenge"><Icon name="globe" className="h-4 w-4" /> Microsoft</a>
              )}
            </div>
          )}
          <a className="block text-center text-xs text-slate-400 hover:text-accent" href={api.ssoLoginUrl}>
            Enterprise SSO (SAML 2.0)
          </a>
        </form>

        <div className="hidden flex-col justify-center gap-4 lg:flex">
          <div className="flex items-center gap-2">
            <h2 className="text-xl font-semibold">One control plane for your whole fleet.</h2>
            <InfoTip label="About eh.DockManager">
              A hardened home-server and enterprise container control plane: reverse proxy on port 443, an
              auto-discovered app portal, Docker and Kubernetes management, auto-updates and an MCP server.
            </InfoTip>
          </div>
          <ul className="space-y-3 text-sm text-slate-400">
            {[
              ['layoutGrid', 'App portal', 'Every published app behind one HTTPS entry point.'],
              ['box', 'Containers & stacks', 'Deploy, inspect, exec and auto-update Compose stacks.'],
              ['shield', 'Zero-trust auth', 'Passkeys, TOTP, OIDC and SAML 2.0 with role-based access.']
            ].map(([icon, title, text]) => (
              <li key={title} className="flex gap-3">
                <span className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-ink-700 bg-ink-850 text-accent">
                  <Icon name={icon as IconName} className="h-4 w-4" />
                </span>
                <span>
                  <span className="block font-medium text-slate-200">{title}</span>
                  <span className="block text-xs text-slate-400">{text}</span>
                </span>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </div>
  );
}

// ────────────────────────────────────────────────────────────────────────────
// View 1 — Portal landing
// ────────────────────────────────────────────────────────────────────────────
function emptyPortalApp(): PortalApp {
  return {
    id: 0,
    subdomain: '',
    name: '',
    icon: '',
    category: 'Apps',
    auth: 'Sso',
    autoscale: 'None',
    targetPort: null,
    targetScheme: 'http',
    ignoreSslErrors: false,
    expectedHost: '',
    containerName: null,
    externalUrl: '',
    sortOrder: 0,
    hidden: false,
    disableOpen: false,
    manual: true,
    autoDiscovered: false
  };
}

function PortalLandingView({ notify, openTerminal, isAdmin }: { notify: Notify; openTerminal: OpenTerminal; isAdmin: boolean }) {
  const [landing, setLanding] = useState<LandingResponse | null>(null);
  const [query, setQuery] = useState('');
  const [activeCategory, setActiveCategory] = useState<string>('All');
  const [dragSubdomain, setDragSubdomain] = useState<string | null>(null);
  const [liveMetrics, setLiveMetrics] = useState(true);
  const [showHidden, setShowHidden] = useState(false);
  const [editing, setEditing] = useState<PortalApp | null>(null);
  const [addingAvailable, setAddingAvailable] = useState(false);
  const [logsApp, setLogsApp] = useState<PortalApp | null>(null);
  const [collapsedGroups, setCollapsedGroups] = usePersistentState<string[]>('ehdm.portal.collapsedGroups', []);
  const [controlsOpen, setControlsOpen] = usePersistentState<boolean>('ehdm.portal.controlsOpen', false);
  const [portalLayout, setPortalLayout] = usePersistentState<'bento' | 'list'>('ehdm.portal.layout', 'bento');
  const [refresh, setRefresh] = usePersistentState<number>('ehdm.refresh.portal', 30);
  const [uptimeCfg, setUptimeCfg] = useState<{ enabled: boolean; intervalSeconds: number; timeoutSeconds: number; notifyOnDown: boolean; notifyOnRecover: boolean } | null>(null);
  const [uptimeMap, setUptimeMap] = useState<Record<string, { up: boolean; uptimePercent: number; lastLatencyMs?: number | null; samples: { up: boolean; timestamp: string; statusCode: number; latencyMs: number }[] }>>({});
  const [pinnedApps, setPinnedApps] = usePersistentState<string[]>('ehdm.portal.pinned', []);

  const load = useCallback(() => {
    api.landing(showHidden && isAdmin).then(setLanding).catch((e) => notify((e as Error).message, 'error'));
    api.portalUptime().then((u) => {
      setUptimeCfg(u.config);
      const map: Record<string, { up: boolean; uptimePercent: number; lastLatencyMs?: number | null; samples: { up: boolean; timestamp: string; statusCode: number; latencyMs: number }[] }> = {};
      for (const s of u.summaries ?? []) map[s.subdomain.toLowerCase()] = s;
      setUptimeMap(map);
    }).catch(() => undefined);
  }, [notify, showHidden, isAdmin]);

  const portalPageVisible = usePageVisible();

  useEffect(() => {
    if (portalPageVisible) load();
    if (!portalPageVisible || refresh <= 0) return undefined;
    const timer = window.setInterval(load, refresh * 1000);
    return () => window.clearInterval(timer);
  }, [load, refresh, portalPageVisible]);

  const toggleHidden = async (app: PortalApp) => {
    try {
      await api.savePortalApp({ ...app, hidden: !app.hidden });
      const manualNote = !app.hidden && app.autoDiscovered && !app.manual
        ? ' (marked manual so discovery will not re-show it)'
        : '';
      notify(app.hidden ? 'App shown on the portal' : `App hidden from the portal${manualNote}`, 'success');
      load();
    } catch (error) {
      notify((error as Error).message, 'error');
    }
  };

  const deleteApp = async (app: PortalApp) => {
    try {
      await api.deletePortalApp(app.subdomain);
      notify('Application deleted', 'success');
      load();
    } catch (error) {
      notify((error as Error).message, 'error');
    }
  };

  const allCategoryNames = useMemo(() => {
    const names = new Set<string>();
    for (const app of landing?.apps ?? []) names.add(app.category);
    return [...names].sort((a, b) => a.localeCompare(b));
  }, [landing]);

  const categories = useMemo(() => {
    const apps = (landing?.apps ?? []).filter((a) => {
      if (activeCategory !== 'All' && a.category !== activeCategory) return false;
      return `${a.name} ${a.subdomain} ${a.category}`.toLowerCase().includes(query.toLowerCase());
    });
    const map = new Map<string, PortalApp[]>();
    for (const app of apps) {
      const list = map.get(app.category) ?? [];
      list.push(app);
      map.set(app.category, list);
    }
    // Categories are alphabetical; the order inside a category is the manual SortOrder.
    return [...map.entries()].sort((a, b) => a[0].localeCompare(b[0]));
  }, [landing, query, activeCategory]);

  const moveApp = async (app: PortalApp, direction: -1 | 1) => {
    if (!landing) return;
    const siblings = landing.apps.filter((item) => item.category === app.category);
    const index = siblings.findIndex((item) => item.subdomain === app.subdomain);
    const target = index + direction;
    if (index < 0 || target < 0 || target >= siblings.length) return;
    const reordered = [...siblings];
    [reordered[index], reordered[target]] = [reordered[target], reordered[index]];
    try {
      await api.reorderPortalApps(reordered.map((item) => item.subdomain));
      load();
    } catch (error) {
      notify((error as Error).message, 'error');
    }
  };

  const dropAppBefore = async (draggedSubdomain: string, targetApp: PortalApp) => {
    if (!landing || draggedSubdomain === targetApp.subdomain) return;
    const siblings = landing.apps.filter((item) => item.category === targetApp.category);
    const fromIdx = siblings.findIndex((item) => item.subdomain === draggedSubdomain);
    const toIdx = siblings.findIndex((item) => item.subdomain === targetApp.subdomain);
    if (fromIdx < 0 || toIdx < 0 || fromIdx === toIdx) return;
    const reordered = [...siblings];
    const [moved] = reordered.splice(fromIdx, 1);
    reordered.splice(toIdx, 0, moved);
    try {
      await api.reorderPortalApps(reordered.map((item) => item.subdomain));
      load();
    } catch (error) {
      notify((error as Error).message, 'error');
    }
  };

  return (
    <div className="space-y-4">
      <div className="space-y-3">
        <div className="flex flex-wrap items-center gap-3">
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2">
              <button
                type="button"
                aria-expanded={controlsOpen}
                onClick={() => setControlsOpen((open) => !open)}
                className="group flex min-w-0 items-center gap-2 text-left focus:outline-none"
                title={controlsOpen ? 'Collapse portal filters and actions' : 'Expand portal filters and actions'}
              >
                <span className="hidden h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-ink-700 bg-ink-850/70 text-accent sm:inline-flex">
                  <Icon name="layoutGrid" className="h-4 w-4" />
                </span>
                <h1 className="truncate text-lg font-semibold text-slate-100 group-hover:text-white sm:text-xl">App Portal</h1>
                <Icon
                  name="chevronRight"
                  className={classNames(
                    'h-4 w-4 shrink-0 text-slate-400 transition-transform group-hover:text-slate-200',
                    controlsOpen && 'rotate-90'
                  )}
                />
              </button>
              <InfoTip label="App Portal">
                <>
                  This is the public landing page. Each row is a container or external link that DockManager
                  reverse-proxies under <code>https://{landing?.domain ?? 'dock.lan'}/&lt;app&gt;/</code>. Click the
                  <strong> App Portal</strong> title to expand or collapse filters and actions; edit an entry
                  to change its name, icon, category, proxy settings or access mode; drag rows or use the arrows to reorder within a category.
                </>
              </InfoTip>
              {!controlsOpen && (query || activeCategory !== 'All' || showHidden) && (
                <span className="rounded-full border border-accent-soft/40 bg-accent-muted/30 px-2 py-0.5 text-[11px] text-slate-200">
                  Filtered
                </span>
              )}
              <div className="ml-auto inline-flex rounded-xl border border-ink-700/75 bg-ink-900/60 p-0.5 text-[11px]" role="group" aria-label="Portal layout">
                <button
                  type="button"
                  aria-pressed={portalLayout === 'bento'}
                  onClick={() => setPortalLayout('bento')}
                  className={classNames(
                    'rounded-lg px-2 py-1 font-medium transition-colors',
                    portalLayout === 'bento' ? 'bg-accent/20 text-accent' : 'text-fg-muted hover:text-fg-primary'
                  )}
                  title="Bento grid view"
                >
                  Grid
                </button>
                <button
                  type="button"
                  aria-pressed={portalLayout === 'list'}
                  onClick={() => setPortalLayout('list')}
                  className={classNames(
                    'rounded-lg px-2 py-1 font-medium transition-colors',
                    portalLayout === 'list' ? 'bg-accent/20 text-accent' : 'text-fg-muted hover:text-fg-primary'
                  )}
                  title="Horizontal list view"
                >
                  List
                </button>
              </div>
            </div>
            {controlsOpen && (
              <p className="mt-1 text-xs text-slate-400 sm:text-sm">
                {landing ? `Published at https://${landing.domain} · ${landing.apps.length} application${landing.apps.length === 1 ? '' : 's'}` : 'Loading applications…'}
              </p>
            )}
          </div>
          {controlsOpen && (
            <div className="flex flex-wrap items-center gap-2">
              <RefreshControl value={refresh} onChange={(next) => { setRefresh(next); if (next > 0) load(); }} />
              <button className="btn-ghost" onClick={async () => { await api.refreshPortal(); load(); notify('Discovery refreshed', 'success'); }}>
                <Icon name="refreshCw" className="h-4 w-4" /> Refresh
              </button>
              {isAdmin && (
                <button className="btn-ghost" onClick={() => setAddingAvailable(true)}>
                  <Icon name="layoutGrid" className="h-4 w-4" /> Add available
                </button>
              )}
              {isAdmin && (
                <button className="btn-primary" onClick={() => setEditing(emptyPortalApp())}>
                  <Icon name="plus" className="h-4 w-4" /> Add app
                </button>
              )}
            </div>
          )}
        </div>

        {controlsOpen && (
          <>
            <div className="flex flex-wrap items-center gap-3">
              <div className="relative w-full sm:min-w-[14rem] sm:flex-1">
                <Icon name="search" className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
                <input type="search" data-search-input className="input w-full pl-9" placeholder="Search apps…" value={query} onChange={(e) => setQuery(e.target.value)} />
              </div>
              <label className="flex items-center gap-2 text-xs text-slate-400">
                <input type="checkbox" checked={liveMetrics} onChange={(e) => setLiveMetrics(e.target.checked)} />
                Live metrics
                <InfoTip label="Live metrics">
                  Opens a streaming connection per app to chart CPU and memory. Turn it off on low-power devices
                  or when you only need the links.
                </InfoTip>
              </label>
              {isAdmin && (
                <label className="flex items-center gap-2 text-xs text-slate-400">
                  <input type="checkbox" checked={showHidden} onChange={(e) => setShowHidden(e.target.checked)} />
                  Show hidden
                  <InfoTip label="Show hidden">
                    Hidden apps are removed from the portal list but stay reachable at their URL. Enable this to
                    reveal them and unhide one.
                  </InfoTip>
                </label>
              )}
              {isAdmin && uptimeCfg && (
                <label className="flex items-center gap-2 text-xs text-slate-400">
                  <input
                    type="checkbox"
                    checked={uptimeCfg.enabled}
                    onChange={async (e) => {
                      const next = { ...uptimeCfg, enabled: e.target.checked };
                      setUptimeCfg(next);
                      try {
                        await api.savePortalUptime(next);
                        notify(next.enabled ? 'Synthetic uptime monitoring enabled' : 'Synthetic uptime monitoring disabled', 'success');
                        if (next.enabled) await api.probePortalUptime().catch(() => undefined);
                        load();
                      } catch (err) {
                        notify((err as Error).message, 'error');
                      }
                    }}
                  />
                  Uptime probes
                  <InfoTip label="Synthetic uptime probes">
                    Optional periodic HTTP probes for portal apps with Uptime Check enabled in their settings. Emits app.down / app.recovered webhooks.
                  </InfoTip>
                </label>
              )}
            </div>

            {allCategoryNames.length > 1 && (
              <div className="flex flex-wrap items-center gap-1.5">
                {['All', ...allCategoryNames].map((cat) => {
                  const catCount = cat === 'All'
                    ? (landing?.apps ?? []).length
                    : (landing?.apps ?? []).filter((a) => (a.category || 'Apps') === cat).length;
                  const active = activeCategory === cat;
                  return (
                    <button
                      key={cat}
                      type="button"
                      onClick={() => setActiveCategory(cat)}
                      className={classNames(
                        'inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs transition-colors',
                        active
                          ? 'border-accent-soft/60 bg-accent-muted/40 text-white'
                          : 'border-ink-800 bg-ink-900/60 text-slate-400 hover:text-slate-200'
                      )}
                    >
                      <span>{cat}</span>
                      <span className={classNames('rounded-full px-1.5 text-[10px] tabular-nums', active ? 'bg-accent/30 text-sky-100' : 'bg-ink-800 text-slate-300')}>
                        {catCount}
                      </span>
                    </button>
                  );
                })}
              </div>
            )}
          </>
        )}
      </div>

      {Array.isArray(pinnedApps) && pinnedApps.length > 0 && (landing?.apps ?? []).some((a) => pinnedApps.includes(a.subdomain)) && (
        <section className="space-y-2">
          <div className="flex items-center gap-2 px-1 text-xs font-semibold uppercase tracking-wider text-amber-300/90">
            <Icon name="star" className="h-3.5 w-3.5" /> Pinned Favorites
          </div>
          <div className={classNames(portalLayout === 'bento' ? 'grid gap-3 sm:grid-cols-2 xl:grid-cols-3' : 'space-y-2')}>
            {(landing?.apps ?? [])
              .filter((a) => pinnedApps.includes(a.subdomain))
              .map((app) => (
                <PortalCard
                  key={`pin-${app.subdomain}`}
                  app={app}
                  layout={portalLayout}
                  live={liveMetrics}
                  refreshSeconds={refresh}
                  canEdit={isAdmin}
                  pinned
                  onTogglePin={() => setPinnedApps((prev) => (Array.isArray(prev) ? prev : []).filter((s) => s !== app.subdomain))}
                  uptime={uptimeMap[app.subdomain.toLowerCase()]}
                  onCopyUrl={() => {
                    if (app.url) {
                      void navigator.clipboard?.writeText(app.url);
                      notify(`Copied ${app.url}`, 'success');
                    }
                  }}
                  onProxyLogs={() => setLogsApp(app)}
                  onEdit={() => setEditing(app)}
                  onTerminal={() => app.containerName && openTerminal(app.name, api.execUrl(app.containerName, '/bin/sh'))}
                  onToggleHidden={() => toggleHidden(app)}
                  onDelete={() => deleteApp(app)}
                  canMoveUp={false}
                  canMoveDown={false}
                  onMoveUp={() => undefined}
                  onMoveDown={() => undefined}
                />
              ))}
          </div>
        </section>
      )}

      {categories.map(([category, apps]) => {
        const safeCollapsed = Array.isArray(collapsedGroups) ? collapsedGroups : [];
        const isCollapsed = safeCollapsed.includes(category);
        return (
          <section key={category} className="space-y-2">
            <button
              type="button"
              aria-expanded={!isCollapsed}
              onClick={() =>
                setCollapsedGroups((prev) => {
                  const list = Array.isArray(prev) ? prev : [];
                  return list.includes(category)
                    ? list.filter((item) => item !== category)
                    : [...list, category];
                })
              }
              className="group flex items-center gap-1.5 text-left text-xs font-semibold uppercase tracking-wider text-slate-400 hover:text-slate-200"
            >
              <Icon
                name="chevronDown"
                className={classNames('h-3.5 w-3.5 shrink-0 transition-transform', isCollapsed && '-rotate-90')}
              />
              <span>{category}</span>
              <span className="rounded-full border border-ink-800 bg-ink-900/70 px-1.5 py-0.2 text-[10px] font-medium text-slate-400">
                {apps.length}
              </span>
            </button>
            {!isCollapsed && (
              <div className={portalLayout === 'bento' ? 'grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-3' : 'flex flex-col gap-2.5'}>
                {apps.map((app, index) => (
                  <PortalCard
                    key={app.id}
                    app={app}
                    layout={portalLayout}
                    live={liveMetrics}
                    refreshSeconds={refresh}
                    canEdit={isAdmin}
                    dragging={dragSubdomain === app.subdomain}
                    onDragStart={() => setDragSubdomain(app.subdomain)}
                    onDragEnd={() => setDragSubdomain(null)}
                    onDropOn={() => {
                      if (dragSubdomain) void dropAppBefore(dragSubdomain, app);
                      setDragSubdomain(null);
                    }}
                    onCopyUrl={() => {
                      if (app.url) {
                        void navigator.clipboard?.writeText(app.url);
                        notify(`Copied ${app.url}`, 'success');
                      }
                    }}
                    onProxyLogs={() => setLogsApp(app)}
                    onEdit={() => setEditing(app)}
                    onTerminal={() => app.containerName && openTerminal(app.name, api.execUrl(app.containerName, '/bin/sh'))}
                    onToggleHidden={() => toggleHidden(app)}
                    onDelete={() => deleteApp(app)}
                    canMoveUp={index > 0}
                    canMoveDown={index < apps.length - 1}
                    onMoveUp={() => moveApp(app, -1)}
                    onMoveDown={() => moveApp(app, 1)}
                    pinned={Array.isArray(pinnedApps) && pinnedApps.includes(app.subdomain)}
                    onTogglePin={() =>
                      setPinnedApps((prev) => {
                        const list = Array.isArray(prev) ? prev : [];
                        return list.includes(app.subdomain)
                          ? list.filter((s) => s !== app.subdomain)
                          : [...list, app.subdomain];
                      })
                    }
                    uptime={uptimeMap[app.subdomain.toLowerCase()]}
                  />
                ))}
              </div>
            )}
          </section>
        );
      })}

      {categories.length === 0 && (
        <EmptyState
          icon="layoutGrid"
          title={query ? 'No apps match your search' : 'No applications discovered yet'}
          hint={query ? 'Try a different name or clear the search.' : 'Publish a container with eh.portal.* labels or add a manual external link.'}
          action={isAdmin && !query ? <button className="btn-primary" onClick={() => setEditing(emptyPortalApp())}><Icon name="plus" className="h-4 w-4" /> Add app</button> : undefined}
        />
      )}

      {editing && (
        <PortalAppEditor
          app={editing}
          domain={landing?.domain ?? 'dock.lan'}
          onClose={() => setEditing(null)}
          onSaved={() => { setEditing(null); load(); }}
          notify={notify}
        />
      )}

      {addingAvailable && (
        <PortalAvailableDialog
          domain={landing?.domain ?? 'dock.lan'}
          notify={notify}
          onClose={() => setAddingAvailable(false)}
          onAdded={() => { setAddingAvailable(false); load(); }}
        />
      )}

      {logsApp && (
        <PortalProxyLogsModal
          app={logsApp}
          notify={notify}
          onClose={() => setLogsApp(null)}
        />
      )}
    </div>
  );
}

function useStatsStream(
  id: string,
  hostId: number | undefined,
  refreshSeconds: number,
  onSample: (sample: MetricSample) => void
) {
  const onSampleRef = useRef(onSample);
  onSampleRef.current = onSample;
  const pageVisible = usePageVisible();

  useEffect(() => {
    if (!pageVisible) return undefined;
    let disposed = false;
    let activeSource: EventSource | null = null;
    let timer: number | undefined;
    let lastEmitAt = 0;

    const closeActive = () => {
      if (activeSource) {
        activeSource.close();
        activeSource = null;
      }
    };

    const openOnce = () => {
      if (disposed) return;
      closeActive();
      const source = new EventSource(api.statsUrl(id, hostId), { withCredentials: true });
      activeSource = source;
      source.onerror = () => closeActive();
      source.onmessage = (event) => {
        if (disposed) return;
        try {
          const sample = JSON.parse(event.data) as MetricSample & { error?: string; cached?: boolean };
          if (sample.error) {
            closeActive();
            return;
          }
          onSampleRef.current(sample);
          // Accept all cached history burst frames first, then close after the first live frame.
          if (!sample.cached) closeActive();
        } catch {
          /* ignore malformed frames */
        }
      };
    };

    if (refreshSeconds <= 0) {
      openOnce();
    } else if (refreshSeconds <= 3) {
      let errCount = 0;
      const source = new EventSource(api.statsUrl(id, hostId), { withCredentials: true });
      activeSource = source;
      source.onerror = () => {
        errCount += 1;
        if (errCount >= 3) closeActive();
      };
      source.onmessage = (event) => {
        if (disposed) return;
        errCount = 0;
        try {
          const sample = JSON.parse(event.data) as MetricSample & { error?: string; cached?: boolean };
          if (sample.error) {
            closeActive();
            return;
          }
          if (sample.cached) {
            onSampleRef.current(sample);
            return;
          }
          const now = Date.now();
          if (lastEmitAt === 0 || now - lastEmitAt >= refreshSeconds * 1000) {
            lastEmitAt = now;
            onSampleRef.current(sample);
          }
        } catch {
          /* ignore malformed frames */
        }
      };
    } else {
      openOnce();
      timer = window.setInterval(openOnce, refreshSeconds * 1000);
    }

    return () => {
      disposed = true;
      closeActive();
      if (timer !== undefined) window.clearInterval(timer);
    };
  }, [id, hostId, refreshSeconds, pageVisible]);
}

function ContainerLiveMiniCharts({ id, hostId, refreshSeconds = 5 }: { id: string; hostId?: number; refreshSeconds?: number }) {
  const [cpu, setCpu] = useState<number[]>([]);
  const [ram, setRam] = useState<number[]>([]);
  const [netIn, setNetIn] = useState<number[]>([]);
  const [netOut, setNetOut] = useState<number[]>([]);
  const [timestamps, setTimestamps] = useState<string[]>([]);
  const prevSampleRef = useRef<MetricSample | null>(null);

  useEffect(() => {
    prevSampleRef.current = null;
    setCpu([]);
    setRam([]);
    setNetIn([]);
    setNetOut([]);
    setTimestamps([]);
  }, [id, hostId]);

  useStatsStream(id, hostId, refreshSeconds, (sample) => {
    const prev = prevSampleRef.current;
    if (prev && prev.timestamp === sample.timestamp) return;
    prevSampleRef.current = sample;
    const seconds = prev
      ? Math.max(1, (new Date(sample.timestamp).getTime() - new Date(prev.timestamp).getTime()) / 1000)
      : 0;
    setCpu((p) => [...p, sample.cpuPercent ?? 0].slice(-30));
    setRam((p) => [...p, sample.memoryMb ?? 0].slice(-30));
    setNetIn((p) => [...p, counterRate(prev?.networkRxBytes, sample.networkRxBytes ?? 0, seconds)].slice(-30));
    setNetOut((p) => [...p, counterRate(prev?.networkTxBytes, sample.networkTxBytes ?? 0, seconds)].slice(-30));
    setTimestamps((p) => [...p, sample.timestamp].slice(-30));
  });

  const lastNetRate = (netIn[netIn.length - 1] ?? 0) + (netOut[netOut.length - 1] ?? 0);

  return (
    <div className="grid grid-cols-3 gap-2.5 text-[10px] text-slate-400">
      <div>
        <div className="flex items-center justify-between"><span>CPU</span><span className="tabular-nums">{cpu.length ? `${(cpu[cpu.length - 1] ?? 0).toFixed(1)}%` : '—'}</span></div>
        <Sparkline data={cpu} stroke="#38bdf8" height={22} label="CPU" timestamps={timestamps} formatValue={(v) => formatPercent(v)} />
      </div>
      <div>
        <div className="flex items-center justify-between"><span>RAM</span><span className="tabular-nums">{ram.length ? `${(ram[ram.length - 1] ?? 0).toFixed(0)} MB` : '—'}</span></div>
        <Sparkline data={ram} stroke="#34d399" height={22} label="RAM" timestamps={timestamps} formatValue={(v) => formatBytes(v * 1024 * 1024)} />
      </div>
      <div>
        <div className="flex items-center justify-between gap-1"><span>NET</span><span className="truncate tabular-nums">{netIn.length ? formatRate(lastNetRate) : '—'}</span></div>
        {netIn.length >= 2 ? (
          <InteractiveChart
            series={[
              { label: 'In', data: netIn, stroke: '#38bdf8', formatValue: formatRate },
              { label: 'Out', data: netOut, stroke: '#34d399', formatValue: formatRate }
            ]}
            height={22}
            timestamps={timestamps}
            strokeWidth={1.6}
          />
        ) : (
          <div style={{ height: 22 }} className="flex items-center truncate text-[10px] text-slate-400" title="Awaiting samples…">awaiting samples…</div>
        )}
      </div>
    </div>
  );
}

function PortalProxyLogsModal({
  app,
  notify,
  onClose
}: {
  app: PortalApp;
  notify: Notify;
  onClose: () => void;
}) {
  const [entries, setEntries] = useState<PortalProxyLogEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [query, setQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | '2xx' | '3xx' | '4xx' | '5xx'>('all');

  const load = useCallback(() => {
    setLoading(true);
    api.portalAppLogs(app.subdomain, 200)
      .then(setEntries)
      .catch((e) => notify((e as Error).message, 'error'))
      .finally(() => setLoading(false));
  }, [app.subdomain, notify]);

  useEffect(load, [load]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return entries.filter((entry) => {
      if (statusFilter === '2xx' && (entry.statusCode < 200 || entry.statusCode >= 300)) return false;
      if (statusFilter === '3xx' && (entry.statusCode < 300 || entry.statusCode >= 400)) return false;
      if (statusFilter === '4xx' && (entry.statusCode < 400 || entry.statusCode >= 500)) return false;
      if (statusFilter === '5xx' && entry.statusCode < 500) return false;
      if (!q) return true;
      return `${entry.method} ${entry.path} ${entry.statusCode} ${entry.user ?? ''} ${entry.clientIp ?? ''}`.toLowerCase().includes(q);
    });
  }, [entries, query, statusFilter]);

  return (
    <Modal title={`Proxy logs · ${app.name} (/${app.subdomain}/)`} onClose={onClose} wide>
      <div className="space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <input
            className="input min-w-[10rem] flex-1 py-1 text-xs"
            placeholder="Filter path, method, user, IP…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          {(['all', '2xx', '3xx', '4xx', '5xx'] as const).map((group) => (
            <button
              key={group}
              type="button"
              onClick={() => setStatusFilter(group)}
              className={classNames(
                'rounded-full border px-2.5 py-0.5 text-[11px] uppercase',
                statusFilter === group ? 'border-accent-soft/60 bg-accent-muted/40 text-white' : 'border-ink-800 bg-ink-900/60 text-slate-400 hover:text-slate-200'
              )}
            >
              {group}
            </button>
          ))}
          <button type="button" className="btn-ghost px-2.5 py-1 text-xs" onClick={load}>
            <Icon name="refreshCw" className="h-3.5 w-3.5" /> Refresh
          </button>
          <button
            type="button"
            className="btn-ghost px-2.5 py-1 text-xs"
            disabled={filtered.length === 0}
            onClick={() =>
              downloadTextFile(
                `${app.subdomain}-proxy.log`,
                filtered.map((e) => `${e.timestamp} ${e.statusCode} ${e.method} ${e.path} ${e.durationMs}ms ${e.user ?? '-'} ${e.clientIp ?? '-'}`).join('\n')
              )
            }
          >
            <Icon name="download" className="h-3.5 w-3.5" /> .log
          </button>
          <button
            type="button"
            className="btn-ghost px-2.5 py-1 text-xs text-amber-300"
            disabled={entries.length === 0}
            onClick={async () => {
              try {
                await api.clearPortalAppLogs(app.subdomain);
                setEntries([]);
                notify('Proxy logs cleared', 'success');
              } catch (e) {
                notify((e as Error).message, 'error');
              }
            }}
          >
            Clear
          </button>
        </div>

        <div className="max-h-[60vh] overflow-auto rounded-lg border border-ink-800 bg-ink-950 font-mono text-xs">
          {loading ? (
            <div className="p-4 text-center text-slate-400">Loading proxy logs…</div>
          ) : filtered.length === 0 ? (
            <div className="p-4 text-center text-slate-400">No proxy requests recorded for this app yet.</div>
          ) : (
            <table className="w-full text-left">
              <thead className="sticky top-0 border-b border-ink-800 bg-ink-900/95 text-[10px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-2.5 py-1.5">Time</th>
                  <th className="px-2 py-1.5">Status</th>
                  <th className="px-2 py-1.5">Method</th>
                  <th className="px-2 py-1.5">Path</th>
                  <th className="px-2 py-1.5 text-right">Duration</th>
                  <th className="px-2 py-1.5">User</th>
                  <th className="px-2.5 py-1.5">Client IP</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-ink-800/60">
                {filtered.map((entry, idx) => (
                  <tr key={`${entry.timestamp}-${idx}`} className="hover:bg-ink-900/50">
                    <td className="whitespace-nowrap px-2.5 py-1 text-slate-400" title={new Date(entry.timestamp).toLocaleString()}>
                      {new Date(entry.timestamp).toLocaleTimeString()}
                    </td>
                    <td className="whitespace-nowrap px-2 py-1">
                      <span
                        className={classNames(
                          'rounded border px-1.5 py-0.5 text-[10px]',
                          entry.statusCode >= 500
                            ? 'border-red-800/60 bg-red-950/60 text-red-300'
                            : entry.statusCode >= 400
                              ? 'border-amber-800/60 bg-amber-950/60 text-amber-300'
                              : entry.statusCode >= 300
                                ? 'border-cyan-800/60 bg-cyan-950/60 text-cyan-300'
                                : 'border-emerald-800/60 bg-emerald-950/60 text-emerald-300'
                        )}
                      >
                        {entry.statusCode}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-2 py-1 font-semibold text-slate-200">{entry.method}</td>
                    <td className="max-w-[20rem] truncate px-2 py-1 text-slate-300" title={entry.path}>{entry.path}</td>
                    <td className="whitespace-nowrap px-2 py-1 text-right tabular-nums text-slate-400">{entry.durationMs}ms</td>
                    <td className="whitespace-nowrap px-2 py-1 text-slate-300">{entry.user ?? '—'}</td>
                    <td className="whitespace-nowrap px-2.5 py-1 text-slate-400">{entry.clientIp ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </Modal>
  );
}

function PortalCard({
  app,
  layout = 'bento',
  live,
  refreshSeconds = 30,
  canEdit,
  dragging,
  onDragStart,
  onDragEnd,
  onDropOn,
  onCopyUrl,
  onProxyLogs,
  onEdit,
  onTerminal,
  onToggleHidden,
  onDelete,
  canMoveUp,
  canMoveDown,
  onMoveUp,
  onMoveDown,
  pinned = false,
  onTogglePin,
  uptime
}: {
  app: PortalApp;
  layout?: 'bento' | 'list';
  live: boolean;
  refreshSeconds?: number;
  canEdit: boolean;
  dragging?: boolean;
  onDragStart?: () => void;
  onDragEnd?: () => void;
  onDropOn?: () => void;
  onCopyUrl?: () => void;
  onProxyLogs?: () => void;
  onEdit: () => void;
  onTerminal: () => void;
  onToggleHidden: () => void;
  onDelete: () => void;
  canMoveUp: boolean;
  canMoveDown: boolean;
  onMoveUp: () => void;
  onMoveDown: () => void;
  pinned?: boolean;
  onTogglePin?: () => void;
  uptime?: { up: boolean; uptimePercent: number; lastLatencyMs?: number | null; samples: { up: boolean; timestamp: string; statusCode: number; latencyMs: number }[] };
}) {
  const [dragOver, setDragOver] = useState(false);
  const [moreOpen, setMoreOpen] = useState(false);
  const [iconFailed, setIconFailed] = useState(false);
  const pointerStartRef = useRef<{ x: number; y: number } | null>(null);
  const dragMovedRef = useRef(false);

  useEffect(() => {
    setIconFailed(false);
  }, [app.icon, app.subdomain]);

  const iconSrc = app.icon || api.portalAppIconUrl(app.subdomain);

  const accessLabel = app.auth === 'Public' ? 'anyone' : app.auth === 'Sso' ? 'signed-in users' : 'admins only';
  const stateBadge = app.containerState
    ? (app.containerState.toLowerCase() === 'exited' && app.autoscale !== 'None' ? 'sleeping' : app.containerState)
    : null;
  const { openHref, disabledTitle } = getPortalOpenMeta(app);

  return (
    <div
      draggable={canEdit}
      onPointerDown={(e) => {
        pointerStartRef.current = { x: e.clientX, y: e.clientY };
        dragMovedRef.current = false;
      }}
      onPointerMove={(e) => {
        if (exceededDragThreshold(pointerStartRef.current, { x: e.clientX, y: e.clientY })) {
          dragMovedRef.current = true;
        }
      }}
      onPointerUp={() => { pointerStartRef.current = null; }}
      onPointerCancel={() => { pointerStartRef.current = null; }}
      onDragStart={canEdit ? () => { dragMovedRef.current = true; onDragStart?.(); } : undefined}
      onDragEnd={canEdit ? () => {
        setDragOver(false);
        onDragEnd?.();
        setTimeout(() => { dragMovedRef.current = false; }, 0);
      } : undefined}
      onDragOver={canEdit ? (e) => { e.preventDefault(); setDragOver(true); } : undefined}
      onDragLeave={canEdit ? () => setDragOver(false) : undefined}
      onDrop={canEdit ? (e) => { e.preventDefault(); setDragOver(false); onDropOn?.(); } : undefined}
      className={classNames(
        'card group flex flex-col gap-3 p-4 outline outline-1 transition-all',
        dragOver ? 'outline-accent shadow-[0_0_24px_rgba(56,189,248,0.22)]' : 'outline-transparent hover:border-accent/40 hover:outline-accent/30',
        app.hidden && 'opacity-60',
        dragging && 'opacity-40'
      )}
    >
      <div className={classNames(
        layout === 'bento'
          ? 'flex flex-col gap-3'
          : classNames(
              'flex flex-wrap items-center gap-3 xl:grid xl:items-center xl:gap-3',
              canEdit
                ? 'xl:grid-cols-[minmax(10rem,1fr)_8.5rem_16.5rem_18.5rem]'
                : 'xl:grid-cols-[minmax(10rem,1fr)_8.5rem_16.5rem_5rem]'
            )
      )}>
        <div className="flex min-w-0 flex-1 items-center gap-3">
          <PortalAppIcon
            name={app.name}
            iconSrc={iconSrc}
            iconFailed={iconFailed}
            onIconError={() => setIconFailed(true)}
            openHref={openHref}
            disabledTitle={disabledTitle}
            shouldSuppressClick={() => {
              if (dragMovedRef.current) {
                dragMovedRef.current = false;
                return true;
              }
              return false;
            }}
          />
          <button
            type="button"
            onClick={() => setMoreOpen((v) => !v)}
            aria-expanded={moreOpen}
            title={moreOpen ? 'Collapse additional info' : 'Expand additional info'}
            className="min-w-0 flex-1 text-left"
          >
            <div className="flex items-center gap-1.5">
              <Icon
                name="chevronDown"
                className={classNames('h-3.5 w-3.5 shrink-0 text-slate-400 transition-transform', moreOpen && 'rotate-180')}
              />
              <span className="truncate text-sm font-semibold text-fg-primary group-hover:text-accent">{app.name}</span>
            </div>
            <div className="truncate text-[11px] text-fg-muted">{app.url ?? app.subdomain}</div>
          </button>
        </div>

        <div className="flex flex-wrap items-center justify-start gap-1.5">
          {stateBadge && <StatusPill status={stateBadge} />}
          {app.autoscale !== 'None' && (
            <span className="badge border border-cyan-400/30 bg-cyan-500/15 text-cyan-200" title="Stops when idle and wakes on first request">
              <Icon name="power" className="h-3 w-3" /> scale-0
            </span>
          )}
          {app.hidden && (
            <span className="badge border border-ink-700 bg-ink-800/70 text-fg-muted" title="Hidden from the portal list (still reachable by URL)">
              hidden
            </span>
          )}
          <StatusPill status={app.auth === 'Admin' ? 'admin' : app.auth} />
          {uptime && uptime.samples.length > 0 && (
            <span
              className={classNames(
                'badge inline-flex items-center gap-1 border',
                uptime.up
                  ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                  : 'border-rose-500/30 bg-rose-500/15 text-rose-300'
              )}
              title={`Synthetic uptime: ${uptime.uptimePercent}%${uptime.lastLatencyMs != null ? ` · ${uptime.lastLatencyMs}ms` : ''}`}
            >
              <span className="inline-flex items-center gap-0.5">
                {uptime.samples.slice(-10).map((s, idx) => (
                  <span
                    key={idx}
                    className={classNames('inline-block h-2.5 w-1 rounded-sm', s.up ? 'bg-emerald-400' : 'bg-rose-400')}
                  />
                ))}
              </span>
              <span className="tabular-nums">{uptime.uptimePercent}%</span>
            </span>
          )}
        </div>

        {live && app.containerName && (
          <div className={classNames(
            layout === 'bento'
              ? 'w-full rounded-xl border border-ink-700/50 bg-ink-950/40 px-2.5 py-2'
              : 'order-last w-full xl:order-none xl:w-[16.5rem] xl:shrink-0 xl:justify-self-center'
          )}>
            <ContainerLiveMiniCharts id={app.containerName} refreshSeconds={refreshSeconds} />
          </div>
        )}

        <div className={classNames(
          'flex flex-wrap items-center gap-1',
          layout === 'bento'
            ? 'mt-auto border-t border-ink-700/45 pt-2.5'
            : 'ml-auto justify-end xl:ml-0 xl:w-full xl:flex-wrap xl:justify-start'
        )}>
          {openHref ? (
            <a
              href={openHref}
              target="_blank"
              rel="noopener noreferrer"
              className="btn-primary min-h-0 shrink-0 p-1.5 text-xs"
              title={`Open ${app.name}`}
              aria-label={`Open ${app.name}`}
            >
              <Icon name="externalLink" className="h-3.5 w-3.5" />
            </a>
          ) : (
            <button
              type="button"
              className="btn-primary min-h-0 shrink-0 p-1.5 text-xs"
              disabled
              title={disabledTitle}
              aria-label={`Open ${app.name}`}
            >
              <Icon name="externalLink" className="h-3.5 w-3.5" />
            </button>
          )}
          {onTogglePin && (
            <button
              type="button"
              onClick={onTogglePin}
              className={classNames(
                'btn-ghost min-h-0 shrink-0 p-1.5 text-xs',
                pinned && 'text-amber-300'
              )}
              title={pinned ? 'Unpin favorite' : 'Pin to top favorites'}
              aria-label={pinned ? `Unpin ${app.name}` : `Pin ${app.name}`}
            >
              <Icon name="star" className="h-3.5 w-3.5" />
            </button>
          )}
          {app.containerName && (
            <button type="button" className="btn-ghost min-h-0 shrink-0 p-1.5 text-xs" onClick={onTerminal} title="Open a shell" aria-label="Open a shell">
              <Icon name="terminal" className="h-3.5 w-3.5" />
            </button>
          )}
          {canEdit && (
            <>
              <button
                type="button"
                className="btn-ghost min-h-0 shrink-0 p-1.5 text-xs"
                onClick={onMoveUp}
                disabled={!canMoveUp}
                title="Move earlier"
                aria-label="Move this app earlier"
              >
                <Icon name="chevronDown" className="h-3.5 w-3.5 rotate-180" />
              </button>
              <button
                type="button"
                className="btn-ghost min-h-0 shrink-0 p-1.5 text-xs"
                onClick={onMoveDown}
                disabled={!canMoveDown}
                title="Move later"
                aria-label="Move this app later"
              >
                <Icon name="chevronDown" className="h-3.5 w-3.5" />
              </button>
            </>
          )}
          {canEdit && (
            <button
              type="button"
              className="btn-ghost min-h-0 shrink-0 p-1.5 text-xs"
              onClick={onToggleHidden}
              title={app.hidden ? 'Show on the portal' : 'Hide from the portal'}
              aria-label={app.hidden ? 'Show this app on the portal' : 'Hide this app from the portal'}
            >
              <Icon name={app.hidden ? 'eye' : 'eyeOff'} className="h-3.5 w-3.5" />
            </button>
          )}
          {canEdit && onProxyLogs && (
            <button type="button" className="btn-ghost min-h-0 shrink-0 p-1.5 text-xs" onClick={onProxyLogs} title="Proxy request logs" aria-label="Proxy request logs">
              <Icon name="activity" className="h-3.5 w-3.5" />
            </button>
          )}
          {canEdit && (
            <button type="button" className="btn-ghost min-h-0 shrink-0 p-1.5 text-xs" onClick={onEdit} title="Edit this app" aria-label="Edit this app">
              <Icon name="pencil" className="h-3.5 w-3.5" />
            </button>
          )}
          {canEdit && !app.self && (
            <ConfirmButton
              className="min-h-0 shrink-0 p-1.5"
              label="Delete"
              confirmLabel="Confirm delete app"
              title="Delete app"
              iconOnly
              onConfirm={onDelete}
            />
          )}
        </div>
      </div>

      {moreOpen && (
        <div className="space-y-2 border-t border-ink-800/80 pt-3">
          <div className="grid gap-x-6 gap-y-0.5 sm:grid-cols-2 lg:grid-cols-3">
            <MetricRow label="Name" value={app.name} />
            <MetricRow
              label="URL"
              value={
                <span className="inline-flex items-center gap-1">
                  <span className="break-all font-mono text-[11px]">{app.url ?? app.subdomain}</span>
                  {app.url && onCopyUrl && (
                    <button type="button" className="btn-ghost px-1 py-0.5 text-[10px]" onClick={onCopyUrl} aria-label="Copy app URL" title="Copy URL">
                      <Icon name="copy" className="h-3 w-3" />
                    </button>
                  )}
                </span>
              }
            />
            <MetricRow label="Category" value={app.category} />
            <MetricRow label="Access" value={`${app.auth === 'Public' ? 'Public (anyone)' : app.auth === 'Sso' ? 'Signed-in users' : 'Administrators only'} (${accessLabel})`} />
            <MetricRow label="Scale to zero" value={app.autoscale === 'None' ? 'Never' : app.autoscale === 'Idle15m' ? 'After 15 min idle' : 'After 1 hour idle'} />
            <MetricRow label="Target port" value={app.targetPort ?? 'default (80)'} />
            <MetricRow label="Container" value={app.containerName ?? (app.externalUrl ? 'external link' : 'not linked')} />
            {app.externalUrl && <MetricRow label="External URL" value={<span className="font-mono text-[11px]">{app.externalUrl}</span>} />}
            <MetricRow label="Discovered" value={app.autoDiscovered ? 'automatically' : 'manually added'} />
            <MetricRow
              label="Created"
              value={app.createdAt ? formatExactTimestamp(app.createdAt) : '—'}
              hint={app.createdAt ? `(${formatRelative(app.createdAt)})` : undefined}
            />
            <MetricRow
              label="Modified"
              value={app.updatedAt ? formatExactTimestamp(app.updatedAt) : '—'}
              hint={app.updatedAt ? `(${formatRelative(app.updatedAt)})` : undefined}
            />
            {app.hidden && <MetricRow label="Visibility" value="hidden from the portal" />}
          </div>
          {live && app.containerName && (
            <div className="mt-2">
              <ContainerStatsPanel id={app.containerName} refreshSeconds={refreshSeconds} />
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function PortalAppEditor({
  app,
  domain,
  onClose,
  onSaved,
  notify
}: {
  app: PortalApp;
  domain: string;
  onClose: () => void;
  onSaved: () => void;
  notify: Notify;
}) {
  const [draft, setDraft] = useState<PortalApp>(app);
  const [busy, setBusy] = useState(false);
  const isNew = app.id === 0;
  const normalizedRoute = draft.subdomain.trim().replace(/^\/+|\/+$/g, '');
  const fullRouteUrl = draft.self
    ? `https://${domain}`
    : `https://${domain}/${normalizedRoute || 'approutename'}`;

  const save = async () => {
    if (!draft.name.trim() || !normalizedRoute) {
      notify('Name and route are required', 'error');
      return;
    }
    setBusy(true);
    try {
      await api.savePortalApp({ ...draft, subdomain: normalizedRoute });
      notify(isNew ? 'Application added' : 'Application saved', 'success');
      onSaved();
    } catch (error) {
      notify((error as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title={isNew ? 'Add application' : `Edit ${app.name}`} onClose={onClose}>
      <div className="space-y-3">
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Name">
            <input className="input" value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} placeholder="Nextcloud" />
          </Field>
          <Field label="Route" hint={<>Reachable at <span className="font-mono text-slate-300">{fullRouteUrl}</span></>}>
            <div className="flex items-center">
              <span className="rounded-l-lg border border-r-0 border-ink-700 bg-ink-800/70 px-2.5 py-2 font-mono text-xs text-slate-400">/</span>
              <input
                aria-label="Route"
                className="input rounded-l-none font-mono"
                value={draft.subdomain}
                onChange={(e) => setDraft({ ...draft, subdomain: e.target.value.replace(/^\/+/, '') })}
                placeholder="nextcloud"
              />
            </div>
          </Field>
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Category">
            <input className="input" value={draft.category} onChange={(e) => setDraft({ ...draft, category: e.target.value })} placeholder="Apps" />
          </Field>
          <Field label="Icon URL" hint="A favicon or PNG; leave blank to default to the app's proxy target favicon (or initial letter if none).">
            <input className="input" value={draft.icon ?? ''} onChange={(e) => setDraft({ ...draft, icon: e.target.value })} />
          </Field>
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Access" info="Public needs no login; SSO requires any signed-in user; Admin is restricted to administrators.">
            <select className="input" value={draft.auth} onChange={(e) => setDraft({ ...draft, auth: e.target.value as PortalApp['auth'] })}>
              <option value="Public">Public</option>
              <option value="Sso">Signed-in users</option>
              <option value="Admin">Administrators</option>
            </select>
          </Field>
          <Field label="Scale to zero" info="Idle apps are stopped automatically and woken on the next request.">
            <select className="input" value={draft.autoscale} onChange={(e) => setDraft({ ...draft, autoscale: e.target.value as PortalApp['autoscale'] })}>
              <option value="None">Never</option>
              <option value="Idle15m">After 15 minutes idle</option>
              <option value="Idle1h">After 1 hour idle</option>
            </select>
          </Field>
        </div>
        <div className="rounded-lg border border-ink-800 bg-ink-900/40 p-3 space-y-3">
          <div className="text-xs font-medium uppercase tracking-wider text-slate-400">Proxy settings</div>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Target protocol" hint={draft.externalUrl?.trim() ? 'Ignored when External URL is set.' : 'Protocol used to reach the container.'}>
              <select
                className="input"
                value={draft.targetScheme === 'https' ? 'https' : 'http'}
                disabled={Boolean(draft.externalUrl?.trim())}
                onChange={(e) => setDraft({ ...draft, targetScheme: e.target.value as 'http' | 'https' })}
              >
                <option value="http">HTTP</option>
                <option value="https">HTTPS</option>
              </select>
            </Field>
            <Field label="Target port" hint={`Container port to proxy to (default ${draft.targetScheme === 'https' ? '443' : '80'}).`}>
              <input
                className="input"
                type="number"
                min={1}
                max={65535}
                placeholder={draft.targetScheme === 'https' ? '443' : '80'}
                value={draft.targetPort ?? ''}
                onChange={(e) => setDraft({ ...draft, targetPort: e.target.value ? Number(e.target.value) : null })}
              />
            </Field>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="External URL" hint="Set to link to an external service instead of a container.">
              <input className="input" value={draft.externalUrl ?? ''} onChange={(e) => setDraft({ ...draft, externalUrl: e.target.value })} placeholder="https://10.10.1.1" />
            </Field>
            <Field label="Expected host" hint="Optional Host header sent to the upstream target.">
              <input
                className="input font-mono"
                value={draft.expectedHost ?? ''}
                onChange={(e) => setDraft({ ...draft, expectedHost: e.target.value })}
                placeholder="app.internal"
              />
            </Field>
          </div>
          <div className="flex items-start gap-2">
            <Toggle
              checked={Boolean(draft.ignoreSslErrors)}
              onChange={(value) => setDraft({ ...draft, ignoreSslErrors: value })}
              label="Ignore SSL validation errors"
            />
            <div className="min-w-0">
              <div className="text-sm">Ignore SSL validation errors</div>
              <p className="text-[11px] text-slate-400">
                Accept self-signed or mismatched TLS certificates when proxying to an HTTPS target.
              </p>
            </div>
          </div>
        </div>
        <div className="flex items-start gap-2">
          <Toggle checked={draft.hidden} onChange={(value) => setDraft({ ...draft, hidden: value })} label="Hide from the portal" />
          <div className="min-w-0">
            <div className="text-sm">Hide from the portal</div>
            <p className="text-[11px] text-slate-400">
              The app is removed from the portal list but stays reachable at its URL. Turn on “Show hidden” on
              the Portal to reveal it and unhide it again.
            </p>
          </div>
        </div>
        <div className="flex items-start gap-2">
          <Toggle checked={Boolean(draft.disableOpen)} onChange={(value) => setDraft({ ...draft, disableOpen: value })} label="Disable Open button" />
          <div className="min-w-0">
            <div className="text-sm">Disable Open button</div>
            <p className="text-[11px] text-slate-400">
              Keep the app visible on the portal with live metrics, but disable its Open button and title link.
            </p>
          </div>
        </div>
        <Expand title="Proxy hardening &amp; synthetic uptime (optional)" hint="IP allowlist, rate limit, custom headers, uptime probe" defaultOpen={false}>
          <div className="space-y-3 pt-1">
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="IP / CIDR allowlist" hint="Comma-separated CIDRs/IPs or 'lan' for private/loopback only. Blank = allow all.">
                <input
                  className="input font-mono text-xs"
                  value={draft.ipAllowlist ?? ''}
                  onChange={(e) => setDraft({ ...draft, ipAllowlist: e.target.value })}
                  placeholder="lan, 10.0.0.0/8"
                />
              </Field>
              <Field label="Per-IP rate limit (req/min)" hint="0 = disabled.">
                <input
                  type="number"
                  min={0}
                  max={100000}
                  className="input text-xs"
                  value={draft.rateLimitPerMinute ?? 0}
                  onChange={(e) => setDraft({ ...draft, rateLimitPerMinute: Math.max(0, Number(e.target.value) || 0) })}
                />
              </Field>
            </div>
            <Field label="Extra path prefix to strip (optional)" hint="Applied on subdomain routes before forwarding.">
              <input
                className="input font-mono text-xs"
                value={draft.stripPrefix ?? ''}
                onChange={(e) => setDraft({ ...draft, stripPrefix: e.target.value })}
                placeholder="/api/v1"
              />
            </Field>
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="Custom request headers" hint="One 'Header: Value' per line.">
                <textarea
                  className="input h-16 font-mono text-xs"
                  value={draft.customRequestHeaders ?? ''}
                  onChange={(e) => setDraft({ ...draft, customRequestHeaders: e.target.value })}
                  placeholder="X-Custom-Source: dockmanager"
                />
              </Field>
              <Field label="Custom response headers" hint="One 'Header: Value' per line.">
                <textarea
                  className="input h-16 font-mono text-xs"
                  value={draft.customResponseHeaders ?? ''}
                  onChange={(e) => setDraft({ ...draft, customResponseHeaders: e.target.value })}
                  placeholder="X-Frame-Options: SAMEORIGIN"
                />
              </Field>
            </div>
            <div className="flex items-start gap-2">
              <Toggle
                checked={Boolean(draft.uptimeCheckEnabled)}
                onChange={(value) => setDraft({ ...draft, uptimeCheckEnabled: value })}
                label="Enable synthetic uptime probe"
              />
              <div className="min-w-0">
                <div className="text-sm">Include in synthetic uptime probes</div>
                <p className="text-[11px] text-slate-400">
                  When global Uptime Probes are enabled on the Portal, periodically checks this app and displays an uptime bar on its card.
                </p>
              </div>
            </div>
          </div>
        </Expand>
        <div className="flex items-center justify-end gap-2 pt-2">
          {!isNew && draft.self && (
            <p className="mr-auto text-[11px] text-slate-400">
              DockManager's own entry — it can't be deleted from here.
            </p>
          )}
          {!isNew && !draft.self && (
            <ConfirmButton
              className="mr-auto"
              label="Delete"
              confirmLabel="Delete app"
              onConfirm={async () => {
                try {
                  await api.deletePortalApp(draft.subdomain);
                  notify('Application deleted', 'success');
                  onSaved();
                } catch (error) {
                  notify((error as Error).message, 'error');
                }
              }}
            />
          )}
          <button className="btn-ghost" onClick={onClose}>Cancel</button>
          <button className="btn-primary" disabled={busy} onClick={save}>
            {busy && <Icon name="loader" className="h-3.5 w-3.5 animate-spin" />}
            {busy ? 'Saving…' : 'Save'}
          </button>
        </div>
      </div>
    </Modal>
  );
}

// ────────────────────────────────────────────────────────────────────────────
// Portal — bulk add from one host's available apps
// ────────────────────────────────────────────────────────────────────────────
function PortalAvailableDialog({
  domain,
  notify,
  onClose,
  onAdded
}: {
  domain: string;
  notify: Notify;
  onClose: () => void;
  onAdded: () => void;
}) {
  const [hosts, setHosts] = useState<DockerHostInfo[]>([]);
  const [clusters, setClusters] = useState<KubeClusterInfo[]>([]);
  const [selection, setSelection] = useState('');
  const [candidates, setCandidates] = useState<PortalCandidate[]>([]);
  const [loading, setLoading] = useState(false);
  const [query, setQuery] = useState('');
  const [chosen, setChosen] = useState<Record<string, PortalAppInput>>({});
  const [busy, setBusy] = useState(false);

  const enabledHosts = useMemo(() => hosts.filter((host) => host.enabled), [hosts]);
  const enabledClusters = useMemo(() => clusters.filter((cluster) => cluster.enabled), [clusters]);

  useEffect(() => {
    Promise.all([api.hosts(), api.clusters()])
      .then(([hostList, clusterList]) => {
        setHosts(hostList);
        setClusters(clusterList);
        const docker = hostList.find((host) => host.enabled);
        const kubernetes = clusterList.find((cluster) => cluster.enabled);
        if (docker) setSelection(`docker:${docker.id}`);
        else if (kubernetes) setSelection(`k8s:${kubernetes.id}`);
      })
      .catch((error) => notify((error as Error).message, 'error'));
  }, [notify]);

  useEffect(() => {
    if (!selection) return undefined;
    const [kind, id] = selection.split(':');
    setLoading(true);
    setChosen({});
    setCandidates([]);
    api
      .portalCandidates(kind === 'k8s' ? { clusterId: Number(id) } : { hostId: Number(id) })
      .then((result) => setCandidates(result.items))
      .catch((error) => notify((error as Error).message, 'error'))
      .finally(() => setLoading(false));
    return undefined;
  }, [selection, notify]);

  const draftFrom = (candidate: PortalCandidate): PortalAppInput => ({
    subdomain: candidate.subdomain,
    name: candidate.name,
    category: candidate.category,
    auth: 'Sso',
    autoscale: 'None',
    targetPort: candidate.targetPort ?? null,
    containerId: candidate.containerId ?? null,
    containerName: candidate.containerName ?? null,
    hostId: candidate.hostId ?? null,
    externalUrl: candidate.externalUrl ?? null
  });

  const toggle = (candidate: PortalCandidate) => {
    if (candidate.present) return;
    setChosen((current) => {
      const next = { ...current };
      if (next[candidate.key]) delete next[candidate.key];
      else next[candidate.key] = draftFrom(candidate);
      return next;
    });
  };

  const update = (key: string, patch: Partial<PortalAppInput>) =>
    setChosen((current) => (current[key] ? { ...current, [key]: { ...current[key], ...patch } } : current));

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return candidates;
    return candidates.filter((candidate) =>
      `${candidate.name} ${candidate.subdomain} ${candidate.detail} ${candidate.source}`.toLowerCase().includes(q)
    );
  }, [candidates, query]);

  const selected = useMemo(() => Object.values(chosen), [chosen]);

  const selectAllVisible = () =>
    setChosen((current) => {
      const next = { ...current };
      for (const candidate of visible) {
        if (candidate.present || next[candidate.key]) continue;
        next[candidate.key] = draftFrom(candidate);
      }
      return next;
    });

  const add = async () => {
    if (selected.length === 0) return;
    setBusy(true);
    try {
      const result = await api.bulkAddPortalApps(selected);
      notify(`${result.added} app${result.added === 1 ? '' : 's'} added`, 'success');
      onAdded();
    } catch (error) {
      notify((error as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal wide title="Add available apps" onClose={onClose}>
      <div className="space-y-3">
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Host" hint="Pick a connected Docker host or Kubernetes cluster to load its apps.">
            <select className="input" value={selection} onChange={(event) => setSelection(event.target.value)}>
              <option value="">Select a host…</option>
              {enabledHosts.length > 0 && (
                <optgroup label="Docker hosts">
                  {enabledHosts.map((host) => (
                    <option key={`docker:${host.id}`} value={`docker:${host.id}`}>{host.name}</option>
                  ))}
                </optgroup>
              )}
              {enabledClusters.length > 0 && (
                <optgroup label="Kubernetes clusters">
                  {enabledClusters.map((cluster) => (
                    <option key={`k8s:${cluster.id}`} value={`k8s:${cluster.id}`}>{cluster.name}</option>
                  ))}
                </optgroup>
              )}
            </select>
          </Field>
          <div className="relative self-end">
            <Icon name="search" className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
            <input className="input pl-9" placeholder="Search apps…" value={query} onChange={(event) => setQuery(event.target.value)} />
          </div>
        </div>

        <ul className="max-h-[45vh] space-y-2 overflow-y-auto pr-1">
          {visible.map((candidate) => {
            const draft = chosen[candidate.key];
            const controlId = `cand-${candidate.key.replace(/[^a-zA-Z0-9_-]/g, '-')}`;
            return (
              <li
                key={candidate.key}
                className={classNames(
                  'rounded-lg border p-3',
                  candidate.present ? 'border-ink-800 opacity-60' : draft ? 'border-accent-soft/60 bg-ink-900' : 'border-ink-800'
                )}
              >
                <div className="flex items-start gap-3">
                  <input
                    id={controlId}
                    type="checkbox"
                    className="mt-0.5"
                    checked={!!draft}
                    disabled={candidate.present}
                    onChange={() => toggle(candidate)}
                  />
                  <label htmlFor={controlId} className={classNames('min-w-0 flex-1', candidate.present ? 'cursor-default' : 'cursor-pointer')}>
                    <span className="flex flex-wrap items-center gap-2">
                      <span className="truncate text-sm font-medium">{candidate.name}</span>
                      <span className="rounded border border-ink-700 bg-ink-800 px-1.5 py-0.5 text-[10px] uppercase tracking-wide text-slate-400">
                        {candidate.source}
                      </span>
                      {candidate.present && (
                        <span className="rounded border border-emerald-800/60 bg-emerald-950/60 px-1.5 py-0.5 text-[10px] text-emerald-300">
                          already added
                        </span>
                      )}
                    </span>
                    <span className="mt-0.5 block truncate text-[11px] text-slate-400">{candidate.detail}</span>
                  </label>
                </div>

                {draft && (
                  <div className="mt-3 grid gap-2 border-t border-ink-800 pt-3 sm:grid-cols-2">
                    <Field label="Name">
                      <input className="input" value={draft.name} onChange={(event) => update(candidate.key, { name: event.target.value })} />
                    </Field>
                    <Field label="Route" hint={<>Reachable at <span className="font-mono text-slate-300">https://{domain}/{draft.subdomain.trim().replace(/^\/+|\/+$/g, '') || 'approutename'}</span></>}>
                      <div className="flex items-center">
                        <span className="rounded-l-lg border border-r-0 border-ink-700 bg-ink-800/70 px-2.5 py-2 font-mono text-xs text-slate-400">/</span>
                        <input
                          aria-label="Route"
                          className="input rounded-l-none font-mono"
                          value={draft.subdomain}
                          onChange={(event) => update(candidate.key, { subdomain: event.target.value.replace(/^\/+/, '') })}
                        />
                      </div>
                    </Field>
                    <Field label="Category">
                      <input className="input" value={draft.category} onChange={(event) => update(candidate.key, { category: event.target.value })} />
                    </Field>
                    {candidate.source === 'container' ? (
                      <Field label="Target port" hint="Container port to proxy to.">
                        <input
                          className="input"
                          type="number"
                          value={draft.targetPort ?? ''}
                          onChange={(event) => update(candidate.key, { targetPort: event.target.value ? Number(event.target.value) : null })}
                        />
                      </Field>
                    ) : (
                      <Field label="External URL" info="Kubernetes Service address or Ingress/HTTPRoute host the portal proxies to.">
                        <input className="input" value={draft.externalUrl ?? ''} onChange={(event) => update(candidate.key, { externalUrl: event.target.value })} />
                      </Field>
                    )}
                    <Field label="Access" info="Public needs no login; SSO requires any signed-in user; Admin is restricted to administrators.">
                      <select className="input" value={draft.auth} onChange={(event) => update(candidate.key, { auth: event.target.value as PortalApp['auth'] })}>
                        <option value="Public">Public</option>
                        <option value="Sso">Signed-in users</option>
                        <option value="Admin">Administrators</option>
                      </select>
                    </Field>
                    <Field label="Scale to zero" info="Idle apps are stopped automatically and woken on the next request.">
                      <select className="input" value={draft.autoscale} onChange={(event) => update(candidate.key, { autoscale: event.target.value as PortalApp['autoscale'] })}>
                        <option value="None">Never</option>
                        <option value="Idle15m">After 15 minutes idle</option>
                        <option value="Idle1h">After 1 hour idle</option>
                      </select>
                    </Field>
                  </div>
                )}
              </li>
            );
          })}
        </ul>

        {!loading && visible.length === 0 && (
          <p className="py-6 text-center text-xs text-slate-400">
            {selection
              ? 'Nothing available here — every app on this host is already in the portal.'
              : 'Select a host to load its apps.'}
          </p>
        )}
        {loading && <p className="py-6 text-center text-xs text-slate-400">Loading apps…</p>}

        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-ink-800 pt-3">
          <div className="text-xs text-slate-400">
            {visible.length} available · {selected.length} selected
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button className="btn-ghost" onClick={selectAllVisible} disabled={loading || visible.length === 0}>Select all</button>
            <button className="btn-ghost" onClick={() => setChosen({})} disabled={selected.length === 0}>Clear</button>
            <button className="btn-ghost" onClick={onClose}>Cancel</button>
            <button className="btn-primary" onClick={add} disabled={busy || selected.length === 0}>
              {busy ? 'Adding…' : `Add selected${selected.length ? ` (${selected.length})` : ''}`}
            </button>
          </div>
        </div>
      </div>
    </Modal>
  );
}

// ────────────────────────────────────────────────────────────────────────────
// Shared SSE hook
// ────────────────────────────────────────────────────────────────────────────
function useEventSource<T>(url: string | null, onMessage: (data: T) => void, onFallback?: () => void) {
  const handlerRef = useRef(onMessage);
  const fallbackRef = useRef(onFallback);
  handlerRef.current = onMessage;
  fallbackRef.current = onFallback;
  const pageVisible = usePageVisible();
  useEffect(() => {
    if (!url || !pageVisible) return undefined;
    let errors = 0;
    const source = new EventSource(url, { withCredentials: true });
    source.onopen = () => {
      errors = 0;
    };
    source.onmessage = (event) => {
      errors = 0;
      try {
        handlerRef.current(JSON.parse(event.data) as T);
      } catch {
        /* ignore malformed frames */
      }
    };
    source.onerror = () => {
      errors += 1;
      if (errors >= 3) {
        source.close();
        fallbackRef.current?.();
      }
    };
    return () => source.close();
  }, [url, pageVisible]);
}

// ────────────────────────────────────────────────────────────────────────────
// Shared Host CPU Chart (Combined vs Per-CPU toggle, Dashboard + Monitor)
// ────────────────────────────────────────────────────────────────────────────
function HostCpuChartCard({
  sample,
  history,
  rangeLabel,
  warnPercent,
  compact = false,
  onOpenMonitor
}: {
  sample: HostMetricsSample | null;
  history: HostHistoryPoint[];
  rangeLabel: string;
  warnPercent?: number;
  compact?: boolean;
  onOpenMonitor?: () => void;
}) {
  const [cpuMode, setCpuMode] = usePersistentState<'combined' | 'per-cpu'>('ehdm.cpuChartMode', 'combined');
  const cpu = sample?.cpu ?? null;
  const mem = sample?.mem ?? null;

  const timestamps = useMemo(() => history.map((p) => p.timestampUtc), [history]);
  const totalSeries = useMemo(() => history.map((p) => p.cpuAvg ?? 0), [history]);
  const userSeries = useMemo(() => history.map((p) => p.cpuUserAvg ?? 0), [history]);
  const sysSeries = useMemo(() => history.map((p) => p.cpuSystemAvg ?? 0), [history]);

  const coreCount = useMemo(() => {
    if (cpu?.perCore && cpu.perCore.length > 0) return cpu.perCore.length;
    return history.reduce((max, p) => Math.max(max, p.perCoreAvg?.length ?? 0), 0);
  }, [cpu, history]);

  const perCoreCharts = useMemo(() => {
    if (coreCount <= 0) return [];
    return Array.from({ length: coreCount }, (_, idx) => {
      const liveCore = cpu?.perCore.find((c) => c.core === idx) ?? cpu?.perCore[idx] ?? null;
      const pts: { ts: string; val: number }[] = [];
      for (const p of history) {
        if (p.perCoreAvg && idx < p.perCoreAvg.length) {
          pts.push({ ts: p.timestampUtc, val: p.perCoreAvg[idx] });
        }
      }
      return {
        core: liveCore?.core ?? idx,
        live: liveCore,
        data: pts.map((pt) => pt.val),
        timestamps: pts.map((pt) => pt.ts)
      };
    });
  }, [coreCount, cpu, history]);

  const thresholds = warnPercent != null && warnPercent > 0
    ? [{ value: warnPercent, label: `Warn ${warnPercent}%`, color: '#f59e0b' }]
    : undefined;

  return (
    <Section
      title={`CPU utilization (${rangeLabel})`}
      info="Host-wide /proc/stat CPU utilization across all logical cores. Switch between combined totals and per-CPU charts."
      actions={
        <div className="flex flex-wrap items-center gap-2">
          {cpu && (
            <span className="badge border border-ink-700 bg-ink-900 font-mono text-[11px] tabular-nums text-slate-200">
              {formatPercent(cpu.total, 2)} · {cpu.logicalCores} cores
            </span>
          )}
          <div className="inline-flex rounded-lg border border-ink-700 bg-ink-900 p-0.5 text-[11px]" role="group" aria-label="CPU chart view mode">
            <button
              type="button"
              aria-pressed={cpuMode === 'combined'}
              onClick={() => setCpuMode('combined')}
              className={classNames(
                'rounded-md px-2 py-1 font-medium transition-colors',
                cpuMode === 'combined' ? 'bg-accent/20 text-accent' : 'text-slate-400 hover:text-slate-200'
              )}
            >
              1 Chart
            </button>
            <button
              type="button"
              aria-pressed={cpuMode === 'per-cpu'}
              onClick={() => setCpuMode('per-cpu')}
              className={classNames(
                'rounded-md px-2 py-1 font-medium transition-colors',
                cpuMode === 'per-cpu' ? 'bg-accent/20 text-accent' : 'text-slate-400 hover:text-slate-200'
              )}
            >
              Per CPU{coreCount > 0 ? ` (${coreCount})` : ''}
            </button>
          </div>
          {onOpenMonitor && (
            <button type="button" className="btn-ghost px-2.5 py-1 text-xs" onClick={onOpenMonitor}>
              Monitor <Icon name="chevronRight" className="h-3.5 w-3.5" />
            </button>
          )}
        </div>
      }
    >
      {cpu && (
        <div className={classNames('mb-3 grid gap-3 sm:grid-cols-2', !compact && 'lg:grid-cols-3')}>
          <div className="rounded-xl border border-ink-700/50 bg-ink-950/35 p-3">
            <DonutGauge
              value={cpu.total}
              label="Total CPU"
              sublabel={`${cpu.logicalCores} logical · ${cpu.physicalCores} physical`}
              color={warnPercent && cpu.total >= warnPercent ? '#fbbf24' : '#38bdf8'}
              size={compact ? 64 : 76}
            />
          </div>
          {mem && (
            <div className="rounded-xl border border-ink-700/50 bg-ink-950/35 p-3">
              <DonutGauge
                value={mem.usedPercent}
                label="Memory Used"
                sublabel={`${formatBytes(mem.usedBytes)} / ${formatBytes(mem.totalBytes)}`}
                color="#34d399"
                size={compact ? 64 : 76}
              />
            </div>
          )}
        </div>
      )}

      {cpuMode === 'combined' ? (
        <div>
          {totalSeries.length > 1 ? (
            <div>
              <InteractiveChart
                series={[
                  { label: 'Total', data: totalSeries, stroke: '#38bdf8', fill: 'rgba(56,189,248,0.14)', formatValue: (v) => formatPercent(v) },
                  { label: 'User', data: userSeries, stroke: '#34d399', formatValue: (v) => formatPercent(v) },
                  { label: 'System', data: sysSeries, stroke: '#f59e0b', formatValue: (v) => formatPercent(v) }
                ]}
                height={compact ? 96 : 120}
                timestamps={timestamps}
                strokeWidth={1.8}
                yAxisLabel="CPU utilization (%)"
                thresholds={thresholds}
              />
              <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[10px] text-slate-400">
                <span className="flex items-center gap-1"><span className="inline-block h-2 w-2 rounded-sm bg-sky-400" /> Total</span>
                <span className="flex items-center gap-1"><span className="inline-block h-2 w-2 rounded-sm bg-emerald-400" /> User</span>
                <span className="flex items-center gap-1"><span className="inline-block h-2 w-2 rounded-sm bg-amber-400" /> System</span>
                <span className="ml-auto tabular-nums">peak {formatPercent(Math.max(...totalSeries, 0))}</span>
              </div>
            </div>
          ) : (
            <div className="flex h-[100px] items-center justify-center text-xs text-slate-400">Collecting host CPU samples…</div>
          )}
          {cpu && (
            <div className="mt-3 grid grid-cols-2 gap-2 text-xs sm:grid-cols-4">
              <div>User: <strong className="tabular-nums">{cpu.user.toFixed(1)}%</strong></div>
              <div>System: <strong className="tabular-nums">{cpu.system.toFixed(1)}%</strong></div>
              <div>I/O wait: <strong className="tabular-nums">{cpu.iowait.toFixed(1)}%</strong></div>
              <div>Steal: <strong className="tabular-nums">{cpu.steal.toFixed(1)}%</strong></div>
            </div>
          )}
        </div>
      ) : perCoreCharts.length > 0 ? (
        <div className={classNames('grid gap-2.5', coreCount >= 4 ? 'sm:grid-cols-2 lg:grid-cols-4' : 'sm:grid-cols-2')}>
          {perCoreCharts.map((c) => {
            const latest = c.live?.total ?? (c.data.length > 0 ? c.data[c.data.length - 1] : 0);
            const warn = warnPercent != null && latest >= warnPercent;
            return (
              <div key={c.core} className="rounded-lg border border-ink-800/90 bg-ink-900/50 p-2.5">
                <div className="mb-1 flex items-center justify-between gap-2 text-xs">
                  <span className="font-mono font-medium text-slate-200">CPU {c.core}</span>
                  <span className={classNames('font-semibold tabular-nums', warn ? 'text-amber-300' : 'text-sky-300')}>
                    {formatPercent(latest)}
                  </span>
                </div>
                {c.data.length > 1 ? (
                  <InteractiveChart
                    series={[
                      {
                        label: `CPU ${c.core}`,
                        data: c.data,
                        stroke: warn ? '#fbbf24' : '#38bdf8',
                        fill: warn ? 'rgba(251,191,36,0.14)' : 'rgba(56,189,248,0.14)',
                        formatValue: (v) => formatPercent(v)
                      }
                    ]}
                    height={64}
                    timestamps={c.timestamps}
                    strokeWidth={1.6}
                    showAxes={!compact}
                    thresholds={thresholds}
                  />
                ) : (
                  <div className="space-y-1.5 py-1">
                    <div className="h-2 w-full overflow-hidden rounded-full bg-ink-800">
                      <div className={classNames('h-full transition-all', warn ? 'bg-amber-400' : 'bg-sky-400')} style={{ width: `${Math.min(100, latest)}%` }} />
                    </div>
                    <div className="flex justify-between text-[10px] tabular-nums text-slate-400">
                      <span>usr {c.live ? c.live.user.toFixed(1) : '—'}%</span>
                      <span>sys {c.live ? c.live.system.toFixed(1) : '—'}%</span>
                      <span>io {c.live ? c.live.iowait.toFixed(1) : '—'}%</span>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      ) : (
        <div className="flex h-[90px] items-center justify-center text-xs text-slate-400">
          Per-CPU telemetry not reported by this host yet.
        </div>
      )}

      {!compact && sample?.pressure && (
        <div className="mt-2 text-xs text-slate-400">
          PSI cpu some10/60: {sample.pressure.cpuSome10 ?? '—'} / {sample.pressure.cpuSome60 ?? '—'}
        </div>
      )}
    </Section>
  );
}

// ────────────────────────────────────────────────────────────────────────────
// View 2 — Dashboard
// ────────────────────────────────────────────────────────────────────────────
function DashboardView({
  activeHost,
  setActiveHost,
  notify,
  setView,
  isAdmin,
  session,
  inspect,
  openTerminal,
  onAskAi
}: {
  activeHost?: number;
  setActiveHost: (id?: number) => void;
  notify: Notify;
  setView: (v: ViewKey, extra?: Partial<Omit<RouteState, 'view'>>) => void;
  isAdmin: boolean;
  session: SessionUser;
  inspect: (id: string, name?: string, tab?: InspectorTab) => void;
  openTerminal: OpenTerminal;
  onAskAi?: (prompt?: string) => void;
}) {
  const [info, setInfo] = useState<SystemInfo | null>(null);
  const [data, setData] = useState<DashboardResponse | null>(null);
  const [hostSample, setHostSample] = useState<HostMetricsSample | null>(null);
  const [hostHistory, setHostHistory] = useState<HostHistoryPoint[]>([]);
  const [liveSamples, setLiveSamples] = useState<Record<string, MetricSample>>({});
  const [cves, setCves] = useState<(CveFinding & { containerName?: string })[]>([]);
  const [cveNote, setCveNote] = useState<{ tone: 'info' | 'warn' | 'ok'; text: string } | null>(null);
  const [scanTargetId, setScanTargetId] = useState<string>('');
  const [scanning, setScanning] = useState(false);
  const [scanLabel, setScanLabel] = useState('');
  const [refresh, setRefresh] = usePersistentState<number>('ehdm.refresh.dashboard', 10);
  const [sortKey, setSortKey] = useState<'cpu' | 'mem' | 'net' | 'size' | 'name'>('name');
  const [containerQuery, setContainerQuery] = useState('');
  const [stateFilter, setStateFilter] = useState<'all' | 'running' | 'stopped'>('all');
  const [expandedContainer, setExpandedContainer] = useState<string | null>(null);

  const inFlight = useRef(false);
  const reqSeqRef = useRef(0);
  const pageVisible = usePageVisible();
  const isDesktopTable = useMediaQuery('(min-width: 1280px)');
  const hostId = activeHost ?? 0;

  const load = useCallback(
    (fresh = false, force = false) => {
      const seq = ++reqSeqRef.current;
      api.systemInfo().then((si) => { if (reqSeqRef.current === seq) setInfo(si); }).catch(() => undefined);
      if (!isAdmin) return;
      // Load host metrics & 15m CPU history immediately without waiting for the heavier dashboard aggregate.
      api.hostMetrics(hostId).then((m) => { if (reqSeqRef.current === seq) setHostSample(m.sample); }).catch(() => undefined);
      api.hostHistory(hostId, '15m').then((h) => { if (reqSeqRef.current === seq) setHostHistory(h.points ?? []); }).catch(() => undefined);
      if (!force && inFlight.current) return;
      inFlight.current = true;
      api.dashboard(activeHost, fresh)
        .then((d) => { if (reqSeqRef.current === seq) setData(d); })
        .catch((err) => { if (reqSeqRef.current === seq) notify((err as Error).message, 'error'); })
        .finally(() => { inFlight.current = false; });
    },
    [activeHost, hostId, isAdmin, notify]
  );

  useEffect(() => {
    if (pageVisible) load(false, true);
  }, [load, pageVisible]);

  useEffect(() => {
    if (!isAdmin || refresh <= 0 || !pageVisible) return undefined;
    const timer = window.setInterval(() => load(refresh <= 5, false), refresh * 1000);
    return () => window.clearInterval(timer);
  }, [isAdmin, refresh, load, pageVisible]);

  const overall = data?.overall;
  const uptimeHours = Math.floor((info?.uptimeSeconds ?? 0) / 3600);
  const uptimeLabel = uptimeHours >= 24 ? `${Math.floor(uptimeHours / 24)}d ${uptimeHours % 24}h` : `${uptimeHours}h`;
  const memPct = overall && overall.memoryTotalMb > 0 ? (overall.memoryUsedMb / overall.memoryTotalMb) * 100 : 0;

  const sortedContainers = useMemo(() => {
    const q = containerQuery.trim().toLowerCase();
    const list = (data?.containers ?? []).filter((c) => {
      if (stateFilter === 'running' && c.state !== 'running') return false;
      if (stateFilter === 'stopped' && c.state === 'running') return false;
      if (!q) return true;
      return c.name.toLowerCase().includes(q) || c.image.toLowerCase().includes(q);
    });
    list.sort((a, b) => {
      switch (sortKey) {
        case 'mem':
          return b.memoryMb - a.memoryMb;
        case 'net':
          return b.networkRxBytes + b.networkTxBytes - (a.networkRxBytes + a.networkTxBytes);
        case 'size':
          return b.sizeRwBytes - a.sizeRwBytes;
        case 'name':
          return a.name.localeCompare(b.name);
        default:
          return b.cpuPercent - a.cpuPercent;
      }
    });
    return list;
  }, [data, sortKey, containerQuery, stateFilter]);

  const runningContainers = useMemo(
    () => (data?.containers ?? []).filter((c) => c.state === 'running'),
    [data]
  );

  useEffect(() => {
    if (!scanTargetId && runningContainers.length > 0) setScanTargetId(runningContainers[0].id);
    else if (scanTargetId && runningContainers.length > 0 && !runningContainers.some((c) => c.id === scanTargetId))
      setScanTargetId(runningContainers[0].id);
  }, [runningContainers, scanTargetId]);

  const scanOne = async () => {
    const target = runningContainers.find((c) => c.id === scanTargetId) ?? runningContainers[0];
    if (!target) {
      notify('No running container to scan.', 'error');
      return;
    }
    setScanning(true);
    setScanLabel(target.name);
    try {
      const res = await api.cveScan(target.id, activeHost);
      setCves(res.findings.map((f) => ({ ...f, containerName: target.name })));
      if (!res.inventoryFound) {
        const msg = `${target.name}: not scannable — ${res.reason ?? 'no supported package database found.'}`;
        setCveNote({ tone: 'warn', text: msg });
        notify(msg, 'info');
      } else if (res.reason) {
        const msg = `${target.name}: scan incomplete — ${res.reason}`;
        setCveNote({ tone: 'warn', text: msg });
        notify(msg, 'error');
      } else {
        setCveNote({
          tone: res.findings.length ? 'warn' : 'ok',
          text: `${target.name}: ${res.findings.length} finding${res.findings.length === 1 ? '' : 's'} across ${res.packagesScanned} ${res.ecosystem ?? ''} package${res.packagesScanned === 1 ? '' : 's'}.`
        });
        notify(`${res.findings.length} finding${res.findings.length === 1 ? '' : 's'} in ${target.name} (${res.packagesScanned} pkgs)`, res.findings.length ? 'error' : 'success');
      }
    } catch (error) {
      notify((error as Error).message, 'error');
    } finally {
      setScanning(false);
      setScanLabel('');
    }
  };

  const scanAll = async () => {
    if (runningContainers.length === 0) {
      notify('No running containers to scan.', 'error');
      return;
    }
    setScanning(true);
    const all: (CveFinding & { containerName?: string })[] = [];
    let failed = 0;
    let unscannable = 0;
    let scannedPackages = 0;
    for (let idx = 0; idx < runningContainers.length; idx += 1) {
      const target = runningContainers[idx];
      setScanLabel(`${idx + 1}/${runningContainers.length} · ${target.name}`);
      try {
        const res = await api.cveScan(target.id, activeHost);
        if (!res.inventoryFound) {
          unscannable += 1;
        } else {
          scannedPackages += res.packagesScanned;
          all.push(...res.findings.map((f) => ({ ...f, containerName: target.name })));
        }
      } catch {
        failed += 1;
      }
    }
    setCves(all);
    setScanning(false);
    setScanLabel('');
    const scannableCount = runningContainers.length - unscannable - failed;
    const summary = scannableCount === 0
      ? `0 of ${runningContainers.length} containers scannable (no dpkg/apk inventory found${failed ? `, ${failed} failed` : ''}).`
      : `Scanned ${scannableCount}/${runningContainers.length} container${runningContainers.length === 1 ? '' : 's'} (${scannedPackages} pkgs): ${all.length} findings${unscannable ? ` · ${unscannable} not scannable` : ''}${failed ? ` · ${failed} failed` : ''}.`;
    setCveNote({ tone: all.length > 0 || scannableCount === 0 || unscannable > 0 ? 'warn' : 'ok', text: summary });
    notify(summary, all.length > 0 ? 'error' : scannableCount === 0 ? 'info' : 'success');
  };

  if (!isAdmin) {
    return (
      <div className="space-y-5">
        <PageHeader title="Dashboard" icon="gauge" subtitle={`Signed in as ${session.username}`} info="A summary of the control plane." />
        <Callout tone="info" title="You have viewer access">
          Your account can open published applications but cannot change the system. Ask an administrator for
          the Admin role if you need management access.
        </Callout>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          <StatTile
            label="Portal apps"
            value={String(info?.routes ?? 0)}
            icon="layoutGrid"
            hint="published routes"
            onClick={() => setView('portal')}
            info="Applications published behind the port-443 portal. Open the Portal to launch one."
          />
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Workspace"
        title="Dashboard"
        icon="gauge"
        subtitle={`Health and activity on ${data?.hostName ?? 'the selected host'}.`}
        info="Overall totals, a live per-container breakdown and one panel per Docker host. Polling uses the Refresh interval above; every tile links to the area it describes."
        actions={
          <>
            <RefreshControl value={refresh} onChange={(next) => { setRefresh(next); if (next > 0) load(true, true); }} />
            <button className="btn-ghost" onClick={() => load(true)}>
              <Icon name="refreshCw" className="h-4 w-4" /> Refresh
            </button>
          </>
        }
      />

      <RecommendationsBar view="dashboard" hostId={activeHost} onNavigate={setView} onAskAi={onAskAi} />

      <div className="flex items-center gap-1.5 overflow-x-auto no-scrollbar pb-0.5 text-xs">
        <span className="shrink-0 font-semibold uppercase tracking-wider text-fg-muted">Jump</span>
        <button type="button" className="btn-ghost shrink-0 whitespace-nowrap px-2.5 py-1 text-xs" onClick={() => setView('monitor')}>
          <Icon name="activity" className="h-3.5 w-3.5 text-accent" /> Live Monitor
        </button>
        <button type="button" className="btn-ghost shrink-0 whitespace-nowrap px-2.5 py-1 text-xs" onClick={() => setView('audit')}>
          <Icon name="scrollText" className="h-3.5 w-3.5 text-emerald-300" /> Activity Log
        </button>
        <button type="button" className="btn-ghost shrink-0 whitespace-nowrap px-2.5 py-1 text-xs" onClick={() => setView('updates')}>
          <Icon name="download" className="h-3.5 w-3.5 text-sky-300" /> Updates
        </button>
        <button type="button" className="btn-ghost shrink-0 whitespace-nowrap px-2.5 py-1 text-xs" onClick={() => setView('settings', { tab: 'webhooks' })}>
          <Icon name="bell" className="h-3.5 w-3.5 text-amber-300" /> Notifications
        </button>
        <button type="button" className="btn-ghost shrink-0 whitespace-nowrap px-2.5 py-1 text-xs" onClick={() => setView('stacks')}>
          <Icon name="layers" className="h-3.5 w-3.5" /> Stacks
        </button>
        <button type="button" className="btn-ghost shrink-0 whitespace-nowrap px-2.5 py-1 text-xs" onClick={() => setView('resources')}>
          <Icon name="hardDrive" className="h-3.5 w-3.5" /> Resources
        </button>
        <button type="button" className="btn-ghost shrink-0 whitespace-nowrap px-2.5 py-1 text-xs" onClick={() => setView('vault')}>
          <Icon name="vault" className="h-3.5 w-3.5" /> Secret Vault
        </button>
        <button type="button" className="btn-ghost shrink-0 whitespace-nowrap px-2.5 py-1 text-xs" onClick={() => setView('ai')}>
          <Icon name="sparkles" className="h-3.5 w-3.5 text-accent" /> AI
        </button>
      </div>

      {/* Primary KPIs: compact 2-up on phones, 6-up on desktop */}
      <div className="grid grid-cols-2 gap-2.5 lg:grid-cols-3 xl:grid-cols-6">
        <StatTile
          compact
          label="Host CPU"
          value={hostSample?.cpu ? `${hostSample.cpu.total.toFixed(1)}%` : overall ? `${overall.cpuPercent.toFixed(1)}%` : '—'}
          icon="cpu"
          tone={(hostSample?.cpu?.total ?? overall?.cpuPercent ?? 0) > 85 ? 'warn' : 'accent'}
          hint={hostSample?.cpu
            ? `${hostSample.cpu.logicalCores} cores · cnt ${overall?.cpuPercent.toFixed(1) ?? '0'}%`
            : overall ? `${overall.cpuCores} cores` : 'loading…'}
          onClick={() => setView('monitor', { tab: 'cpu' })}
          info="Live host CPU utilization across all logical cores, with total container CPU usage."
        />
        <StatTile
          compact
          label="Memory"
          value={overall ? formatBytes(overall.memoryUsedMb * 1024 * 1024) : '—'}
          icon="memoryStick"
          tone={memPct > 85 ? 'warn' : 'accent'}
          hint={overall ? `of ${formatBytes(overall.memoryTotalMb * 1024 * 1024)} · ${memPct.toFixed(0)}%` : 'loading…'}
          onClick={() => setView('containers')}
          info="Memory used by running containers against the host's total RAM."
        />
        <StatTile
          compact
          label="Disk"
          value={overall ? formatBytes(overall.diskTotalBytes) : '—'}
          icon="hardDrive"
          hint={overall ? `images ${formatBytes(overall.diskImagesBytes)} · layers ${formatBytes(overall.diskContainersBytes)}` : 'loading…'}
          onClick={() => setView('resources', { tab: 'images' })}
          info="Images, container layers, volumes and build cache reported by Docker (system df). Click to prune."
        />
        <StatTile
          compact
          label="Traffic"
          value={overall ? formatBytes(overall.networkRxBytes + overall.networkTxBytes) : '—'}
          icon="network"
          hint={overall ? <NetworkPair rx={formatBytes(overall.networkRxBytes)} tx={formatBytes(overall.networkTxBytes)} /> : 'loading…'}
          info="Cumulative network received and sent by the running containers since they started."
        />
        <StatTile
          compact
          label="Ports"
          value={overall ? String(overall.publishedPorts) : '—'}
          icon="plug"
          hint="published to the host"
          onClick={() => setView('portal')}
          info="Host ports published by running containers. Portal apps are additionally reverse-proxied on port 443."
        />
        <StatTile
          compact
          label="Containers"
          value={overall ? `${overall.containersRunning}/${overall.containersTotal}` : '—'}
          icon="box"
          tone={overall && overall.containersRunning === overall.containersTotal ? 'ok' : 'warn'}
          hint={overall
            ? `${overall.containersRunning} up · ${overall.containersPaused} paused · ${overall.containersStopped} off`
            : 'loading…'}
          onClick={() => setView('containers')}
          info="Running containers versus the total on the selected host."
        />
      </div>

      {/* Platform quick strip: replaces 5 heavy secondary tiles */}
      <div className="flex flex-wrap items-center gap-2 rounded-xl border border-ink-800/80 bg-ink-900/40 px-3 py-2 text-xs text-slate-300">
        <button type="button" className="inline-flex items-center gap-1.5 rounded-md px-1.5 py-0.5 hover:bg-ink-800/70 hover:text-accent" onClick={() => setView('resources', { tab: 'images' })}>
          <Icon name="disc" className="h-3.5 w-3.5 text-slate-400" />
          <span className="font-medium tabular-nums">{overall?.images ?? 0}</span>
          <span className="text-slate-400">images</span>
        </button>
        <span className="text-ink-700">·</span>
        <button type="button" className="inline-flex items-center gap-1.5 rounded-md px-1.5 py-0.5 hover:bg-ink-800/70 hover:text-accent" onClick={() => setView('portal')}>
          <Icon name="network" className="h-3.5 w-3.5 text-slate-400" />
          <span className="font-medium tabular-nums">{info?.routes ?? 0}</span>
          <span className="text-slate-400">routes</span>
        </button>
        <span className="text-ink-700">·</span>
        <button type="button" className="inline-flex items-center gap-1.5 rounded-md px-1.5 py-0.5 hover:bg-ink-800/70 hover:text-accent" onClick={() => setView('hosts')}>
          <Icon name="server" className="h-3.5 w-3.5 text-slate-400" />
          <span className="font-medium tabular-nums">{info?.dockerHosts ?? 0}</span>
          <span className="text-slate-400">hosts</span>
        </button>
        <span className="text-ink-700">·</span>
        <button type="button" className="inline-flex items-center gap-1.5 rounded-md px-1.5 py-0.5 hover:bg-ink-800/70 hover:text-accent" onClick={() => setView('kubernetes')}>
          <Icon name="hexagon" className="h-3.5 w-3.5 text-slate-400" />
          <span className="font-medium tabular-nums">{info?.kubeClusters ?? 0}</span>
          <span className="text-slate-400">clusters</span>
        </button>
        <span className="text-ink-700">·</span>
        <button type="button" className="ml-auto inline-flex items-center gap-1.5 rounded-md px-1.5 py-0.5 hover:bg-ink-800/70 hover:text-accent" onClick={() => setView('settings')}>
          <Icon name="clock" className="h-3.5 w-3.5 text-slate-400" />
          <span className="font-medium tabular-nums">{uptimeLabel}</span>
          <span className="hidden text-slate-400 sm:inline">v{info?.version ?? '?'}</span>
        </button>
      </div>

      {/* Host CPU chart always visible with 1 Chart / Per CPU user toggle */}
      <HostCpuChartCard
        sample={hostSample}
        history={hostHistory}
        rangeLabel="15m"
        compact
        onOpenMonitor={() => setView('monitor', { tab: 'cpu' })}
      />

      <Section
        title={`Containers (${sortedContainers.length}${(data?.containers.length ?? 0) !== sortedContainers.length ? ` of ${data?.containers.length ?? 0}` : ''})`}
        description="Live CPU, memory, network, ports, extended counters and running processes."
        info="One Docker stats sample per running container, fetched with a bounded fan-out. Expand any container for live charts, counters, and processes."
        actions={
          <div className="flex w-full flex-col gap-2 sm:w-auto sm:flex-row sm:flex-wrap sm:items-center">
            <div className="relative w-full sm:w-44">
              <Icon name="search" className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
              <input
                type="search"
                data-search-input
                value={containerQuery}
                onChange={(e) => setContainerQuery(e.target.value)}
                placeholder="Filter containers…"
                className="input h-9 w-full pl-8 text-xs sm:h-7"
              />
            </div>
            <div className="flex w-full items-center gap-2 sm:w-auto">
              <div className="inline-flex flex-1 rounded-lg border border-ink-700 bg-ink-900 p-0.5 text-[11px] sm:flex-initial">
                {(['all', 'running', 'stopped'] as const).map((s) => (
                  <button
                    key={s}
                    type="button"
                    onClick={() => setStateFilter(s)}
                    className={classNames(
                      'flex-1 rounded-md px-2.5 py-1.5 capitalize transition-colors sm:flex-initial sm:px-2 sm:py-0.5',
                      stateFilter === s ? 'bg-accent/20 text-accent' : 'text-slate-400 hover:text-slate-200'
                    )}
                  >
                    {s}
                  </button>
                ))}
              </div>
              <select className="input h-9 w-32 shrink-0 py-1 text-xs sm:h-7 sm:py-0.5" value={sortKey} onChange={(e) => setSortKey(e.target.value as typeof sortKey)} aria-label="Sort containers">
                <option value="cpu">Sort by CPU</option>
                <option value="mem">Sort by memory</option>
                <option value="net">Sort by network</option>
                <option value="size">Sort by size</option>
                <option value="name">Sort by name</option>
              </select>
            </div>
          </div>
        }
      >
        {isDesktopTable ? (
        <div className="card overflow-hidden p-0">
          <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="text-left text-xs uppercase tracking-wide text-slate-400">
              <tr className="border-b border-ink-800">
                <th className="px-3 py-2">Name</th>
                <th className="px-3 py-2">State</th>
                <th className="px-3 py-2 text-right">CPU</th>
                <th className="px-3 py-2 text-right">Memory</th>
                <th className="px-3 py-2 text-right">Network</th>
                <th className="px-3 py-2">Ports</th>
                <th className="px-3 py-2 text-right">Size</th>
              </tr>
            </thead>
            <tbody>
              {sortedContainers.map((container) => {
                const uniquePorts = dedupeStrings(container.ports);
                const live = liveSamples[container.id];
                const displayCpu = live?.cpuPercent ?? container.cpuPercent;
                const displayMemMb = live?.memoryMb ?? container.memoryMb;
                const isExpanded = expandedContainer === container.id;
                return (
                <Fragment key={container.id}>
                  <tr className="table-row">
                    <td className="px-3 py-2">
                      <div className="flex items-start gap-1.5">
                        <button
                          type="button"
                          className="mt-0.5 shrink-0 text-slate-400 hover:text-accent"
                          aria-label={isExpanded ? 'Hide container details' : 'Show container details'}
                          onClick={() => setExpandedContainer(isExpanded ? null : container.id)}
                        >
                          <Icon name={isExpanded ? 'chevronDown' : 'chevronRight'} className="h-3.5 w-3.5" />
                        </button>
                        <div className="min-w-0">
                          <button type="button" className="block truncate text-left font-medium hover:text-accent" onClick={() => inspect(container.id, container.name)}>
                            {container.name}
                          </button>
                          <div className="truncate text-[11px] text-slate-400">{container.image}</div>
                        </div>
                        <div className="ml-auto flex shrink-0 gap-1">
                          <button type="button" className="btn-ghost px-1.5 py-0.5 text-[10px]" onClick={() => inspect(container.id, container.name)} title="Inspect & logs" aria-label={`Inspect ${container.name}`}>
                            <Icon name="panels" className="h-3 w-3" />
                          </button>
                          {container.state === 'running' && (
                            <button type="button" className="btn-ghost px-1.5 py-0.5 text-[10px]" onClick={() => openTerminal(container.name, api.execUrl(container.id, '/bin/sh', activeHost))} title="Exec shell" aria-label={`Exec in ${container.name}`}>
                              <Icon name="terminal" className="h-3 w-3" />
                            </button>
                          )}
                        </div>
                      </div>
                    </td>
                    <td className="px-3 py-2"><StatusPill status={container.state} /></td>
                    <td className="px-3 py-2 text-right tabular-nums">{formatPercent(displayCpu)}</td>
                    <td className="px-3 py-2 text-right tabular-nums">{formatBytes(displayMemMb * 1024 * 1024)}</td>
                    <td className="px-3 py-2 text-right tabular-nums text-xs text-slate-400">
                      <NetworkPair rx={formatBytes(container.networkRxBytes)} tx={formatBytes(container.networkTxBytes)} separator=" " />
                    </td>
                    <td className="px-3 py-2">
                      <div className="flex flex-wrap gap-1">
                        {uniquePorts.length === 0 && <span className="text-xs text-slate-400">—</span>}
                        {uniquePorts.slice(0, 4).map((port) => (
                          <span key={port} className="badge border border-ink-700 bg-ink-800/60 font-mono text-[10px] normal-case text-slate-300">{port}</span>
                        ))}
                        {uniquePorts.length > 4 && <span className="text-[10px] text-slate-400">+{uniquePorts.length - 4}</span>}
                      </div>
                    </td>
                    <td className="px-3 py-2 text-right tabular-nums">{formatBytes(container.sizeRwBytes)}</td>
                  </tr>
                  {isExpanded && (
                    <tr className="bg-ink-900/40">
                      <td colSpan={7} className="px-3 py-3">
                        <ContainerStatsPanel
                          id={container.id}
                          hostId={activeHost}
                          ports={uniquePorts}
                          created={container.created}
                          sizeRwBytes={container.sizeRwBytes}
                          refreshSeconds={refresh}
                          hidePorts
                          onLiveSample={(s) => setLiveSamples((prev) => ({ ...prev, [container.id]: s }))}
                        />
                      </td>
                    </tr>
                  )}
                </Fragment>
                );
              })}
              {sortedContainers.length === 0 && (
                <tr><td colSpan={7} className="px-3 py-8 text-center text-slate-400">No matching containers on this host.</td></tr>
              )}
            </tbody>
          </table>
          </div>
        </div>
        ) : (
        <div className="space-y-2.5">
          {sortedContainers.map((container) => {
            const uniquePorts = dedupeStrings(container.ports);
            const isExpanded = expandedContainer === container.id;
            const live = liveSamples[container.id];
            const displayCpu = live?.cpuPercent ?? container.cpuPercent;
            const displayMemMb = live?.memoryMb ?? container.memoryMb;
            return (
              <div
                key={container.id}
                className={classNames(
                  'rounded-xl border bg-ink-900/50 p-3 transition-colors',
                  isExpanded ? 'border-accent/40 bg-ink-900/75' : 'border-ink-800'
                )}
              >
                {isExpanded ? (
                  <div className="sticky top-[52px] z-20 -mx-3 -mt-3 mb-3 flex items-center justify-between gap-2 rounded-t-xl border-b border-ink-700/80 bg-ink-900/95 px-3 py-2 backdrop-blur">
                    <button type="button" className="min-w-0 flex-1 text-left" onClick={() => inspect(container.id, container.name)}>
                      <div className="flex items-center gap-2">
                        <span className="truncate text-sm font-semibold text-fg-primary">{container.name}</span>
                        <StatusPill status={container.state} />
                      </div>
                      <div className="mt-0.5 truncate text-[11px] tabular-nums text-slate-300">
                        CPU <strong className="text-sky-300">{formatPercent(displayCpu)}</strong> · RAM <strong className="text-emerald-300">{formatBytes(displayMemMb * 1024 * 1024)}</strong>
                      </div>
                    </button>
                    <div className="flex shrink-0 items-center gap-1">
                      <button type="button" className="btn-ghost px-2 py-1 text-xs" onClick={() => inspect(container.id, container.name)} title="Open Inspector">
                        <Icon name="panels" className="h-3.5 w-3.5" />
                      </button>
                      <button
                        type="button"
                        className="btn-ghost px-2 py-1 text-xs"
                        aria-label={`Collapse ${container.name}`}
                        onClick={() => setExpandedContainer(null)}
                      >
                        <Icon name="x" className="h-3.5 w-3.5" /> Hide
                      </button>
                    </div>
                  </div>
                ) : (
                  <div className="flex items-start gap-2">
                    <button type="button" className="min-w-0 flex-1 text-left" onClick={() => inspect(container.id, container.name)}>
                      <div className="truncate text-sm font-medium hover:text-accent">{container.name}</div>
                      <div className="truncate text-[11px] text-slate-400">{container.image}</div>
                    </button>
                    <StatusPill status={container.state} />
                  </div>
                )}

                <div className="mt-2 grid grid-cols-2 gap-x-3 gap-y-1 text-[11px] tabular-nums text-slate-400">
                  <span>CPU <span className="text-slate-200">{formatPercent(displayCpu)}</span></span>
                  <span>Memory <span className="text-slate-200">{formatBytes(displayMemMb * 1024 * 1024)}</span></span>
                  <span>In <span className="text-slate-200">{formatBytes(container.networkRxBytes)}</span></span>
                  <span>Out <span className="text-slate-200">{formatBytes(container.networkTxBytes)}</span></span>
                  <span>Size <span className="text-slate-200">{formatBytes(container.sizeRwBytes)}</span></span>
                </div>

                {uniquePorts.length > 0 && (
                  <div className="mt-2 flex flex-wrap gap-1">
                    {uniquePorts.slice(0, 3).map((port) => (
                      <span key={port} className="badge border border-ink-700 bg-ink-800/60 font-mono text-[10px] normal-case text-slate-300">{port}</span>
                    ))}
                    {uniquePorts.length > 3 && <span className="badge border border-ink-700 bg-ink-900 text-[10px] text-slate-400">+{uniquePorts.length - 3}</span>}
                  </div>
                )}

                {!isExpanded ? (
                  <button
                    type="button"
                    className="mt-2.5 flex w-full items-center justify-between rounded-lg border border-ink-800 bg-ink-950/50 px-2.5 py-1.5 text-xs text-slate-300 hover:border-ink-700 hover:text-accent"
                    onClick={() => setExpandedContainer(container.id)}
                  >
                    <span className="flex items-center gap-1.5 font-medium">
                      <Icon name="chevronRight" className="h-3.5 w-3.5 text-slate-400" />
                      More info
                    </span>
                    <span className="text-[11px] text-slate-400">Charts, counters &amp; processes</span>
                  </button>
                ) : (
                  <div className="mt-3 border-t border-ink-800/80 pt-3">
                    <ContainerStatsPanel
                      id={container.id}
                      hostId={activeHost}
                      ports={uniquePorts}
                      created={container.created}
                      sizeRwBytes={container.sizeRwBytes}
                      refreshSeconds={refresh}
                      hidePorts
                      onLiveSample={(s) => setLiveSamples((prev) => ({ ...prev, [container.id]: s }))}
                    />
                  </div>
                )}
              </div>
            );
          })}
          {sortedContainers.length === 0 && <EmptyState icon="box" title="No matching containers on this host" />}
        </div>
        )}
      </Section>

      <Section
        title="Hosts"
        description="Overall totals per Docker host. Click a panel to switch the active host."
        info="Each panel aggregates the host's own running containers, so you can compare machines at a glance. Offline hosts report their last error."
      >
        <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
          {(data?.hosts ?? []).map((host) => {
            const hostMemPct = host.memoryTotalMb > 0 ? (host.memoryUsedMb / host.memoryTotalMb) * 100 : 0;
            const active = (host.id ?? undefined) === activeHost;
            return (
              <button
                key={host.id ?? 'local'}
                type="button"
                onClick={() => setActiveHost(host.id ?? undefined)}
                className={classNames(
                  'card flex h-full min-w-0 flex-col justify-between gap-2 p-2.5 text-left outline outline-1 transition-colors',
                  active ? 'outline-accent-soft/60' : 'outline-transparent hover:outline-accent-soft/40'
                )}
              >
                <div className="flex min-w-0 items-center gap-2">
                  <Icon name={host.kind === 'UnixSocket' ? 'plug' : 'server'} className="h-4 w-4 shrink-0 text-slate-400" />
                  <span className="min-w-0 flex-1 truncate text-sm font-medium" title={host.name}>{host.name}</span>
                  <span className="shrink-0"><StatusPill status={host.online ? 'online' : 'offline'} /></span>
                </div>
                {host.error ? (
                  <div className="line-clamp-2 text-[11px] text-red-300" title={host.error}>{host.error}</div>
                ) : (
                  <>
                    <div className="grid grid-cols-2 gap-x-2 gap-y-1 text-[11px] text-slate-400">
                      <span className="truncate">CPU <span className="tabular-nums text-slate-200">{host.cpuPercent.toFixed(1)}%</span> <span className="text-slate-400">({host.cpuCores}c)</span></span>
                      <span className="truncate">Mem <span className="tabular-nums text-slate-200">{formatBytes(host.memoryUsedMb * 1024 * 1024)}</span></span>
                      <span className="truncate">Disk <span className="tabular-nums text-slate-200">{formatBytes(host.diskUsedBytes)}</span></span>
                      <span className="truncate">Containers <span className="tabular-nums text-slate-200">{host.containersRunning}/{host.containersTotal}</span></span>
                    </div>
                    <div className="truncate text-[10px] text-slate-400">Memory {hostMemPct.toFixed(0)}% of {formatBytes(host.memoryTotalMb * 1024 * 1024)} · {host.images} images</div>
                  </>
                )}
              </button>
            );
          })}
          {(data?.hosts.length ?? 0) === 0 && <div className="text-sm text-slate-400">No Docker hosts configured.</div>}
        </div>
      </Section>

      <NetworkSection network={data?.network} onConfigure={() => setView('settings')} />

      <Section
        className="min-w-0"
        title="Vulnerability summary"
          description="Agentless CVE scan via OSV.dev"
          info="Reads the package database inside running containers on the active host and queries OSV.dev. No agent is installed."
          actions={
            <div className="flex flex-wrap items-center gap-1.5">
              {runningContainers.length > 0 && (
                <select
                  className="input w-40 py-1 text-xs"
                  value={scanTargetId}
                  onChange={(e) => setScanTargetId(e.target.value)}
                  aria-label="Container to scan for CVEs"
                >
                  {runningContainers.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
                </select>
              )}
              <button className="btn-ghost px-2 py-1 text-xs" disabled={scanning || runningContainers.length === 0} onClick={scanOne}>
                <Icon name="shieldCheck" className="h-3.5 w-3.5" /> {scanning ? `Scanning ${scanLabel}…` : 'Scan selected'}
              </button>
              <button className="btn-ghost px-2 py-1 text-xs" disabled={scanning || runningContainers.length === 0} onClick={scanAll}>
                Scan all ({runningContainers.length})
              </button>
            </div>
          }
        >
          <div className="max-h-80 space-y-1 overflow-y-auto text-xs">
            {cveNote && (
              <div className={classNames(
                'mb-2 rounded-lg border px-2.5 py-1.5 text-xs',
                cveNote.tone === 'ok'
                  ? 'border-emerald-800/60 bg-emerald-950/30 text-emerald-200'
                  : 'border-amber-800/60 bg-amber-950/30 text-amber-200'
              )}>
                {cveNote.text}
              </div>
            )}
            {cves.map((cve, idx) => (
              <div key={`${cve.containerName ?? ''}-${cve.id}-${cve.package}-${idx}`} className="flex flex-wrap items-center gap-2 border-b border-ink-800/60 py-1">
                {cve.containerName && <span className="badge border border-ink-700 bg-ink-800 text-[10px] text-slate-300">{cve.containerName}</span>}
                <span className="font-mono text-red-300">{cve.id}</span>
                <span className="text-slate-300">{cve.package}</span>
                <span className="text-slate-400">{cve.version}</span>
              </div>
            ))}
            {cves.length === 0 && !cveNote && <div className="py-6 text-center text-slate-400">Pick a container or run Scan all to check OSV.dev.</div>}
          </div>
        </Section>
    </div>
  );
}

/** Network traffic panel: rates chart, 1h/24h totals and expandable counters/interfaces/TCP health.
 *  Shared by the Dashboard and the dedicated network areas so the labels stay identical. */
function NetworkSection({ network, onConfigure }: { network?: NetworkSummary; onConfigure?: () => void }) {
  if (!network) {
    return (
      <Section
        title="Network traffic"
        info="In and out traffic sampled every 30 seconds and kept for 24 hours, with connection resets, drops and errors where the host exposes them."
      >
        <div className="text-sm text-slate-400">
          Collecting samples… the traffic timeline appears after the first minute of runtime.
        </div>
      </Section>
    );
  }

  const inRates = network.history.map((point) => point.rxBytesPerSec);
  const outRates = network.history.map((point) => point.txBytesPerSec);
  const netTimestamps = network.history.map((point) => point.timestamp);
  const last = network.history[network.history.length - 1];
  const tcp = network.hostTcp;
  const tracking = network.trackingMinutes > 0 ? `tracking ${formatDuration(network.trackingMinutes * 60)}` : 'starting…';

  const stat = (label: string, value: string, sub: string, icon: IconName, tone: string) => (
    <div className="flex items-center gap-2.5 rounded-lg border border-ink-800/80 bg-ink-900/40 p-2.5">
      <span className={classNames('inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-ink-700 bg-ink-900/70', tone)}>
        <Icon name={icon} className="h-4 w-4" />
      </span>
      <div className="min-w-0">
        <div className="truncate text-base font-semibold tabular-nums">{value}</div>
        <div className="truncate text-[11px] text-slate-400">{label} · {sub}</div>
      </div>
    </div>
  );

  return (
    <Section
      title="Network traffic"
      description="Received / sent by running containers, with 1-hour and 24-hour totals."
      info="Sampled every 30 seconds and retained for 24 hours. Connection resets, retransmits, drops and errors are shown where the host exposes them; expand for the details."
      actions={<span className="text-[11px] text-slate-400">{tracking}</span>}
    >
      <div className="grid grid-cols-2 gap-2.5 lg:grid-cols-4">
        {stat('received', formatBytes(network.rxLast1hBytes), 'last hour', 'download', 'text-sky-300')}
        {stat('sent', formatBytes(network.txLast1hBytes), 'last hour', 'arrowUpRight', 'text-emerald-300')}
        {stat('received', formatBytes(network.rxLast24hBytes), 'last 24h', 'download', 'text-sky-300')}
        {stat('sent', formatBytes(network.txLast24hBytes), 'last 24h', 'arrowUpRight', 'text-emerald-300')}
      </div>

      <div className="mt-3 rounded-xl border border-ink-800 bg-ink-900/40 p-3">
        <div className="mb-1 flex items-center justify-between text-xs text-slate-400">
          <span>Throughput (per second)</span>
          <span>
            <NetworkPair rx={last ? formatRate(last.rxBytesPerSec) : '—'} tx={last ? formatRate(last.txBytesPerSec) : '—'} />
          </span>
        </div>
        <TrafficChart inData={inRates} outData={outRates} timestamps={netTimestamps} />
      </div>

      {network.system && (
        <div className="mt-3 grid grid-cols-2 gap-2 text-[11px] text-slate-400 sm:grid-cols-4">
          <span>Load <span className="tabular-nums text-slate-200">{network.system.load1.toFixed(2)}</span></span>
          <span>Processes <span className="tabular-nums text-slate-200">{formatNumber(network.system.processesTotal)}</span></span>
          <span>Blocked <span className="tabular-nums text-slate-200">{formatNumber(network.system.processesBlocked)}</span></span>
          <span>Memory free <span className="tabular-nums text-slate-200">{formatBytes(network.system.memoryAvailableKb * 1024)}</span></span>
        </div>
      )}

      <div className="mt-3 grid gap-2 sm:grid-cols-2">
        <Expand title="Counters & issues" hint={`${network.rxDropped + network.txDropped} dropped`}>
          <MetricRow label="Packets received" value={formatNumber(network.rxPackets)} />
          <MetricRow label="Packets sent" value={formatNumber(network.txPackets)} />
          <MetricRow label="Receive errors" value={formatNumber(network.rxErrors)} />
          <MetricRow label="Transmit errors" value={formatNumber(network.txErrors)} />
          <MetricRow label="Receive drops" value={formatNumber(network.rxDropped)} />
          <MetricRow label="Transmit drops" value={formatNumber(network.txDropped)} />
        </Expand>

        <Expand title="Connection health (TCP)" hint={tcp ? `${formatNumber(tcp.estabResets)} resets` : 'not available'}>
          {tcp ? (
            <>
              <MetricRow label="Established connections" value={formatNumber(tcp.currEstab)} />
              <MetricRow label="Outgoing connection attempts" value={formatNumber(tcp.activeOpens)} />
              <MetricRow label="Incoming connection attempts" value={formatNumber(tcp.passiveOpens)} />
              <MetricRow label="Failed connection attempts" value={formatNumber(tcp.attemptFails)} />
              <MetricRow label="Connection resets (established)" value={formatNumber(tcp.estabResets)} />
              <MetricRow label="Segments retransmitted" value={formatNumber(tcp.retransSegs)} />
              <MetricRow label="Incoming errors" value={formatNumber(tcp.inErrs)} />
              <MetricRow label="Resets sent" value={formatNumber(tcp.outRsts)} />
            </>
          ) : (
            <div className="py-2 text-slate-400">
              TCP counters are not exposed inside this container. Run DockManager with access to the host
              <code className="mx-1 font-mono">/proc/net/snmp</code> to see connection resets and retransmits.
            </div>
          )}
        </Expand>

        {network.system && (
          <Expand
            title="Host load & processes"
            hint={`load ${network.system.load1.toFixed(2)} · ${formatNumber(network.system.processesTotal)} processes`}
          >
            <MetricRow label="Load average (1 / 5 / 15 min)" value={`${network.system.load1.toFixed(2)} / ${network.system.load5.toFixed(2)} / ${network.system.load15.toFixed(2)}`} />
            <MetricRow label="CPU cores" value={formatNumber(network.system.cpuCores)} />
            <MetricRow label="Processes running" value={formatNumber(network.system.processesRunning)} hint={`of ${formatNumber(network.system.processesTotal)}`} />
            <MetricRow label="Processes blocked" value={formatNumber(network.system.processesBlocked)} />
            <MetricRow label="Processes created (forks)" value={formatNumber(network.system.forks)} />
            <MetricRow label="Memory total" value={formatBytes(network.system.memoryTotalKb * 1024)} />
            <MetricRow label="Memory available" value={formatBytes(network.system.memoryAvailableKb * 1024)} />
            {network.system.swapTotalKb > 0 && (
              <MetricRow label="Swap used" value={`${formatBytes((network.system.swapTotalKb - network.system.swapFreeKb) * 1024)} of ${formatBytes(network.system.swapTotalKb * 1024)}`} />
            )}
          </Expand>
        )}

        <Expand title={`Interfaces (${network.hostInterfaces.length})`} hint="host-level">
          {network.hostInterfaces.length === 0 && (
            <div className="py-2 text-slate-400">No host interfaces reported.</div>
          )}
          {network.hostInterfaces.map((iface) => (
            <div key={iface.name} className="border-b border-ink-800/50 py-1 last:border-b-0">
              <div className="flex items-center justify-between text-xs">
                <span className="font-mono text-slate-300">{iface.name}</span>
                <span className="tabular-nums text-slate-400">
                  <NetworkPair rx={formatBytes(iface.rxBytes)} tx={formatBytes(iface.txBytes)} />
                </span>
              </div>
              <div className="flex flex-wrap gap-x-3 gap-y-0.5 text-[10px] text-slate-400">
                <span className="whitespace-nowrap">pkts ↓{formatNumber(iface.rxPackets)} ↑{formatNumber(iface.txPackets)}</span>
                <span className="whitespace-nowrap">err ↓{formatNumber(iface.rxErrors)} ↑{formatNumber(iface.txErrors)}</span>
                <span className="whitespace-nowrap">drop ↓{formatNumber(iface.rxDropped)} ↑{formatNumber(iface.txDropped)}</span>
              </div>
            </div>
          ))}
        </Expand>

        <Expand title="Recent samples" hint={`${network.history.length} points`}>
          <div className="max-h-48 overflow-y-auto font-mono text-[11px] text-slate-400">
            {[...network.history].reverse().slice(0, 30).map((point, index) => (
              <div key={`${point.timestamp}-${index}`} className="flex justify-between border-b border-ink-800/40 py-0.5">
                <span>{new Date(point.timestamp).toLocaleTimeString()}</span>
                <span className="whitespace-nowrap text-sky-300">↓ {formatRate(point.rxBytesPerSec)}</span>
                <span className="whitespace-nowrap text-emerald-300">↑ {formatRate(point.txBytesPerSec)}</span>
              </div>
            ))}
          </div>
        </Expand>
      </div>

      {onConfigure && (
        <div className="mt-3 text-right">
          <button type="button" className="btn-ghost px-2 py-1 text-xs" onClick={onConfigure}>
            <Icon name="sliders" className="h-3.5 w-3.5" /> Display settings
          </button>
        </div>
      )}
    </Section>
  );
}

function ActorBadge({ actor }: { actor: string }) {
  const tone: Record<string, string> = {
    WebUi: 'bg-sky-950/60 text-sky-300',
    Mcp: 'bg-violet-950/60 text-violet-300',
    Updater: 'bg-emerald-950/60 text-emerald-300',
    Cli: 'bg-amber-950/60 text-amber-300',
    System: 'bg-ink-800 text-slate-300'
  };
  return <span className={classNames('badge border border-transparent', tone[actor] ?? tone.System)}>{actor}</span>;
}

// ────────────────────────────────────────────────────────────────────────────
// View 3 — Stacks
// ────────────────────────────────────────────────────────────────────────────
const MONITOR_RANGES: readonly HostHistoryRange[] = ['1m', '5m', '15m', '30m', '1h', '12h', '1d', '7d', '1M'];
const MONITOR_REFRESH_PRESETS = [0, 1, 2, 5, 10, 30, 60, 300] as const;

function normalizeMonitorRange(raw: string): HostHistoryRange {
  if (raw === '24h') return '1d';
  return (MONITOR_RANGES as readonly string[]).includes(raw) ? (raw as HostHistoryRange) : '15m';
}

function MonitorView({
  hosts,
  activeHost,
  setActiveHost,
  notify,
  inspect,
  onNavigate,
  onAskAi,
  activeTab,
  onTabChange
}: {
  hosts: DockerHostInfo[];
  activeHost?: number;
  setActiveHost: (id?: number) => void;
  notify: Notify;
  inspect: (id: string, name?: string, tab?: InspectorTab) => void;
  onNavigate: (v: ViewKey, extra?: Partial<Omit<RouteState, 'view'>>) => void;
  onAskAi: (prompt?: string) => void;
  activeTab?: string;
  onTabChange?: (tab: string) => void;
}) {
  const hostId = activeHost ?? 0;
  const [sample, setSample] = useState<HostMetricsSample | null>(null);
  const [alerts, setAlerts] = useState<string[]>([]);
  const [history, setHistory] = useState<HostHistoryPoint[]>([]);
  const [containers, setContainers] = useState<DashboardContainerInfo[]>([]);
  const [netSummary, setNetSummary] = useState<NetworkSummary | null>(null);
  const [storedRange, setStoredRange] = usePersistentState<string>('ehdm.monitor.range', '15m');
  const range = normalizeMonitorRange(storedRange);
  const setRange = (next: HostHistoryRange) => setStoredRange(next);
  type MonitorTabKey = 'cpu' | 'memory' | 'disk' | 'network' | 'sensors' | 'processes' | 'containers';
  type MonitorKpiKey = 'cpu' | 'memory' | 'swap' | 'disk' | 'network' | 'sensors';
  const [localTab, setLocalTab] = useState<MonitorTabKey>('cpu');
  const [memoryFocus, setMemoryFocus] = useState<'all' | 'memory' | 'swap'>('all');
  const validMonitorTabs: readonly MonitorTabKey[] = ['cpu', 'memory', 'disk', 'network', 'sensors', 'processes', 'containers'];
  const tab: MonitorTabKey = activeTab && (validMonitorTabs as readonly string[]).includes(activeTab)
    ? (activeTab as MonitorTabKey)
    : localTab;
  const setTab = (next: MonitorTabKey) => {
    setLocalTab(next);
    if (next !== 'memory') setMemoryFocus('all');
    onTabChange?.(next);
  };
  const selectedKpi: MonitorKpiKey | null =
    tab === 'cpu' ? 'cpu'
      : tab === 'disk' ? 'disk'
        : tab === 'network' ? 'network'
          : tab === 'sensors' ? 'sensors'
            : tab === 'memory'
              ? (memoryFocus === 'swap' ? 'swap' : 'memory')
              : null;
  const [paused, setPaused] = useState(false);
  const [sseFallback, setSseFallback] = useState(false);
  const [refresh, setRefresh] = usePersistentState<number>('ehdm.refresh.monitor', 2);
  const lastSseAtRef = useRef<number>(0);
  const snapshotInFlightRef = useRef(false);
  const snapshotSeqRef = useRef(0);
  const pageVisible = usePageVisible();
  const [procSort, setProcSort] = useState<'name' | 'pid' | 'user' | 'cpu' | 'mem' | 'rss' | 'threads'>('name');
  const [procSortDir, setProcSortDir] = useState<'asc' | 'desc'>('asc');
  const [procFilter, setProcFilter] = useState('');
  const [netRoleFilter, setNetRoleFilter] = useState<'all' | 'physical' | 'bridge' | 'container' | 'veth' | 'loopback'>('all');
  const [rulesOpen, setRulesOpen] = useState(false);
  const [rules, setRules] = useState<HostAlertRules>({
    cpuWarnPercent: 85, memWarnPercent: 85, swapWarnPercent: 70,
    mountWarnPercent: 85, mountCritPercent: 92, tempWarnCelsius: 80,
    pressureSomeWarn: 25, forwardToWebhooks: false
  });
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setSseFallback(false);
    api.hostAlertRules(hostId).then(setRules).catch(() => undefined);
  }, [hostId]);

  const loadSnapshot = useCallback(async (force = false) => {
    if (!force && snapshotInFlightRef.current) return;
    snapshotInFlightRef.current = true;
    const seq = ++snapshotSeqRef.current;
    // Hydrate host metrics and chart history immediately without blocking on api.dashboard().
    if (tab === 'network' || tab === 'containers') {
      api.network(activeHost).then((n) => { if (snapshotSeqRef.current === seq) setNetSummary(n); }).catch(() => undefined);
    }
    if (tab === 'containers' || containers.length === 0) {
      api.dashboard(activeHost, false)
        .then((dash) => {
          if (snapshotSeqRef.current !== seq) return;
          if (dash?.containers) setContainers(dash.containers);
          if (dash?.network) setNetSummary(dash.network);
        })
        .catch(() => undefined);
    }
    try {
      const [m, h] = await Promise.all([
        api.hostMetrics(hostId),
        api.hostHistory(hostId, range)
      ]);
      if (snapshotSeqRef.current !== seq) return;
      setSample(m.sample);
      setAlerts(m.alerts ?? []);
      setHistory(h.points ?? []);
      setError(null);
    } catch (e) {
      if (snapshotSeqRef.current === seq) setError((e as Error).message);
    } finally {
      snapshotInFlightRef.current = false;
    }
  }, [hostId, activeHost, range, tab, containers.length]);

  useEffect(() => {
    if (pageVisible) void loadSnapshot(true);
  }, [loadSnapshot, pageVisible]);

  useEffect(() => {
    // Gate SSE strictly on tab visibility + Auto-refresh being active and fast (1s–2s); never stream when Off (0) or Paused.
    if (!pageVisible || paused || sseFallback || refresh <= 0 || refresh > 2) return undefined;
    let errCount = 0;
    lastSseAtRef.current = 0;
    const es = new EventSource(`/api/events/stream?hostId=${hostId}`, { withCredentials: true });
    const onHost = (evt: MessageEvent) => {
      errCount = 0;
      const now = Date.now();
      if (now - lastSseAtRef.current < refresh * 1000) return;
      lastSseAtRef.current = now;
      try {
        const data = JSON.parse(evt.data) as { hostId: number; sample: HostMetricsSample };
        if (data.sample) {
          const s = data.sample;
          setSample(s);
          // Append live SSE samples directly to short-range history charts so we don't poll
          // SQLite /api/hosts/{id}/metrics/history every 2 seconds!
          if (range === '1m' || range === '5m' || range === '15m') {
            const nets = s.network ?? [];
            const phys = nets.filter((n) => n.role === 'physical');
            const netSubset = phys.length > 0 ? phys : nets.filter((n) => n.role !== 'loopback');
            const netRx = netSubset.reduce((acc, n) => acc + n.rxBps, 0);
            const netTx = netSubset.reduce((acc, n) => acc + n.txBps, 0);
            const diskRead = (s.diskIo ?? []).reduce((acc, d) => acc + d.readBps, 0);
            const diskWrite = (s.diskIo ?? []).reduce((acc, d) => acc + d.writeBps, 0);
            const maxT = s.sensors && s.sensors.length > 0 ? Math.max(...s.sensors.map((x) => x.valueCelsius)) : null;
            const pt: HostHistoryPoint = {
              timestampUtc: s.timestampUtc,
              cpuMin: s.cpu?.total ?? null,
              cpuAvg: s.cpu?.total ?? null,
              cpuMax: s.cpu?.total ?? null,
              cpuUserAvg: s.cpu?.user ?? null,
              cpuSystemAvg: s.cpu?.system ?? null,
              cpuIowaitAvg: s.cpu?.iowait ?? null,
              cpuStealAvg: s.cpu?.steal ?? null,
              memAvg: s.mem?.usedPercent ?? null,
              swapAvg: s.mem?.swapPercent ?? null,
              load1Avg: s.load?.load1 ?? null,
              netRxBpsAvg: nets.length > 0 ? netRx : null,
              netTxBpsAvg: nets.length > 0 ? netTx : null,
              diskReadBpsAvg: s.diskIo ? diskRead : null,
              diskWriteBpsAvg: s.diskIo ? diskWrite : null,
              pressureCpu10Avg: s.pressure?.cpuSome10 ?? null,
              maxTempAvg: maxT,
              perCoreAvg: s.cpu?.perCore ? s.cpu.perCore.map((c) => c.total) : null
            };
            const windowMs = range === '1m' ? 60_000 : range === '5m' ? 300_000 : 900_000;
            const cutoffMs = new Date(s.timestampUtc).getTime() - windowMs;
            setHistory((prev) => {
              if (prev.length > 0 && prev[prev.length - 1].timestampUtc === pt.timestampUtc) return prev;
              const next = [...prev, pt];
              let trimIdx = 0;
              while (trimIdx < next.length - 2 && new Date(next[trimIdx].timestampUtc).getTime() < cutoffMs) {
                trimIdx += 1;
              }
              const trimmed = trimIdx > 0 ? next.slice(trimIdx) : next;
              return trimmed.length > 360 ? trimmed.slice(trimmed.length - 360) : trimmed;
            });
          }
        }
      } catch { }
    };
    es.onerror = () => {
      errCount += 1;
      if (errCount >= 3) {
        es.close();
        setSseFallback(true);
      }
    };
    es.addEventListener('host.metrics', onHost as EventListener);
    return () => {
      es.removeEventListener('host.metrics', onHost as EventListener);
      es.close();
    };
  }, [hostId, pageVisible, paused, sseFallback, refresh, range]);

  useEffect(() => {
    if (!pageVisible || paused || refresh <= 0) return undefined;
    const isSseMode = !sseFallback && refresh <= 2;
    // In SSE mode, live metrics already stream in; only resync downsampled history on a range-appropriate cadence.
    const intervalSec = isSseMode
      ? (range === '7d' || range === '1M' ? 300 : range === '1h' || range === '12h' || range === '1d' ? 60 : 30)
      : Math.max(1, refresh);
    const timer = window.setInterval(() => {
      if (!isSseMode) {
        void loadSnapshot(false);
      } else {
        void api.hostHistory(hostId, range).then((h) => setHistory(h.points ?? [])).catch(() => undefined);
        if (tab === 'network') {
          void api.network(activeHost).then(setNetSummary).catch(() => undefined);
        }
      }
    }, intervalSec * 1000);
    return () => window.clearInterval(timer);
  }, [hostId, activeHost, range, tab, pageVisible, paused, refresh, sseFallback, loadSnapshot]);

  const caps = sample?.capabilities;
  const cpu = sample?.cpu;
  const mem = sample?.mem;
  const load = sample?.load;
  const mounts = sample?.mounts ?? [];
  const { busiestMount, rateNet, totalRxBps, totalTxBps, sensors, maxTemp } = useMemo(() => {
    const withUsage = mounts.filter((m) => m.usage != null && !m.usageReason && (m.sizeBytes ?? 0) > 0);
    const busiest = withUsage.length > 0
      ? withUsage.reduce((a, b) => ((b.usedPercent ?? 0) > (a.usedPercent ?? 0) ? b : a), withUsage[0])
      : null;
    const nList = sample?.network ?? [];
    const primary = nList.filter((n) => n.role === 'physical');
    const rNet = primary.length > 0 ? primary : nList.filter((n) => n.role !== 'loopback');
    const rx = rNet.reduce((s, n) => s + n.rxBps, 0);
    const tx = rNet.reduce((s, n) => s + n.txBps, 0);
    const sens = sample?.sensors ?? [];
    const maxT = sens.length > 0 ? Math.max(...sens.map((s) => s.valueCelsius)) : null;
    return { busiestMount: busiest, rateNet: rNet, totalRxBps: rx, totalTxBps: tx, sensors: sens, maxTemp: maxT };
  }, [sample, mounts]);
  const netList = sample?.network ?? [];
  const lastSummaryPoint = netSummary?.history?.at(-1);
  const netSummaryRxBps = lastSummaryPoint?.rxBytesPerSec ?? 0;
  const netSummaryTxBps = lastSummaryPoint?.txBytesPerSec ?? 0;
  const { netSummaryRxSeries, netSummaryTxSeries, netSummaryTimestamps } = useMemo(() => {
    const h = netSummary?.history ?? [];
    return {
      netSummaryRxSeries: h.map((p) => p.rxBytesPerSec),
      netSummaryTxSeries: h.map((p) => p.txBytesPerSec),
      netSummaryTimestamps: h.map((p) => p.timestamp)
    };
  }, [netSummary]);

  const { containerCpuSum, containerMemBytes } = useMemo(() => ({
    containerCpuSum: containers.reduce((s, c) => s + c.cpuPercent, 0),
    containerMemBytes: containers.reduce((s, c) => s + c.memoryMb * 1024 * 1024, 0)
  }), [containers]);
  const unaccountedCpu = cpu ? Math.max(0, cpu.total - containerCpuSum) : null;
  const unaccountedMem = mem ? Math.max(0, mem.usedBytes - containerMemBytes) : null;

  const {
    timestamps, memSeries, swapSeries, netRxSeries, netTxSeries,
    diskReadSeries, diskWriteSeries, tempSeries, tempTimestamps
  } = useMemo(() => {
    const ts: string[] = [];
    const memS: number[] = [];
    const swapS: number[] = [];
    const nRx: number[] = [];
    const nTx: number[] = [];
    const dRead: number[] = [];
    const dWrite: number[] = [];
    const tSeries: number[] = [];
    const tTs: string[] = [];
    for (let i = 0; i < history.length; i++) {
      const p = history[i];
      ts.push(p.timestampUtc);
      memS.push(p.memAvg ?? 0);
      swapS.push(p.swapAvg ?? 0);
      nRx.push(p.netRxBpsAvg ?? 0);
      nTx.push(p.netTxBpsAvg ?? 0);
      dRead.push(p.diskReadBpsAvg ?? 0);
      dWrite.push(p.diskWriteBpsAvg ?? 0);
      if (p.maxTempAvg != null) {
        tSeries.push(p.maxTempAvg);
        tTs.push(p.timestampUtc);
      }
    }
    return {
      timestamps: ts,
      memSeries: memS,
      swapSeries: swapS,
      netRxSeries: nRx,
      netTxSeries: nTx,
      diskReadSeries: dRead,
      diskWriteSeries: dWrite,
      tempSeries: tSeries,
      tempTimestamps: tTs
    };
  }, [history]);

  const sortedProcs = useMemo(() => {
    if (tab !== 'processes') return [];
    const allProcs = sample?.processes ?? [];
    const q = procFilter.trim().toLowerCase();
    const filteredProcs = q
      ? allProcs.filter((p) =>
          p.name.toLowerCase().includes(q)
          || p.user.toLowerCase().includes(q)
          || String(p.pid).includes(q)
          || p.state.toLowerCase().includes(q)
        )
      : allProcs;
    const dirMul = procSortDir === 'asc' ? 1 : -1;
    return [...filteredProcs].sort((a, b) => {
      let cmp = 0;
      switch (procSort) {
        case 'name': cmp = a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }) || (a.pid - b.pid); break;
        case 'pid': cmp = a.pid - b.pid; break;
        case 'user': cmp = a.user.localeCompare(b.user, undefined, { sensitivity: 'base' }) || a.name.localeCompare(b.name); break;
        case 'mem': cmp = a.memPercent - b.memPercent; break;
        case 'rss': cmp = a.rssBytes - b.rssBytes; break;
        case 'threads': cmp = a.threads - b.threads; break;
        case 'cpu':
        default: cmp = a.cpuPercent - b.cpuPercent; break;
      }
      return cmp * dirMul;
    });
  }, [tab, sample?.processes, procFilter, procSort, procSortDir]);

  const visibleTabs = [
    { key: 'cpu', label: 'CPU', icon: 'cpu' as IconName },
    { key: 'memory', label: 'Memory', icon: 'hardDrive' as IconName },
    { key: 'disk', label: 'Disk', icon: 'disc' as IconName },
    { key: 'network', label: 'Network', icon: 'network' as IconName },
    { key: 'sensors', label: 'Sensors', icon: 'activity' as IconName },
    ...(caps?.processes.available ? [{ key: 'processes', label: 'Processes', icon: 'terminal' as IconName }] : []),
    { key: 'containers', label: `Containers (${containers.length})`, icon: 'box' as IconName }
  ];

  const liveBadge = refresh <= 0
    ? { text: 'Auto-refresh off', cls: 'border-ink-700 bg-ink-900 text-slate-300' }
    : paused
      ? { text: 'Paused', cls: 'border-amber-800/60 bg-amber-950/50 text-amber-300' }
      : sseFallback
        ? { text: `HTTP Poll · ${intervalLabel(refresh)}`, cls: 'border-amber-800/60 bg-amber-950/50 text-amber-300' }
        : refresh <= 2
          ? { text: `Live SSE · ${refresh}s`, cls: 'border-emerald-800/60 bg-emerald-950/50 text-emerald-300' }
          : { text: `Auto · ${intervalLabel(refresh)}`, cls: 'border-sky-800/60 bg-sky-950/50 text-sky-300' };

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Observability"
        title="Host Monitor"
        icon="activity"
        subtitle={
          sample?.identity
            ? `${sample.identity.hostname ?? 'host'} · ${sample.identity.distro ?? 'Linux'} (${sample.identity.kernel ?? '—'}) · up ${formatDuration(sample.identity.uptimeSeconds)}${load ? ` · load ${load.load1.toFixed(2)} / ${load.load5.toFixed(2)} / ${load.load15.toFixed(2)}` : ''}`
            : 'True host-level metrics per Docker host (up to 30-day retention).'
        }
        actions={
          <div className="flex w-full flex-wrap items-center gap-2 sm:w-auto">
            <select
              className={classNames('input py-1 text-xs sm:w-44', hosts.length === 0 ? 'hidden sm:block' : 'w-full sm:w-44')}
              value={activeHost ?? ''}
              onChange={(e) => setActiveHost(e.target.value ? Number(e.target.value) : undefined)}
              aria-label="Monitor host"
            >
              <option value="">Local host</option>
              {hosts.map((h) => <option key={h.id} value={h.id}>{h.name}</option>)}
            </select>
            <div
              role="group"
              aria-label="Chart time range"
              className="flex w-full items-center gap-0.5 overflow-x-auto no-scrollbar rounded-lg border border-ink-800 bg-ink-900 p-0.5 text-xs sm:inline-flex sm:w-auto"
            >
              {MONITOR_RANGES.map((r) => (
                <button
                  key={r}
                  type="button"
                  aria-pressed={range === r}
                  className={classNames(
                    'shrink-0 rounded-md px-2.5 py-1 text-center whitespace-nowrap transition-colors',
                    range === r ? 'bg-accent font-medium text-ink-950' : 'text-slate-400 hover:text-slate-200'
                  )}
                  onClick={() => setRange(r)}
                >{r}</button>
              ))}
            </div>
            <RefreshControl
              value={refresh}
              presets={MONITOR_REFRESH_PRESETS}
              onChange={(next) => {
                setRefresh(next);
                if (next > 0) void loadSnapshot();
              }}
            />
            {refresh > 0 && (
              <button type="button" className="btn-ghost px-2.5 py-1 text-xs" onClick={() => setPaused((p) => !p)}>
                <Icon name={paused ? 'play' : 'clock'} className="h-3.5 w-3.5" /> {paused ? 'Resume' : 'Pause'}
              </button>
            )}
            <button type="button" className="btn-ghost px-2.5 py-1 text-xs" onClick={() => void loadSnapshot()}>
              <Icon name="refreshCw" className="h-3.5 w-3.5" /> Refresh
            </button>
            <button type="button" className="btn-ghost px-2.5 py-1 text-xs" onClick={() => setRulesOpen(true)}>
              <Icon name="sliders" className="h-3.5 w-3.5" /> Alerts
            </button>
          </div>
        }
      />

      {error && <Callout tone="bad" title="Host metrics error">{error}</Callout>}
      {caps?.sourceKind === 'ContainerFallback' && (
        <Callout tone="warn" title="Running in ContainerFallback mode (host root not mounted)">
          Mounts, host network interfaces, identity, and host processes are unavailable. Mount the host root read-only at{' '}
          <code className="rounded bg-ink-900 px-1 py-0.5 font-mono text-[11px]">/host</code> (e.g.{' '}
          <code className="rounded bg-ink-900 px-1 py-0.5 font-mono text-[11px]">- /:/host:ro</code>) and set{' '}
          <code className="rounded bg-ink-900 px-1 py-0.5 font-mono text-[11px]">EHDM_HOST_ROOT=/host</code> in your{' '}
          <code className="rounded bg-ink-900 px-1 py-0.5 font-mono text-[11px]">docker-compose.yml</code>, then recreate the container. See{' '}
          <a
            href="https://github.com/ehudhazan/eh.DockManager/blob/main/docs/host-metrics.md"
            target="_blank"
            rel="noopener noreferrer"
            className="underline decoration-amber-400/60 hover:text-amber-200"
          >
            docs/host-metrics.md
          </a>{' '}
          for security implications and verification steps.
        </Callout>
      )}
      {alerts.length > 0 && (
        <Callout tone="warn" title="Active host threshold alerts">
          {alerts.join(' · ')}
        </Callout>
      )}
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
        <span className="min-w-0 truncate">
          Source: <span className="font-mono text-slate-300">{caps?.sourceKind ?? '—'}</span>
          {cpu?.model ? ` · CPU: ${cpu.model} (${cpu.logicalCores} logical / ${cpu.physicalCores} physical${cpu.currentMhz ? ` @ ${cpu.currentMhz} MHz` : ''})` : ''}
        </span>
        <span className={classNames('badge shrink-0 border text-[10px]', liveBadge.cls)}>
          {liveBadge.text}
        </span>
      </div>

      <RecommendationsBar view="monitor" hostId={hostId} onNavigate={onNavigate} onAskAi={(p) => onAskAi(p)} />

      <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 xl:grid-cols-6">
        <StatTile
          compact
          label="Host CPU"
          value={cpu ? formatPercent(cpu.total) : '—'}
          hint={cpu ? `${cpu.logicalCores} cores` : (caps?.cpu.reason ?? 'Unavailable')}
          icon="cpu"
          tone={cpu && cpu.total >= rules.cpuWarnPercent ? 'warn' : 'accent'}
          active={selectedKpi === 'cpu'}
          onClick={() => setTab('cpu')}
        />
        <StatTile
          compact
          label="Memory"
          value={mem ? formatPercent(mem.usedPercent) : '—'}
          hint={mem ? `${formatBytes(mem.usedBytes)} / ${formatBytes(mem.totalBytes)}` : (caps?.memory.reason ?? 'Unavailable')}
          icon="hardDrive"
          tone={mem && mem.usedPercent >= rules.memWarnPercent ? 'warn' : 'ok'}
          active={selectedKpi === 'memory'}
          onClick={() => { setMemoryFocus('memory'); setLocalTab('memory'); onTabChange?.('memory'); }}
        />
        <StatTile
          compact
          label="Swap"
          value={mem ? (mem.swapTotalBytes > 0 ? formatPercent(mem.swapPercent) : '0 B') : '—'}
          hint={mem ? (mem.swapTotalBytes > 0 ? `${formatBytes(mem.swapUsedBytes)} / ${formatBytes(mem.swapTotalBytes)}` : 'No swap') : (caps?.memory.reason ?? 'Unavailable')}
          icon="layers"
          tone={mem && mem.swapTotalBytes > 0 && mem.swapPercent >= rules.swapWarnPercent ? 'warn' : undefined}
          active={selectedKpi === 'swap'}
          onClick={() => { setMemoryFocus('swap'); setLocalTab('memory'); onTabChange?.('memory'); }}
        />
        <StatTile
          compact
          label="Busiest mount"
          value={busiestMount ? formatPercent(busiestMount.usedPercent) : '—'}
          hint={busiestMount ? busiestMount.path : (caps?.mounts.reason ?? 'Unavailable')}
          icon="disc"
          tone={busiestMount?.crit ? 'bad' : busiestMount?.warn ? 'warn' : undefined}
          active={selectedKpi === 'disk'}
          onClick={() => setTab('disk')}
        />
        <StatTile
          compact
          label="Network I/O"
          value={
            caps?.network.available
              ? formatRate(totalRxBps + totalTxBps)
              : netSummary
                ? formatRate(netSummaryRxBps + netSummaryTxBps)
                : '—'
          }
          hint={
            caps?.network.available
              ? `↓ ${formatRate(totalRxBps)} · ↑ ${formatRate(totalTxBps)}`
              : netSummary
                ? `↓ ${formatRate(netSummaryRxBps)} · ↑ ${formatRate(netSummaryTxBps)}`
                : (caps?.network.reason ?? 'Unavailable')
          }
          icon="network"
          active={selectedKpi === 'network'}
          onClick={() => setTab('network')}
        />
        <StatTile
          compact
          label="Max temp"
          value={maxTemp !== null ? `${maxTemp.toFixed(1)} °C` : '—'}
          hint={sensors.length > 0 ? `${sensors.length} sensor(s)` : (caps?.sensors.reason ?? 'No sensors')}
          icon="activity"
          tone={maxTemp !== null && maxTemp >= rules.tempWarnCelsius ? 'warn' : undefined}
          active={selectedKpi === 'sensors'}
          onClick={() => setTab('sensors')}
        />
      </div>

      <Tabs value={tab} onChange={(k) => setTab(k as typeof tab)} tabs={visibleTabs} />

      {tab === 'cpu' && (
        <HostCpuChartCard
          sample={sample}
          history={history}
          rangeLabel={range}
          warnPercent={rules.cpuWarnPercent}
        />
      )}

      {tab === 'memory' && (
        <Section
          title={
            memoryFocus === 'swap'
              ? `Swap (${range})`
              : memoryFocus === 'memory'
                ? `Memory (${range})`
                : `Memory & Swap (${range})`
          }
          actions={
            <div className="inline-flex rounded-lg border border-ink-700 bg-ink-900 p-0.5 text-[11px]" role="group" aria-label="Memory panel focus">
              {([
                { id: 'all', label: 'All' },
                { id: 'memory', label: 'Memory' },
                { id: 'swap', label: 'Swap' }
              ] as const).map((item) => (
                <button
                  key={item.id}
                  type="button"
                  aria-pressed={memoryFocus === item.id}
                  onClick={() => setMemoryFocus(item.id)}
                  className={classNames(
                    'rounded-md px-2.5 py-1 font-medium transition-colors',
                    memoryFocus === item.id ? 'bg-accent/20 text-accent' : 'text-slate-400 hover:text-slate-200'
                  )}
                >
                  {item.label}
                </button>
              ))}
            </div>
          }
        >
          {mem && (
            <div className="mb-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {memoryFocus !== 'swap' && (
                <DonutGauge
                  value={mem.usedPercent}
                  label="Memory Used"
                  sublabel={`${formatBytes(mem.usedBytes)} / ${formatBytes(mem.totalBytes)}`}
                  color={mem.usedPercent >= rules.memWarnPercent ? '#fbbf24' : '#34d399'}
                />
              )}
              {memoryFocus !== 'memory' && (
                <DonutGauge
                  value={mem.swapTotalBytes > 0 ? mem.swapPercent : 0}
                  label="Swap Used"
                  sublabel={mem.swapTotalBytes > 0 ? `${formatBytes(mem.swapUsedBytes)} / ${formatBytes(mem.swapTotalBytes)}` : 'No swap configured'}
                  color={mem.swapPercent >= rules.swapWarnPercent ? '#fbbf24' : '#f59e0b'}
                />
              )}
            </div>
          )}
          {memSeries.length > 1 ? (
            <div>
              <InteractiveChart
                series={[
                  ...(memoryFocus !== 'swap'
                    ? [{ label: 'Memory', data: memSeries, stroke: '#34d399', fill: 'rgba(52,211,153,0.14)', formatValue: (v: number) => formatPercent(v) }]
                    : []),
                  ...(memoryFocus === 'swap' || (memoryFocus === 'all' && (mem?.swapTotalBytes || swapSeries.some((v) => v > 0)))
                    ? [{ label: 'Swap', data: swapSeries, stroke: '#fbbf24', fill: 'rgba(251,191,36,0.10)', formatValue: (v: number) => formatPercent(v) }]
                    : [])
                ]}
                height={120}
                timestamps={timestamps}
                strokeWidth={1.8}
                yAxisLabel={memoryFocus === 'swap' ? 'Swap (%)' : memoryFocus === 'memory' ? 'Memory (%)' : 'Memory & Swap (%)'}
                thresholds={
                  memoryFocus === 'swap'
                    ? [{ value: rules.swapWarnPercent, label: `Warn ${rules.swapWarnPercent}%`, color: '#fbbf24' }]
                    : [{ value: rules.memWarnPercent, label: `Warn ${rules.memWarnPercent}%`, color: '#34d399' }]
                }
              />
              <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[10px] text-slate-400">
                {memoryFocus !== 'swap' && (
                  <span className="flex items-center gap-1"><span className="inline-block h-2 w-2 rounded-sm bg-emerald-400" /> Memory %</span>
                )}
                {(memoryFocus === 'swap' || mem?.swapTotalBytes || swapSeries.some((v) => v > 0)) && memoryFocus !== 'memory' && (
                  <span className="flex items-center gap-1"><span className="inline-block h-2 w-2 rounded-sm bg-amber-400" /> Swap %</span>
                )}
                <span className="ml-auto tabular-nums">
                  peak {formatPercent(Math.max(...(memoryFocus === 'swap' ? swapSeries : memSeries), 0))}
                </span>
              </div>
            </div>
          ) : (
            <div className="flex h-[120px] items-center justify-center text-xs text-slate-400">Collecting samples…</div>
          )}
          {mem ? (
            <div className="mt-3 grid grid-cols-2 gap-2.5 sm:grid-cols-3 text-xs">
              {memoryFocus !== 'swap' && (
                <>
                  <div>Used: <strong>{formatBytes(mem.usedBytes)}</strong> ({mem.usedPercent}%)</div>
                  <div>Available: <strong>{formatBytes(mem.availableBytes)}</strong></div>
                  <div>Cached / Buffers: <strong>{formatBytes(mem.cachedBytes)}</strong> / <strong>{formatBytes(mem.buffersBytes)}</strong></div>
                  <div>Shared: <strong>{formatBytes(mem.sharedBytes)}</strong></div>
                  <div>Dirty / Writeback: <strong>{formatBytes(mem.dirtyBytes)}</strong> / <strong>{formatBytes(mem.writebackBytes)}</strong></div>
                </>
              )}
              {memoryFocus !== 'memory' && (
                <>
                  <div>Swap used: <strong>{formatBytes(mem.swapUsedBytes)}</strong> / <strong>{formatBytes(mem.swapTotalBytes)}</strong></div>
                  <div>Swap usage: <strong>{mem.swapTotalBytes > 0 ? formatPercent(mem.swapPercent) : '0% (No swap)'}</strong></div>
                  <div>Swap free: <strong>{formatBytes(Math.max(0, mem.swapTotalBytes - mem.swapUsedBytes))}</strong></div>
                </>
              )}
            </div>
          ) : (
            <div className="text-xs text-slate-400">{caps?.memory.reason ?? 'Unavailable'}</div>
          )}
        </Section>
      )}

      {tab === 'disk' && (
        <div className="space-y-4">
          <Section title={`Disk I/O throughput (${range})`}>
            <TrafficChart inData={diskReadSeries} outData={diskWriteSeries} inLabel="Read" outLabel="Write" timestamps={timestamps} yAxisLabel="Disk throughput (rate)" />
          </Section>

          <Section title="Block device I/O">
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead className="text-left text-slate-400">
                  <tr className="border-b border-ink-800">
                    <th className="py-1.5">Device</th><th className="py-1.5">Read</th><th className="py-1.5">Write</th>
                    <th className="py-1.5">R/W IOPS</th><th className="py-1.5">Busy %</th><th className="py-1.5">Await</th>
                  </tr>
                </thead>
                <tbody>
                  {(sample?.diskIo ?? []).map((d) => (
                    <tr key={d.device} className="border-b border-ink-900/70">
                      <td className="py-1.5 font-mono text-slate-200">{d.device}</td>
                      <td className="py-1.5 tabular-nums">{formatRate(d.readBps)}</td>
                      <td className="py-1.5 tabular-nums">{formatRate(d.writeBps)}</td>
                      <td className="py-1.5 tabular-nums">{d.readIops} / {d.writeIops}</td>
                      <td className="py-1.5 tabular-nums">{d.busyPercent}%</td>
                      <td className="py-1.5 tabular-nums">{d.awaitMs} ms</td>
                    </tr>
                  ))}
                  {(sample?.diskIo ?? []).length === 0 && <tr><td colSpan={6} className="py-4 text-center text-slate-400">No block devices reported.</td></tr>}
                </tbody>
              </table>
            </div>
          </Section>

          <Section
            title="Filesystems / Mounts"
            info={caps?.mounts.sourcePath ? `Parsed from ${caps.mounts.sourcePath} with statvfs usage & inode stats.` : 'Host filesystem mounts.'}
          >
            {!caps?.mounts.available ? (
              <div className="text-xs text-slate-400">{caps?.mounts.reason ?? 'Unavailable'}</div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-xs">
                  <thead className="text-left text-slate-400">
                    <tr className="border-b border-ink-800">
                      <th className="py-1.5 pr-3">Mount</th><th className="py-1.5 pr-3">Device / Type</th>
                      <th className="py-1.5 pr-3">Used / Size</th><th className="py-1.5 pr-3">Used %</th><th className="py-1.5">Inodes %</th>
                    </tr>
                  </thead>
                  <tbody>
                    {mounts.map((m) => (
                      <tr key={m.path} className="border-b border-ink-900/70" title={[m.majorMinor ? `dev ${m.majorMinor}` : null, m.options].filter(Boolean).join(' · ') || undefined}>
                        <td className="py-1.5 pr-3 font-mono text-slate-200">{m.path}</td>
                        <td className="py-1.5 pr-3 text-slate-400">{m.device} ({m.fsType})</td>
                        {m.usage == null || m.usageReason ? (
                          <td colSpan={3} className="py-1.5 text-slate-400 italic">{m.usageReason ?? 'Usage unavailable'}</td>
                        ) : (
                          <>
                            <td className="py-1.5 pr-3 tabular-nums">{formatBytes(m.usedBytes ?? 0)} / {formatBytes(m.sizeBytes ?? 0)}</td>
                            <td className={classNames('py-1.5 pr-3 tabular-nums font-medium', m.crit ? 'text-red-300' : m.warn ? 'text-amber-300' : 'text-slate-200')}>{m.usedPercent ?? 0}%</td>
                            <td className="py-1.5 tabular-nums text-slate-400">{m.inodePercent != null ? `${m.inodePercent}%` : '—'}</td>
                          </>
                        )}
                      </tr>
                    ))}
                    {mounts.length === 0 && <tr><td colSpan={5} className="py-4 text-center text-slate-400">No host mounts reported.</td></tr>}
                  </tbody>
                </table>
              </div>
            )}
          </Section>
        </div>
      )}

      {tab === 'network' && (
        <div className="space-y-4">
          {caps?.network.available ? (
            <Section
              title={`Host network interfaces (${range})`}
              info={caps?.network.sourcePath ? `Parsed from ${caps.network.sourcePath} and sys/class/net.` : 'Host network namespace interfaces.'}
              actions={
                <div className="flex flex-wrap items-center gap-1 text-[11px]">
                  {(['all', 'physical', 'bridge', 'container', 'veth', 'loopback'] as const).map((r) => (
                    <button
                      key={r}
                      type="button"
                      className={classNames(
                        'rounded-md border px-2 py-0.5 capitalize',
                        netRoleFilter === r
                          ? 'border-accent/60 bg-accent/15 text-accent font-medium'
                          : 'border-ink-800 bg-ink-900/50 text-slate-400 hover:text-slate-200'
                      )}
                      onClick={() => setNetRoleFilter(r)}
                    >
                      {r}
                    </button>
                  ))}
                </div>
              }
            >
              <TrafficChart
                inData={netRxSeries}
                outData={netTxSeries}
                inLabel="Rx"
                outLabel="Tx"
                timestamps={timestamps}
                yAxisLabel="Host network throughput (rate)"
              />
              <div className="mt-3 overflow-x-auto">
                <table className="w-full text-xs">
                  <thead className="text-left text-slate-400">
                    <tr className="border-b border-ink-800">
                      <th className="py-1.5 pr-3">Interface</th><th className="py-1.5 pr-3">Role</th><th className="py-1.5 pr-3">Rx / Tx</th>
                      <th className="py-1.5 pr-3">PPS</th><th className="py-1.5 pr-3">Errors / Drops</th><th className="py-1.5">State / Link</th>
                    </tr>
                  </thead>
                  <tbody>
                    {[...netList]
                      .filter((n) => netRoleFilter === 'all' || (n.role ?? 'physical') === netRoleFilter)
                      .sort((a, b) => Number(b.isDefaultRoute) - Number(a.isDefaultRoute) || a.interface.localeCompare(b.interface))
                      .map((n) => (
                        <tr key={n.interface} className="border-b border-ink-900/70" title={n.address ? `MAC ${n.address}` : undefined}>
                          <td className="whitespace-nowrap py-1.5 pr-3 font-mono text-slate-200">
                            {n.interface} {n.isDefaultRoute && <span className="badge border-sky-800/60 bg-sky-950/60 text-[10px] text-sky-300">default</span>}
                          </td>
                          <td className="whitespace-nowrap py-1.5 pr-3 text-slate-400 capitalize">{n.role ?? 'physical'}</td>
                          <td className="whitespace-nowrap py-1.5 pr-3 tabular-nums">{formatRate(n.rxBps)} / {formatRate(n.txBps)}</td>
                          <td className="whitespace-nowrap py-1.5 pr-3 tabular-nums">{n.rxPps} / {n.txPps}</td>
                          <td className="whitespace-nowrap py-1.5 pr-3 tabular-nums text-slate-400">{n.rxErrors + n.txErrors} err · {n.rxDrops + n.txDrops} drop</td>
                          <td className="whitespace-nowrap py-1.5 text-slate-400">
                            {n.operState}
                            {n.speedMbps ? ` · ${n.speedMbps} Mbps` : ''}
                            {n.mtu ? ` · MTU ${n.mtu}` : ''}
                          </td>
                        </tr>
                      ))}
                  </tbody>
                </table>
              </div>
            </Section>
          ) : (
            <Section
              title="Container network traffic"
              description={caps?.network.reason ?? 'Host NIC counters unavailable; showing container-aggregated Docker network metrics.'}
            >
              {netSummary ? (
                <div className="space-y-4">
                  <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                    <div className="rounded-lg border border-ink-800 bg-ink-900/50 p-2.5 text-xs">
                      <div className="text-[11px] text-slate-400">Received (1h)</div>
                      <div className="mt-0.5 font-semibold tabular-nums text-sky-300">{formatBytes(netSummary.rxLast1hBytes)}</div>
                    </div>
                    <div className="rounded-lg border border-ink-800 bg-ink-900/50 p-2.5 text-xs">
                      <div className="text-[11px] text-slate-400">Sent (1h)</div>
                      <div className="mt-0.5 font-semibold tabular-nums text-emerald-300">{formatBytes(netSummary.txLast1hBytes)}</div>
                    </div>
                    <div className="rounded-lg border border-ink-800 bg-ink-900/50 p-2.5 text-xs">
                      <div className="text-[11px] text-slate-400">Received (24h)</div>
                      <div className="mt-0.5 font-semibold tabular-nums text-sky-300">{formatBytes(netSummary.rxLast24hBytes)}</div>
                    </div>
                    <div className="rounded-lg border border-ink-800 bg-ink-900/50 p-2.5 text-xs">
                      <div className="text-[11px] text-slate-400">Sent (24h)</div>
                      <div className="mt-0.5 font-semibold tabular-nums text-emerald-300">{formatBytes(netSummary.txLast24hBytes)}</div>
                    </div>
                  </div>

                  <TrafficChart
                    inData={netSummaryRxSeries}
                    outData={netSummaryTxSeries}
                    inLabel="Rx"
                    outLabel="Tx"
                    timestamps={netSummaryTimestamps}
                    yAxisLabel="Container network throughput (rate)"
                  />

                  <div className="grid grid-cols-2 gap-2 text-xs sm:grid-cols-4">
                    <div>Packets Rx/Tx: <strong className="tabular-nums">{formatNumber(netSummary.rxPackets)} / {formatNumber(netSummary.txPackets)}</strong></div>
                    <div>Errors Rx/Tx: <strong className="tabular-nums">{formatNumber(netSummary.rxErrors)} / {formatNumber(netSummary.txErrors)}</strong></div>
                    <div>Drops Rx/Tx: <strong className="tabular-nums">{formatNumber(netSummary.rxDropped)} / {formatNumber(netSummary.txDropped)}</strong></div>
                    <div>Live Rx/Tx: <strong className="tabular-nums">{formatRate(netSummaryRxBps)} / {formatRate(netSummaryTxBps)}</strong></div>
                  </div>
                </div>
              ) : (
                <div className="text-xs text-slate-400">Collecting container network samples…</div>
              )}

              {containers.length > 0 && (
                <div className="mt-4 overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead className="text-left text-slate-400">
                      <tr className="border-b border-ink-800">
                        <th className="py-1.5 pr-3">Container</th>
                        <th className="py-1.5 pr-3">Rx total</th>
                        <th className="py-1.5 pr-3">Tx total</th>
                        <th className="py-1.5">Errors / Drops</th>
                      </tr>
                    </thead>
                    <tbody>
                      {[...containers]
                        .sort((a, b) => (b.networkRxBytes + b.networkTxBytes) - (a.networkRxBytes + a.networkTxBytes))
                        .map((c) => (
                          <tr key={c.id} className="border-b border-ink-900/70">
                            <td className="py-1.5 pr-3">
                              <button
                                type="button"
                                className="font-mono text-sky-300 hover:underline"
                                onClick={() => inspect(c.id, c.name, 'stats')}
                              >
                                {c.name}
                              </button>
                            </td>
                            <td className="whitespace-nowrap py-1.5 pr-3 tabular-nums">{formatBytes(c.networkRxBytes)}</td>
                            <td className="whitespace-nowrap py-1.5 pr-3 tabular-nums">{formatBytes(c.networkTxBytes)}</td>
                            <td className="whitespace-nowrap py-1.5 tabular-nums text-slate-400">
                              {c.networkRxErrors + c.networkTxErrors} err · {c.networkRxDropped + c.networkTxDropped} drop
                            </td>
                          </tr>
                        ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Section>
          )}
        </div>
      )}

      {tab === 'sensors' && (
        <div className="space-y-4">
          {(sensors.length > 0 || tempSeries.length > 0) && (
            <Section title={`Temperature history (${range})`}>
              {tempSeries.length > 1 ? (
                <div>
                  <InteractiveChart
                    series={[{ label: 'Max temp', data: tempSeries, stroke: '#fb923c', fill: 'rgba(251,146,60,0.14)', formatValue: (v) => `${v.toFixed(1)} °C` }]}
                    height={110}
                    timestamps={tempTimestamps}
                    strokeWidth={1.8}
                    yAxisLabel="Temperature (°C)"
                    thresholds={[{ value: rules.tempWarnCelsius, label: `Warn ${rules.tempWarnCelsius}°C`, color: '#fb923c' }]}
                  />
                  <div className="mt-1.5 flex items-center gap-3 text-[10px] text-slate-400">
                    <span className="flex items-center gap-1"><span className="inline-block h-2 w-2 rounded-sm bg-orange-400" /> Max temp</span>
                    <span className="ml-auto tabular-nums">peak {Math.max(...tempSeries).toFixed(1)} °C</span>
                  </div>
                </div>
              ) : (
                <div className="flex h-[110px] items-center justify-center text-xs text-slate-400">Collecting samples…</div>
              )}
            </Section>
          )}
          <Section title="Thermal & hardware sensors">
            <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3 text-xs">
              {sensors.map((s) => (
                <div key={`${s.type}-${s.name}`} className="flex items-center justify-between gap-2 rounded-lg border border-ink-800 bg-ink-900/50 p-2.5">
                  <div className="min-w-0">
                    <div className="truncate font-mono text-slate-200">{s.name}</div>
                    <div className="truncate text-[11px] text-slate-400">{s.type}{s.highCelsius ? ` · high ${s.highCelsius}°C` : ''}{s.criticalCelsius ? ` · crit ${s.criticalCelsius}°C` : ''}</div>
                  </div>
                  <span className={classNames('shrink-0 text-sm font-semibold tabular-nums', s.valueCelsius >= rules.tempWarnCelsius ? 'text-amber-300' : 'text-slate-100')}>
                    {s.valueCelsius.toFixed(1)} °C
                  </span>
                </div>
              ))}
              {sensors.length === 0 && <div className="text-slate-400">{caps?.sensors.reason ?? 'No thermal sensors detected.'}</div>}
            </div>
          </Section>
        </div>
      )}

      {tab === 'processes' && caps?.processes.available && (() => {
        const allProcs = sample?.processes ?? [];
        const q = procFilter.trim().toLowerCase();
        const toggleProcSort = (col: typeof procSort) => {
          if (procSort === col) {
            setProcSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
          } else {
            setProcSort(col);
            setProcSortDir(col === 'name' || col === 'user' || col === 'pid' ? 'asc' : 'desc');
          }
        };
        const sortArrow = (col: typeof procSort) => procSort === col ? (procSortDir === 'asc' ? ' ↑' : ' ↓') : '';
        return (
          <Section
            title="Host processes"
            info={caps?.processes.sourcePath ? `Parsed from ${caps.processes.sourcePath}. Default sorted by name.` : 'Host process table.'}
            actions={
              <div className="flex w-full flex-wrap items-center gap-2 sm:w-auto">
                <div className="relative w-full sm:w-auto">
                  <input
                    type="search"
                    data-search-input
                    className="input w-full py-1.5 text-xs sm:w-52 sm:py-1"
                    placeholder="Filter name, user, PID…"
                    aria-label="Filter host processes"
                    value={procFilter}
                    onChange={(e) => setProcFilter(e.target.value)}
                  />
                </div>
                <select
                  className="input w-36 py-1 text-xs"
                  aria-label="Sort host processes"
                  value={procSort}
                  onChange={(e) => {
                    const next = e.target.value as typeof procSort;
                    setProcSort(next);
                    setProcSortDir(next === 'name' || next === 'user' || next === 'pid' ? 'asc' : 'desc');
                  }}
                >
                  <option value="name">Sort: Name</option>
                  <option value="pid">Sort: PID</option>
                  <option value="user">Sort: User</option>
                  <option value="cpu">Sort: CPU %</option>
                  <option value="mem">Sort: Mem %</option>
                  <option value="rss">Sort: RSS</option>
                  <option value="threads">Sort: Threads</option>
                </select>
                <button
                  type="button"
                  className="btn-ghost px-2 py-1 text-xs"
                  title={`Sort direction: ${procSortDir === 'asc' ? 'Ascending' : 'Descending'}`}
                  onClick={() => setProcSortDir((d) => (d === 'asc' ? 'desc' : 'asc'))}
                >
                  {procSortDir === 'asc' ? '↑ Asc' : '↓ Desc'}
                </button>
                <span className="text-[11px] tabular-nums text-slate-400">
                  {sortedProcs.length}{q ? ` / ${allProcs.length}` : ''}
                </span>
              </div>
            }
          >
            {/* Mobile process cards */}
            <div className="space-y-2 sm:hidden">
              {sortedProcs.map((p) => (
                <div key={p.pid} className="rounded-lg border border-ink-800/90 bg-ink-900/50 p-2.5 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="truncate font-mono font-medium text-slate-100">{p.name}</div>
                      <div className="text-[11px] text-slate-400">PID {p.pid} · {p.user}</div>
                    </div>
                    <ConfirmButton
                      label="Kill"
                      confirmLabel={`SIGTERM ${p.pid}`}
                      onConfirm={async () => {
                        try {
                          await api.signalHostProcess(hostId, p.pid, 'SIGTERM', true);
                          notify(`Sent SIGTERM to ${p.pid} (${p.name})`, 'success');
                          void loadSnapshot();
                        } catch (e) { notify((e as Error).message, 'error'); }
                      }}
                    />
                  </div>
                  <div className="mt-2 grid grid-cols-4 gap-1 text-[11px] tabular-nums text-slate-400">
                    <span>CPU <strong className="text-slate-200">{p.cpuPercent.toFixed(1)}%</strong></span>
                    <span>Mem <strong className="text-slate-200">{p.memPercent.toFixed(1)}%</strong></span>
                    <span>RSS <strong className="text-slate-200">{formatBytes(p.rssBytes)}</strong></span>
                    <span>Thr <strong className="text-slate-200">{p.threads}</strong></span>
                  </div>
                </div>
              ))}
              {sortedProcs.length === 0 && (
                <div className="py-4 text-center text-slate-400">
                  {q ? `No processes match "${procFilter.trim()}".` : 'No host processes reported.'}
                </div>
              )}
            </div>
            <div className="hidden overflow-x-auto sm:block">
              <table className="w-full text-xs">
                <thead className="text-left text-slate-400">
                  <tr className="border-b border-ink-800">
                    <th className="py-1.5 pr-3">
                      <button type="button" className="hover:text-slate-200" onClick={() => toggleProcSort('pid')}>PID{sortArrow('pid')}</button>
                    </th>
                    <th className="py-1.5 pr-3">
                      <button type="button" className="hover:text-slate-200" onClick={() => toggleProcSort('name')}>Name{sortArrow('name')}</button>
                    </th>
                    <th className="py-1.5 pr-3">
                      <button type="button" className="hover:text-slate-200" onClick={() => toggleProcSort('user')}>User{sortArrow('user')}</button>
                    </th>
                    <th className="py-1.5 pr-3">
                      <button type="button" className="hover:text-slate-200" onClick={() => toggleProcSort('cpu')}>CPU %{sortArrow('cpu')}</button>
                    </th>
                    <th className="py-1.5 pr-3">
                      <button type="button" className="hover:text-slate-200" onClick={() => toggleProcSort('mem')}>Mem %{sortArrow('mem')}</button>
                    </th>
                    <th className="py-1.5 pr-3">
                      <button type="button" className="hover:text-slate-200" onClick={() => toggleProcSort('rss')}>RSS{sortArrow('rss')}</button>
                    </th>
                    <th className="py-1.5 pr-3">
                      <button type="button" className="hover:text-slate-200" onClick={() => toggleProcSort('threads')}>Threads{sortArrow('threads')}</button>
                    </th>
                    <th className="py-1.5 text-right">Signal</th>
                  </tr>
                </thead>
                <tbody>
                  {sortedProcs.map((p) => (
                    <tr key={p.pid} className="border-b border-ink-900/70">
                      <td className="py-1.5 pr-3 font-mono text-slate-400">{p.pid}</td>
                      <td className="py-1.5 pr-3 font-mono text-slate-200">{p.name}</td>
                      <td className="py-1.5 pr-3 text-slate-400">{p.user}</td>
                      <td className="py-1.5 pr-3 tabular-nums">{p.cpuPercent.toFixed(1)}%</td>
                      <td className="py-1.5 pr-3 tabular-nums">{p.memPercent.toFixed(1)}%</td>
                      <td className="py-1.5 pr-3 tabular-nums">{formatBytes(p.rssBytes)}</td>
                      <td className="py-1.5 pr-3 tabular-nums">{p.threads}</td>
                      <td className="py-1.5 text-right">
                        <ConfirmButton
                          label="Kill"
                          confirmLabel={`SIGTERM ${p.pid} (${p.name})`}
                          onConfirm={async () => {
                            try {
                              await api.signalHostProcess(hostId, p.pid, 'SIGTERM', true);
                              notify(`Sent SIGTERM to ${p.pid} (${p.name})`, 'success');
                              void loadSnapshot();
                            } catch (e) { notify((e as Error).message, 'error'); }
                          }}
                        />
                      </td>
                    </tr>
                  ))}
                  {sortedProcs.length === 0 && (
                    <tr>
                      <td colSpan={8} className="py-4 text-center text-slate-400">
                        {q ? `No processes match "${procFilter.trim()}".` : 'No host processes reported.'}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </Section>
        );
      })()}

      {tab === 'containers' && (
        <Section title="Container attribution vs. host totals">
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="text-left text-slate-400">
                <tr className="border-b border-ink-800">
                  <th className="py-1.5">Container</th><th className="py-1.5">CPU %</th><th className="py-1.5">Memory</th><th className="py-1.5">Net Rx / Tx</th>
                </tr>
              </thead>
              <tbody>
                {containers.map((c) => (
                  <tr key={c.id} className="border-b border-ink-900/70">
                    <td className="py-1.5">
                      <button type="button" className="font-mono text-accent hover:underline" onClick={() => inspect(c.id, c.name, 'stats')}>
                        {c.name}
                      </button>
                    </td>
                    <td className="py-1.5 tabular-nums">{c.cpuPercent.toFixed(1)}%</td>
                    <td className="py-1.5 tabular-nums">{c.memoryMb.toFixed(1)} MB</td>
                    <td className="py-1.5 tabular-nums text-slate-400">{formatBytes(c.networkRxBytes)} / {formatBytes(c.networkTxBytes)}</td>
                  </tr>
                ))}
                <tr className="bg-ink-900/60 font-medium text-slate-300">
                  <td className="py-1.5">Unaccounted host (kernel / host services)</td>
                  <td className="py-1.5 tabular-nums">{unaccountedCpu !== null ? `${unaccountedCpu.toFixed(1)}%` : '—'}</td>
                  <td className="py-1.5 tabular-nums">{unaccountedMem !== null ? formatBytes(unaccountedMem) : '—'}</td>
                  <td className="py-1.5 text-slate-400">—</td>
                </tr>
              </tbody>
            </table>
          </div>
        </Section>
      )}

      {rulesOpen && (
        <Modal title="Host alert threshold rules" onClose={() => setRulesOpen(false)}>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="CPU warn (%)"><input className="input" type="number" value={rules.cpuWarnPercent} onChange={(e) => setRules({ ...rules, cpuWarnPercent: Number(e.target.value) })} /></Field>
            <Field label="Memory warn (%)"><input className="input" type="number" value={rules.memWarnPercent} onChange={(e) => setRules({ ...rules, memWarnPercent: Number(e.target.value) })} /></Field>
            <Field label="Swap warn (%)"><input className="input" type="number" value={rules.swapWarnPercent} onChange={(e) => setRules({ ...rules, swapWarnPercent: Number(e.target.value) })} /></Field>
            <Field label="Mount warn (%)"><input className="input" type="number" value={rules.mountWarnPercent} onChange={(e) => setRules({ ...rules, mountWarnPercent: Number(e.target.value) })} /></Field>
            <Field label="Temperature warn (°C)"><input className="input" type="number" value={rules.tempWarnCelsius} onChange={(e) => setRules({ ...rules, tempWarnCelsius: Number(e.target.value) })} /></Field>
            <Field label="CPU PSI warn (%)"><input className="input" type="number" value={rules.pressureSomeWarn} onChange={(e) => setRules({ ...rules, pressureSomeWarn: Number(e.target.value) })} /></Field>
          </div>
          <label className="mt-3 flex items-center gap-2 text-xs text-slate-300">
            <input type="checkbox" checked={rules.forwardToWebhooks} onChange={(e) => setRules({ ...rules, forwardToWebhooks: e.target.checked })} />
            Forward triggered alerts to configured webhooks (15m cooldown)
          </label>
          <div className="mt-4 flex justify-end gap-2">
            <button type="button" className="btn-ghost" onClick={() => setRulesOpen(false)}>Cancel</button>
            <button
              type="button"
              className="btn-primary"
              onClick={async () => {
                try {
                  await api.saveHostAlertRules(hostId, rules);
                  notify('Host alert rules saved', 'success');
                  setRulesOpen(false);
                  void loadSnapshot();
                } catch (e) { notify((e as Error).message, 'error'); }
              }}
            >Save rules</button>
          </div>
        </Modal>
      )}
    </div>
  );
}

type AuditTabKey = 'audit' | 'updates' | 'self-update' | 'changelog';

function ChangelogSection({ notify }: { notify: Notify }) {
  const [data, setData] = useState<GitHubChangelogResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [mode, setMode] = useState<'commits' | 'releases'>('commits');
  const [search, setSearch] = useState('');

  const load = useCallback(async (force = false) => {
    if (force) setRefreshing(true);
    else setLoading(true);
    try {
      const res = await api.changelog(force);
      setData(res);
      if (!force && res.releases.length > 0 && res.commits.length === 0) {
        setMode('releases');
      }
      if (force && !res.error) notify('Changelog refreshed from GitHub', 'success');
    } catch (error) {
      notify((error as Error).message, 'error');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [notify]);

  useEffect(() => {
    void load(false);
  }, [load]);

  const q = search.trim().toLowerCase();

  const filteredCommits = useMemo(() => {
    const list = data?.commits ?? [];
    if (!q) return list;
    return list.filter((c) =>
      `${c.title} ${c.body} ${c.author} ${c.authorLogin ?? ''} ${c.shortSha}`.toLowerCase().includes(q)
    );
  }, [data?.commits, q]);

  const groupedCommits = useMemo(() => {
    const groups: { day: string; items: typeof filteredCommits }[] = [];
    const byDay = new Map<string, typeof filteredCommits>();
    for (const c of filteredCommits) {
      const day = c.date ? c.date.slice(0, 10) : 'Unknown date';
      let arr = byDay.get(day);
      if (!arr) {
        arr = [];
        byDay.set(day, arr);
        groups.push({ day, items: arr });
      }
      arr.push(c);
    }
    return groups;
  }, [filteredCommits]);

  const filteredReleases = useMemo(() => {
    const list = data?.releases ?? [];
    if (!q) return list;
    return list.filter((r) =>
      `${r.tag} ${r.name} ${r.body}`.toLowerCase().includes(q)
    );
  }, [data?.releases, q]);

  return (
    <div className="space-y-4">
      <Section
        title="GitHub Changelog"
        info="Automatically synced from GitHub. Every commit or release pushed to the repository appears here."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {data?.repoUrl && (
              <a
                href={data.repoUrl}
                target="_blank"
                rel="noreferrer"
                className="btn-ghost px-2.5 py-1 text-xs"
              >
                <Icon name="externalLink" className="h-3.5 w-3.5" /> {data.repo}
              </a>
            )}
            <button
              type="button"
              className="btn-ghost px-2.5 py-1 text-xs"
              disabled={refreshing || loading}
              onClick={() => void load(true)}
            >
              <Icon name="refreshCw" className={classNames('h-3.5 w-3.5', refreshing && 'animate-spin')} />
              {refreshing ? 'Syncing…' : 'Sync now'}
            </button>
          </div>
        }
      >
        <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-ink-800">
          <div className="flex flex-wrap items-center gap-2">
            {data?.currentVersion && (
              <span className="badge border border-accent-soft/35 bg-accent-soft/10 text-xs text-accent-soft">
                Running v{data.currentVersion}
              </span>
            )}
            <div className="flex items-center gap-1 rounded-lg border border-ink-800 bg-ink-950/60 p-0.5">
              <button
                type="button"
                onClick={() => setMode('commits')}
                className={classNames(
                  'rounded-md px-2.5 py-1 text-xs font-medium transition-colors',
                  mode === 'commits' ? 'bg-accent-soft/20 text-slate-100' : 'text-slate-400 hover:text-slate-200'
                )}
              >
                Commits ({data?.commits.length ?? 0})
              </button>
              <button
                type="button"
                onClick={() => setMode('releases')}
                className={classNames(
                  'rounded-md px-2.5 py-1 text-xs font-medium transition-colors',
                  mode === 'releases' ? 'bg-accent-soft/20 text-slate-100' : 'text-slate-400 hover:text-slate-200'
                )}
              >
                Releases ({data?.releases.length ?? 0})
              </button>
            </div>
            {data?.fetchedAt && (
              <span className="text-[11px] text-slate-500">
                Synced {formatExactTimestamp(data.fetchedAt)}
              </span>
            )}
          </div>
          <div className="relative w-full sm:w-64">
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter changes, SHA, author…"
              className="input w-full py-1 text-xs"
            />
          </div>
        </div>

        {data?.error && (
          <div className="mt-3">
            <Callout tone="warn" title="GitHub sync warning">{data.error}</Callout>
          </div>
        )}

        {loading && !data ? (
          <div className="py-8 text-center text-sm text-slate-400">Loading changelog from GitHub…</div>
        ) : mode === 'commits' ? (
          <div className="mt-3 space-y-4">
            {groupedCommits.map((grp) => (
              <div key={grp.day} className="space-y-2">
                <div className="flex items-center gap-2 text-xs font-semibold text-slate-300">
                  <Icon name="clock" className="h-3.5 w-3.5 text-slate-500" />
                  <span>{grp.day}</span>
                  <span className="badge border border-ink-800 bg-ink-900 text-[10px] text-slate-400">
                    {grp.items.length}
                  </span>
                </div>
                <div className="space-y-2 border-l border-ink-800 pl-3">
                  {grp.items.map((c) => (
                    <div
                      key={c.sha}
                      className="rounded-xl border border-ink-800 bg-ink-900/50 p-3 transition-colors hover:border-ink-700"
                    >
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div className="min-w-0 flex-1 space-y-1">
                          <div className="text-sm font-medium text-slate-100 break-words">{c.title}</div>
                          {c.body && (
                            <pre className="whitespace-pre-wrap break-words font-sans text-xs leading-relaxed text-slate-400">
                              {c.body}
                            </pre>
                          )}
                          <div className="flex flex-wrap items-center gap-2 pt-0.5 text-[11px] text-slate-500">
                            <span>{c.author || 'Unknown'}</span>
                            {c.date && <span>• {formatExactTimestamp(c.date)}</span>}
                          </div>
                        </div>
                        <a
                          href={c.url}
                          target="_blank"
                          rel="noreferrer"
                          className="badge shrink-0 border border-ink-700 bg-ink-800/80 font-mono text-[11px] text-accent-soft hover:border-accent-soft/60"
                          title={`Open commit ${c.sha} on GitHub`}
                        >
                          {c.shortSha} <Icon name="externalLink" className="ml-1 inline h-3 w-3" />
                        </a>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            ))}
            {groupedCommits.length === 0 && (
              <div className="py-6 text-center text-sm text-slate-400">
                {q ? 'No commits match your filter.' : 'No commits found.'}
              </div>
            )}
          </div>
        ) : (
          <div className="mt-3 space-y-3">
            {filteredReleases.map((r) => (
              <div key={r.id} className="rounded-xl border border-ink-800 bg-ink-900/50 p-3.5 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="badge border border-accent-soft/40 bg-accent-soft/15 font-mono text-xs text-accent-soft">
                      {r.tag}
                    </span>
                    <span className="text-sm font-semibold text-slate-100">{r.name || r.tag}</span>
                    {r.prerelease && (
                      <span className="badge border border-amber-500/30 bg-amber-500/10 text-[10px] text-amber-300">
                        Pre-release
                      </span>
                    )}
                  </div>
                  <div className="flex items-center gap-2 text-xs text-slate-400">
                    {r.publishedAt && <span>{formatExactTimestamp(r.publishedAt)}</span>}
                    <a
                      href={r.url}
                      target="_blank"
                      rel="noreferrer"
                      className="btn-ghost px-2 py-0.5 text-xs"
                    >
                      GitHub <Icon name="externalLink" className="h-3 w-3" />
                    </a>
                  </div>
                </div>
                {r.body && (
                  <pre className="whitespace-pre-wrap break-words rounded-lg border border-ink-800/80 bg-ink-950/50 p-2.5 font-sans text-xs leading-relaxed text-slate-300">
                    {r.body}
                  </pre>
                )}
              </div>
            ))}
            {filteredReleases.length === 0 && (
              <div className="rounded-xl border border-dashed border-ink-700 bg-ink-900/30 p-5 text-center text-sm text-slate-400">
                {q
                  ? 'No releases match your filter.'
                  : 'No GitHub Releases published yet — switch to the Commits tab to view every live change automatically.'}
              </div>
            )}
          </div>
        )}
      </Section>
    </div>
  );
}

type UpdatesTabKey = 'update' | 'changelog' | 'history';

function UpdatesView({
  notify,
  activeTab,
  onTabChange,
  onNavigate,
  onAskAi
}: {
  notify: Notify;
  activeTab?: string;
  onTabChange?: (tab: UpdatesTabKey) => void;
  onNavigate: (v: ViewKey, extra?: Partial<Omit<RouteState, 'view'>>) => void;
  onAskAi?: (prompt: string) => void;
}) {
  const [localTab, setLocalTab] = useState<UpdatesTabKey>('update');
  const normalizedTab: UpdatesTabKey = activeTab === 'changelog'
    ? 'changelog'
    : activeTab === 'history'
      ? 'history'
      : activeTab === 'update' || activeTab === 'self-update'
        ? 'update'
        : localTab;
  const setTab = (next: UpdatesTabKey) => {
    setLocalTab(next);
    onTabChange?.(next);
  };

  const [historyEntries, setHistoryEntries] = useState<UpdateHistoryEntry[]>([]);
  const [historyTargetKind, setHistoryTargetKind] = useState<'' | 'stack' | 'self' | 'container'>('');
  const [historyDateWindow, setHistoryDateWindow] = useState<'24h' | '7d' | '30d' | 'all'>('7d');
  const [historyFilter, setHistoryFilter] = useState('');

  const loadHistory = useCallback(async () => {
    try {
      const from = historyDateWindow === 'all'
        ? undefined
        : new Date(Date.now() - (historyDateWindow === '24h' ? 86_400_000 : historyDateWindow === '7d' ? 7 * 86_400_000 : 30 * 86_400_000)).toISOString();
      const rows = await api.updateHistory({
        targetKind: historyTargetKind || undefined,
        filter: historyFilter.trim() || undefined,
        from,
        limit: 200
      });
      setHistoryEntries(rows);
    } catch {
      /* ignore */
    }
  }, [historyTargetKind, historyDateWindow, historyFilter]);

  useEffect(() => {
    if (normalizedTab === 'history') void loadHistory();
  }, [normalizedTab, loadHistory]);

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Platform"
        title="App Updates"
        icon="download"
        subtitle="Check for new DockManager versions, install or roll back in 1 click, and track live GitHub changes."
        info="DockManager checks Docker Hub for newer images, preserves rollback images automatically, and streams commits & releases directly from GitHub."
        actions={
          <button
            type="button"
            className="btn-ghost text-xs"
            onClick={() => onNavigate('settings', { tab: 'webhooks' })}
          >
            <Icon name="bell" className="h-4 w-4" /> Update Alerts
          </button>
        }
      />

      <Tabs
        value={normalizedTab}
        onChange={setTab}
        tabs={[
          { key: 'update', label: 'App Update', icon: 'download' },
          { key: 'changelog', label: 'Changelog', icon: 'gitBranch' },
          { key: 'history', label: 'Update History', icon: 'history' }
        ]}
      />

      {normalizedTab === 'update' ? (
        <div className="space-y-4">
          <RecommendationsBar
            view="updates"
            onNavigate={(v) => {
              if (v === 'updates') setTab('update');
              else onNavigate(v);
            }}
            onAskAi={onAskAi}
          />
          <SelfUpdateSection notify={notify} />
        </div>
      ) : normalizedTab === 'changelog' ? (
        <ChangelogSection notify={notify} />
      ) : (
        <Section
          title="Complete Update & Rollback Timeline"
          description="Every update check, applied image pull, 25-second health guard rollback, and superseded image cleanup across stacks and DockManager itself."
          actions={
            <div className="flex w-full flex-wrap items-center gap-2 sm:w-auto">
              <select
                value={historyTargetKind}
                onChange={(e) => setHistoryTargetKind(e.target.value as '' | 'stack' | 'self' | 'container')}
                className="input min-w-[7.5rem] flex-1 py-1 text-xs sm:w-36 sm:flex-none"
                aria-label="Filter update target type"
              >
                <option value="">All targets</option>
                <option value="self">DockManager Self</option>
                <option value="stack">Stacks</option>
                <option value="container">Containers</option>
              </select>
              <select
                value={historyDateWindow}
                onChange={(e) => setHistoryDateWindow(e.target.value as '24h' | '7d' | '30d' | 'all')}
                className="input min-w-[7rem] flex-1 py-1 text-xs sm:w-28 sm:flex-none"
                aria-label="Filter update date range"
              >
                <option value="24h">Last 24h</option>
                <option value="7d">Last 7 days</option>
                <option value="30d">Last 30 days</option>
                <option value="all">All dates</option>
              </select>
              <input
                value={historyFilter}
                onChange={(e) => setHistoryFilter(e.target.value)}
                placeholder="Search stack, image ID, tag…"
                className="input w-full py-1 text-xs sm:w-56"
              />
            </div>
          }
        >
          <UpdateTimeline showTarget entries={historyEntries} />
        </Section>
      )}
    </div>
  );
}

function AuditLogsView({
  notify,
  activeTab,
  onTabChange,
  routeCategory,
  routeTarget,
  onFilterRouteChange,
  onAskAi,
  onOpenUpdates
}: {
  notify: Notify;
  activeTab?: string;
  onTabChange?: (tab: AuditTabKey) => void;
  routeCategory?: string;
  routeTarget?: string;
  onFilterRouteChange?: (category?: string, target?: string) => void;
  onAskAi?: (prompt: string) => void;
  onOpenUpdates?: (tab?: UpdatesTabKey) => void;
}) {
  useEffect(() => {
    if (activeTab === 'self-update') onOpenUpdates?.('update');
    else if (activeTab === 'changelog') onOpenUpdates?.('changelog');
  }, [activeTab, onOpenUpdates]);

  const [localSubTab, setLocalSubTab] = useState<AuditTabKey>('audit');
  const validSubTabs: readonly AuditTabKey[] = ['audit', 'updates'];
  const subTab: AuditTabKey = activeTab && (validSubTabs as readonly string[]).includes(activeTab)
    ? (activeTab as AuditTabKey)
    : localSubTab;
  const setSubTab = (next: AuditTabKey) => {
    setLocalSubTab(next);
    onTabChange?.(next);
  };
  const [events, setEvents] = useState<AuditLogEntry[]>([]);
  const [totalCount, setTotalCount] = useState(0);
  const [facets, setFacets] = useState<{ total: number; failures: number; byActor: Record<string, number> }>({
    total: 0, failures: 0, byActor: {}
  });
  const [categories, setCategories] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [pageSize] = useState(100);
  const [actorFilter, setActorFilter] = useState<'all' | 'webui' | 'mcp' | 'container' | 'updater' | 'cli' | 'system'>('all');
  const [categoryFilter, setCategoryFilter] = useState<string>(routeCategory ?? '');
  const [targetFilter, setTargetFilter] = useState<string>(routeTarget ?? '');
  const [statusFilter, setStatusFilter] = useState<'all' | 'ok' | 'fail'>('all');
  const [dateWindow, setDateWindow] = useState<'24h' | '7d' | '30d' | 'all'>('24h');
  const [queryInput, setQueryInput] = useState('');
  const [debouncedQuery, setDebouncedQuery] = useState('');
  const [expandedId, setExpandedId] = useState<number | null>(null);
  const [refresh, setRefresh] = usePersistentState<number>('ehdm.refresh.audit', 30);

  // Updates & Rollbacks history tab state
  const [updateEntries, setUpdateEntries] = useState<UpdateHistoryEntry[]>([]);
  const [updateFilterInput, setUpdateFilterInput] = useState('');
  const [updateTargetKind, setUpdateTargetKind] = useState<'' | 'stack' | 'self' | 'container'>('');
  const [updateDateWindow, setUpdateDateWindow] = useState<'24h' | '7d' | '30d' | 'all'>('24h');

  useEffect(() => {
    setCategoryFilter(routeCategory ?? '');
    setTargetFilter(routeTarget ?? '');
  }, [routeCategory, routeTarget]);

  useEffect(() => {
    const t = window.setTimeout(() => setDebouncedQuery(queryInput.trim()), 250);
    return () => window.clearTimeout(t);
  }, [queryInput]);

  const fromIso = useMemo(() => {
    if (dateWindow === 'all') return undefined;
    const hours = dateWindow === '24h' ? 24 : dateWindow === '7d' ? 24 * 7 : 24 * 30;
    return new Date(Date.now() - hours * 3600 * 1000).toISOString();
  }, [dateWindow]);

  const queryParams = useMemo(
    () => ({
      limit: pageSize,
      actor: actorFilter === 'all' ? undefined : actorFilter,
      category: categoryFilter || undefined,
      target: targetFilter || undefined,
      filter: debouncedQuery || undefined,
      success: statusFilter === 'all' ? undefined : statusFilter === 'ok',
      from: fromIso
    }),
    [pageSize, actorFilter, categoryFilter, targetFilter, debouncedQuery, statusFilter, fromIso]
  );

  const load = useCallback(async () => {
    try {
      const res = await api.auditQuery({ ...queryParams, offset: 0 });
      setEvents(res.items);
      setTotalCount(res.total);
      setFacets(res.facets);
      if (res.categories.length > 0) setCategories(res.categories);
    } catch (e) {
      notify((e as Error).message, 'error');
    } finally {
      setLoading(false);
    }
  }, [queryParams, notify]);

  const loadMore = async () => {
    setLoadingMore(true);
    try {
      const res = await api.auditQuery({ ...queryParams, offset: events.length });
      setEvents((prev) => {
        const seen = new Set(prev.map((x) => x.id));
        return [...prev, ...res.items.filter((x) => !seen.has(x.id))];
      });
      setTotalCount(res.total);
    } catch (e) {
      notify((e as Error).message, 'error');
    } finally {
      setLoadingMore(false);
    }
  };

  const updateFromIso = useMemo(() => {
    if (updateDateWindow === 'all') return undefined;
    const hours = updateDateWindow === '24h' ? 24 : updateDateWindow === '7d' ? 24 * 7 : 24 * 30;
    return new Date(Date.now() - hours * 3600 * 1000).toISOString();
  }, [updateDateWindow]);

  const loadUpdates = useCallback(async () => {
    try {
      const list = await api.updateHistory({
        targetKind: updateTargetKind || undefined,
        filter: updateFilterInput.trim() || undefined,
        from: updateFromIso,
        limit: 150
      });
      setUpdateEntries(list);
    } catch (e) {
      notify((e as Error).message, 'error');
    }
  }, [updateTargetKind, updateFilterInput, updateFromIso, notify]);

  useEffect(() => {
    if (subTab === 'audit') void load();
    else if (subTab === 'updates') void loadUpdates();
  }, [subTab, load, loadUpdates]);

  const auditPageVisible = usePageVisible();

  useEffect(() => {
    if (!auditPageVisible || refresh <= 0 || subTab === 'self-update' || subTab === 'changelog') return undefined;
    // Live SSE already streams new audit events; only poll when on the updates tab so audit pagination isn't wiped.
    if (subTab === 'audit') return undefined;
    const timer = window.setInterval(() => {
      if (subTab === 'updates') void loadUpdates();
    }, refresh * 1000);
    return () => window.clearInterval(timer);
  }, [subTab, loadUpdates, refresh, auditPageVisible]);

  useEventSource<AuditLogEntry>(subTab === 'audit' ? '/api/events/stream' : null, (entry) => {
    if (actorFilter !== 'all' && entry.actor.toLowerCase() !== actorFilter) return;
    if (statusFilter === 'ok' && !entry.success) return;
    if (statusFilter === 'fail' && entry.success) return;
    if (categoryFilter && entry.category && entry.category !== categoryFilter) return;
    if (targetFilter && !(entry.target ?? '').toLowerCase().includes(targetFilter.toLowerCase())) return;
    if (debouncedQuery) {
      const blob = `${entry.actor} ${entry.actorDetail ?? ''} ${entry.action} ${entry.target ?? ''} ${entry.detail ?? ''}`.toLowerCase();
      if (!blob.includes(debouncedQuery.toLowerCase())) return;
    }
    setEvents((prev) => {
      const existed = prev.some((item) => item.id === entry.id);
      if (!existed) setTotalCount((n) => n + 1);
      return [entry, ...prev.filter((item) => item.id !== entry.id)].slice(0, 1000);
    });
  });

  const updaterCount = facets.byActor.Updater ?? facets.byActor.updater ?? 0;
  const webUiCount = facets.byActor.WebUi ?? facets.byActor.webui ?? 0;
  const mcpCount = facets.byActor.Mcp ?? facets.byActor.mcp ?? 0;

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Observability"
        title="Activity Log"
        icon="scrollText"
        subtitle="Audit logs across Web UI, MCP agents, auto-updater, CLI, and update history."
        info="Every server mutation records its actor, exact timestamp, category, target, and self-explained summary in SQLite WAL."
        actions={
          <>
            {onOpenUpdates && (
              <button type="button" className="btn-ghost text-xs" onClick={() => onOpenUpdates('update')}>
                <Icon name="download" className="h-4 w-4" /> App Updates
              </button>
            )}
            <RefreshControl value={refresh} onChange={(next) => { setRefresh(next); if (next > 0) void (subTab === 'audit' ? load() : loadUpdates()); }} />
            {subTab === 'audit' && (
              <>
                <a href={api.auditExportUrl('csv', queryParams)} download="dockmanager-audit.csv" className="btn-ghost text-xs">
                  <Icon name="fileSpreadsheet" className="h-4 w-4" /> CSV
                </a>
                <a href={api.auditExportUrl('jsonl', queryParams)} download="dockmanager-audit.jsonl" className="btn-ghost text-xs">
                  <Icon name="download" className="h-4 w-4" /> JSONL
                </a>
              </>
            )}
          </>
        }
      />

      <Tabs
        value={subTab}
        onChange={setSubTab}
        tabs={[
          { key: 'audit', label: 'Audit Log', icon: 'scrollText', badge: facets.total },
          { key: 'updates', label: 'Update History', icon: 'history' }
        ]}
      />

      {subTab === 'audit' ? (
        <>
          <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3 lg:grid-cols-5">
            <StatTile compact label="Total logged" value={formatNumber(facets.total)} icon="activity" active={actorFilter === 'all' && statusFilter === 'all'} onClick={() => { setActorFilter('all'); setStatusFilter('all'); }} />
            <StatTile compact label="Web UI users" value={formatNumber(webUiCount)} icon="users" active={actorFilter === 'webui'} onClick={() => { setActorFilter('webui'); setStatusFilter('all'); }} />
            <StatTile compact label="MCP agents" value={formatNumber(mcpCount)} icon="key" active={actorFilter === 'mcp'} onClick={() => { setActorFilter('mcp'); setCategoryFilter(''); setStatusFilter('all'); }} />
            <StatTile compact label="Auto-Updater" value={formatNumber(updaterCount)} icon="refreshCw" active={actorFilter === 'updater'} onClick={() => { setActorFilter('updater'); setStatusFilter('all'); }} />
            <StatTile
              compact
              label="Failed actions"
              value={formatNumber(facets.failures)}
              icon="alertTriangle"
              tone={facets.failures > 0 ? 'warn' : 'ok'}
              active={statusFilter === 'fail'}
              onClick={() => { setActorFilter('all'); setStatusFilter('fail'); }}
            />
          </div>

          <div className="card space-y-3 dense-card">
            <div className="flex flex-wrap items-center gap-2">
              <div className="flex max-w-full items-center gap-1.5 overflow-x-auto no-scrollbar pb-0.5 sm:flex-wrap">
                {([
                  ['all', 'All'],
                  ['webui', 'Users'],
                  ['mcp', 'MCP'],
                  ['container', 'Containers'],
                  ['updater', 'Auto-Updater'],
                  ['cli', 'CLI'],
                  ['system', 'System']
                ] as const).map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    onClick={() => setActorFilter(key)}
                    className={classNames(
                      'shrink-0 whitespace-nowrap rounded-full border px-3 py-1 text-xs transition-colors',
                      actorFilter === key ? 'border-accent-soft/60 bg-accent-muted/40 text-white font-medium' : 'border-ink-800 bg-ink-900/60 text-slate-400 hover:text-slate-200'
                    )}
                  >
                    {label}
                  </button>
                ))}
              </div>

              <div className="flex w-full flex-wrap items-center gap-2 sm:ml-auto sm:w-auto">
                <select
                  className="input w-full py-1 text-xs sm:w-44"
                  value={categoryFilter}
                  onChange={(e) => {
                    const next = e.target.value;
                    setCategoryFilter(next);
                    onFilterRouteChange?.(next || undefined, targetFilter || undefined);
                  }}
                  aria-label="Filter by category"
                >
                  <option value="">All categories</option>
                  {categories.map((c) => (
                    <option key={c} value={c}>{c}</option>
                  ))}
                </select>
                <select
                  className="input min-w-[7rem] flex-1 py-1 text-xs sm:w-28 sm:flex-none"
                  value={statusFilter}
                  onChange={(e) => setStatusFilter(e.target.value as 'all' | 'ok' | 'fail')}
                  aria-label="Filter by result"
                >
                  <option value="all">All results</option>
                  <option value="ok">Success</option>
                  <option value="fail">Failed</option>
                </select>
                <select
                  className="input min-w-[7rem] flex-1 py-1 text-xs sm:w-28 sm:flex-none"
                  value={dateWindow}
                  onChange={(e) => setDateWindow(e.target.value as '24h' | '7d' | '30d' | 'all')}
                  aria-label="Filter by date range"
                >
                  <option value="24h">Last 24h</option>
                  <option value="7d">Last 7 days</option>
                  <option value="30d">Last 30 days</option>
                  <option value="all">All dates</option>
                </select>
                <div className="relative w-full min-w-0 sm:w-60">
                  <Icon name="search" className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
                  <input
                    data-search-input
                    className="input w-full py-1 pl-8 text-xs"
                    placeholder="Search all SQLite logs… (/)"
                    value={queryInput}
                    onChange={(e) => setQueryInput(e.target.value)}
                    aria-label="Search audit logs"
                  />
                </div>
              </div>
            </div>

            {targetFilter && (
              <div className="flex flex-wrap items-center gap-2 text-xs text-slate-300">
                <span>Filtered by target:</span>
                <span className="inline-flex max-w-full items-center gap-1 break-all rounded-full border border-accent-soft/50 bg-accent-muted/30 px-2.5 py-0.5 font-mono text-[11px] text-accent">
                  {targetFilter}
                  <button type="button" onClick={() => setTargetFilter('')} aria-label="Clear target filter">
                    <Icon name="x" className="h-3 w-3" />
                  </button>
                </span>
              </div>
            )}

            <div className="space-y-2">
              {events.map((ev) => {
                const isExpanded = expandedId === ev.id;
                return (
                  <div
                    key={`${ev.id}-${ev.timestamp}`}
                    className={classNames(
                      'rounded-lg border p-3 text-xs transition-colors',
                      !ev.success
                        ? 'border-red-900/60 bg-red-950/20'
                        : ev.severity === 'warning'
                          ? 'border-amber-800/50 bg-ink-900/60'
                          : 'border-ink-800 bg-ink-900/50 hover:border-ink-700'
                    )}
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusPill status={ev.success ? 'ok' : 'failed'} />
                      <span className="font-semibold text-slate-100">{ev.title || ev.action}</span>
                      {ev.category && (
                        <span className="rounded bg-ink-800 px-1.5 py-0.5 text-[10px] font-medium text-slate-300">
                          {ev.category}
                        </span>
                      )}
                      <ActorBadge actor={ev.actor} />
                      {ev.actorDetail && <span className="font-medium text-slate-300">{ev.actorDetail}</span>}
                      <span className="ml-auto font-mono text-[11px] tabular-nums text-slate-400" title={ev.timestamp}>
                        {formatExactTimestamp(ev.timestamp)} · {formatRelative(ev.timestamp)}
                      </span>
                    </div>

                    <p className="mt-1.5 break-words text-xs leading-relaxed text-slate-200">
                      {ev.explanation || `${ev.action}${ev.target ? ` on ${ev.target}` : ''}${ev.detail ? ` — ${ev.detail}` : ''}`}
                    </p>

                    <div className="mt-2 flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
                      <span className="font-mono">{ev.action}</span>
                      {(ev.displayTarget || ev.target) && (
                        <span className="max-w-full break-all rounded bg-ink-950/70 px-1.5 py-0.5 font-mono text-slate-300" title={ev.target ?? undefined}>
                          target: {ev.displayTarget || ev.target}
                        </span>
                      )}
                      <div className="ml-auto flex flex-wrap items-center gap-2">
                        {onAskAi && (
                          <button
                            type="button"
                            onClick={() => onAskAi(`Explain this audit log event and suggest next steps if needed: [${formatExactTimestamp(ev.timestamp)}] ${ev.action} target=${ev.displayTarget || ev.target || '-'} actor=${ev.actor}(${ev.actorDetail ?? '-'}) success=${ev.success} detail=${ev.detail ?? '-'}`)}
                            className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] text-accent hover:bg-ink-800"
                          >
                            <Icon name="bot" className="h-3 w-3" /> Ask AI
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => setExpandedId(isExpanded ? null : ev.id)}
                          className="rounded px-2 py-0.5 text-[11px] text-slate-400 hover:bg-ink-800 hover:text-slate-200"
                        >
                          {isExpanded ? 'Hide raw' : 'Details'}
                        </button>
                      </div>
                    </div>

                    {isExpanded && (
                      <pre className="mt-2 overflow-x-auto rounded bg-ink-950/80 p-2 font-mono text-[11px] text-slate-300">
                        {JSON.stringify(ev, null, 2)}
                      </pre>
                    )}
                  </div>
                );
              })}
            </div>

            {!loading && events.length === 0 && (
              <EmptyState icon="activity" title="No matching activity logs" hint="Try widening the date range or clearing search filters." />
            )}

            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-ink-800 pt-2 text-xs text-slate-400">
              <span>Showing {events.length} of {formatNumber(totalCount)} matching events</span>
              {events.length < totalCount && (
                <button type="button" disabled={loadingMore} onClick={() => void loadMore()} className="btn-ghost px-3 py-1 text-xs">
                  {loadingMore ? 'Loading…' : `Load more (${totalCount - events.length} remaining)`}
                </button>
              )}
            </div>
          </div>
        </>
      ) : (
        <Section
          title="Complete Update & Rollback Timeline"
          description="Every update check, applied image pull, 25-second health guard rollback, and superseded image deletion across stacks and DockManager itself."
          actions={
            <div className="flex w-full flex-wrap items-center gap-2 sm:w-auto">
              <select
                value={updateTargetKind}
                onChange={(e) => setUpdateTargetKind(e.target.value as '' | 'stack' | 'self' | 'container')}
                className="input min-w-[7.5rem] flex-1 py-1 text-xs sm:w-36 sm:flex-none"
                aria-label="Filter update target type"
              >
                <option value="">All targets</option>
                <option value="stack">Stacks</option>
                <option value="self">DockManager Self</option>
                <option value="container">Containers</option>
              </select>
              <select
                value={updateDateWindow}
                onChange={(e) => setUpdateDateWindow(e.target.value as '24h' | '7d' | '30d' | 'all')}
                className="input min-w-[7rem] flex-1 py-1 text-xs sm:w-28 sm:flex-none"
                aria-label="Filter update date range"
              >
                <option value="24h">Last 24h</option>
                <option value="7d">Last 7 days</option>
                <option value="30d">Last 30 days</option>
                <option value="all">All dates</option>
              </select>
              <input
                value={updateFilterInput}
                onChange={(e) => setUpdateFilterInput(e.target.value)}
                placeholder="Search stack, image ID, tag…"
                className="input w-full py-1 text-xs sm:w-56"
              />
            </div>
          }
        >
          <UpdateTimeline showTarget entries={updateEntries} />
        </Section>
      )}
    </div>
  );
}

function StacksView({
  activeHost,
  notify,
  inspect,
  openTerminal,
  requestedStack,
  onStackSelected,
  onNavigate,
  onAskAi,
  onOpenAudit
}: {
  activeHost?: number;
  notify: Notify;
  inspect: (id: string, name?: string, tab?: InspectorTab) => void;
  openTerminal: OpenTerminal;
  requestedStack?: string | null;
  onStackSelected?: (name: string | null) => void;
  onNavigate: (v: ViewKey, extra?: Partial<Omit<RouteState, 'view'>>) => void;
  onAskAi: (prompt?: string) => void;
  onOpenAudit: (opts?: AuditFilterRequest) => void;
}) {
  const [stacks, setStacks] = useState<StackSummary[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [yaml, setYaml] = useState('');
  const [original, setOriginal] = useState('');
  const [envText, setEnvText] = useState('');
  const [originalEnv, setOriginalEnv] = useState('');
  const [editorTab, setEditorTab] = useState<'yaml' | 'diff' | 'env' | 'history'>('yaml');
  const [editorOpen, setEditorOpen] = useState(false);
  const [yamlHistory, setYamlHistory] = useState<StackYamlRevision[]>([]);
  const [yamlCurrentHash, setYamlCurrentHash] = useState<string | null>(null);
  const [yamlHistoryLoading, setYamlHistoryLoading] = useState(false);
  const [yamlHistoryBusy, setYamlHistoryBusy] = useState(false);
  const [secrets, setSecrets] = useState<StackSecretMeta[]>([]);
  const [secretName, setSecretName] = useState('');
  const [secretValue, setSecretValue] = useState('');
  const [secretScope, setSecretScope] = useState<'stack' | 'global'>('stack');
  const [savingSecret, setSavingSecret] = useState(false);
  const [vaultSecretNames, setVaultSecretNames] = useState<string[]>([]);
  const [newDraftYaml, setNewDraftYaml] = useState('');
  const [moveModal, setMoveModal] = useState<{
    open: boolean;
    target: 'selected' | 'converter' | 'new_draft';
    stackName?: string;
    yaml: string;
    env: string;
    isExisting: boolean;
  } | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [pendingSwitch, setPendingSwitch] = useState<string | null>(null);
  const [newOpen, setNewOpen] = useState(false);
  const [importOpen, setImportOpen] = useState(false);
  const [templatesOpen, setTemplatesOpen] = useState(false);
  const [stackLogsOpen, setStackLogsOpen] = useState(false);
  const [newName, setNewName] = useState('');
  const [importName, setImportName] = useState('');
  const [importUrl, setImportUrl] = useState('');
  const [converterInput, setConverterInput] = useState('docker run -d --name web -p 8080:80 -e TZ=UTC nginx:latest');
  const [converterOutput, setConverterOutput] = useState('');
  const [k8sOutput, setK8sOutput] = useState('');
  const [saveOutputOpen, setSaveOutputOpen] = useState(false);
  const [saveOutputName, setSaveOutputName] = useState('');
  const [refresh, setRefresh] = usePersistentState<number>('ehdm.refresh.stacks', 30);
  const [stats, setStats] = useState<StackStats | null>(null);
  const [stackHistory, setStackHistory] = useState<UpdateHistoryEntry[]>([]);
  const [stackRollbackImages, setStackRollbackImages] = useState<RetainedImageInfo[]>([]);
  const [lastCheckResult, setLastCheckResult] = useState<StackUpdateCheckResult | null>(null);
  const [rollbackBusy, setRollbackBusy] = useState(false);
  const [serverIssues, setServerIssues] = useState<YamlIssue[]>([]);
  const [validation, setValidation] = useState<{ valid: boolean; name?: string | null; serviceCount: number } | null>(null);

  const loadUpdateHistory = useCallback((name: string) => {
    api.stackUpdateHistory(name, activeHost, 40)
      .then((res) => {
        setStackHistory(res.history ?? []);
        setStackRollbackImages(res.rollbackImages ?? []);
      })
      .catch(() => {
        setStackHistory([]);
        setStackRollbackImages([]);
      });
  }, [activeHost]);

  const dirty = selected !== null && (yaml !== original || envText !== originalEnv);

  const validateYaml = useCallback((next: string) => {
    api.validateStack(next)
      .then((result) => {
        setServerIssues(result.issues);
        setValidation({ valid: result.valid, name: result.name, serviceCount: result.serviceCount });
      })
      .catch(() => undefined);
  }, []);

  const loadSecrets = useCallback((stackName: string) => {
    api.stackSecrets(stackName).then(setSecrets).catch(() => setSecrets([]));
    api.vault.list().then((items) => setVaultSecretNames(Array.from(new Set(items.map((i) => i.name))))).catch(() => undefined);
  }, []);

  const loadYamlHistory = useCallback((stackName: string) => {
    setYamlHistoryLoading(true);
    api.stackYamlHistory(stackName, 50)
      .then((res) => {
        setYamlHistory(res.revisions ?? []);
        setYamlCurrentHash(res.currentHash ?? null);
      })
      .catch(() => {
        setYamlHistory([]);
        setYamlCurrentHash(null);
      })
      .finally(() => setYamlHistoryLoading(false));
  }, []);

  const load = useCallback(() => {
    api.stacks(activeHost).then(setStacks).catch((e) => notify((e as Error).message, 'error'));
  }, [activeHost, notify]);

  const stacksPageVisible = usePageVisible();

  useEffect(() => {
    if (stacksPageVisible) load();
    if (!stacksPageVisible || refresh <= 0) return undefined;
    const timer = window.setInterval(load, refresh * 1000);
    return () => window.clearInterval(timer);
  }, [load, refresh, stacksPageVisible]);

  const openNow = useCallback(
    async (name: string, options?: { expandEditor?: boolean; syncUrl?: boolean }) => {
      try {
        const result = await api.stack(name);
        setSelected(name);
        if (options?.syncUrl !== false) onStackSelected?.(name);
        setYaml(result.yaml);
        setOriginal(result.yaml);
        setEnvText(result.env ?? '');
        setOriginalEnv(result.env ?? '');
        setEditorTab('yaml');
        setEditorOpen(Boolean(options?.expandEditor));
        setServerIssues([]);
        setLastCheckResult(null);
        api.stackStats(name, activeHost).then(setStats).catch(() => setStats(null));
        loadUpdateHistory(name);
        loadSecrets(name);
        loadYamlHistory(name);
        validateYaml(result.yaml);
      } catch (error) {
        notify((error as Error).message, 'error');
      }
    },
    [activeHost, loadSecrets, loadUpdateHistory, loadYamlHistory, notify, onStackSelected, validateYaml]
  );

  const requestOpen = useCallback(
    (name: string) => {
      if (name === selected) return;
      if (dirty) {
        setPendingSwitch(name);
        return;
      }
      void openNow(name);
    },
    [dirty, openNow, selected]
  );

  useEffect(() => {
    if (selected) {
      api.stackStats(selected, activeHost).then(setStats).catch(() => setStats(null));
      loadUpdateHistory(selected);
    }
  }, [activeHost, selected, loadUpdateHistory]);

  useEffect(() => {
    if (requestedStack && requestedStack !== selected) {
      void openNow(requestedStack, { syncUrl: false });
    }
  }, [requestedStack, selected, openNow]);

  const runStackOp = async (label: string, fn: () => Promise<unknown>, successMsg: string) => {
    setBusyAction(label);
    try {
      const res = await fn();
      if (res && typeof res === 'object' && 'success' in res && (res as { success?: boolean; error?: string }).success === false) {
        throw new Error((res as { error?: string }).error || 'Operation failed.');
      }
      load();
      if (selected) {
        api.stackStats(selected, activeHost).then(setStats).catch(() => undefined);
        loadUpdateHistory(selected);
      }
      notify(successMsg, 'success');
    } catch (error) {
      notify((error as Error).message, 'error');
    } finally {
      setBusyAction(null);
    }
  };

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Workloads"
        title="Compose stacks"
        icon="layers"
        subtitle="Compose files and .env stored on disk so manual docker compose stays compatible."
        info="Each stack is a compose.yaml plus an optional .env and encrypted Vault secrets (${VAULT:NAME}). Deploy recreates only services whose image changed on the selected Docker host."
        actions={
          <>
            <RefreshControl value={refresh} onChange={(next) => { setRefresh(next); if (next > 0) load(); }} />
            <button className="btn-ghost" onClick={() => setTemplatesOpen(true)}><Icon name="template" className="h-4 w-4" /> <span className="hidden sm:inline">Templates</span></button>
            <button className="btn-ghost" onClick={() => setImportOpen(true)}><Icon name="download" className="h-4 w-4" /> <span className="hidden sm:inline">Import URL</span></button>
            <button
              className="btn-primary"
              onClick={() => {
                setNewName('');
                setNewDraftYaml('services:\n  app:\n    image: nginx:latest\n    ports:\n      - "8080:80"\n');
                setNewOpen(true);
              }}
            >
              <Icon name="plus" className="h-4 w-4" /> New stack
            </button>
          </>
        }
      />

      <div className="grid gap-4 lg:h-[calc(100dvh-11.5rem)] lg:grid-cols-[290px_1fr]">
        <div className={classNames('card space-y-2 p-2.5 lg:h-full lg:overflow-y-auto', selected && 'hidden lg:block')}>
          {stacks.map((stack) => {
            const stateMeta = stackStateMeta(stack.state);
            const active = selected === stack.name;
            return (
              <button
                key={stack.name}
                type="button"
                onClick={() => requestOpen(stack.name)}
                className={classNames(
                  'w-full rounded-xl border px-3 py-2.5 text-left text-sm transition-all',
                  active
                    ? 'border-accent/45 bg-gradient-to-r from-sky-500/18 to-violet-500/12 shadow-[0_0_16px_rgba(56,189,248,0.12)]'
                    : 'border-ink-700/45 bg-ink-950/30 hover:border-ink-600/80 hover:bg-ink-800/45'
                )}
              >
                <div className="flex items-center gap-2">
                  <Icon name="layers" className="h-4 w-4 shrink-0 text-slate-400" />
                  <span className="min-w-0 flex-1 truncate font-medium text-slate-100">{stack.name}</span>
                  <div className="flex shrink-0 items-center gap-1.5">
                    {stack.hasContainerIssues && (
                      <span
                        title={stack.containerIssueSummary ? `Container issue: ${stack.containerIssueSummary}` : 'Container has issues'}
                        aria-label={stack.containerIssueSummary ? `Container issue: ${stack.containerIssueSummary}` : 'Container has issues'}
                        className="inline-flex text-amber-400"
                      >
                        <Icon name="alertTriangle" className="h-3.5 w-3.5" />
                      </span>
                    )}
                    {stack.lastError && (
                      <span title={stack.lastError} aria-label={`Error: ${stack.lastError}`} className="inline-flex text-red-400">
                        <Icon name="circleAlert" className="h-3.5 w-3.5" />
                      </span>
                    )}
                    {stack.autoUpdateEnabled && (
                      <span
                        title={`Auto-update: ${intervalHuman(stack.autoUpdateIntervalMinutes)}`}
                        aria-label={`Auto-update enabled (${intervalHuman(stack.autoUpdateIntervalMinutes)})`}
                        className="inline-flex text-cyan-400"
                      >
                        <Icon name="refreshCw" className="h-3.5 w-3.5" />
                      </span>
                    )}
                    <span title={`Status: ${stack.state}`} aria-label={`Status: ${stack.state}`} className={classNames('inline-flex', stateMeta.className)}>
                      <Icon name={stateMeta.icon} className="h-4 w-4" />
                    </span>
                  </div>
                </div>
                <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 pl-6 text-[11px] text-slate-400">
                  <span>{stack.state}</span>
                  {typeof stack.serviceCount === 'number' && stack.serviceCount > 0 && (
                    <span>· {stack.serviceCount} {stack.serviceCount === 1 ? 'service' : 'services'}</span>
                  )}
                  <span>· {stack.lastDeployedAt ? `deployed ${formatRelative(stack.lastDeployedAt)}` : 'not deployed'}</span>
                  {stack.updateCount > 0 && (
                    <span>· {stack.updateCount} {stack.updateCount === 1 ? 'update' : 'updates'}</span>
                  )}
                  {stack.rollbackCount > 0 && (
                    <span className="text-amber-400">· {stack.rollbackCount} {stack.rollbackCount === 1 ? 'rollback' : 'rollbacks'}</span>
                  )}
                </div>
                {stack.containerIssueSummary && (
                  <div className="mt-0.5 truncate pl-6 text-[11px] text-amber-400" title={stack.containerIssueSummary}>
                    {stack.containerIssueSummary}
                  </div>
                )}
                {stack.lastError && (
                  <div className="mt-0.5 truncate pl-6 text-[11px] text-red-400" title={stack.lastError}>
                    {stack.lastError}
                  </div>
                )}
              </button>
            );
          })}
          {stacks.length === 0 && <div className="p-4 text-sm text-slate-400">No stacks yet. Create one or import a compose file.</div>}
        </div>

        <div className={classNames('min-w-0 space-y-4 lg:h-full lg:overflow-y-auto lg:pr-1', !selected && 'hidden lg:block')}>
          {selected && (
            <div className="glass-chrome sticky top-[54px] z-20 flex items-center gap-2 rounded-2xl border px-2.5 py-2 shadow-lg lg:hidden">
              <button
                type="button"
                className="btn-ghost shrink-0 px-2.5 py-1 text-xs"
                onClick={() => {
                  if (dirty && !window.confirm('Discard unsaved edits?')) return;
                  setSelected(null);
                  onStackSelected?.(null);
                }}
              >
                <Icon name="arrowLeft" className="h-3.5 w-3.5" /> Stacks
              </button>
              <select
                aria-label="Switch stack"
                className="input min-w-0 flex-1 py-1 text-xs"
                value={selected}
                onChange={(e) => {
                  if (e.target.value) requestOpen(e.target.value);
                }}
              >
                {stacks.map((s) => (
                  <option key={s.name} value={s.name}>{s.name} ({s.state})</option>
                ))}
              </select>
            </div>
          )}
          {selected ? (
            <Section
              title={
                <span className="flex flex-wrap items-center gap-2">
                  <span>{selected}</span>
                  {dirty && <span className="badge border border-amber-800/60 bg-amber-950/60 text-amber-300">unsaved</span>}
                </span>
              }
              info="Deploy applies the YAML on the active Docker host. start/stop/restart/down/update map to docker compose subcommands. Use .env & Vault secrets for environment configuration."
            >
              <div className="rounded-lg border border-ink-800 bg-ink-900/40">
                <button
                  type="button"
                  onClick={() => setEditorOpen((v) => !v)}
                  aria-expanded={editorOpen}
                  className="flex w-full items-center gap-2 px-3 py-2 text-left text-xs font-medium text-slate-200 hover:bg-ink-800/40"
                >
                  <Icon name="chevronDown" className={classNames('h-4 w-4 shrink-0 text-slate-400 transition-transform', editorOpen && 'rotate-180')} />
                  <span>Compose &amp; .env editor</span>
                  <span className="ml-auto text-[11px] text-slate-400">{editorOpen ? 'Hide editor' : 'Show editor'}</span>
                </button>
                {editorOpen && (
                  <div className="border-t border-ink-800/80 p-3">
                    <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                      <Tabs
                        value={editorTab}
                        onChange={setEditorTab}
                        tabs={[
                          { key: 'yaml', label: 'Compose YAML', icon: 'file' },
                          { key: 'diff', label: 'Live diff', icon: 'panels' },
                          {
                            key: 'env',
                            label: '.env & Vault secrets',
                            icon: 'key',
                            badge: secrets.length > 0 ? <span className="badge border border-transparent bg-ink-800 text-slate-300">{secrets.length}</span> : undefined
                          },
                          {
                            key: 'history',
                            label: 'YAML history',
                            icon: 'history',
                            badge: yamlHistory.length > 0 ? yamlHistory.length : undefined
                          }
                        ]}
                      />
                      <button
                        type="button"
                        className="btn-ghost px-2.5 py-1 text-xs"
                        onClick={() =>
                          setMoveModal({
                            open: true,
                            target: 'selected',
                            stackName: selected,
                            yaml,
                            env: envText,
                            isExisting: true
                          })
                        }
                      >
                        <Icon name="wand" className="h-3.5 w-3.5" /> Move Env Vars to Vault
                      </button>
                    </div>

              {(() => {
                const plainHints = detectPlaintextEnvHints(yaml, envText);
                if (plainHints.length === 0) return null;
                return (
                  <div className="mb-3 flex flex-wrap items-center gap-2 rounded-lg border border-amber-800/50 bg-amber-950/30 px-3 py-2 text-xs text-amber-200">
                    <Icon name="shieldAlert" className="h-4 w-4 shrink-0 text-amber-400" />
                    <span className="min-w-0 flex-1">
                      Plaintext secret-like env vars detected ({plainHints.join(', ')}). Consider encrypting them in the Vault before saving.
                    </span>
                    <button
                      type="button"
                      className="btn-ghost px-2.5 py-1 text-[11px] text-amber-200 hover:bg-amber-900/40"
                      onClick={() =>
                        setMoveModal({
                          open: true,
                          target: 'selected',
                          stackName: selected,
                          yaml,
                          env: envText,
                          isExisting: true
                        })
                      }
                    >
                      Move to Vault
                    </button>
                  </div>
                );
              })()}

              {editorTab === 'diff' && (
                <pre className="max-h-96 overflow-auto rounded-lg bg-ink-950 p-3 font-mono text-xs">
                  {diffLines(original, yaml).map((line, index) => (
                    <div
                      key={index}
                      className={classNames(
                        line.type === 'add' && 'bg-emerald-950/40 text-emerald-300',
                        line.type === 'del' && 'bg-red-950/40 text-red-300',
                        line.type === 'same' && 'text-slate-400'
                      )}
                    >
                      {line.type === 'add' ? '+ ' : line.type === 'del' ? '- ' : '  '}
                      {line.text}
                    </div>
                  ))}
                </pre>
              )}

              {editorTab === 'yaml' && (
                <YamlEditor
                  value={yaml}
                  onChange={setYaml}
                  serverIssues={serverIssues}
                  vaultSecretNames={vaultSecretNames}
                  validate={validateYaml}
                  onSave={async () => {
                    if (!selected) return;
                    try {
                      await api.saveStack(selected, { yaml, env: envText });
                      setOriginal(yaml);
                      setOriginalEnv(envText);
                      load();
                      loadYamlHistory(selected);
                      notify(`Saved ${selected}`, 'success');
                    } catch (err) {
                      notify((err as Error).message, 'error');
                    }
                  }}
                  className="h-96"
                  ariaLabel="Compose YAML for this stack"
                  placeholder="name: my-stack&#10;services:&#10;  app:&#10;    image: nginx:alpine"
                />
              )}

              {editorTab === 'env' && (
                <div className="space-y-4">
                  <Field
                    label={`Stack .env (/data/stacks/${selected}/.env)`}
                    hint="One KEY=VALUE per line. Reference encrypted secrets with ${VAULT:SECRET_NAME}. Saved together with compose.yaml."
                  >
                    <textarea
                      className="input h-44 font-mono text-xs"
                      value={envText}
                      onChange={(e) => setEnvText(e.target.value)}
                      placeholder={'TZ=UTC\nDB_PASSWORD=${VAULT:DB_PASSWORD}'}
                      spellCheck={false}
                    />
                  </Field>

                  <div className="rounded-lg border border-ink-800 bg-ink-900/50 p-3 space-y-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <Icon name="lock" className="h-4 w-4 text-accent" />
                      <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-200">Encrypted Vault secrets</h4>
                      <InfoTip label="Vault secrets">
                        Secrets are encrypted at rest with AES-256-GCM and injected into containers in memory only.
                        Values are write-only and never returned to the browser. Stack-scoped secrets override global
                        secrets of the same name for this stack.
                      </InfoTip>
                      <button
                        type="button"
                        className="btn-ghost ml-auto px-2 py-0.5 text-[11px]"
                        onClick={() => onNavigate('vault')}
                      >
                        <Icon name="vault" className="h-3.5 w-3.5" /> Open full Vault
                      </button>
                    </div>
                    <div className="grid gap-2 sm:grid-cols-[1fr_1fr_auto_auto]">
                      <input
                        className="input font-mono text-xs"
                        placeholder="SECRET_NAME"
                        value={secretName}
                        onChange={(e) => setSecretName(e.target.value)}
                        aria-label="Vault secret name"
                        autoCapitalize="none"
                        spellCheck={false}
                      />
                      <input
                        className="input font-mono text-xs"
                        type="password"
                        placeholder="Secret value (write-only)"
                        value={secretValue}
                        onChange={(e) => setSecretValue(e.target.value)}
                        aria-label="Vault secret value"
                      />
                      <select
                        className="input text-xs"
                        value={secretScope}
                        onChange={(e) => setSecretScope(e.target.value as 'stack' | 'global')}
                        aria-label="Secret scope"
                      >
                        <option value="stack">This stack ({selected})</option>
                        <option value="global">Global</option>
                      </select>
                      <button
                        type="button"
                        className="btn-primary px-3 py-1.5 text-xs"
                        disabled={savingSecret || !secretName.trim() || !secretValue}
                        onClick={async () => {
                          setSavingSecret(true);
                          try {
                            await api.saveSecret(secretName.trim(), secretValue, secretScope === 'stack' ? selected : undefined);
                            setSecretName('');
                            setSecretValue('');
                            loadSecrets(selected);
                            notify('Secret saved in encrypted vault', 'success');
                          } catch (error) {
                            notify((error as Error).message, 'error');
                          } finally {
                            setSavingSecret(false);
                          }
                        }}
                      >
                        <Icon name={savingSecret ? 'loader' : 'plus'} className={classNames('h-3.5 w-3.5', savingSecret && 'animate-spin')} /> {savingSecret ? 'Saving…' : 'Save secret'}
                      </button>
                    </div>

                    <div className="divide-y divide-ink-800/70 rounded-lg border border-ink-800">
                      {secrets.map((sec) => {
                        const refToken = `\${VAULT:${sec.name}}`;
                        return (
                          <div key={`${sec.scope}-${sec.stack ?? 'g'}-${sec.name}`} className="flex flex-wrap items-center gap-2 px-3 py-2 text-xs">
                            <code className="font-mono text-slate-200">{sec.name}</code>
                            <span className={classNames(
                              'badge border text-[10px]',
                              sec.scope === 'stack'
                                ? 'border-cyan-800/60 bg-cyan-950/60 text-cyan-300'
                                : 'border-ink-700 bg-ink-800 text-slate-300'
                            )}>
                              {sec.scope === 'stack' ? `stack: ${sec.stack}` : 'global'}
                            </span>
                            <div className="ml-auto flex flex-wrap items-center gap-1">
                              <button
                                type="button"
                                className="btn-ghost px-2 py-0.5 text-[11px]"
                                onClick={() => {
                                  setEnvText((prev) => `${prev ? `${prev.replace(/\n$/, '')}\n` : ''}${sec.name}=${refToken}\n`);
                                  notify(`Appended ${sec.name}=${refToken} to .env`, 'success');
                                }}
                                title="Insert into .env"
                              >
                                + .env
                              </button>
                              <button
                                type="button"
                                className="btn-ghost px-2 py-0.5 text-[11px]"
                                onClick={() => {
                                  void navigator.clipboard?.writeText(refToken);
                                  notify(`Copied ${refToken}`, 'success');
                                }}
                                title={`Copy ${refToken}`}
                              >
                                <Icon name="copy" className="h-3 w-3" /> Copy ref
                              </button>
                              <ConfirmButton
                                label="Delete"
                                confirmLabel="Delete secret"
                                onConfirm={async () => {
                                  try {
                                    await api.deleteSecret(sec.name, sec.scope === 'stack' ? sec.stack ?? selected : undefined);
                                    loadSecrets(selected);
                                    notify(`Deleted secret ${sec.name}`, 'success');
                                  } catch (error) {
                                    notify((error as Error).message, 'error');
                                  }
                                }}
                              />
                            </div>
                          </div>
                        );
                      })}
                      {secrets.length === 0 && (
                        <div className="px-3 py-3 text-xs text-slate-400">
                          No vault secrets saved yet. Add one above and reference it as <code>${'{VAULT:NAME}'}</code>.
                        </div>
                      )}
                    </div>
                      </div>
                    </div>
                  )}
                  {editorTab === 'history' && (
                    <StackYamlHistoryPanel
                      stackName={selected}
                      currentYaml={yaml}
                      currentHash={yamlCurrentHash}
                      revisions={yamlHistory}
                      loading={yamlHistoryLoading}
                      busy={yamlHistoryBusy}
                      onRefresh={() => loadYamlHistory(selected)}
                      onLoadIntoEditor={(revYaml, version) => {
                        setYaml(revYaml);
                        setEditorTab('yaml');
                        validateYaml(revYaml);
                        notify(`Loaded v${version} into editor (not saved yet)`);
                      }}
                      onRestore={async (id, deploy) => {
                        setYamlHistoryBusy(true);
                        try {
                          const res = await api.restoreStackYamlRevision(selected, id, deploy, activeHost);
                          setYaml(res.yaml);
                          setOriginal(res.yaml);
                          validateYaml(res.yaml);
                          load();
                          loadYamlHistory(selected);
                          if (deploy) {
                            api.stackStats(selected, activeHost).then(setStats).catch(() => undefined);
                            loadUpdateHistory(selected);
                            if (res.deploy && !res.deploy.success) {
                              notify(res.deploy.error || `Restored v${res.restoredFromVersion}, but deploy failed`, 'error');
                              return;
                            }
                          }
                          notify(
                            deploy
                              ? `Restored YAML from v${res.restoredFromVersion} and deployed ${selected}`
                              : `Restored YAML from v${res.restoredFromVersion} (saved as v${res.currentVersion ?? 'new'})`,
                            'success'
                          );
                        } catch (err) {
                          notify((err as Error).message, 'error');
                        } finally {
                          setYamlHistoryBusy(false);
                        }
                      }}
                      onDelete={async (id) => {
                        setYamlHistoryBusy(true);
                        try {
                          await api.deleteStackYamlRevision(selected, id);
                          loadYamlHistory(selected);
                          notify('Deleted YAML history item', 'success');
                        } catch (err) {
                          notify((err as Error).message, 'error');
                        } finally {
                          setYamlHistoryBusy(false);
                        }
                      }}
                      onClearAll={async () => {
                        setYamlHistoryBusy(true);
                        try {
                          const res = await api.clearStackYamlHistory(selected);
                          loadYamlHistory(selected);
                          notify(`Cleared ${res.deleted} YAML history item(s)`, 'success');
                        } catch (err) {
                          notify((err as Error).message, 'error');
                        } finally {
                          setYamlHistoryBusy(false);
                        }
                      }}
                    />
                  )}
                  </div>
                )}
              </div>

              <div className="mt-3 space-y-2">
                {/* Row 1: Container & image lifecycle */}
                <div className="flex flex-wrap items-center gap-1.5">
                  <button
                    className="btn-primary px-3 py-1.5 text-xs"
                    disabled={busyAction !== null}
                    onClick={() => void runStackOp('deploy', async () => {
                      if (dirty) {
                        await api.saveStack(selected, { yaml, env: envText });
                        setOriginal(yaml);
                        setOriginalEnv(envText);
                        loadYamlHistory(selected);
                      }
                      return api.deployStack(selected, activeHost);
                    }, `Deployed & started ${selected}`)}
                  >
                    <Icon name={busyAction === 'deploy' ? 'loader' : 'rocket'} className={classNames('h-3.5 w-3.5', busyAction === 'deploy' && 'animate-spin')} /> {busyAction === 'deploy' ? 'Deploying…' : 'Deploy'}
                  </button>
                  {(['start', 'stop', 'restart', 'update'] as const).map((action) => (
                    <button
                      key={action}
                      className="btn-ghost px-2.5 py-1.5 text-xs"
                      disabled={busyAction !== null}
                      onClick={() => void runStackOp(action, () => api.stackAction(selected, action, activeHost), `Stack ${selected}: ${action} completed`)}
                    >
                      {busyAction === action && <Icon name="loader" className="h-3.5 w-3.5 animate-spin" />}
                      {busyAction === action ? `${action}…` : action}
                    </button>
                  ))}
                  <ConfirmButton
                    label="down"
                    confirmLabel="Confirm down"
                    busyLabel="Tearing down…"
                    disabled={busyAction !== null}
                    busy={busyAction === 'down'}
                    onConfirm={() => runStackOp('down', () => api.stackAction(selected, 'down', activeHost), `Stack ${selected} torn down`)}
                  />
                </div>

                {/* Row 2: Compose editing, checks, history & danger */}
                <div className="flex flex-wrap items-center gap-1.5 border-t border-ink-800/70 pt-2">
                  <button className="btn-ghost px-2.5 py-1 text-xs" disabled={busyAction !== null} onClick={async () => {
                    const issues = mergeIssues(serverIssues, lintEnums(yaml));
                    const errors = issues.filter((issue) => issue.severity === 'error');
                    if (errors.length > 0) {
                      notify(`Fix ${errors.length} error(s) before saving — line ${errors[0].line}: ${errors[0].message}`, 'error');
                      return;
                    }
                    setBusyAction('save');
                    try {
                      await api.saveStack(selected, { yaml, env: envText });
                      setOriginal(yaml);
                      setOriginalEnv(envText);
                      load();
                      loadYamlHistory(selected);
                      if (selected) api.stackStats(selected, activeHost).then(setStats).catch(() => undefined);
                      notify('Stack and .env saved', 'success');
                    } catch (error) {
                      notify((error as Error).message, 'error');
                    } finally {
                      setBusyAction(null);
                    }
                  }}>
                    <Icon name={busyAction === 'save' ? 'loader' : 'check'} className={classNames('h-3.5 w-3.5', busyAction === 'save' && 'animate-spin')} /> {busyAction === 'save' ? 'Saving…' : 'Save'}
                  </button>
                  <button className="btn-ghost px-2.5 py-1 text-xs" onClick={() => validateYaml(yaml)}>
                    <Icon name="shieldCheck" className="h-3.5 w-3.5" /> Validate
                  </button>
                  <button className="btn-ghost px-2.5 py-1 text-xs" onClick={async () => {
                    try {
                      const result = await api.stack(selected);
                      setYaml(result.yaml);
                      setOriginal(result.yaml);
                      setEnvText(result.env ?? '');
                      setOriginalEnv(result.env ?? '');
                      validateYaml(result.yaml);
                      notify('Reloaded from disk');
                    } catch (error) {
                      notify((error as Error).message, 'error');
                    }
                  }}>
                    <Icon name="refreshCw" className="h-3.5 w-3.5" /> Reload
                  </button>
                  <button
                    type="button"
                    className="btn-ghost px-2.5 py-1 text-xs"
                    disabled={busyAction !== null}
                    onClick={async () => {
                      setBusyAction('check');
                      try {
                        const res = await api.checkStackUpdates(selected, activeHost);
                        setLastCheckResult(res);
                        load();
                        loadUpdateHistory(selected);
                        notify(
                          res.error ? res.error : res.updateAvailable ? `Update available for ${selected}` : `${selected} is up to date`,
                          res.error ? 'error' : res.updateAvailable ? 'info' : 'success'
                        );
                      } catch (e) {
                        notify((e as Error).message, 'error');
                      } finally {
                        setBusyAction(null);
                      }
                    }}
                  >
                    <Icon name={busyAction === 'check' ? 'loader' : 'search'} className={classNames('h-3.5 w-3.5', busyAction === 'check' && 'animate-spin')} /> {busyAction === 'check' ? 'Checking…' : 'Check updates'}
                  </button>
                  <button
                    type="button"
                    className="btn-ghost px-2.5 py-1 text-xs"
                    onClick={() => onOpenAudit({ target: selected, category: 'Updates & Rollbacks', tab: 'audit' })}
                  >
                    <Icon name="history" className="h-3.5 w-3.5" /> View logs
                  </button>
                  <button
                    type="button"
                    className="btn-ghost text-xs"
                    onClick={() => setStackLogsOpen(true)}
                  >
                    <Icon name="scrollText" className="h-3.5 w-3.5" /> Stack logs
                  </button>
                  <button
                    type="button"
                    className="btn-ghost px-2.5 py-1 text-xs"
                    onClick={() => {
                      setEditorOpen(true);
                      setEditorTab('history');
                      loadYamlHistory(selected);
                    }}
                  >
                    <Icon name="history" className="h-3.5 w-3.5" />
                    <span>YAML history</span>
                    {yamlHistory.length > 0 && (
                      <span className="rounded-full bg-ink-800 px-1.5 py-0.5 font-mono text-[10px] font-semibold leading-none text-slate-300">
                        {yamlHistory.length}
                      </span>
                    )}
                  </button>
                  {validation && (
                    <span className="text-[11px] text-slate-400">
                      schema {validation.valid ? 'valid' : 'has errors'} · {validation.serviceCount} service{validation.serviceCount === 1 ? '' : 's'}
                      {validation.name ? ` · project ${validation.name}` : ''}
                    </span>
                  )}
                  <ConfirmButton
                    className="sm:ml-auto"
                    label="Delete stack"
                    confirmLabel="Delete permanently"
                    busyLabel="Deleting…"
                    disabled={busyAction !== null}
                    onConfirm={async () => {
                      try {
                        await api.deleteStack(selected);
                        setSelected(null);
                        onStackSelected?.(null);
                        load();
                        notify('Stack deleted', 'success');
                      } catch (error) {
                        notify((error as Error).message, 'error');
                      }
                    }}
                  />
                </div>
              </div>

              {(() => {
                const summary = stacks.find((s) => s.name === selected);
                if (!summary) return null;
                return (
                  <div className="mt-3 rounded-lg border border-ink-700 bg-ink-900/50 p-3 text-xs">
                    <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold text-slate-200">Update Check, Apply &amp; Image Retention Status</span>
                      <span className="text-[11px] text-slate-400">
                        Old containers removed immediately · Keeping up to {summary.keepRollbackImages ?? 2} rollback image(s)
                      </span>
                    </div>
                    <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
                      <div>
                        <div className="text-[10px] uppercase tracking-wide text-slate-500">Last Update Check</div>
                        <div className="font-mono text-[11px] text-slate-200 tabular-nums">
                          {formatExactTimestamp(lastCheckResult?.checkedAt ?? summary.lastUpdateCheckAt)}
                        </div>
                      </div>
                      <div>
                        <div className="text-[10px] uppercase tracking-wide text-slate-500">Update Existed?</div>
                        <div className="text-[11px] font-medium">
                          {(lastCheckResult ? lastCheckResult.updateAvailable : summary.lastUpdateFound) === true ? (
                            <span className="text-amber-300">Yes (update found)</span>
                          ) : (lastCheckResult ? lastCheckResult.updateAvailable : summary.lastUpdateFound) === false ? (
                            <span className="text-emerald-300">No (up to date)</span>
                          ) : (
                            <span className="text-slate-400">Not checked yet</span>
                          )}
                        </div>
                      </div>
                      <div>
                        <div className="text-[10px] uppercase tracking-wide text-slate-500">Actual Update Applied</div>
                        <div className="font-mono text-[11px] text-slate-200 tabular-nums">
                          {formatExactTimestamp(summary.lastUpdatedAt)}
                        </div>
                      </div>
                      <div>
                        <div className="text-[10px] uppercase tracking-wide text-slate-500">Last Rollback</div>
                        <div className="font-mono text-[11px] text-slate-200 tabular-nums">
                          {formatExactTimestamp(summary.lastRollbackAt)}
                        </div>
                      </div>
                      <div>
                        <div className="text-[10px] uppercase tracking-wide text-slate-500">Previous Image Deleted?</div>
                        <div className="text-[11px]">
                          {summary.lastPreviousImageDeleted === true ? (
                            <span className="font-medium text-amber-300">
                              Yes · {formatExactTimestamp(summary.lastPreviousImageDeletedAt)}
                            </span>
                          ) : summary.lastPreviousImageDeleted === false ? (
                            <span className="text-slate-300">No (retained for rollback)</span>
                          ) : (
                            <span className="text-slate-400">—</span>
                          )}
                        </div>
                      </div>
                    </div>
                  </div>
                );
              })()}

              <div className="mt-3">
                <RecommendationsBar
                  view="stacks"
                  hostId={activeHost}
                  target={selected}
                  onNavigate={onNavigate}
                  onAskAi={(p) => onAskAi(p)}
                />
              </div>

              <StackStatsPanel
                stats={stats}
                activeHost={activeHost}
                inspect={inspect}
                openTerminal={openTerminal}
                notify={notify}
                refresh={() => { if (selected) api.stackStats(selected, activeHost).then(setStats).catch(() => undefined); }}
              />

              {(() => {
                const currentStack = stacks.find((s) => s.name === selected);
                const delaySec = currentStack?.startDelayAfterRebootSeconds ?? 0;
                return (
                  <div className="mt-3 space-y-2">
                    <Expand
                      title="Auto-update schedule & policy"
                      hint={currentStack?.autoUpdateEnabled ? `Enabled (${intervalHuman(currentStack.autoUpdateIntervalMinutes)})` : 'Disabled'}
                      defaultOpen={false}
                    >
                      <AutoUpdateConfig
                        stack={currentStack}
                        onSave={async (payload) => {
                          try {
                            await api.setAutoUpdate(selected, payload);
                            load();
                            loadUpdateHistory(selected);
                            notify('Auto-update saved', 'success');
                          } catch (error) {
                            notify((error as Error).message, 'error');
                          }
                        }}
                      />
                    </Expand>

                    <Expand title={`Update & Rollback History (${stackHistory.length})`} hint="exact check, apply, rollback & image deletion times" defaultOpen={false}>
                      <UpdateTimeline
                        entries={stackHistory}
                        rollbackCandidates={stackRollbackImages.map((img) => ({
                          imageId: img.imageId,
                          label: `${img.containerName}: ${img.imageRef}`,
                          detail: formatExactTimestamp(img.capturedAt),
                          isCurrent: img.isCurrent
                        }))}
                        rollbackBusy={rollbackBusy}
                        onRollback={async (imageId) => {
                          setRollbackBusy(true);
                          try {
                            await api.rollbackStack(selected, { imageId }, activeHost);
                            load();
                            loadUpdateHistory(selected);
                            api.stackStats(selected, activeHost).then(setStats).catch(() => undefined);
                            notify(`Rolled back stack ${selected}.`, 'success');
                          } catch (e) {
                            notify((e as Error).message, 'error');
                          } finally {
                            setRollbackBusy(false);
                          }
                        }}
                      />
                    </Expand>

                    <Expand
                      title="Stack settings"
                      hint={delaySec > 0 ? `${delaySec}s boot delay` : 'Default'}
                      defaultOpen={false}
                    >
                      <StackSettingsConfig
                        stack={currentStack}
                        onSave={async (startDelayAfterRebootSeconds) => {
                          try {
                            await api.setStackSettings(selected, { startDelayAfterRebootSeconds });
                            load();
                            notify('Stack settings saved', 'success');
                          } catch (error) {
                            notify((error as Error).message, 'error');
                          }
                        }}
                      />
                    </Expand>

                    <Expand
                      title="GitOps sync (optional)"
                      hint="Git polling, drift check & webhook"
                      defaultOpen={false}
                    >
                      <Suspense fallback={null}>
                      <StackGitOpsPanel
                        stackName={selected}
                        activeHost={activeHost}
                        notify={notify}
                        onSynced={() => {
                          load();
                          void openNow(selected, { expandEditor: false });
                        }}
                      />
                      </Suspense>
                    </Expand>
                  </div>
                );
              })()}
            </Section>
          ) : (
            <EmptyState icon="layers" title="Select a stack" hint="Pick a stack on the left to edit its YAML, .env and Vault secrets, deploy it and configure auto-updates." />
          )}

          <Expand title="3-way converter" hint="docker run ↔ Compose ↔ K8s" defaultOpen={false}>
            <Field label="docker run → docker-compose">
              <textarea className="input h-20 font-mono text-xs" value={converterInput} onChange={(e) => setConverterInput(e.target.value)} />
            </Field>
            <div className="mt-2 flex flex-wrap gap-2">
              <button className="btn-ghost px-3 py-1.5 text-xs" onClick={async () => {
                try { setConverterOutput((await api.convertDockerRun(converterInput)).yaml); }
                catch (e) { notify((e as Error).message, 'error'); }
              }}>→ Compose</button>
              <button className="btn-ghost px-3 py-1.5 text-xs" disabled={!converterOutput.trim()} onClick={async () => {
                try { setConverterOutput(await api.convertToK8s({ source: converterOutput })); }
                catch (e) { notify((e as Error).message, 'error'); }
              }}>Compose → K8s</button>
              <button className="btn-ghost px-3 py-1.5 text-xs" disabled={!selected} onClick={async () => {
                if (!selected) return;
                try { setK8sOutput(await api.convertToK8s({ name: selected })); }
                catch (e) { notify((e as Error).message, 'error'); }
              }}>Export selected stack</button>
              {converterOutput && (
                <>
                  <button className="btn-ghost px-3 py-1.5 text-xs" onClick={() => {
                    void navigator.clipboard?.writeText(converterOutput);
                    notify('Output copied', 'success');
                  }}>
                    <Icon name="copy" className="h-3.5 w-3.5" /> Copy
                  </button>
                  {converterOutput.includes('services:') && (
                    <>
                      <button
                        type="button"
                        className="btn-ghost px-3 py-1.5 text-xs"
                        onClick={() =>
                          setMoveModal({
                            open: true,
                            target: 'converter',
                            stackName: saveOutputName.trim() || undefined,
                            yaml: converterOutput,
                            env: '',
                            isExisting: false
                          })
                        }
                      >
                        <Icon name="wand" className="h-3.5 w-3.5" /> Move Env Vars to Vault
                      </button>
                      <button className="btn-primary px-3 py-1.5 text-xs" onClick={() => { setSaveOutputName(''); setSaveOutputOpen(true); }}>
                        <Icon name="plus" className="h-3.5 w-3.5" /> Save as stack
                      </button>
                    </>
                  )}
                </>
              )}
            </div>
            <pre className="mt-2 max-h-60 overflow-auto rounded-lg bg-ink-950 p-3 font-mono text-xs text-slate-300">{converterOutput || '// output appears here'}</pre>
            {k8sOutput && (
              <div className="mt-2 space-y-1">
                <div className="flex items-center justify-between text-xs text-slate-400">
                  <span>Kubernetes manifest ({selected})</span>
                  <button type="button" className="btn-ghost px-2 py-0.5 text-[11px]" onClick={() => {
                    void navigator.clipboard?.writeText(k8sOutput);
                    notify('Manifest copied', 'success');
                  }}>
                    <Icon name="copy" className="h-3 w-3" /> Copy
                  </button>
                </div>
                <pre className="max-h-60 overflow-auto rounded-lg bg-ink-950 p-3 font-mono text-xs text-slate-300">{k8sOutput}</pre>
              </div>
            )}
          </Expand>
        </div>
      </div>

      {pendingSwitch && (
        <Modal title="Unsaved changes" onClose={() => setPendingSwitch(null)}>
          <p className="text-sm text-slate-300">
            Stack <code>{selected}</code> has unsaved YAML or <code>.env</code> edits. Discard them and open{' '}
            <code>{pendingSwitch}</code>?
          </p>
          <div className="mt-4 flex justify-end gap-2">
            <button className="btn-ghost" onClick={() => setPendingSwitch(null)}>Stay here</button>
            <button
              className="btn-primary"
              onClick={() => {
                const target = pendingSwitch;
                setPendingSwitch(null);
                void openNow(target);
              }}
            >
              Discard &amp; switch
            </button>
          </div>
        </Modal>
      )}

      {saveOutputOpen && (
        <Modal title="Save converted Compose as stack" onClose={() => setSaveOutputOpen(false)}>
          <div className="space-y-3">
            <Field label="Stack name" hint="Lowercase letters, digits and dashes.">
              <input className="input" value={saveOutputName} onChange={(e) => setSaveOutputName(e.target.value)} placeholder="converted-stack" />
            </Field>
            <div className="flex justify-end gap-2">
              <button className="btn-ghost" onClick={() => setSaveOutputOpen(false)}>Cancel</button>
              <button
                className="btn-primary"
                disabled={!saveOutputName.trim()}
                onClick={async () => {
                  try {
                    const name = saveOutputName.trim();
                    await api.saveStack(name, { yaml: converterOutput });
                    setSaveOutputOpen(false);
                    load();
                    void openNow(name, { expandEditor: true });
                    notify(`Saved stack ${name}`, 'success');
                  } catch (error) {
                    notify((error as Error).message, 'error');
                  }
                }}
              >
                Save stack
              </button>
            </div>
          </div>
        </Modal>
      )}

      {newOpen && (
        <Modal title="New stack" onClose={() => setNewOpen(false)} wide>
          <div className="space-y-3">
            <Field label="Stack name" hint="Lowercase letters, digits and dashes.">
              <input className="input" value={newName} onChange={(e) => setNewName(e.target.value)} placeholder="my-stack" />
            </Field>
            <Field label="Initial Compose YAML (optional)" hint="Edit or paste Compose YAML; you can encrypt env vars into the Vault before saving.">
              <textarea
                className="input h-40 font-mono text-xs"
                value={newDraftYaml}
                onChange={(e) => setNewDraftYaml(e.target.value)}
                spellCheck={false}
              />
            </Field>
            <div className="flex flex-wrap items-center justify-end gap-2">
              <button
                type="button"
                className="btn-ghost mr-auto text-xs"
                disabled={!newDraftYaml.trim()}
                onClick={() =>
                  setMoveModal({
                    open: true,
                    target: 'new_draft',
                    stackName: newName.trim() || undefined,
                    yaml: newDraftYaml,
                    env: '',
                    isExisting: false
                  })
                }
              >
                <Icon name="wand" className="h-3.5 w-3.5" /> Move Env Vars to Vault
              </button>
              <button className="btn-ghost" onClick={() => setNewOpen(false)}>Cancel</button>
              <button
                className="btn-primary"
                disabled={!newName.trim()}
                onClick={async () => {
                  try {
                    const yamlBody = newDraftYaml.trim()
                      ? newDraftYaml
                      : `name: ${newName.trim()}\nservices:\n  app:\n    image: nginx:latest\n    ports:\n      - "8080:80"\n`;
                    await api.saveStack(newName.trim(), { yaml: yamlBody });
                    setNewOpen(false);
                    load();
                    void openNow(newName.trim(), { expandEditor: true });
                  } catch (error) {
                    notify((error as Error).message, 'error');
                  }
                }}
              >
                Create
              </button>
            </div>
          </div>
        </Modal>
      )}

      {importOpen && (
        <Modal title="Import compose from URL" onClose={() => setImportOpen(false)}>
          <div className="space-y-3">
            <Field label="Stack name"><input className="input" value={importName} onChange={(e) => setImportName(e.target.value)} placeholder="imported" /></Field>
            <Field label="Compose URL"><input className="input" value={importUrl} onChange={(e) => setImportUrl(e.target.value)} placeholder="https://example.com/docker-compose.yml" /></Field>
            <div className="flex justify-end gap-2">
              <button className="btn-ghost" onClick={() => setImportOpen(false)}>Cancel</button>
              <button
                className="btn-primary"
                disabled={!importName.trim() || !importUrl.trim()}
                onClick={async () => {
                  try {
                    await api.importStack(importName.trim(), importUrl.trim());
                    setImportOpen(false);
                    load();
                    void openNow(importName.trim(), { expandEditor: true });
                    notify('Stack imported', 'success');
                  } catch (error) {
                    notify((error as Error).message, 'error');
                  }
                }}
              >
                Import
              </button>
            </div>
          </div>
        </Modal>
      )}

      {templatesOpen && (
        <Suspense fallback={null}>
        <AppTemplatesModal
          onClose={() => setTemplatesOpen(false)}
          notify={notify}
          onSelectYaml={(tplStackName, tplYaml) => {
            setNewName(tplStackName);
            setNewDraftYaml(tplYaml);
            setNewOpen(true);
          }}
        />
        </Suspense>
      )}

      {stackLogsOpen && selected && (
        <Suspense fallback={null}>
        <StackLogsModal
          stackName={selected}
          hostId={activeHost}
          onClose={() => setStackLogsOpen(false)}
          onAskAi={onAskAi}
        />
        </Suspense>
      )}

      {moveModal && (
        <MoveToVaultModal
          open={moveModal.open}
          onClose={() => setMoveModal(null)}
          initialStackName={moveModal.stackName}
          isExistingStack={moveModal.isExisting}
          initialYaml={moveModal.yaml}
          initialEnv={moveModal.env}
          notify={notify}
          onApplied={(res) => {
            if (moveModal.target === 'selected' && selected) {
              setYaml(res.afterYaml);
              setOriginal(res.afterYaml);
              setEnvText(res.afterEnv);
              setOriginalEnv(res.afterEnv);
              load();
              loadSecrets(selected);
              loadYamlHistory(selected);
              if (res.deployed) {
                api.stackStats(selected, activeHost).then(setStats).catch(() => undefined);
              }
            } else if (moveModal.target === 'converter') {
              setConverterOutput(res.afterYaml);
            } else if (moveModal.target === 'new_draft') {
              setNewDraftYaml(res.afterYaml);
            }
          }}
        />
      )}
    </div>
  );
}

/** Auto-update interval presets covering minutes through months. */
const INTERVAL_PRESETS: { minutes: number; label: string }[] = [
  { minutes: 15, label: 'Every 15 minutes' },
  { minutes: 30, label: 'Every 30 minutes' },
  { minutes: 60, label: 'Every hour' },
  { minutes: 360, label: 'Every 6 hours' },
  { minutes: 720, label: 'Every 12 hours' },
  { minutes: 1440, label: 'Every day' },
  { minutes: 4320, label: 'Every 3 days' },
  { minutes: 10080, label: 'Every week' },
  { minutes: 20160, label: 'Every 2 weeks' },
  { minutes: 43200, label: 'Every month' }
];

function intervalHuman(minutes: number): string {
  const found = INTERVAL_PRESETS.find((preset) => preset.minutes === minutes);
  if (found) return found.label.toLowerCase();
  if (minutes < 60) return `every ${minutes} minutes`;
  if (minutes < 1440) return `every ${Math.round(minutes / 60)} hours`;
  return `every ${Math.round(minutes / 1440)} days`;
}

function stackStateMeta(state: string): { icon: IconName; className: string } {
  switch (state.toLowerCase()) {
    case 'running':
      return { icon: 'circleCheck', className: 'text-emerald-400' };
    case 'partial':
    case 'degraded':
      return { icon: 'alertTriangle', className: 'text-amber-400' };
    case 'stopped':
      return { icon: 'stopCircle', className: 'text-amber-400' };
    case 'unknown':
      return { icon: 'circleHelp', className: 'text-slate-400' };
    default:
      return { icon: 'circleAlert', className: 'text-red-400' };
  }
}

/** Per-stack operational stats: state, counters and a per-service container breakdown (expandable). */
function StackStatsPanel({
  stats,
  activeHost,
  inspect,
  openTerminal,
  notify,
  refresh
}: {
  stats: StackStats | null;
  activeHost?: number;
  inspect: (id: string, name?: string, tab?: 'overview' | 'stats' | 'logs' | 'files') => void;
  openTerminal: OpenTerminal;
  notify: Notify;
  refresh: () => void;
}) {
  const [busyKey, setBusyKey] = useState<string | null>(null);
  if (!stats) return null;
  const t = stats.totals;
  const issues = stats.services.reduce((sum, svc) => sum + svc.networkRxErrors + svc.networkTxErrors + svc.networkRxDropped + svc.networkTxDropped, 0);

  const runContainerAction = async (container: string, action: 'start' | 'stop' | 'restart') => {
    const key = `${container}:${action}`;
    setBusyKey(key);
    try {
      await api.containerAction(container, action, activeHost);
      refresh();
      notify(`${container}: ${action} completed`, 'success');
    } catch (error) {
      notify((error as Error).message, 'error');
    } finally {
      setBusyKey(null);
    }
  };

  return (
    <div className="mt-4 rounded-lg border border-ink-700 bg-ink-900/50 p-3">
      <div className="mb-2 flex flex-wrap items-center gap-2">
        <h3 className="text-sm font-semibold">Stack stats</h3>
        <StatusPill status={stats.state} />
        <InfoTip label="Stack stats">
          Aggregated CPU, memory, network and disk across the stack's containers, plus per-service detail.
          Hidden until expanded so the editor stays focused on the YAML.
        </InfoTip>
        <span className="ml-auto flex items-center gap-2 text-[11px] text-slate-400">
          {t.servicesRunning}/{t.servicesTotal} services running
          <button type="button" className="btn-ghost px-2 py-1 text-xs" onClick={refresh}>
            <Icon name="refreshCw" className="h-3.5 w-3.5" /> Refresh
          </button>
        </span>
      </div>

      <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
        <div className="rounded-lg border border-ink-800 bg-ink-900/60 p-2">
          <div className="text-[10px] uppercase tracking-wide text-slate-400">CPU</div>
          <div className="text-lg font-semibold tabular-nums">{formatPercent(t.cpuPercent)}</div>
        </div>
        <div className="rounded-lg border border-ink-800 bg-ink-900/60 p-2">
          <div className="text-[10px] uppercase tracking-wide text-slate-400">Memory</div>
          <div className="text-lg font-semibold tabular-nums">{formatBytes(t.memoryMb * 1024 * 1024)}</div>
        </div>
        <div className="rounded-lg border border-ink-800 bg-ink-900/60 p-2">
          <div className="text-[10px] uppercase tracking-wide text-slate-400">Network in / out</div>
          <div className="text-sm font-semibold tabular-nums">
            <NetworkPair rx={formatBytes(t.networkRxBytes)} tx={formatBytes(t.networkTxBytes)} />
          </div>
        </div>
        <div className="rounded-lg border border-ink-800 bg-ink-900/60 p-2">
          <div className="text-[10px] uppercase tracking-wide text-slate-400">Restarts · issues</div>
          <div className="text-sm font-semibold tabular-nums">{formatNumber(t.restartCount)} · {formatNumber(issues)}</div>
        </div>
      </div>

      <div className="mt-3 space-y-2">
        {stats.services.map((svc) => (
          <Expand
            key={svc.name}
            title={<span className="flex min-w-0 items-center gap-2"><span className="truncate">{svc.name}</span> <StatusPill status={svc.state} /></span>}
            hint={svc.image ? <span className="hidden sm:inline">{svc.image}</span> : undefined}
            actions={
              svc.state !== 'missing' ? (
                <div className="flex flex-wrap items-center justify-end gap-1">
                  <button
                    type="button"
                    className="btn-ghost min-h-0 px-2 py-1 text-xs"
                    onClick={() => inspect(svc.container, svc.container, 'logs')}
                    title="Inspect & logs"
                  >
                    <Icon name="panels" className="h-3.5 w-3.5" /> <span className="hidden sm:inline">Logs</span>
                  </button>
                  {svc.state === 'running' && (
                    <button
                      type="button"
                      className="btn-ghost min-h-0 px-2 py-1 text-xs"
                      onClick={() => openTerminal(svc.container, api.execUrl(svc.container, '/bin/sh', activeHost))}
                      title="Exec shell"
                    >
                      <Icon name="terminal" className="h-3.5 w-3.5" /> <span className="hidden sm:inline">Exec</span>
                    </button>
                  )}
                  {svc.state === 'running' ? (
                    <button
                      type="button"
                      className="btn-ghost min-h-0 px-2 py-1 text-xs"
                      disabled={busyKey !== null}
                      onClick={() => void runContainerAction(svc.container, 'stop')}
                      title="Stop container"
                    >
                      <Icon name="stopCircle" className="h-3.5 w-3.5" /> <span className="hidden sm:inline">{busyKey === `${svc.container}:stop` ? 'Stopping…' : 'Stop'}</span>
                    </button>
                  ) : (
                    <button
                      type="button"
                      className="btn-ghost min-h-0 px-2 py-1 text-xs"
                      disabled={busyKey !== null}
                      onClick={() => void runContainerAction(svc.container, 'start')}
                      title="Start container"
                    >
                      <Icon name="play" className="h-3.5 w-3.5" /> <span className="hidden sm:inline">{busyKey === `${svc.container}:start` ? 'Starting…' : 'Start'}</span>
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn-ghost min-h-0 px-2 py-1 text-xs"
                    disabled={busyKey !== null}
                    onClick={() => void runContainerAction(svc.container, 'restart')}
                    title="Restart container"
                  >
                    <Icon name="refreshCw" className="h-3.5 w-3.5" /> <span className="hidden sm:inline">{busyKey === `${svc.container}:restart` ? 'Restarting…' : 'Restart'}</span>
                  </button>
                </div>
              ) : undefined
            }
          >
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="min-w-0">
                <MetricRow label="Container" value={<span className="break-all font-mono text-[11px]">{svc.container}</span>} />
                <MetricRow label="Image" value={<span className="break-all font-mono text-[11px]">{svc.image ?? '—'}</span>} />
                <MetricRow label="Status" value={svc.status} />
                <MetricRow label="Health" value={svc.health} />
                <MetricRow label="Started" value={svc.startedAt ? formatRelative(svc.startedAt) : '—'} />
                <MetricRow label="Restarts" value={formatNumber(svc.restartCount)} />
              </div>
              <div>
                <MetricRow label="CPU" value={formatPercent(svc.cpuPercent)} hint={`of ${svc.cpuCores} cores`} />
                <MetricRow label="Memory" value={formatBytes(svc.memoryMb * 1024 * 1024)} hint={svc.memoryLimitMb > 0 ? `of ${formatBytes(svc.memoryLimitMb * 1024 * 1024)}` : undefined} />
                <MetricRow label="Memory peak" value={svc.memoryPeakMb != null ? formatBytes(svc.memoryPeakMb * 1024 * 1024) : '—'} />
                <MetricRow label="Processes" value={formatNumber(svc.pidsCurrent)} />
                <MetricRow label="Writable layer" value={formatBytes(svc.sizeRwBytes)} />
              </div>
              <div>
                <MetricRow label="Network in" value={formatBytes(svc.networkRxBytes)} />
                <MetricRow label="Network out" value={formatBytes(svc.networkTxBytes)} />
                <MetricRow label="Errors in / out" value={`${formatNumber(svc.networkRxErrors)} / ${formatNumber(svc.networkTxErrors)}`} />
                <MetricRow label="Drops in / out" value={`${formatNumber(svc.networkRxDropped)} / ${formatNumber(svc.networkTxDropped)}`} />
              </div>
              <div>
                <MetricRow label="Published ports" value={svc.ports.length === 0 ? 'none' : ''} />
                {svc.ports.length > 0 && (
                  <div className="flex flex-wrap gap-1 pt-1">
                    {[...svc.ports].sort().map((port) => (
                      <span key={port} className="badge border border-ink-700 bg-ink-800/60 font-mono text-[10px] normal-case text-slate-300">{port}</span>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </Expand>
        ))}
      </div>

      <div className="mt-3 text-[11px] text-slate-400">
        Auto-update {stats.autoUpdate.enabled ? 'enabled' : 'disabled'} · {intervalHuman(stats.autoUpdate.intervalMinutes)} ·
        {' '}{formatNumber(stats.autoUpdate.updateCount)} updates · {formatNumber(stats.autoUpdate.rollbackCount)} rollbacks
        {stats.autoUpdate.lastError && (
          <div className="mt-1 break-words text-amber-300">Last error: {stats.autoUpdate.lastError}</div>
        )}
      </div>
    </div>
  );
}

const WEEK_DAYS: { day: number; short: string; name: string }[] = [
  { day: 0, short: 'Sun', name: 'Sunday' },
  { day: 1, short: 'Mon', name: 'Monday' },
  { day: 2, short: 'Tue', name: 'Tuesday' },
  { day: 3, short: 'Wed', name: 'Wednesday' },
  { day: 4, short: 'Thu', name: 'Thursday' },
  { day: 5, short: 'Fri', name: 'Friday' },
  { day: 6, short: 'Sat', name: 'Saturday' }
];

const DEFAULT_WEEKLY_SCHEDULE: { day: number; time: string }[] = [{ day: 5, time: '04:00' }];

function StackSettingsConfig({
  stack,
  onSave
}: {
  stack?: StackSummary;
  onSave: (startDelayAfterRebootSeconds: number) => void;
}) {
  const initialSeconds = stack?.startDelayAfterRebootSeconds ?? 0;
  const [unit, setUnit] = useState<'seconds' | 'minutes'>(
    initialSeconds > 0 && initialSeconds % 60 === 0 ? 'minutes' : 'seconds'
  );
  const [value, setValue] = useState<number>(
    initialSeconds > 0 && initialSeconds % 60 === 0 ? initialSeconds / 60 : initialSeconds
  );

  useEffect(() => {
    const secs = stack?.startDelayAfterRebootSeconds ?? 0;
    if (secs > 0 && secs % 60 === 0) {
      setUnit('minutes');
      setValue(secs / 60);
    } else {
      setUnit('seconds');
      setValue(secs);
    }
  }, [stack]);

  const totalSeconds = Math.max(0, Math.min(86400, Math.round((Number.isFinite(value) ? value : 0) * (unit === 'minutes' ? 60 : 1))));

  return (
    <div className="mt-4 rounded-lg border border-ink-700 bg-ink-900/50 p-3">
      <div className="mb-2 flex items-center gap-1.5">
        <h3 className="text-sm font-semibold">Stack settings</h3>
        <InfoTip label="Stack settings">
          Configure stack startup behaviour after a host reboot. When set above 0, DockManager waits the configured
          delay after the host boots before starting this stack.
        </InfoTip>
      </div>
      <div className="flex flex-col gap-3 text-sm sm:flex-row sm:flex-wrap sm:items-center sm:gap-3">
        <span className="text-slate-300">Start delay after host reboot</span>
        <div className="flex items-center gap-2">
          <input
            className="input w-24 py-1"
            type="number"
            min={0}
            max={unit === 'minutes' ? 1440 : 86400}
            value={value}
            aria-label="Start delay after host reboot"
            onChange={(e) => setValue(Math.max(0, Number(e.target.value)))}
          />
          <select
            className="input w-28 py-1"
            value={unit}
            aria-label="Start delay unit"
            onChange={(e) => {
              const nextUnit = e.target.value as 'seconds' | 'minutes';
              if (nextUnit === unit) return;
              if (nextUnit === 'minutes') setValue(Math.round(value / 60));
              else setValue(value * 60);
              setUnit(nextUnit);
            }}
          >
            <option value="seconds">seconds</option>
            <option value="minutes">minutes</option>
          </select>
        </div>
        <span className="text-xs text-slate-400">
          {totalSeconds === 0 ? 'Disabled (no delay)' : `Waits ${totalSeconds}s after host boot`}
        </span>
        <button
          type="button"
          className="btn-primary w-full justify-center px-3 py-1.5 text-xs sm:ml-auto sm:w-auto"
          onClick={() => onSave(totalSeconds)}
        >
          Save
        </button>
      </div>
    </div>
  );
}

function AutoUpdateConfig({ stack, onSave }: { stack?: StackSummary; onSave: (payload: Record<string, unknown>) => void | Promise<void> }) {
  const [enabled, setEnabled] = useState(stack?.autoUpdateEnabled ?? false);
  const [interval, setInterval] = useState(stack?.autoUpdateIntervalMinutes ?? 1440);
  const [schedule, setSchedule] = useState<{ day: number; time: string }[]>(
    stack?.autoUpdateSchedule && stack.autoUpdateSchedule.length > 0 ? stack.autoUpdateSchedule : DEFAULT_WEEKLY_SCHEDULE
  );
  const [prune, setPrune] = useState(stack?.pruneOldImages ?? true);
  const [keepRollbackImages, setKeepRollbackImages] = useState(stack?.keepRollbackImages ?? 2);
  const [rollback, setRollback] = useState(stack?.rollbackOnFailure ?? true);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    setEnabled(stack?.autoUpdateEnabled ?? false);
    setInterval(stack?.autoUpdateIntervalMinutes ?? 1440);
    setSchedule(stack?.autoUpdateSchedule && stack.autoUpdateSchedule.length > 0 ? stack.autoUpdateSchedule : DEFAULT_WEEKLY_SCHEDULE);
    setPrune(stack?.pruneOldImages ?? true);
    setKeepRollbackImages(stack?.keepRollbackImages ?? 2);
    setRollback(stack?.rollbackOnFailure ?? true);
  }, [stack]);

  const toggleDay = (day: number) => {
    setSchedule((prev) => {
      const exists = prev.some((slot) => slot.day === day);
      if (exists) {
        if (prev.length <= 1) return prev; // keep at least one selected day
        return prev.filter((slot) => slot.day !== day);
      }
      return [...prev, { day, time: '04:00' }].sort((a, b) => a.day - b.day);
    });
  };

  const updateDayTime = (day: number, time: string) => {
    setSchedule((prev) => prev.map((slot) => (slot.day === day ? { ...slot, time: time || '04:00' } : slot)));
  };

  return (
    <div className="mt-4 rounded-lg border border-ink-700 bg-ink-900/50 p-3">
      <div className="mb-2 flex items-center gap-1.5">
        <h3 className="text-sm font-semibold">Auto-updater</h3>
        <InfoTip label="Auto-updater">
          Periodically pulls the latest images and recreates only changed services. A 25-second health guard
          watches the new container and rolls back to the previous image on crash or unhealthy state.
        </InfoTip>
      </div>
      <div className="flex flex-col gap-3 text-sm sm:flex-row sm:flex-wrap sm:items-center sm:gap-4">
        <label className="flex items-center gap-2">
          <Toggle checked={enabled} onChange={setEnabled} label="Auto-update enabled" /> Enabled
        </label>
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-slate-300">Interval</span>
          <select
            className="input min-w-[8.5rem] flex-1 py-1 sm:w-36 sm:flex-none"
            value={INTERVAL_PRESETS.some((p) => p.minutes === interval) ? String(interval) : 'custom'}
            aria-label="Auto-update interval"
            onChange={(e) => { if (e.target.value !== 'custom') setInterval(Number(e.target.value)); }}
          >
            {INTERVAL_PRESETS.map((preset) => (
              <option key={preset.minutes} value={preset.minutes}>{preset.label}</option>
            ))}
            <option value="custom">Custom…</option>
          </select>
          <div className="flex items-center gap-1.5">
            <input
              className="input w-20 py-1"
              type="number"
              min={1}
              value={interval}
              aria-label="Auto-update interval in minutes"
              onChange={(e) => setInterval(Number(e.target.value))}
            />
            <span className="text-slate-400">min</span>
          </div>
        </div>
        <label className="flex items-center gap-2">
          <Toggle checked={prune} onChange={setPrune} label="Prune old images" /> Prune old images
        </label>
        <div className="flex items-center gap-1.5" title="Number of superseded stack images to keep for 1-click rollback (old containers are always removed)">
          <span className="text-xs text-slate-300">Keep rollback images</span>
          <input
            type="number"
            min={0}
            max={10}
            className="input w-16 py-1 text-xs"
            aria-label="Keep rollback images count"
            value={keepRollbackImages}
            onChange={(e) => setKeepRollbackImages(Math.max(0, Math.min(10, Number(e.target.value) || 0)))}
          />
        </div>
        <label className="flex items-center gap-2">
          <Toggle checked={rollback} onChange={setRollback} label="Rollback on failure" /> Rollback on failure
        </label>
        <button
          className="btn-primary w-full justify-center px-3 py-1.5 text-xs sm:w-auto"
          disabled={saving}
          onClick={async () => {
            setSaving(true);
            try {
              await onSave({
                enabled,
                intervalMinutes: interval,
                schedule: interval === 10080 ? schedule : null,
                pruneOldImages: prune,
                keepRollbackImages,
                rollbackOnFailure: rollback
              });
            } finally {
              setSaving(false);
            }
          }}
        >
          {saving && <Icon name="loader" className="h-3.5 w-3.5 animate-spin" />}
          {saving ? 'Saving…' : 'Save'}
        </button>
      </div>

      {interval === 10080 && (
        <div className="mt-3 space-y-2 border-t border-ink-800/80 pt-3">
          <div className="text-xs text-slate-400">Weekly schedule (days and local run time):</div>
          <div className="flex flex-wrap gap-1.5">
            {WEEK_DAYS.map((d) => {
              const active = schedule.some((s) => s.day === d.day);
              return (
                <button
                  key={d.day}
                  type="button"
                  onClick={() => toggleDay(d.day)}
                  aria-pressed={active}
                  className={classNames(
                    'rounded-full border px-2.5 py-1 text-xs transition-colors',
                    active
                      ? 'border-accent-soft/60 bg-accent-muted/40 text-white'
                      : 'border-ink-700 bg-ink-900/60 text-slate-400 hover:text-slate-200'
                  )}
                >
                  {d.short}
                </button>
              );
            })}
          </div>
          <div className="flex flex-wrap gap-2">
            {schedule.map((slot) => {
              const info = WEEK_DAYS.find((d) => d.day === slot.day);
              return (
                <label key={slot.day} className="flex w-full items-center justify-between gap-2 rounded-lg border border-ink-800 bg-ink-950/60 px-2.5 py-1 text-xs sm:w-auto sm:justify-start">
                  <span className="text-slate-300">{info?.name ?? slot.day}</span>
                  <input
                    type="time"
                    className="input w-28 py-0.5 text-xs"
                    value={slot.time}
                    aria-label={`${info?.name ?? slot.day} update time`}
                    onChange={(e) => updateDayTime(slot.day, e.target.value)}
                  />
                </label>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}

function diffLines(original: string, modified: string): { type: 'same' | 'add' | 'del'; text: string }[] {
  const a = original.split('\n');
  const b = modified.split('\n');
  const max = Math.max(a.length, b.length);
  const out: { type: 'same' | 'add' | 'del'; text: string }[] = [];
  for (let i = 0; i < max; i += 1) {
    if (a[i] === b[i]) out.push({ type: 'same', text: a[i] ?? '' });
    else {
      if (a[i] !== undefined) out.push({ type: 'del', text: a[i] });
      if (b[i] !== undefined) out.push({ type: 'add', text: b[i] });
    }
  }
  return out;
}

// ────────────────────────────────────────────────────────────────────────────
// View 4 — Containers
// ────────────────────────────────────────────────────────────────────────────
function containerName(container: DockerContainerSummary): string {
  return (container.Names?.[0] ?? container.Id.slice(0, 12)).replace('/', '');
}

/** Renders Docker's port list as "8080→80/tcp" (published) or "80/tcp" (exposed only),
 *  ordered by container port so the column never reshuffles between refreshes. */
function containerPorts(container: DockerContainerSummary): string[] {
  return dedupeStrings(
    (container.Ports ?? [])
      .filter((port) => port.PrivatePort != null)
      .sort((a, b) => (a.PrivatePort ?? 0) - (b.PrivatePort ?? 0) || (a.PublicPort ?? 0) - (b.PublicPort ?? 0))
      .map((port) => {
        const protocol = port.Type ?? 'tcp';
        return port.PublicPort
          ? `${port.PublicPort}→${port.PrivatePort}/${protocol}`
          : `${port.PrivatePort}/${protocol}`;
      })
  );
}

function ContainersView({
  activeHost,
  notify,
  openTerminal,
  inspect,
  setView
}: {
  activeHost?: number;
  notify: Notify;
  openTerminal: OpenTerminal;
  inspect: (id: string, name?: string, tab?: InspectorTab) => void;
  setView: (v: ViewKey, extra?: Partial<Omit<RouteState, 'view'>>) => void;
}) {
  const [containers, setContainers] = useState<DockerContainerSummary[]>([]);
  const [query, setQuery] = useState('');
  const [stateFilter, setStateFilter] = useState<'all' | 'running' | 'stopped' | 'paused'>('all');
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [bulkAction, setBulkAction] = useState<'start' | 'stop' | 'restart' | 'remove' | null>(null);
  const [busyOp, setBusyOp] = useState<{ id: string; action: string } | null>(null);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [liveSamples, setLiveSamples] = useState<Record<string, MetricSample>>({});
  const [refresh, setRefresh] = usePersistentState<number>('ehdm.refresh.containers', 5);
  const [fleetMode, setFleetMode] = usePersistentState<boolean>('ehdm.containers.fleetMode', false);

  const load = useCallback(() => {
    api.containers(fleetMode ? 'all' : activeHost).then(setContainers).catch((e) => notify((e as Error).message, 'error'));
  }, [activeHost, fleetMode, notify]);

  useEffect(() => {
    setSelected(new Set());
  }, [activeHost]);

  const pageVisible = usePageVisible();
  const isDesktopContainers = useMediaQuery('(min-width: 1024px)');

  useEffect(() => {
    if (pageVisible) load();
    if (!pageVisible || refresh <= 0) return undefined;
    const timer = window.setInterval(load, refresh * 1000);
    return () => window.clearInterval(timer);
  }, [load, refresh, pageVisible]);

  const counts = useMemo(() => {
    let running = 0;
    let paused = 0;
    let stopped = 0;
    for (const c of containers) {
      const st = c.State.toLowerCase();
      if (st === 'running') running += 1;
      else if (st === 'paused') paused += 1;
      else stopped += 1;
    }
    return { all: containers.length, running, paused, stopped };
  }, [containers]);

  const filtered = containers.filter((c) => {
    const st = c.State.toLowerCase();
    if (stateFilter === 'running' && st !== 'running') return false;
    if (stateFilter === 'paused' && st !== 'paused') return false;
    if (stateFilter === 'stopped' && (st === 'running' || st === 'paused')) return false;
    return `${containerName(c)} ${c.Image}`.toLowerCase().includes(query.toLowerCase());
  });

  const allFilteredSelected = filtered.length > 0 && filtered.every((c) => selected.has(c.Id));
  const toggleOne = (id: string) =>
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  const toggleAllFiltered = (checked: boolean) =>
    setSelected((prev) => {
      const next = new Set(prev);
      for (const c of filtered) {
        if (checked) next.add(c.Id);
        else next.delete(c.Id);
      }
      return next;
    });

  const runBulk = async (action: 'start' | 'stop' | 'restart' | 'remove') => {
    const ids = [...selected];
    if (ids.length === 0) return;
    setBulkAction(action);
    let ok = 0;
    const errors: string[] = [];
    for (const id of ids) {
      try {
        await api.containerAction(id, action, activeHost);
        ok += 1;
      } catch (error) {
        errors.push((error as Error).message);
      }
    }
    setBulkAction(null);
    setSelected(new Set());
    load();
    if (errors.length === 0) notify(`${action}: completed for ${ok} container${ok === 1 ? '' : 's'}`, 'success');
    else notify(`${action}: ${ok} succeeded, ${errors.length} failed (${errors[0]})`, 'error');
  };

  const act = async (id: string, action: string) => {
    setBusyOp({ id, action });
    try {
      await api.containerAction(id, action, activeHost);
      load();
    } catch (error) {
      notify((error as Error).message, 'error');
    } finally {
      setBusyOp(null);
    }
  };

  const actions = (container: DockerContainerSummary, compact: boolean) => {
    const rowBusy = busyOp?.id === container.Id;
    const toggleAction = container.State === 'running' ? 'stop' : 'start';
    return (
      <div className={classNames('flex flex-wrap items-center gap-1', compact ? '' : 'shrink-0 justify-end')}>
        <button className="btn-ghost min-h-0 px-2 py-1 text-xs" onClick={() => inspect(container.Id, containerName(container))}><Icon name="panels" className="h-3.5 w-3.5" /> Inspect</button>
        <button className="btn-ghost min-h-0 px-2 py-1 text-xs" onClick={() => inspect(container.Id, containerName(container), 'logs')} title="View container logs"><Icon name="scrollText" className="h-3.5 w-3.5" /> Logs</button>
        <button className="btn-ghost min-h-0 px-2 py-1 text-xs" onClick={() => openTerminal(containerName(container), api.execUrl(container.Id, '/bin/sh', activeHost))}><Icon name="terminal" className="h-3.5 w-3.5" /> Exec</button>
        <button className="btn-ghost min-h-0 px-2 py-1 text-xs" disabled={rowBusy} onClick={() => act(container.Id, 'restart')}>
          <Icon name={rowBusy && busyOp?.action === 'restart' ? 'loader' : 'rotateCw'} className={classNames('h-3.5 w-3.5', rowBusy && busyOp?.action === 'restart' && 'animate-spin')} /> Restart
        </button>
        <button className="btn-ghost min-h-0 px-2 py-1 text-xs" disabled={rowBusy} onClick={() => act(container.Id, toggleAction)}>
          <Icon
            name={rowBusy && busyOp?.action === toggleAction ? 'loader' : (container.State === 'running' ? 'stopCircle' : 'play')}
            className={classNames('h-3.5 w-3.5', rowBusy && busyOp?.action === toggleAction && 'animate-spin')}
          />
          {container.State === 'running' ? 'Stop' : 'Start'}
        </button>
        <ConfirmButton
          className="min-h-0 px-2 py-1 text-xs"
          label="Remove"
          confirmLabel="Confirm remove"
          busyLabel="Removing…"
          disabled={rowBusy}
          busy={rowBusy && busyOp?.action === 'remove'}
          onConfirm={() => act(container.Id, 'remove')}
        />
      </div>
    );
  };

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Workloads"
        title="Containers"
        icon="box"
        subtitle={fleetMode ? 'Fleet view across all enabled Docker hosts.' : 'Everything running on the selected host.'}
        info="Click any container name to open Overview, Stats, Logs and Files. Select multiple containers for bulk start/stop/restart/remove. On mobile, swipe a card right for start/stop & restart or left for exec & remove."
        actions={
          <>
            <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-ink-700/70 bg-ink-900/50 px-2.5 py-1.5 text-xs text-slate-300" title="Show containers across all enabled Docker hosts">
              <input type="checkbox" checked={fleetMode} onChange={(e) => setFleetMode(e.target.checked)} />
              <span>All hosts</span>
            </label>
            <RefreshControl value={refresh} onChange={(next) => { setRefresh(next); if (next > 0) load(); }} />
            <button className="btn-ghost" onClick={load}><Icon name="refreshCw" className="h-4 w-4" /> Refresh</button>
            <button className="btn-primary" onClick={() => setView('resources', { tab: 'images' })} title="Pick an image to run a new container" aria-label="Run image">
              <Icon name="plus" className="h-4 w-4" /> Run image
            </button>
          </>
        }
      />

      <div className="flex flex-col gap-2 sm:flex-row sm:flex-wrap sm:items-center">
        <div className="relative w-full sm:min-w-[12rem] sm:flex-1">
          <Icon name="search" className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
          <input data-search-input type="search" className="input w-full pl-9" placeholder="Filter by name or image…" value={query} onChange={(e) => setQuery(e.target.value)} />
        </div>
        <div className="flex flex-wrap gap-1.5">
          {([
            ['all', `All (${counts.all})`],
            ['running', `Running (${counts.running})`],
            ['stopped', `Stopped (${counts.stopped})`],
            ['paused', `Paused (${counts.paused})`]
          ] as const).map(([key, label]) => (
            <button
              key={key}
              type="button"
              onClick={() => setStateFilter(key)}
              className={classNames(
                'rounded-full border px-3 py-1 text-xs transition-colors',
                stateFilter === key
                  ? 'border-accent-soft/60 bg-accent-muted/40 text-white'
                  : 'border-ink-800 bg-ink-900/60 text-slate-400 hover:text-slate-200'
              )}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {selected.size > 0 && (
        <div className="card flex flex-wrap items-center gap-2 border-accent-soft/40 p-3">
          <span className="text-sm font-medium">{selected.size} selected</span>
          <button type="button" className="btn-ghost px-2 py-1 text-xs" onClick={() => setSelected(new Set())}>Clear</button>
          <div className="ml-auto flex flex-wrap items-center gap-1.5">
            <button type="button" className="btn-ghost px-2 py-1 text-xs" disabled={bulkAction !== null} onClick={() => void runBulk('start')}>
              <Icon name={bulkAction === 'start' ? 'loader' : 'play'} className={classNames('h-3.5 w-3.5', bulkAction === 'start' && 'animate-spin')} /> Start
            </button>
            <button type="button" className="btn-ghost px-2 py-1 text-xs" disabled={bulkAction !== null} onClick={() => void runBulk('stop')}>
              <Icon name={bulkAction === 'stop' ? 'loader' : 'stopCircle'} className={classNames('h-3.5 w-3.5', bulkAction === 'stop' && 'animate-spin')} /> Stop
            </button>
            <button type="button" className="btn-ghost px-2 py-1 text-xs" disabled={bulkAction !== null} onClick={() => void runBulk('restart')}>
              <Icon name={bulkAction === 'restart' ? 'loader' : 'rotateCw'} className={classNames('h-3.5 w-3.5', bulkAction === 'restart' && 'animate-spin')} /> Restart
            </button>
            <ConfirmButton
              label={`Remove (${selected.size})`}
              confirmLabel={`Remove ${selected.size} container${selected.size === 1 ? '' : 's'}`}
              busyLabel="Removing…"
              disabled={bulkAction !== null}
              busy={bulkAction === 'remove'}
              onConfirm={() => runBulk('remove')}
            />
          </div>
        </div>
      )}

      {isDesktopContainers ? (
      <div className="card overflow-hidden p-0">
        <div className="flex items-center gap-3 border-b border-ink-800 px-3.5 py-2 text-xs uppercase tracking-wide text-slate-400">
          <input
            type="checkbox"
            className="h-4 w-4 rounded border-ink-600 bg-ink-900 accent-sky-500"
            checked={allFilteredSelected}
            onChange={(e) => toggleAllFiltered(e.target.checked)}
            aria-label="Select all containers"
          />
          <span>Containers</span>
          <span className="ml-auto normal-case tracking-normal text-slate-400">
            {filtered.length} container{filtered.length === 1 ? '' : 's'}
          </span>
        </div>
        <div className="divide-y divide-ink-800/80">
          {filtered.map((container) => {
            const ports = containerPorts(container);
            return (
              <div key={container.Id} className="px-3.5 py-2.5 transition-colors hover:bg-ink-800/40">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex min-w-0 items-center gap-2">
                    <input
                      type="checkbox"
                      className="h-4 w-4 shrink-0 rounded border-ink-600 bg-ink-900 accent-sky-500"
                      checked={selected.has(container.Id)}
                      onChange={() => toggleOne(container.Id)}
                      aria-label={`Select ${containerName(container)}`}
                    />
                    <button
                      type="button"
                      className="shrink-0 text-slate-400 hover:text-accent"
                      aria-label={expanded === container.Id ? 'Hide container details' : 'Show container details'}
                      onClick={() => setExpanded(expanded === container.Id ? null : container.Id)}
                    >
                      <Icon name={expanded === container.Id ? 'chevronDown' : 'chevronRight'} className="h-3.5 w-3.5" />
                    </button>
                    <button
                      type="button"
                      className="min-w-0 truncate text-left text-sm font-semibold hover:text-accent"
                      onClick={() => inspect(container.Id, containerName(container))}
                    >
                      {containerName(container)}
                    </button>
                    <StatusPill status={container.State} />
                  </div>
                  {actions(container, false)}
                </div>

                <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 pl-7 text-xs text-slate-400">
                  <span className="truncate font-mono text-slate-300">{container.Image}</span>
                  <span>·</span>
                  <span>{container.Status}</span>
                  <span>·</span>
                  <span className="inline-flex items-center gap-1">
                    <Icon name="clock" className="h-3 w-3" />
                    {container.Created ? formatRelative(container.Created) : '—'}
                  </span>
                  <span>·</span>
                  <span className="inline-flex items-center gap-1 tabular-nums">
                    <Icon name="hardDrive" className="h-3 w-3" />
                    {container.SizeRw != null ? formatBytes(container.SizeRw) : '—'}
                  </span>
                  {ports.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1">
                      {ports.map((port) => (
                        <span key={port} className="badge border border-ink-700 bg-ink-800/60 font-mono text-[10px] normal-case text-slate-300">
                          {port}
                        </span>
                      ))}
                    </div>
                  )}
                </div>

                {expanded === container.Id && (
                  <div className="mt-3 border-t border-ink-800/80 pt-3">
                    <ContainerStatsPanel
                      id={container.Id}
                      hostId={activeHost}
                      ports={ports}
                      created={container.Created}
                      sizeRwBytes={container.SizeRw}
                      refreshSeconds={refresh}
                      hidePorts
                      onLiveSample={(s) => setLiveSamples((prev) => ({ ...prev, [container.Id]: s }))}
                    />
                  </div>
                )}
              </div>
            );
          })}
          {filtered.length === 0 && (
            <div className="px-3 py-8 text-center text-sm text-slate-400">No containers match.</div>
          )}
        </div>
      </div>
      ) : (
      <div className="space-y-3">
        {filtered.map((container) => {
          const ports = containerPorts(container);
          const isExpanded = expanded === container.Id;
          const live = liveSamples[container.Id];
          return (
            <SwipeableContainerCard
              key={container.Id}
              container={container}
              busy={busyOp?.id === container.Id}
              disableSwipe={isExpanded}
              onStartStop={() => act(container.Id, container.State === 'running' ? 'stop' : 'start')}
              onRestart={() => act(container.Id, 'restart')}
              onExec={() => openTerminal(containerName(container), api.execUrl(container.Id, '/bin/sh', activeHost))}
              onRemove={() => act(container.Id, 'remove')}
            >
              {isExpanded ? (
                <div className="sticky top-[52px] z-20 -mx-3 -mt-3 mb-2 flex items-center justify-between gap-2 rounded-t-xl border-b border-ink-700/80 bg-ink-900/95 px-3 py-2 backdrop-blur">
                  <button type="button" className="min-w-0 flex-1 text-left" onClick={() => inspect(container.Id, containerName(container))}>
                    <div className="flex items-center gap-2">
                      <span className="truncate text-sm font-semibold text-fg-primary">{containerName(container)}</span>
                      <StatusPill status={container.State} />
                    </div>
                    {live && (
                      <div className="mt-0.5 truncate text-[11px] tabular-nums text-slate-300">
                        CPU <strong className="text-sky-300">{formatPercent(live.cpuPercent)}</strong> · RAM <strong className="text-emerald-300">{formatBytes(live.memoryMb * 1024 * 1024)}</strong>
                      </div>
                    )}
                  </button>
                  <div className="flex shrink-0 items-center gap-1">
                    <button type="button" className="btn-ghost px-2 py-1 text-xs" onClick={() => inspect(container.Id, containerName(container))} title="Inspect & logs">
                      <Icon name="panels" className="h-3.5 w-3.5" />
                    </button>
                    <button
                      type="button"
                      className="btn-ghost px-2 py-1 text-xs"
                      aria-label={`Hide ${containerName(container)} details`}
                      onClick={() => setExpanded(null)}
                    >
                      <Icon name="x" className="h-3.5 w-3.5" /> Hide
                    </button>
                  </div>
                </div>
              ) : (
                <div className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    className="h-4 w-4 shrink-0 rounded border-ink-600 bg-ink-900 accent-sky-500"
                    checked={selected.has(container.Id)}
                    onChange={() => toggleOne(container.Id)}
                    aria-label={`Select ${containerName(container)}`}
                  />
                  <button type="button" className="min-w-0 flex-1 text-left" onClick={() => inspect(container.Id, containerName(container))}>
                    <div className="truncate text-sm font-medium hover:text-accent">{containerName(container)}</div>
                    <div className="truncate text-xs text-slate-400">{container.Image}</div>
                  </button>
                  <StatusPill status={container.State} />
                </div>
              )}
              <div className="text-[11px] text-slate-400">{container.Status}</div>
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-slate-400">
                <span className="flex items-center gap-1"><Icon name="clock" className="h-3 w-3" /> {container.Created ? formatRelative(container.Created) : 'unknown'}</span>
                <span className="flex items-center gap-1"><Icon name="hardDrive" className="h-3 w-3" /> {container.SizeRw != null ? formatBytes(container.SizeRw) : '—'}</span>
              </div>
              {ports.length > 0 && (
                <div className="flex flex-wrap gap-1">
                  {ports.slice(0, 3).map((port) => (
                    <span key={port} className="badge border border-ink-700 bg-ink-800/60 font-mono text-[10px] normal-case text-slate-300">{port}</span>
                  ))}
                  {ports.length > 3 && <span className="badge border border-ink-700 bg-ink-900 text-[10px] text-slate-400">+{ports.length - 3}</span>}
                </div>
              )}
              {container.State === 'running' && !isExpanded && (
                <div className="rounded-lg border border-ink-800/80 bg-ink-950/50 p-2">
                  <ContainerLiveMiniCharts id={container.Id} hostId={activeHost} refreshSeconds={refresh} />
                </div>
              )}
              {!isExpanded ? (
                <button
                  type="button"
                  className="flex w-full items-center justify-between rounded-lg border border-ink-800 bg-ink-950/50 px-2.5 py-1.5 text-xs text-slate-300 hover:border-ink-700 hover:text-accent"
                  onClick={() => setExpanded(container.Id)}
                >
                  <span className="flex items-center gap-1.5 font-medium">
                    <Icon name="chevronRight" className="h-3.5 w-3.5 text-slate-400" />
                    More info
                  </span>
                  <span className="text-[11px] text-slate-400">Charts, counters &amp; processes</span>
                </button>
              ) : (
                <div className="border-t border-ink-800/80 pt-3">
                  <ContainerStatsPanel
                    id={container.Id}
                    hostId={activeHost}
                    ports={ports}
                    created={container.Created}
                    sizeRwBytes={container.SizeRw}
                    refreshSeconds={refresh}
                    hidePorts
                    onLiveSample={(s) => setLiveSamples((prev) => ({ ...prev, [container.Id]: s }))}
                  />
                </div>
              )}
              {actions(container, true)}
            </SwipeableContainerCard>
          );
        })}
        {filtered.length === 0 && <EmptyState icon="box" title="No containers match" />}
      </div>
      )}
    </div>
  );
}

/**
 * Mobile container card with touch swipe gestures:
 * - Swipe right to reveal Start/Stop and Restart quick actions.
 * - Swipe left to reveal Exec and Remove quick actions.
 * Vertical scrolling is preserved by locking horizontal swipe only when |dx| > |dy| * 1.2,
 * and `overflow-hidden` clips everything to the card bounds so mobile views never side-scroll.
 */
function SwipeableContainerCard({
  container,
  busy,
  disableSwipe = false,
  onStartStop,
  onRestart,
  onExec,
  onRemove,
  children
}: {
  container: DockerContainerSummary;
  busy: boolean;
  disableSwipe?: boolean;
  onStartStop: () => void;
  onRestart: () => void;
  onExec: () => void;
  onRemove: () => void;
  children: ReactNode;
}) {
  const LEFT_MAX = 148;
  const RIGHT_MAX = 148;
  const SNAP_THRESHOLD = 56;
  const [offset, setOffset] = useState(0);
  const [dragging, setDragging] = useState(false);
  const [confirmRemove, setConfirmRemove] = useState(false);
  const startRef = useRef<{ x: number; y: number; base: number; axis: 'none' | 'x' | 'y' } | null>(null);
  const running = container.State === 'running';

  useEffect(() => {
    if (disableSwipe) setOffset(0);
  }, [disableSwipe]);

  useEffect(() => {
    if (!confirmRemove) return undefined;
    const t = window.setTimeout(() => setConfirmRemove(false), 3500);
    return () => window.clearTimeout(t);
  }, [confirmRemove]);

  const close = () => {
    setOffset(0);
    setConfirmRemove(false);
  };

  return (
    <div className="relative overflow-x-clip rounded-xl border border-ink-700/80 bg-ink-950">
      {/* Left tray (revealed on swipe right): Start/Stop + Restart */}
      <div
        className={classNames('absolute inset-y-0 left-0 items-stretch', offset > 0 ? 'flex' : 'hidden')}
        style={{ width: LEFT_MAX }}
        aria-hidden={offset <= 0}
      >
        <button
          type="button"
          disabled={busy}
          onClick={() => { close(); onStartStop(); }}
          className={classNames(
            'flex flex-1 flex-col items-center justify-center gap-1 px-2 text-[11px] font-medium transition-colors',
            running
              ? 'bg-amber-950/90 text-amber-200 active:bg-amber-900'
              : 'bg-emerald-950/90 text-emerald-200 active:bg-emerald-900'
          )}
        >
          <Icon name={running ? 'stopCircle' : 'play'} className="h-4 w-4" />
          {running ? 'Stop' : 'Start'}
        </button>
        <button
          type="button"
          disabled={busy}
          onClick={() => { close(); onRestart(); }}
          className="flex flex-1 flex-col items-center justify-center gap-1 border-l border-ink-800 bg-sky-950/90 px-2 text-[11px] font-medium text-sky-200 active:bg-sky-900"
        >
          <Icon name="rotateCw" className="h-4 w-4" />
          Restart
        </button>
      </div>

      {/* Right tray (revealed on swipe left): Exec + Remove */}
      <div
        className={classNames('absolute inset-y-0 right-0 items-stretch', offset < 0 ? 'flex' : 'hidden')}
        style={{ width: RIGHT_MAX }}
        aria-hidden={offset >= 0}
      >
        <button
          type="button"
          onClick={() => { close(); onExec(); }}
          className="flex flex-1 flex-col items-center justify-center gap-1 bg-ink-850 px-2 text-[11px] font-medium text-accent active:bg-ink-800"
        >
          <Icon name="terminal" className="h-4 w-4" />
          Exec
        </button>
        <button
          type="button"
          disabled={busy}
          onClick={() => {
            if (!confirmRemove) {
              setConfirmRemove(true);
              return;
            }
            close();
            onRemove();
          }}
          className={classNames(
            'flex flex-1 flex-col items-center justify-center gap-1 border-l border-ink-800 px-2 text-[11px] font-medium transition-colors',
            confirmRemove
              ? 'bg-red-700 text-white active:bg-red-600'
              : 'bg-red-950/90 text-red-200 active:bg-red-900'
          )}
        >
          <Icon name={confirmRemove ? 'alertTriangle' : 'trash'} className="h-4 w-4" />
          {confirmRemove ? 'Sure?' : 'Remove'}
        </button>
      </div>

      {/* Foreground card */}
      <div
        className={classNames(
          'relative space-y-3 rounded-xl bg-ink-850 p-3 touch-pan-y',
          dragging ? '' : 'transition-transform duration-200 ease-out motion-reduce:transition-none'
        )}
        style={offset !== 0 ? { transform: `translate3d(${offset}px, 0, 0)` } : undefined}
        onClick={() => { if (offset !== 0) close(); }}
        onTouchStart={(event) => {
          if (disableSwipe || event.touches.length !== 1) return;
          const t = event.touches[0];
          startRef.current = { x: t.clientX, y: t.clientY, base: offset, axis: 'none' };
        }}
        onTouchMove={(event) => {
          if (disableSwipe) return;
          const s = startRef.current;
          if (!s || event.touches.length !== 1) return;
          const t = event.touches[0];
          const dx = t.clientX - s.x;
          const dy = t.clientY - s.y;
          if (s.axis === 'none') {
            if (Math.abs(dx) < 10 && Math.abs(dy) < 10) return;
            s.axis = Math.abs(dx) > Math.abs(dy) * 1.2 ? 'x' : 'y';
            if (s.axis === 'x') setDragging(true);
          }
          if (s.axis !== 'x') return;
          const next = Math.max(-RIGHT_MAX, Math.min(LEFT_MAX, s.base + dx));
          setOffset(next);
        }}
        onTouchEnd={() => {
          const s = startRef.current;
          startRef.current = null;
          setDragging(false);
          if (!s || s.axis !== 'x') return;
          if (offset >= SNAP_THRESHOLD) setOffset(LEFT_MAX);
          else if (offset <= -SNAP_THRESHOLD) setOffset(-RIGHT_MAX);
          else setOffset(0);
        }}
        onTouchCancel={() => {
          startRef.current = null;
          setDragging(false);
          setOffset(0);
        }}
      >
        {children}
      </div>
    </div>
  );
}

/** Live process list (`docker top`) inside an expanded container card. */
function ContainerProcessesPanel({
  id,
  hostId,
  refreshSeconds = 5
}: {
  id: string;
  hostId?: number;
  refreshSeconds?: number;
}) {
  const [result, setResult] = useState<ContainerTopResult | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState('');
  const [logExclude, setLogExclude] = useState('');
  const [logSeverity, setLogSeverity] = useState<'all' | 'error' | 'warn' | '5xx'>('all');
  const [logWrap, setLogWrap] = useState(true);

  const fetchTop = useCallback(() => {
    api.containerTop(id, hostId)
      .then((res) => {
        setResult(res);
        setError(null);
      })
      .catch((err) => setError((err as Error).message))
      .finally(() => setLoading(false));
  }, [id, hostId]);

  const procPageVisible = usePageVisible();

  useEffect(() => {
    if (!procPageVisible) return undefined;
    setLoading(true);
    fetchTop();
    if (refreshSeconds <= 0) return undefined;
    const timer = window.setInterval(fetchTop, Math.max(3, refreshSeconds) * 1000);
    return () => window.clearInterval(timer);
  }, [fetchTop, refreshSeconds, procPageVisible]);

  const rows = useMemo(() => {
    if (!result) return [];
    const q = filter.trim().toLowerCase();
    if (!q) return result.processes;
    return result.processes.filter((cols) => cols.some((c) => c.toLowerCase().includes(q)));
  }, [result, filter]);

  if (loading && !result) {
    return <div className="py-3 text-xs text-slate-400">Loading container processes…</div>;
  }
  if (error) {
    return <div className="rounded-lg border border-red-800/40 bg-red-950/20 p-2.5 text-xs text-red-200">{error}</div>;
  }
  if (!result || !result.running) {
    return (
      <div className="rounded-lg border border-ink-800 bg-ink-900/40 p-3 text-xs text-slate-400">
        {result?.note ?? 'Container is not running; no active processes.'}
      </div>
    );
  }

  const titles = result.titles;
  const cmdIdx = Math.max(0, titles.findIndex((t) => /cmd|command/i.test(t)));
  const pidIdx = titles.findIndex((t) => /^pid$/i.test(t));
  const userIdx = titles.findIndex((t) => /uid|user/i.test(t));

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-0 flex-1">
          <Icon name="search" className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-400" />
          <input
            type="search"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder="Filter processes (PID, user, command…)"
            className="input h-7 w-full pl-8 text-xs"
          />
        </div>
        <span className="badge border border-ink-700 bg-ink-900 text-[11px] tabular-nums text-slate-300">
          {rows.length} {rows.length === 1 ? 'process' : 'processes'}
        </span>
        <button type="button" className="btn-ghost px-2 py-1 text-xs" onClick={fetchTop}>
          <Icon name="refreshCw" className="h-3.5 w-3.5" /> Refresh
        </button>
      </div>

      {rows.length === 0 ? (
        <div className="rounded-lg border border-ink-800 bg-ink-900/40 p-3 text-xs text-slate-400">
          No matching processes.
        </div>
      ) : (
        <>
          <div className="space-y-1.5 sm:hidden">
            {rows.map((cols, idx) => (
              <div key={idx} className="rounded-lg border border-ink-800/80 bg-ink-900/40 p-2 text-xs">
                <div className="break-all font-mono text-[11px] font-medium text-slate-100">
                  {cols[cmdIdx] ?? cols[cols.length - 1] ?? '—'}
                </div>
                <div className="mt-1 flex flex-wrap gap-x-3 gap-y-0.5 text-[11px] text-slate-400">
                  {pidIdx >= 0 && cols[pidIdx] && <span>PID <strong className="font-mono text-slate-200">{cols[pidIdx]}</strong></span>}
                  {userIdx >= 0 && cols[userIdx] && <span>User <strong className="text-slate-200">{cols[userIdx]}</strong></span>}
                  {titles.map((t, ti) => {
                    if (ti === cmdIdx || ti === pidIdx || ti === userIdx || !cols[ti]) return null;
                    return <span key={ti}>{t}: <span className="text-slate-300">{cols[ti]}</span></span>;
                  })}
                </div>
              </div>
            ))}
          </div>
          <div className="hidden overflow-x-auto rounded-lg border border-ink-800/80 bg-ink-900/40 sm:block">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-ink-800 text-[11px] uppercase tracking-wide text-slate-400">
                <tr>
                  {titles.map((t, ti) => (
                    <th key={ti} className="px-2.5 py-1.5 font-medium whitespace-nowrap">{t}</th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-ink-800/60">
                {rows.map((cols, idx) => (
                  <tr key={idx} className="hover:bg-ink-850/40">
                    {cols.map((val, ci) => (
                      <td
                        key={ci}
                        className={classNames(
                          'px-2.5 py-1.5 font-mono text-[11px] text-slate-300',
                          ci === cmdIdx ? 'max-w-[340px] break-all text-slate-100' : 'whitespace-nowrap'
                        )}
                      >
                        {val || '—'}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}

/** CPU/memory/network/disk counters for a container, from one extended `/metrics` sample. */
function ContainerCounterCards({
  metric,
  ports,
  created,
  sizeRwBytes,
  compact,
  hidePorts = false
}: {
  metric: ExtendedContainerMetric;
  ports?: string[];
  created?: string | number;
  sizeRwBytes?: number;
  compact?: boolean;
  hidePorts?: boolean;
}) {
  const netIssues = metric.networkRxErrors + metric.networkTxErrors
    + metric.networkRxDropped + metric.networkTxDropped;
  const [issuesOpen, setIssuesOpen] = useState(netIssues > 0);
  const uniquePorts = useMemo(() => (ports ? dedupeStrings(ports) : []), [ports]);

  if (compact) {
    return (
      <div className="space-y-1">
        <MetricRow label="CPU usage" value={`${formatPercent(metric.cpuPercent)} (of ${metric.cpuCores} cores)`} />
        <MetricRow label="CPU throttled" value={`${formatNumber(metric.cpuThrottledPeriods)} periods · ${formatNumber(metric.cpuThrottledMs, 1)} ms`} />
        <MetricRow label="Memory limit" value={metric.memoryLimitMb > 0 ? formatBytes(metric.memoryLimitMb * 1024 * 1024) : 'unlimited'} />
        <MetricRow label="Memory peak" value={metric.memoryPeakMb != null ? formatBytes(metric.memoryPeakMb * 1024 * 1024) : '—'} />
        <MetricRow label="Allocation failures" value={formatNumber(metric.memoryFailCount)} />
        <MetricRow label="Processes / threads" value={metric.pidsLimit > 0 ? `${formatNumber(metric.pidsCurrent)} / ${formatNumber(metric.pidsLimit)}` : formatNumber(metric.pidsCurrent)} />
        <MetricRow label="Block read / written" value={`${formatBytes(metric.blockReadBytes)} / ${formatBytes(metric.blockWriteBytes)}`} />
        <MetricRow label="Network in / out" value={`${formatBytes(metric.networkRxBytes)} / ${formatBytes(metric.networkTxBytes)}`} />
        <MetricRow label="Packets in / out" value={`${formatNumber(metric.networkRxPackets)} / ${formatNumber(metric.networkTxPackets)}`} />
        <MetricRow label="Network errors / drops" value={`${formatNumber(metric.networkRxErrors + metric.networkTxErrors)} / ${formatNumber(metric.networkRxDropped + metric.networkTxDropped)}`} />
      </div>
    );
  }
  return (
    <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
      <div className="rounded-lg border border-ink-800/80 bg-ink-900/40 p-2.5">
        <div className="mb-1 text-[11px] font-semibold uppercase tracking-wide text-slate-400">CPU</div>
        <MetricRow label="Usage" value={`${formatPercent(metric.cpuPercent)} (${metric.cpuCores} cores)`} />
        <MetricRow label="Throttled periods" value={formatNumber(metric.cpuThrottledPeriods)} />
        <MetricRow label="Throttled time" value={`${formatNumber(metric.cpuThrottledMs, 1)} ms`} />
      </div>
      <div className="rounded-lg border border-ink-800/80 bg-ink-900/40 p-2.5">
        <div className="mb-1 text-[11px] font-semibold uppercase tracking-wide text-slate-400">Memory</div>
        <MetricRow label="Used" value={formatBytes(metric.memoryMb * 1024 * 1024)} />
        <MetricRow label="Limit" value={metric.memoryLimitMb > 0 ? formatBytes(metric.memoryLimitMb * 1024 * 1024) : 'unlimited'} />
        <MetricRow label="Peak" value={metric.memoryPeakMb != null ? formatBytes(metric.memoryPeakMb * 1024 * 1024) : '—'} />
        <MetricRow label="Allocation failures" value={formatNumber(metric.memoryFailCount)} />
      </div>
      <div className="rounded-lg border border-ink-800/80 bg-ink-900/40 p-2.5">
        <div className="mb-1 text-[11px] font-semibold uppercase tracking-wide text-slate-400">Processes &amp; disk</div>
        <MetricRow label="PIDs" value={metric.pidsLimit > 0 ? `${formatNumber(metric.pidsCurrent)} / ${formatNumber(metric.pidsLimit)}` : formatNumber(metric.pidsCurrent)} />
        <MetricRow label="Block read" value={formatBytes(metric.blockReadBytes)} />
        <MetricRow label="Block written" value={formatBytes(metric.blockWriteBytes)} />
        {sizeRwBytes != null && <MetricRow label="Writable layer" value={formatBytes(sizeRwBytes)} />}
      </div>
      <div className="rounded-lg border border-ink-800/80 bg-ink-900/40 p-2.5">
        <div className="mb-1 text-[11px] font-semibold uppercase tracking-wide text-slate-400">Network</div>
        <MetricRow label="Received" value={formatBytes(metric.networkRxBytes)} />
        <MetricRow label="Sent" value={formatBytes(metric.networkTxBytes)} />
        <MetricRow label="Packets in / out" value={`${formatNumber(metric.networkRxPackets)} / ${formatNumber(metric.networkTxPackets)}`} />
      </div>
      <div className="rounded-lg border border-ink-800/80 bg-ink-900/40 p-2.5">
        <button
          type="button"
          className="flex w-full items-center justify-between text-left"
          onClick={() => setIssuesOpen((v) => !v)}
        >
          <span className="text-[11px] font-semibold uppercase tracking-wide text-slate-400">Network issues</span>
          <span className={classNames('text-xs font-medium tabular-nums', netIssues > 0 ? 'text-amber-300' : 'text-emerald-300')}>
            {netIssues === 0 ? '0 errors · 0 drops' : `${formatNumber(netIssues)} issues`}
          </span>
        </button>
        {issuesOpen && (
          <div className="mt-1.5 border-t border-ink-800/70 pt-1">
            <MetricRow label="Receive errors" value={formatNumber(metric.networkRxErrors)} />
            <MetricRow label="Transmit errors" value={formatNumber(metric.networkTxErrors)} />
            <MetricRow label="Receive / transmit drops" value={`${formatNumber(metric.networkRxDropped)} / ${formatNumber(metric.networkTxDropped)}`} />
          </div>
        )}
      </div>
      {(!hidePorts || created) && (
        <div className="rounded-lg border border-ink-800/80 bg-ink-900/40 p-2.5">
          <div className="mb-1 text-[11px] font-semibold uppercase tracking-wide text-slate-400">{hidePorts ? 'Age' : 'Ports & age'}</div>
          {created && <MetricRow label="Created" value={formatRelative(created)} />}
          {!hidePorts && (
            <>
              <MetricRow label="Ports" value={uniquePorts.length > 0 ? '' : 'none'} />
              {uniquePorts.length > 0 && (
                <div className="flex flex-wrap gap-1 pt-1">
                  {uniquePorts.map((port) => (
                    <span key={port} className="badge border border-ink-700 bg-ink-800/60 font-mono text-[10px] normal-case text-slate-300">{port}</span>
                  ))}
                </div>
              )}
            </>
          )}
        </div>
      )}
      {metric.interfaces.length > 0 && (
        <div className="sm:col-span-2 lg:col-span-3">
          <Expand title={`Interfaces (${metric.interfaces.length})`} hint="per Docker network">
            {metric.interfaces.map((iface) => (
              <div key={iface.name} className="border-b border-ink-800/50 py-1 text-xs last:border-b-0">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-slate-300">{iface.name}</span>
                  <span className="tabular-nums text-slate-400"><NetworkPair rx={formatBytes(iface.rxBytes)} tx={formatBytes(iface.txBytes)} /></span>
                </div>
              </div>
            ))}
          </Expand>
        </div>
      )}
    </div>
  );
}

/** Polls one extended `/metrics` sample and renders the counter cards (mounts only when its disclosure is open). */
function ContainerExtendedCounters({
  id,
  hostId,
  ports,
  created,
  sizeRwBytes,
  compact,
  hidePorts,
  refreshSeconds = 5
}: {
  id: string;
  hostId?: number;
  ports?: string[];
  created?: string | number;
  sizeRwBytes?: number;
  compact?: boolean;
  hidePorts?: boolean;
  refreshSeconds?: number;
}) {
  const [metric, setMetric] = useState<ExtendedContainerMetric | null>(null);
  const countersPageVisible = usePageVisible();
  useEffect(() => {
    if (!countersPageVisible) return undefined;
    let cancelled = false;
    const fetchMetrics = () => {
      api.containerMetrics(id, hostId)
        .then((result) => { if (!cancelled) setMetric(result.stats ?? null); })
        .catch(() => undefined);
    };
    fetchMetrics();
    if (refreshSeconds <= 0) {
      return () => { cancelled = true; };
    }
    const timer = window.setInterval(fetchMetrics, Math.max(1, refreshSeconds) * 1000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [id, hostId, refreshSeconds, countersPageVisible]);
  if (!metric) return <div className="text-xs text-slate-400">Loading counters…</div>;
  return <ContainerCounterCards metric={metric} ports={ports} created={created} sizeRwBytes={sizeRwBytes} compact={compact} hidePorts={hidePorts} />;
}

/**
 * The shared live container panel: a 2 s stats stream feeds CPU/memory/network/disk
 * charts, a 5 s `/metrics` poll feeds the counters, and Processes runs `docker top`.
 * Organized into compact segmented tabs (`Charts | Counters | Processes`) to avoid
 * multi-viewport vertical walls on mobile.
 */
function ContainerStatsPanel({
  id,
  hostId,
  ports,
  created,
  sizeRwBytes,
  refreshSeconds = 5,
  hidePorts = false,
  onLiveSample
}: {
  id: string;
  hostId?: number;
  ports?: string[];
  created?: string | number;
  sizeRwBytes?: number;
  refreshSeconds?: number;
  hidePorts?: boolean;
  onLiveSample?: (sample: MetricSample) => void;
}) {
  const [panelTab, setPanelTab] = useState<'charts' | 'counters' | 'processes'>('charts');
  const [cpuMode, setCpuMode] = usePersistentState<'combined' | 'per-cpu'>('ehdm.containerCpuMode', 'combined');
  const [cpu, setCpu] = useState<number[]>([]);
  const [ram, setRam] = useState<number[]>([]);
  const [netIn, setNetIn] = useState<number[]>([]);
  const [netOut, setNetOut] = useState<number[]>([]);
  const [ioRead, setIoRead] = useState<number[]>([]);
  const [ioWrite, setIoWrite] = useState<number[]>([]);
  const [timestamps, setTimestamps] = useState<string[]>([]);
  const [latestSample, setLatestSample] = useState<MetricSample | null>(null);
  const [perCoreHistory, setPerCoreHistory] = useState<number[][]>([]);
  const [netHistory, setNetHistory] = useState<ContainerNetworkHistory | null>(null);
  const previous = useRef<MetricSample | null>(null);
  const onLiveSampleRef = useRef(onLiveSample);
  onLiveSampleRef.current = onLiveSample;

  useEffect(() => {
    previous.current = null;
    setCpu([]);
    setRam([]);
    setNetIn([]);
    setNetOut([]);
    setIoRead([]);
    setIoWrite([]);
    setTimestamps([]);
    setLatestSample(null);
    setPerCoreHistory([]);
  }, [id, hostId]);

  const statsPanelVisible = usePageVisible();

  useEffect(() => {
    if (!statsPanelVisible) return undefined;
    let cancelled = false;
    const fetchHistory = () => {
      api.containerNetwork(id, hostId)
        .then((history) => { if (!cancelled) setNetHistory(history); })
        .catch(() => undefined);
    };
    fetchHistory();
    if (refreshSeconds <= 0) {
      return () => { cancelled = true; };
    }
    const timer = window.setInterval(fetchHistory, Math.max(5, refreshSeconds) * 1000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [id, hostId, refreshSeconds, statsPanelVisible]);

  useStatsStream(id, hostId, refreshSeconds, (sample) => {
    const prev = previous.current;
    if (prev && prev.timestamp === sample.timestamp) return;
    previous.current = sample;
    onLiveSampleRef.current?.(sample);
    setLatestSample(sample);
    const seconds = prev
      ? Math.max(1, (new Date(sample.timestamp).getTime() - new Date(prev.timestamp).getTime()) / 1000)
      : 0;
    setCpu((p) => [...p, sample.cpuPercent ?? 0].slice(-60));
    setRam((p) => [...p, sample.memoryMb ?? 0].slice(-60));
    setNetIn((p) => [...p, counterRate(prev?.networkRxBytes, sample.networkRxBytes ?? 0, seconds)].slice(-60));
    setNetOut((p) => [...p, counterRate(prev?.networkTxBytes, sample.networkTxBytes ?? 0, seconds)].slice(-60));
    setIoRead((p) => [...p, counterRate(prev?.blockReadBytes, sample.blockReadBytes ?? 0, seconds)].slice(-60));
    setIoWrite((p) => [...p, counterRate(prev?.blockWriteBytes, sample.blockWriteBytes ?? 0, seconds)].slice(-60));
    setTimestamps((p) => [...p, sample.timestamp].slice(-60));
    if (sample.perCorePercent && sample.perCorePercent.length > 0) {
      setPerCoreHistory((p) => [...p, sample.perCorePercent!].slice(-60));
    }
  });

  const last = (series: number[]) => series[series.length - 1] ?? 0;
  const hasPerCore = Boolean(latestSample?.perCorePercent && latestSample.perCorePercent.length > 0);
  const coreCount = latestSample?.perCorePercent?.length ?? 0;

  return (
    <div className="space-y-3">
      {/* Live snapshot summary strip + segmented sub-tabs */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-ink-800/80 pb-2">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] tabular-nums text-slate-300">
          <span>CPU <strong className="text-sky-300">{formatPercent(latestSample?.cpuPercent ?? last(cpu))}</strong>{latestSample?.cpuCores ? ` / ${latestSample.cpuCores}c` : ''}</span>
          <span>RAM <strong className="text-emerald-300">{formatBytes((latestSample?.memoryMb ?? last(ram)) * 1024 * 1024)}</strong></span>
          <span>Net <strong className="text-slate-100"><NetworkPair rx={formatRate(last(netIn))} tx={formatRate(last(netOut))} /></strong></span>
          {latestSample && (
            <button
              type="button"
              className="underline decoration-ink-700 underline-offset-2 hover:text-accent"
              onClick={() => setPanelTab('processes')}
            >
              PIDs <strong>{formatNumber(latestSample.pidsCurrent)}</strong>
            </button>
          )}
        </div>
        <div className="inline-flex rounded-lg border border-ink-700 bg-ink-900 p-0.5 text-xs" role="tablist">
          {([
            { id: 'charts', label: 'Charts' },
            { id: 'counters', label: 'Counters' },
            { id: 'processes', label: latestSample ? `Processes (${latestSample.pidsCurrent})` : 'Processes' }
          ] as const).map((t) => (
            <button
              key={t.id}
              type="button"
              role="tab"
              aria-selected={panelTab === t.id}
              onClick={() => setPanelTab(t.id)}
              className={classNames(
                'rounded-md px-2.5 py-1 text-[11px] font-medium transition-colors',
                panelTab === t.id ? 'bg-accent/20 text-accent' : 'text-slate-400 hover:text-slate-200'
              )}
            >
              {t.label}
            </button>
          ))}
        </div>
      </div>

      {panelTab === 'charts' && (
        <div className="space-y-3">
          <div className="grid gap-3 sm:grid-cols-2">
            <div className={classNames('rounded-lg border border-ink-800/80 bg-ink-900/40 p-2.5', hasPerCore && cpuMode === 'per-cpu' && 'sm:col-span-2')}>
              <div className="mb-1 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
                <span>CPU</span>
                <div className="flex items-center gap-2">
                  {hasPerCore && (
                    <div className="inline-flex rounded border border-ink-700 bg-ink-900 p-0.5 text-[10px]">
                      <button
                        type="button"
                        onClick={() => setCpuMode('combined')}
                        className={classNames('rounded px-1.5 py-0.5', cpuMode === 'combined' ? 'bg-accent/20 text-accent' : 'text-slate-400')}
                      >
                        1 Chart
                      </button>
                      <button
                        type="button"
                        onClick={() => setCpuMode('per-cpu')}
                        className={classNames('rounded px-1.5 py-0.5', cpuMode === 'per-cpu' ? 'bg-accent/20 text-accent' : 'text-slate-400')}
                      >
                        Per CPU ({coreCount})
                      </button>
                    </div>
                  )}
                  <span className="tabular-nums text-slate-200">{formatPercent(cpu[cpu.length - 1] ?? 0)}</span>
                </div>
              </div>
              {hasPerCore && cpuMode === 'per-cpu' ? (
                <div className="mt-2 grid grid-cols-2 gap-2 lg:grid-cols-4">
                  {latestSample!.perCorePercent!.map((pct, coreIdx) => {
                    const series = perCoreHistory.map((row) => row[coreIdx] ?? 0);
                    return (
                      <div key={coreIdx} className="rounded border border-ink-800/70 bg-ink-950/50 p-2">
                        <div className="flex justify-between text-[11px] tabular-nums">
                          <span className="font-mono text-slate-300">CPU {coreIdx}</span>
                          <span className="text-sky-300">{formatPercent(pct)}</span>
                        </div>
                        <Sparkline data={series} stroke="#38bdf8" height={42} label={`CPU ${coreIdx}`} timestamps={timestamps.slice(-series.length)} formatValue={(v) => formatPercent(v)} />
                      </div>
                    );
                  })}
                </div>
              ) : (
                <Sparkline data={cpu} stroke="#38bdf8" height={70} label="CPU" timestamps={timestamps} formatValue={(v) => formatPercent(v)} yAxisLabel="CPU (%)" />
              )}
            </div>
            <div className="rounded-lg border border-ink-800/80 bg-ink-900/40 p-2.5">
              <div className="flex items-baseline justify-between text-xs text-slate-400"><span>Memory</span><span className="tabular-nums text-slate-200">{formatBytes((ram[ram.length - 1] ?? 0) * 1024 * 1024)}</span></div>
              <Sparkline data={ram} stroke="#34d399" height={70} label="Memory" timestamps={timestamps} formatValue={(v) => formatBytes(v * 1024 * 1024)} yAxisLabel="Memory" />
            </div>
          </div>

          <div className="grid gap-3 lg:grid-cols-2">
            <div className="rounded-lg border border-ink-800/80 bg-ink-900/40 p-2.5">
              <div className="mb-1 flex items-center justify-between text-xs text-slate-400">
                <span>Network throughput</span>
                <span><NetworkPair rx={formatRate(last(netIn))} tx={formatRate(last(netOut))} /></span>
              </div>
              <TrafficChart inData={netIn} outData={netOut} timestamps={timestamps} />
              {netHistory && netHistory.history.length > 0 && (
                <div className="mt-2 grid grid-cols-2 gap-1 text-[11px] text-slate-400">
                  <span>In 1h <span className="text-slate-200">{formatBytes(netHistory.rxLast1hBytes)}</span></span>
                  <span>Out 1h <span className="text-slate-200">{formatBytes(netHistory.txLast1hBytes)}</span></span>
                  <span>In 24h <span className="text-slate-200">{formatBytes(netHistory.rxLast24hBytes)}</span></span>
                  <span>Out 24h <span className="text-slate-200">{formatBytes(netHistory.txLast24hBytes)}</span></span>
                </div>
              )}
            </div>

            <div className="rounded-lg border border-ink-800/80 bg-ink-900/40 p-2.5">
              <div className="mb-1 flex items-center justify-between text-xs text-slate-400">
                <span>Disk throughput</span>
                <span>read {formatRate(last(ioRead))} · write {formatRate(last(ioWrite))}</span>
              </div>
              <TrafficChart inData={ioRead} outData={ioWrite} inLabel="Read" outLabel="Write" timestamps={timestamps} />
            </div>
          </div>
        </div>
      )}

      {panelTab === 'counters' && (
        <ContainerExtendedCounters
          id={id}
          hostId={hostId}
          ports={ports}
          created={created}
          sizeRwBytes={sizeRwBytes}
          hidePorts={hidePorts}
          refreshSeconds={refreshSeconds}
        />
      )}

      {panelTab === 'processes' && (
        <ContainerProcessesPanel id={id} hostId={hostId} refreshSeconds={refreshSeconds} />
      )}
    </div>
  );
}

function ContainerInspector({
  id,
  name,
  initialTab,
  hostId,
  onTabChange,
  onClose,
  notify,
  openTerminal,
  onOpenStack,
  onNavigate,
  onAskAi,
  onOpenAudit
}: {
  id: string;
  name?: string;
  initialTab?: InspectorTab;
  hostId?: number;
  onTabChange?: (tab: InspectorTab) => void;
  onClose: () => void;
  notify: Notify;
  openTerminal: OpenTerminal;
  onOpenStack?: (stackName: string) => void;
  onNavigate?: (v: ViewKey, extra?: Partial<Omit<RouteState, 'view'>>) => void;
  onAskAi?: (prompt?: string) => void;
  onOpenAudit?: (opts?: AuditFilterRequest) => void;
}) {
  const [tab, setTab] = useState<InspectorTab>(initialTab ?? 'overview');
  const panelRef = useRef<HTMLDivElement | null>(null);
  useDialogA11y(panelRef, onClose);
  const [inspectData, setInspectData] = useState<Record<string, unknown> | null>(null);
  const [revealedEnv, setRevealedEnv] = useState<Set<string>>(new Set());
  const [shell, setShell] = useState('/bin/sh');
  const [logs, setLogs] = useState<{ stream: string; line: string }[]>([]);
  const [pausedLogs, setPausedLogs] = useState<{ stream: string; line: string }[]>([]);
  const [logsPaused, setLogsPaused] = useState(false);
  const logsPausedRef = useRef(false);
  const [autoScroll, setAutoScroll] = useState(true);
  const [logTail, setLogTail] = useState(300);
  const [filter, setFilter] = useState('');
  const [logExclude, setLogExclude] = useState('');
  const [logSeverity, setLogSeverity] = useState<'all' | 'error' | 'warn' | '5xx'>('all');
  const [logWrap, setLogWrap] = useState(true);
  const logBoxRef = useRef<HTMLPreElement | null>(null);
  const programmaticScrollRef = useRef(false);
  const [path, setPath] = useState('/');
  const [entries, setEntries] = useState<TarEntryInfo[]>([]);
  const [filesLoaded, setFilesLoaded] = useState(false);
  const [fileModal, setFileModal] = useState<{
    path: string;
    dir: string;
    fileName: string;
    text?: string;
    binary: boolean;
    tooLarge?: boolean;
    size: number;
    dirty: boolean;
    saving: boolean;
  } | null>(null);
  const [uploadingFile, setUploadingFile] = useState(false);
  const fileUploadRef = useRef<HTMLInputElement | null>(null);
  const [exportModal, setExportModal] = useState<{ yaml: string; name: string; saving: boolean } | null>(null);
  const [cveResult, setCveResult] = useState<CveScanResult | null>(null);
  const [scanning, setScanning] = useState(false);
  const [logTimestamps, setLogTimestamps] = usePersistentState<boolean>('ehdm.logs.timestamps', true);
  const [menuPrefs, setMenuPrefs] = usePersistentState<MenuIndicatorPrefs>('ehdm.menu.indicators', DEFAULT_MENU_INDICATOR_PREFS);

  logsPausedRef.current = logsPaused;

  useEffect(() => {
    setTab(initialTab ?? 'overview');
    setAutoScroll(true);
  }, [id, initialTab]);

  useEffect(() => {
    if (tab === 'logs') setAutoScroll(true);
  }, [tab]);

  useEffect(() => {
    setInspectData(null);
    setRevealedEnv(new Set());
    setCveResult(null);
    setFilesLoaded(false);
    setEntries([]);
    setPath('/');
    api.container(id, hostId).then(setInspectData).catch(() => undefined);
  }, [id, hostId]);

  useEffect(() => {
    if (tab !== 'logs') return undefined;
    setLogs([]);
    setPausedLogs([]);
    const liveBuf: { stream: string; line: string }[] = [];
    const pausedBuf: { stream: string; line: string }[] = [];
    let flushTimer: number | null = null;
    const flush = () => {
      flushTimer = null;
      if (liveBuf.length > 0) {
        const batch = liveBuf.splice(0, liveBuf.length);
        setLogs((prev) => [...prev, ...batch].slice(-2000));
      }
      if (pausedBuf.length > 0) {
        const batch = pausedBuf.splice(0, pausedBuf.length);
        setPausedLogs((prev) => [...prev, ...batch].slice(-500));
      }
    };
    const source = new EventSource(api.logsUrl(id, logTail, logTimestamps, hostId), { withCredentials: true });
    source.onmessage = (event) => {
      try {
        const entry = JSON.parse(event.data) as { stream: string; line: string };
        if (logsPausedRef.current) pausedBuf.push(entry);
        else liveBuf.push(entry);
        if (flushTimer === null) {
          flushTimer = window.setTimeout(flush, 100);
        }
      } catch {
        /* ignore */
      }
    };
    return () => {
      source.close();
      if (flushTimer !== null) window.clearTimeout(flushTimer);
    };
  }, [id, hostId, tab, logTail, logTimestamps]);

  useEffect(() => {
    if (tab === 'logs' && autoScroll && !logsPaused && logBoxRef.current) {
      programmaticScrollRef.current = true;
      logBoxRef.current.scrollTop = logBoxRef.current.scrollHeight;
      window.requestAnimationFrame(() => {
        programmaticScrollRef.current = false;
      });
    }
  }, [logs, tab, autoScroll, logsPaused]);

  const loadFiles = useCallback(
    (target: string) => {
      api.archiveList(id, target, hostId)
        .then((list) => {
          setEntries(
            [...list].sort((a, b) =>
              Number(b.isDirectory) - Number(a.isDirectory) || a.name.localeCompare(b.name)
            )
          );
          setPath(target);
          setFilesLoaded(true);
        })
        .catch((e) => notify((e as Error).message, 'error'));
    },
    [id, hostId, notify]
  );

  useEffect(() => {
    if (tab === 'files' && !filesLoaded) loadFiles('/');
  }, [tab, filesLoaded, loadFiles]);

  const openFile = async (fullPath: string) => {
    const clean = fullPath.startsWith('/') ? fullPath : `/${fullPath}`;
    const lastSlash = clean.lastIndexOf('/');
    const dir = lastSlash <= 0 ? '/' : clean.slice(0, lastSlash);
    const fileName = clean.slice(lastSlash + 1);
    try {
      const res = await api.readArchiveFileText(id, clean, hostId);
      setFileModal({
        path: clean,
        dir,
        fileName,
        text: res.text,
        binary: res.binary,
        tooLarge: res.tooLarge,
        size: res.size,
        dirty: false,
        saving: false
      });
    } catch (error) {
      notify((error as Error).message, 'error');
    }
  };

  const handleUploadFile = async (file: File) => {
    setUploadingFile(true);
    try {
      await api.uploadArchiveFile(id, path, file.name, file, hostId);
      notify(`Uploaded ${file.name} to ${path}`, 'success');
      loadFiles(path);
    } catch (error) {
      notify((error as Error).message, 'error');
    } finally {
      setUploadingFile(false);
      if (fileUploadRef.current) fileUploadRef.current.value = '';
    }
  };

  const visibleLogs = logs.filter((entry) => {
    if (logSeverity === 'error' && !/(error|err\b|exception|fatal|panic|fail)/i.test(entry.line)) return false;
    if (logSeverity === 'warn' && !/(warn|warning|deprecated)/i.test(entry.line)) return false;
    if (logSeverity === '5xx' && !/\b5\d\d\b/.test(entry.line)) return false;
    if (logExclude.trim() && entry.line.toLowerCase().includes(logExclude.trim().toLowerCase())) return false;
    if (!filter) return true;
    try {
      return new RegExp(filter, 'i').test(entry.line);
    } catch {
      return entry.line.toLowerCase().includes(filter.toLowerCase());
    }
  });

  const rawName = (inspectData?.Name as string | undefined)?.replace(/^\//, '');
  const displayName = name || rawName || id.slice(0, 12);
  const stateObj = inspectData?.State as Record<string, unknown> | undefined;
  const configObj = inspectData?.Config as Record<string, unknown> | undefined;
  const hostCfg = inspectData?.HostConfig as Record<string, unknown> | undefined;
  const netObj = inspectData?.NetworkSettings as Record<string, unknown> | undefined;
  const mounts = (inspectData?.Mounts as Record<string, unknown>[] | undefined) ?? [];
  const envList = (configObj?.Env as string[] | undefined) ?? [];
  const labelsObj = (configObj?.Labels as Record<string, string> | undefined) ?? {};
  const networksMap = (netObj?.Networks as Record<string, Record<string, unknown>> | undefined) ?? {};
  const [recreateModal, setRecreateModal] = useState<{ image: string; envText: string; restartPolicy: string; busy: boolean } | null>(null);
  const [renameModal, setRenameModal] = useState<{ value: string; busy: boolean } | null>(null);
  const [limitsModal, setLimitsModal] = useState<{ memoryMb: string; cpus: string; pidsLimit: string; busy: boolean } | null>(null);
  const [pauseBusy, setPauseBusy] = useState(false);
  const restartPolicy = (hostCfg?.RestartPolicy as { Name?: string; MaximumRetryCount?: number } | undefined)?.Name;
  const containerState = (stateObj?.Status as string | undefined) ?? undefined;
  const breadcrumbs = path.split('/').filter(Boolean);

  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-black/55 backdrop-blur-[1px]" onClick={onClose}>
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-label={`Container inspector: ${displayName}`}
        tabIndex={-1}
        className={classNames(
          'flex h-full w-full flex-col border-l border-ink-700 bg-ink-900 outline-none transition-[max-width] duration-150',
          tab === 'logs' ? 'max-w-6xl' : 'max-w-3xl'
        )}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex flex-col gap-2.5 border-b border-ink-800 px-4 py-3">
          <div className="flex items-start justify-between gap-2">
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="min-w-0 break-words text-sm font-semibold">{displayName}</h2>
                {containerState && <StatusPill status={containerState} />}
              </div>
              <div className="font-mono text-[11px] text-slate-400">{id.slice(0, 12)}</div>
            </div>
            <div className="flex shrink-0 items-center gap-1">
              <button
                type="button"
                className="btn-ghost px-2 py-1 text-xs"
                onClick={() => {
                  const url = buildShareUrl({ view: 'containers', host: hostId, inspect: id, inspectTab: tab });
                  void navigator.clipboard?.writeText(url);
                  notify('Direct link copied', 'success');
                }}
                title="Copy direct link to this container view"
                aria-label="Copy direct link"
              >
                <Icon name="link" className="h-3.5 w-3.5" />
              </button>
              <button type="button" className="btn-ghost px-2 py-1 text-xs" onClick={onClose} aria-label="Close inspector">
                <Icon name="x" className="h-4 w-4" />
              </button>
            </div>
          </div>
          <div className="flex w-full flex-wrap items-center gap-1.5">
            <button
              type="button"
              className="btn-ghost px-2 py-1 text-xs"
              onClick={async () => {
                try {
                  const res = await api.exportCompose(id, hostId);
                  setExportModal({ yaml: res.yaml, name: res.name || displayName, saving: false });
                } catch (error) {
                  notify((error as Error).message, 'error');
                }
              }}
              title="Export container configuration as Compose YAML"
              aria-label="Export Compose"
            >
              <Icon name="layers" className="h-3.5 w-3.5" /> Export Compose
            </button>
            <button
              type="button"
              className="btn-ghost px-2 py-1 text-xs"
              onClick={() => setRecreateModal({
                image: (configObj?.Image as string | undefined) ?? '',
                envText: envList.join('\n'),
                restartPolicy: ((hostCfg?.RestartPolicy as Record<string, unknown> | undefined)?.Name as string | undefined) ?? 'unless-stopped',
                busy: false
              })}
              title="Recreate container with updated image, env, or restart policy"
              aria-label="Recreate container"
            >
              <Icon name="refreshCw" className="h-3.5 w-3.5" /> Recreate
            </button>
            <button
              type="button"
              className="btn-ghost px-2 py-1 text-xs"
              disabled={pauseBusy}
              onClick={async () => {
                setPauseBusy(true);
                const paused = Boolean((inspectData?.State as Record<string, unknown> | undefined)?.Paused);
                try {
                  await api.containerAction(id, paused ? 'unpause' : 'pause', hostId);
                  notify(paused ? 'Container unpaused' : 'Container paused', 'success');
                  api.container(id, hostId).then(setInspectData).catch(() => undefined);
                } catch (error) {
                  notify((error as Error).message, 'error');
                } finally {
                  setPauseBusy(false);
                }
              }}
              title="Pause or unpause container processes"
            >
              <Icon name={pauseBusy ? 'loader' : 'pause'} className={`h-3.5 w-3.5${pauseBusy ? ' animate-spin' : ''}`} />{' '}
              {(inspectData?.State as Record<string, unknown> | undefined)?.Paused ? 'Unpause' : 'Pause'}
            </button>
            <button
              type="button"
              className="btn-ghost px-2 py-1 text-xs"
              onClick={() => setRenameModal({ value: displayName, busy: false })}
              title="Rename this container"
            >
              <Icon name="pencil" className="h-3.5 w-3.5" /> Rename
            </button>
            <button
              type="button"
              className="btn-ghost px-2 py-1 text-xs"
              onClick={() => {
                const mem = Number((hostCfg?.Memory as number | undefined) ?? 0);
                const nano = Number((hostCfg?.NanoCpus as number | undefined) ?? 0);
                const pids = Number((hostCfg?.PidsLimit as number | undefined) ?? 0);
                setLimitsModal({
                  memoryMb: mem > 0 ? String(Math.round(mem / (1024 * 1024))) : '',
                  cpus: nano > 0 ? String(Number((nano / 1e9).toFixed(2))) : '',
                  pidsLimit: pids > 0 ? String(pids) : '',
                  busy: false
                });
              }}
              title="Update live CPU / memory / PID limits without restarting"
            >
              <Icon name="sliders" className="h-3.5 w-3.5" /> Limits
            </button>
            <select className="input w-28 py-1 text-xs" value={shell} onChange={(e) => setShell(e.target.value)} aria-label="Shell to run">
              <option value="/bin/sh">/bin/sh</option>
              <option value="/bin/bash">/bin/bash</option>
              <option value="/bin/ash">/bin/ash</option>
              <option value="/bin/busybox sh">busybox sh</option>
            </select>
            <button type="button" className="btn-ghost px-2 py-1 text-xs" onClick={() => openTerminal(displayName, api.execUrl(id, shell, hostId))} aria-label="Open shell">
              <Icon name="terminal" className="h-3.5 w-3.5" /> Exec
            </button>
            {onOpenAudit && (
              <button
                type="button"
                className="btn-ghost px-2 py-1 text-xs"
                onClick={() => onOpenAudit({ target: displayName, tab: 'audit' })}
                title="View audit logs for this container"
                aria-label="Audit logs"
              >
                <Icon name="history" className="h-3.5 w-3.5" /> Audit
              </button>
            )}
            {onAskAi && (
              <button
                type="button"
                className="btn-ghost px-2 py-1 text-xs text-accent"
                onClick={() => onAskAi(`Inspect container '${displayName}' (${id.slice(0, 12)}), summarize its health/resources/logs, and recommend any fixes.`)}
                title="Ask AI about this container"
                aria-label="Ask AI"
              >
                <Icon name="bot" className="h-3.5 w-3.5" /> Ask AI
              </button>
            )}
          </div>
          <div className="w-full pt-1">
            <Tabs
              value={tab}
              onChange={(nextTab) => {
                setTab(nextTab);
                onTabChange?.(nextTab);
              }}
              tabs={[
                { key: 'overview', label: 'Overview', icon: 'info' },
                { key: 'stats', label: 'Stats & CVE', icon: 'activity' },
                { key: 'logs', label: 'Logs', icon: 'terminal' },
                { key: 'files', label: 'Files', icon: 'folder' }
              ]}
            />
          </div>
        </div>

        <div className="flex-1 overflow-y-auto p-4">
          {tab === 'overview' && (
            <div className="space-y-4">
              <RecommendationsBar
                view="containers"
                hostId={hostId}
                target={id}
                onNavigate={onNavigate}
                onAskAi={onAskAi}
              />
              {!inspectData ? (
                <Skeleton className="h-40 w-full" />
              ) : (
                <>
                  <div className="rounded-lg border border-ink-800 bg-ink-900/50 p-3">
                    <MetricRow label="Image" value={<span className="font-mono text-xs">{String(configObj?.Image ?? '—')}</span>} />
                    <MetricRow label="Created" value={inspectData.Created ? formatRelative(String(inspectData.Created)) : '—'} />
                    <MetricRow label="Started" value={stateObj?.StartedAt ? formatRelative(String(stateObj.StartedAt)) : '—'} />
                    <MetricRow label="Restart policy" value={restartPolicy || 'no'} />
                    <MetricRow label="Working dir" value={<span className="font-mono text-xs">{String(configObj?.WorkingDir || '/')}</span>} />
                    <MetricRow
                      label="Entrypoint / Cmd"
                      value={
                        <span className="break-all font-mono text-xs">
                          {[...((configObj?.Entrypoint as string[] | null) ?? []), ...((configObj?.Cmd as string[] | null) ?? [])].join(' ') || '—'}
                        </span>
                      }
                    />
                  </div>

                  {Object.keys(networksMap).length > 0 && (
                    <div className="rounded-lg border border-ink-800 bg-ink-900/50 p-3">
                      <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-400">Networks</h3>
                      <div className="space-y-1.5 text-xs">
                        {Object.entries(networksMap).map(([netName, netInfo]) => (
                          <div key={netName} className="flex flex-wrap items-center gap-2 border-b border-ink-800/60 pb-1 last:border-0">
                            <span className="font-medium text-slate-200">{netName}</span>
                            <code className="text-slate-300">{String(netInfo?.IPAddress || 'no IP')}</code>
                            {Boolean(netInfo?.Gateway) && <span className="text-slate-400">gw {String(netInfo.Gateway)}</span>}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  <Expand title={`Environment variables (${envList.length})`} hint="sensitive values masked" defaultOpen={envList.length > 0 && envList.length <= 12}>
                    <div className="space-y-1 font-mono text-xs">
                      {envList.map((entry) => {
                        const eq = entry.indexOf('=');
                        const k = eq >= 0 ? entry.slice(0, eq) : entry;
                        const v = eq >= 0 ? entry.slice(eq + 1) : '';
                        const sensitive = isSensitiveEnvKey(k);
                        const shown = !sensitive || revealedEnv.has(k);
                        return (
                          <div key={k} className="flex items-center gap-2 border-b border-ink-800/50 py-1">
                            <span className="shrink-0 text-sky-300">{k}</span>
                            <span className="min-w-0 flex-1 break-all text-slate-300">{shown ? v : '••••••••'}</span>
                            {sensitive && (
                              <button
                                type="button"
                                className="btn-ghost px-1.5 py-0.5 text-[10px]"
                                onClick={() => setRevealedEnv((prev) => {
                                  const next = new Set(prev);
                                  if (next.has(k)) next.delete(k);
                                  else next.add(k);
                                  return next;
                                })}
                                aria-label={shown ? `Hide ${k}` : `Reveal ${k}`}
                              >
                                <Icon name={shown ? 'eyeOff' : 'eye'} className="h-3 w-3" />
                              </button>
                            )}
                            <button
                              type="button"
                              className="btn-ghost px-1.5 py-0.5 text-[10px]"
                              onClick={() => { void navigator.clipboard?.writeText(v); notify(`Copied ${k}`, 'success'); }}
                              aria-label={`Copy value of ${k}`}
                            >
                              <Icon name="copy" className="h-3 w-3" />
                            </button>
                          </div>
                        );
                      })}
                      {envList.length === 0 && <div className="text-slate-400">No environment variables.</div>}
                    </div>
                  </Expand>

                  <Expand title={`Mounts & volumes (${mounts.length})`} defaultOpen={mounts.length > 0}>
                    <div className="space-y-1.5 font-mono text-xs">
                      {mounts.map((m, idx) => (
                        <div key={idx} className="flex flex-wrap items-center gap-2 border-b border-ink-800/50 py-1">
                          <span className="badge border border-ink-700 bg-ink-800 text-[10px] text-slate-300">{String(m.Type ?? 'bind')}</span>
                          <span className="break-all text-slate-400">{String(m.Source || m.Name || '—')}</span>
                          <span className="text-slate-400">→</span>
                          <span className="break-all text-slate-200">{String(m.Destination ?? '—')}</span>
                          <span className="ml-auto text-[10px] text-slate-400">{m.RW === false ? 'ro' : 'rw'}</span>
                        </div>
                      ))}
                      {mounts.length === 0 && <div className="text-slate-400">No mounts.</div>}
                    </div>
                  </Expand>

                  <Expand title={`Labels (${Object.keys(labelsObj).length})`}>
                    <div className="space-y-1 font-mono text-xs">
                      {Object.entries(labelsObj).map(([k, v]) => (
                        <div key={k} className="break-all border-b border-ink-800/50 py-1">
                          <span className="text-slate-400">{k}</span>=<span className="text-slate-200">{v}</span>
                        </div>
                      ))}
                      {Object.keys(labelsObj).length === 0 && <div className="text-slate-400">No labels.</div>}
                    </div>
                  </Expand>
                </>
              )}
            </div>
          )}

          {tab === 'stats' && (
            <div className="space-y-4">
              <ContainerStatsPanel id={id} hostId={hostId} />
              <button className="btn-ghost w-full" disabled={scanning} onClick={async () => {
                setScanning(true);
                try {
                  const res = await api.cveScan(id, hostId);
                  setCveResult(res);
                  if (!res.inventoryFound) {
                    notify(`Not scannable: ${res.reason ?? 'no dpkg/apk inventory found.'}`, 'info');
                  } else if (res.reason) {
                    notify(res.reason, 'error');
                  } else {
                    notify(`${res.findings.length} CVE finding${res.findings.length === 1 ? '' : 's'} (${res.packagesScanned} pkgs)`, res.findings.length ? 'error' : 'success');
                  }
                } catch (error) {
                  notify((error as Error).message, 'error');
                } finally {
                  setScanning(false);
                }
              }}>
                <Icon name="shieldCheck" className="h-4 w-4" /> {scanning ? 'Scanning…' : 'Run agentless CVE scan (OSV.dev)'}
              </button>
              {cveResult && !cveResult.inventoryFound && (
                <Callout tone="warn" title="Not scannable">
                  {cveResult.reason ?? 'No supported package database found (distroless or unsupported image).'}
                </Callout>
              )}
              {cveResult && cveResult.inventoryFound && cveResult.reason && (
                <Callout tone="warn" title="Scan incomplete">
                  {cveResult.reason}
                </Callout>
              )}
              {cveResult && cveResult.inventoryFound && !cveResult.reason && cveResult.findings.length === 0 && (
                <Callout tone="ok" title="No known vulnerabilities">
                  Scanned {cveResult.packagesScanned} {cveResult.ecosystem ?? ''} package{cveResult.packagesScanned === 1 ? '' : 's'} via OSV.dev.
                </Callout>
              )}
              {(cveResult?.findings ?? []).map((cve) => (
                <div key={cve.id + cve.package} className="rounded border border-red-900/50 bg-red-950/30 p-2 text-xs">
                  <span className="font-semibold text-red-300">{cve.id}</span> · {cve.package} <span className="text-slate-400">{cve.version}</span>
                  {cve.summary && <div className="mt-0.5 text-[11px] text-slate-300">{cve.summary}</div>}
                </div>
              ))}
            </div>
          )}

          {tab === 'logs' && (
            <div className="space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <input className="input min-w-[11rem] flex-1" placeholder="Filter with text or a regex…" value={filter} onChange={(e) => setFilter(e.target.value)} />
                <select className="input w-24 py-1 text-xs" value={logTail} onChange={(e) => setLogTail(Number(e.target.value))} aria-label="Log tail lines">
                  <option value={100}>100 lines</option>
                  <option value={300}>300 lines</option>
                  <option value={1000}>1000 lines</option>
                  <option value={2000}>2000 lines</option>
                </select>
              </div>
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <label className="flex items-center gap-1.5 text-slate-400">
                  <input type="checkbox" checked={logTimestamps} onChange={(e) => setLogTimestamps(e.target.checked)} />
                  Timestamps
                </label>
                <label className="flex items-center gap-1.5 text-slate-400">
                  <input type="checkbox" checked={autoScroll} onChange={(e) => setAutoScroll(e.target.checked)} />
                  Auto-scroll
                </label>
                <button
                  type="button"
                  className="btn-ghost px-2 py-1 text-xs"
                  onClick={() => {
                    if (logsPaused) {
                      setLogs((prev) => [...prev, ...pausedLogs].slice(-2000));
                      setPausedLogs([]);
                      setLogsPaused(false);
                    } else {
                      setLogsPaused(true);
                    }
                  }}
                >
                  <Icon name={logsPaused ? 'play' : 'stopCircle'} className="h-3.5 w-3.5" />
                  {logsPaused ? `Resume (${pausedLogs.length})` : 'Pause'}
                </button>
                <button type="button" className="btn-ghost px-2 py-1 text-xs" onClick={() => { setLogs([]); setPausedLogs([]); }}>
                  Clear
                </button>
                <button
                  type="button"
                  className="btn-ghost px-2 py-1 text-xs"
                  onClick={() => {
                    void navigator.clipboard?.writeText(visibleLogs.map((l) => l.line).join('\n'));
                    notify('Logs copied', 'success');
                  }}
                >
                  <Icon name="copy" className="h-3.5 w-3.5" /> Copy
                </button>
                <button
                  type="button"
                  className="btn-ghost px-2 py-1 text-xs"
                  onClick={() => downloadTextFile(`${displayName}.log`, visibleLogs.map((l) => l.line).join('\n'))}
                >
                  <Icon name="download" className="h-3.5 w-3.5" /> .log
                </button>
                {onAskAi && visibleLogs.length > 0 && (
                  <button
                    type="button"
                    className="btn-ghost px-2 py-1 text-xs text-accent"
                    onClick={() => {
                      const snippet = visibleLogs.slice(-40).map((l) => l.line).join('\n');
                      onAskAi(`Analyze these logs from container "${displayName}" and explain any errors or root causes:\n\n\`\`\`\n${snippet}\n\`\`\``);
                    }}
                  >
                    <Icon name="sparkles" className="h-3.5 w-3.5" /> Explain with AI
                  </button>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <input
                  className="input w-44 py-1 text-xs"
                  placeholder="Exclude pattern (e.g. health)…"
                  value={logExclude}
                  onChange={(e) => setLogExclude(e.target.value)}
                />
                <div className="flex items-center gap-1">
                  {(['all', 'error', 'warn', '5xx'] as const).map((lvl) => (
                    <button
                      key={lvl}
                      type="button"
                      onClick={() => setLogSeverity(lvl)}
                      className={classNames(
                        'rounded-lg border px-2 py-0.5 text-[11px] uppercase',
                        logSeverity === lvl
                          ? 'border-accent/60 bg-accent/20 text-white'
                          : 'border-ink-800 bg-ink-900 text-slate-400 hover:text-slate-200'
                      )}
                    >
                      {lvl}
                    </button>
                  ))}
                </div>
                <label className="ml-auto inline-flex items-center gap-1 text-slate-400">
                  <input type="checkbox" checked={logWrap} onChange={(e) => setLogWrap(e.target.checked)} />
                  Wrap lines
                </label>
              </div>
              <pre
                ref={logBoxRef}
                onScroll={(e) => {
                  if (programmaticScrollRef.current) return;
                  const el = e.currentTarget;
                  if (el.scrollHeight <= el.clientHeight) return;
                  const nearBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
                  if (!nearBottom && autoScroll) setAutoScroll(false);
                }}
                className={classNames(
                  'max-h-[68vh] overflow-auto rounded-lg bg-ink-950 p-3 font-mono text-xs leading-relaxed',
                  logWrap ? 'whitespace-pre-wrap break-words' : 'whitespace-pre'
                )}
              >
                {visibleLogs.map((entry, index) => (
                  <div key={index} className={entry.stream === 'stderr' ? 'text-amber-300' : 'text-slate-300'}>
                    {parseAnsiSegments(entry.line).map((seg, i) => (
                      <span key={i} className={seg.className}>{seg.text}</span>
                    ))}
                  </div>
                ))}
                {visibleLogs.length === 0 && <span className="text-slate-400">Waiting for log output…</span>}
              </pre>
            </div>
          )}

          {tab === 'files' && (
            <div className="space-y-2">
              <div className="flex flex-wrap gap-2">
                <input
                  className="input min-w-[10rem] flex-1 font-mono text-xs"
                  value={path}
                  onChange={(e) => setPath(e.target.value)}
                  onKeyDown={(e) => { if (e.key === 'Enter') loadFiles(path); }}
                />
                <button type="button" className="btn-ghost" onClick={() => loadFiles(path)}>Browse</button>
                <input
                  ref={fileUploadRef}
                  type="file"
                  className="hidden"
                  onChange={(e) => { const f = e.target.files?.[0]; if (f) void handleUploadFile(f); }}
                />
                <button type="button" className="btn-primary text-xs" disabled={uploadingFile} onClick={() => fileUploadRef.current?.click()}>
                  <Icon name="plus" className="h-3.5 w-3.5" /> {uploadingFile ? 'Uploading…' : 'Upload file'}
                </button>
              </div>
              <div className="flex flex-wrap items-center gap-1 text-xs text-slate-400">
                <button type="button" className="btn-ghost px-2 py-0.5 text-xs" onClick={() => loadFiles(path === '/' ? '/' : path.split('/').slice(0, -1).join('/') || '/')}>
                  <Icon name="arrowLeft" className="h-3.5 w-3.5" /> Up
                </button>
                <button type="button" className="rounded px-1.5 py-0.5 font-mono hover:bg-ink-800 hover:text-white" onClick={() => loadFiles('/')}>/</button>
                {breadcrumbs.map((part, idx) => {
                  const full = '/' + breadcrumbs.slice(0, idx + 1).join('/');
                  return (
                    <Fragment key={full}>
                      <span>/</span>
                      <button type="button" className="rounded px-1.5 py-0.5 font-mono hover:bg-ink-800 hover:text-white" onClick={() => loadFiles(full)}>
                        {part}
                      </button>
                    </Fragment>
                  );
                })}
              </div>
              <div className="divide-y divide-ink-800 rounded-lg border border-ink-800">
                {entries.map((entry) => (
                  <div key={entry.name} className="flex items-center gap-2 px-3 py-2 text-sm">
                    <Icon name={entry.isDirectory ? 'folder' : 'file'} className="h-4 w-4 shrink-0 text-slate-400" />
                    <button
                      type="button"
                      className="min-w-0 flex-1 truncate text-left font-mono text-xs hover:text-accent"
                      onClick={() => (entry.isDirectory ? loadFiles(entry.name) : void openFile(entry.name))}
                    >
                      {entry.name.split('/').pop() || entry.name}
                    </button>
                    <span className="shrink-0 text-xs text-slate-400">{entry.isDirectory ? 'dir' : formatBytes(entry.size)}</span>
                    {!entry.isDirectory && (
                      <a
                        className="btn-ghost px-1.5 py-0.5 text-xs"
                        href={api.archiveFileUrl(id, entry.name, hostId)}
                        target="_blank"
                        rel="noopener noreferrer"
                        title="Download file"
                        aria-label={`Download ${entry.name}`}
                      >
                        <Icon name="download" className="h-3.5 w-3.5" />
                      </a>
                    )}
                  </div>
                ))}
                {entries.length === 0 && <div className="px-3 py-4 text-sm text-slate-400">Empty directory or browse a path above.</div>}
              </div>
            </div>
          )}
        </div>
      </div>

      {fileModal && (
        <Modal title={fileModal.path} onClose={() => setFileModal(null)} wide>
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
              <span>{formatBytes(fileModal.size)} · {fileModal.binary ? 'binary file' : fileModal.tooLarge ? 'file too large for inline edit' : 'UTF-8 text'}</span>
              <a
                className="btn-ghost px-2 py-1 text-xs"
                href={api.archiveFileUrl(id, fileModal.path, hostId)}
                target="_blank"
                rel="noopener noreferrer"
              >
                <Icon name="download" className="h-3.5 w-3.5" /> Download
              </a>
            </div>
            {fileModal.binary || fileModal.tooLarge ? (
              <Callout tone="info" title={fileModal.binary ? 'Binary file' : 'Large file'}>
                Inline editing is available for UTF-8 text files up to 512 KB. Use Download to inspect this file locally.
              </Callout>
            ) : (
              <>
                <textarea
                  className="input h-80 font-mono text-xs"
                  value={fileModal.text ?? ''}
                  onChange={(e) => setFileModal((m) => (m ? { ...m, text: e.target.value, dirty: true } : m))}
                  spellCheck={false}
                />
                <div className="flex justify-end gap-2">
                  <button type="button" className="btn-ghost" onClick={() => setFileModal(null)}>Close</button>
                  <button
                    type="button"
                    className="btn-primary"
                    disabled={!fileModal.dirty || fileModal.saving}
                    onClick={async () => {
                      setFileModal((m) => (m ? { ...m, saving: true } : m));
                      try {
                        await api.uploadArchiveFile(id, fileModal.dir, fileModal.fileName, fileModal.text ?? '', hostId);
                        notify(`Saved ${fileModal.path}`, 'success');
                        setFileModal((m) => (m ? { ...m, dirty: false, saving: false } : m));
                        loadFiles(path);
                      } catch (error) {
                        notify((error as Error).message, 'error');
                        setFileModal((m) => (m ? { ...m, saving: false } : m));
                      }
                    }}
                  >
                    <Icon name={fileModal.saving ? 'loader' : 'check'} className={classNames('h-4 w-4', fileModal.saving && 'animate-spin')} /> {fileModal.saving ? 'Saving…' : 'Save to container'}
                  </button>
                </div>
              </>
            )}
          </div>
        </Modal>
      )}

      {renameModal && (
        <Modal title={`Rename container: ${displayName}`} onClose={() => setRenameModal(null)}>
          <div className="space-y-3 text-xs">
            <Field label="New container name">
              <input
                className="input font-mono text-xs"
                value={renameModal.value}
                onChange={(e) => setRenameModal({ ...renameModal, value: e.target.value })}
              />
            </Field>
            <div className="flex justify-end gap-2">
              <button type="button" className="btn-ghost" onClick={() => setRenameModal(null)}>Cancel</button>
              <button
                type="button"
                className="btn-primary"
                disabled={renameModal.busy || !renameModal.value.trim()}
                onClick={async () => {
                  setRenameModal({ ...renameModal, busy: true });
                  try {
                    await api.renameContainer(id, renameModal.value.trim(), hostId);
                    notify(`Renamed container to ${renameModal.value.trim()}`, 'success');
                    setRenameModal(null);
                    api.container(id, hostId).then(setInspectData).catch(() => undefined);
                  } catch (e) {
                    notify((e as Error).message, 'error');
                    setRenameModal((m) => (m ? { ...m, busy: false } : null));
                  }
                }}
              >
                {renameModal.busy ? 'Renaming…' : 'Rename'}
              </button>
            </div>
          </div>
        </Modal>
      )}

      {limitsModal && (
        <Modal title={`Live Resource Limits: ${displayName}`} onClose={() => setLimitsModal(null)}>
          <div className="space-y-3 text-xs">
            <p className="text-slate-400">
              Updates cgroup CPU, memory, and PID limits live via Docker <code>/update</code> without restarting the container. Leave any field blank to keep unchanged.
            </p>
            <div className="grid gap-3 sm:grid-cols-3">
              <Field label="Memory limit (MB)">
                <input
                  type="number"
                  min={16}
                  className="input text-xs"
                  value={limitsModal.memoryMb}
                  onChange={(e) => setLimitsModal({ ...limitsModal, memoryMb: e.target.value })}
                  placeholder="e.g. 512"
                />
              </Field>
              <Field label="CPU cores (e.g. 1.5)">
                <input
                  type="number"
                  step="0.25"
                  min={0.1}
                  className="input text-xs"
                  value={limitsModal.cpus}
                  onChange={(e) => setLimitsModal({ ...limitsModal, cpus: e.target.value })}
                  placeholder="e.g. 1.0"
                />
              </Field>
              <Field label="PIDs limit">
                <input
                  type="number"
                  min={16}
                  className="input text-xs"
                  value={limitsModal.pidsLimit}
                  onChange={(e) => setLimitsModal({ ...limitsModal, pidsLimit: e.target.value })}
                  placeholder="e.g. 256"
                />
              </Field>
            </div>
            <div className="flex justify-end gap-2">
              <button type="button" className="btn-ghost" onClick={() => setLimitsModal(null)}>Cancel</button>
              <button
                type="button"
                className="btn-primary"
                disabled={limitsModal.busy}
                onClick={async () => {
                  setLimitsModal({ ...limitsModal, busy: true });
                  try {
                    await api.updateContainerResources(
                      id,
                      {
                        memoryMb: limitsModal.memoryMb.trim() ? Number(limitsModal.memoryMb) : undefined,
                        cpus: limitsModal.cpus.trim() ? Number(limitsModal.cpus) : undefined,
                        pidsLimit: limitsModal.pidsLimit.trim() ? Number(limitsModal.pidsLimit) : undefined
                      },
                      hostId
                    );
                    notify('Live container resource limits updated', 'success');
                    setLimitsModal(null);
                    api.container(id, hostId).then(setInspectData).catch(() => undefined);
                  } catch (e) {
                    notify((e as Error).message, 'error');
                    setLimitsModal((m) => (m ? { ...m, busy: false } : null));
                  }
                }}
              >
                {limitsModal.busy ? 'Updating…' : 'Apply limits'}
              </button>
            </div>
          </div>
        </Modal>
      )}

      {recreateModal && (
        <Modal title={`Recreate container "${displayName}"`} onClose={() => { if (!recreateModal.busy) setRecreateModal(null); }} wide>
          <div className="space-y-3">
            <p className="text-xs text-slate-400">
              Stops the container, renames it as a rollback backup, creates the replacement with the updated spec, verifies startup, and removes the backup.
            </p>
            <Field label="Image">
              <input className="input font-mono text-xs" value={recreateModal.image} onChange={(e) => setRecreateModal((m) => (m ? { ...m, image: e.target.value } : m))} />
            </Field>
            <Field label="Environment variables (one KEY=VALUE per line)">
              <textarea className="input h-36 font-mono text-xs" value={recreateModal.envText} onChange={(e) => setRecreateModal((m) => (m ? { ...m, envText: e.target.value } : m))} />
            </Field>
            <Field label="Restart policy">
              <select className="input" value={recreateModal.restartPolicy} onChange={(e) => setRecreateModal((m) => (m ? { ...m, restartPolicy: e.target.value } : m))}>
                <option value="no">no</option>
                <option value="always">always</option>
                <option value="unless-stopped">unless-stopped</option>
                <option value="on-failure">on-failure</option>
              </select>
            </Field>
            <div className="flex justify-end gap-2">
              <button type="button" className="btn-ghost" disabled={recreateModal.busy} onClick={() => setRecreateModal(null)}>Cancel</button>
              <button
                type="button"
                className="btn-primary"
                disabled={recreateModal.busy || !recreateModal.image.trim()}
                onClick={async () => {
                  setRecreateModal((m) => (m ? { ...m, busy: true } : m));
                  try {
                    const env = recreateModal.envText.split('\n').map((l) => l.trim()).filter(Boolean);
                    await api.recreateContainer(id, {
                      image: recreateModal.image.trim(),
                      env,
                      restartPolicy: recreateModal.restartPolicy
                    }, hostId);
                    notify(`Recreated ${displayName}`, 'success');
                    setRecreateModal(null);
                    onClose();
                  } catch (e) {
                    notify((e as Error).message, 'error');
                    setRecreateModal((m) => (m ? { ...m, busy: false } : m));
                  }
                }}
              >
                {recreateModal.busy ? 'Recreating…' : 'Recreate container'}
              </button>
            </div>
          </div>
        </Modal>
      )}

      {exportModal && (
        <Modal title="Export container to Compose" onClose={() => setExportModal(null)} wide>
          <div className="space-y-3">
            <Field label="Stack name (if saving)">
              <input
                className="input"
                value={exportModal.name}
                onChange={(e) => setExportModal((m) => (m ? { ...m, name: e.target.value } : m))}
              />
            </Field>
            <pre className="max-h-80 overflow-auto rounded-lg bg-ink-950 p-3 font-mono text-xs text-slate-200">{exportModal.yaml}</pre>
            <div className="flex flex-wrap justify-end gap-2">
              <button
                type="button"
                className="btn-ghost"
                onClick={() => {
                  const blob = new Blob([exportModal.yaml], { type: 'text/yaml;charset=utf-8' });
                  const url = URL.createObjectURL(blob);
                  const a = document.createElement('a');
                  a.href = url;
                  a.download = `${(exportModal.name || 'compose').trim() || 'compose'}.yaml`;
                  a.click();
                  URL.revokeObjectURL(url);
                }}
              >
                <Icon name="download" className="h-4 w-4" /> Download YAML
              </button>
              <button
                type="button"
                className="btn-ghost"
                onClick={() => {
                  void navigator.clipboard?.writeText(exportModal.yaml);
                  notify('Compose YAML copied', 'success');
                }}
              >
                <Icon name="copy" className="h-4 w-4" /> Copy YAML
              </button>
              <button
                type="button"
                className="btn-primary"
                disabled={!exportModal.name.trim() || exportModal.saving}
                onClick={async () => {
                  const stackName = exportModal.name.trim();
                  setExportModal((m) => (m ? { ...m, saving: true } : m));
                  try {
                    await api.saveStack(stackName, { yaml: exportModal.yaml });
                    notify(`Saved stack ${stackName}`, 'success');
                    setExportModal(null);
                    onOpenStack?.(stackName);
                  } catch (error) {
                    notify((error as Error).message, 'error');
                    setExportModal((m) => (m ? { ...m, saving: false } : m));
                  }
                }}
              >
                <Icon name={exportModal.saving ? 'loader' : 'layers'} className={classNames('h-4 w-4', exportModal.saving && 'animate-spin')} /> {exportModal.saving ? 'Saving…' : 'Save & open in Stacks'}
              </button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
}

// ────────────────────────────────────────────────────────────────────────────
// View 5 — Kubernetes
// ────────────────────────────────────────────────────────────────────────────
function KubernetesView({ notify, openTerminal }: { notify: Notify; openTerminal: OpenTerminal }) {
  const [clusters, setClusters] = useState<KubeClusterInfo[]>([]);
  const [active, setActive] = useState<number | null>(null);
  const [pods, setPods] = useState<Record<string, unknown>[]>([]);
  const [deployments, setDeployments] = useState<Record<string, unknown>[]>([]);
  const [services, setServices] = useState<Record<string, unknown>[]>([]);
  const [httpRoutes, setHttpRoutes] = useState<Record<string, unknown>[]>([]);
  const [namespaces, setNamespaces] = useState<string[]>([]);
  const [namespaceError, setNamespaceError] = useState<string | null>(null);
  const [namespace, setNamespace] = useState('default');
  const [viewTab, setViewTab] = useState<'workloads' | 'networking' | 'resources'>('workloads');
  const [newNs, setNewNs] = useState('');
  const [imageTarget, setImageTarget] = useState<{ name: string; ns: string; image: string } | null>(null);
  const [k8sResourceKind, setK8sResourceKind] = useState<'statefulsets' | 'daemonsets' | 'jobs' | 'cronjobs' | 'configmaps' | 'secrets' | 'ingresses' | 'nodes' | 'pvcs' | 'events'>('statefulsets');
  const [k8sResources, setK8sResources] = useState<Record<string, unknown>[]>([]);
  const [query, setQuery] = useState('');
  const [refresh, setRefresh] = usePersistentState<number>('ehdm.refresh.k8s', 15);
  const [manifest, setManifest] = useState('apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: demo\n');
  const [kubeconfig, setKubeconfig] = useState('');
  const [clusterName, setClusterName] = useState('');
  const [scaleTarget, setScaleTarget] = useState<{ name: string; ns: string } | null>(null);
  const [replicas, setReplicas] = useState(1);
  const [podLogTarget, setPodLogTarget] = useState<{ ns: string; name: string; containers: string[] } | null>(null);
  const [yamlModal, setYamlModal] = useState<{ kind: string; ns: string; name: string; yaml: string; saving: boolean } | null>(null);

  const openResourceYaml = async (kind: string, ns: string, name: string) => {
    if (active === null) return;
    try {
      const res = await api.k8sResourceYaml(active, kind, ns, name);
      setYamlModal({ kind: res.kind, ns: res.namespace, name: res.name, yaml: res.yaml, saving: false });
    } catch (e) {
      notify((e as Error).message, 'error');
    }
  };

  const loadClusters = useCallback(() => {
    api.clusters().then((list) => {
      setClusters(list);
      setActive((current) => (current === null && list.length > 0 ? list[0].id : current));
    }).catch(() => undefined);
  }, []);

  useEffect(loadClusters, [loadClusters]);

  // Load the namespace list from the cluster so the field is a picker, not a guess.
  useEffect(() => {
    if (active === null) {
      setNamespaces([]);
      setNamespaceError(null);
      return undefined;
    }
    let cancelled = false;
    api
      .namespaces(active)
      .then((result) => {
        if (cancelled) return;
        const items = (result.items ?? []) as { metadata?: { name?: string } }[];
        const names = items.map((item) => item.metadata?.name ?? '').filter(Boolean).sort();
        setNamespaces(names);
        setNamespaceError(null);
        setNamespace((current) => (current && current !== '*' && names.includes(current)) ? current : (names.includes('default') ? 'default' : names[0] ?? ''));
      })
      .catch((error) => {
        if (!cancelled) setNamespaceError((error as Error).message);
      });
    return () => {
      cancelled = true;
    };
  }, [active]);

  const loadWorkloads = useCallback(async () => {
    if (active === null) return;
    try {
      const [podResult, deploymentResult, svcResult, routeResult] = await Promise.all([
        api.pods(active, namespace),
        api.deployments(active, namespace),
        api.services(active, namespace).catch(() => ({ items: [] })),
        api.httpRoutes(active, namespace).catch(() => ({ items: [] }))
      ]);
      setPods((podResult.items as Record<string, unknown>[]) ?? []);
      setDeployments((deploymentResult.items as Record<string, unknown>[]) ?? []);
      setServices((svcResult.items as Record<string, unknown>[]) ?? []);
      setHttpRoutes((routeResult.items as Record<string, unknown>[]) ?? []);
    } catch (error) {
      notify((error as Error).message, 'error');
    }
  }, [active, namespace, notify]);

  const loadK8sResources = useCallback(async () => {
    if (active === null || viewTab !== 'resources') return;
    const resLoader = k8sResourceKind === 'statefulsets' ? api.statefulsets(active, namespace)
      : k8sResourceKind === 'daemonsets' ? api.daemonsets(active, namespace)
        : k8sResourceKind === 'jobs' ? api.jobs(active, namespace)
          : k8sResourceKind === 'cronjobs' ? api.cronjobs(active, namespace)
            : k8sResourceKind === 'configmaps' ? api.configmaps(active, namespace)
              : k8sResourceKind === 'secrets' ? api.k8sSecrets(active, namespace).then((items) => ({ items }))
                : k8sResourceKind === 'ingresses' ? api.ingresses(active, namespace)
                  : k8sResourceKind === 'nodes' ? api.nodes(active)
                    : k8sResourceKind === 'pvcs' ? api.pvcs(active, namespace)
                      : api.k8sEvents(active, namespace);
    const resData = await resLoader.catch(() => ({ items: [] }));
    setK8sResources((resData.items as Record<string, unknown>[]) ?? []);
  }, [active, namespace, k8sResourceKind, viewTab]);

  const k8sPageVisible = usePageVisible();

  useEffect(() => {
    if (!k8sPageVisible) return undefined;
    void loadWorkloads();
    if (refresh <= 0) return undefined;
    const timer = window.setInterval(() => { void loadWorkloads(); }, refresh * 1000);
    return () => window.clearInterval(timer);
  }, [loadWorkloads, refresh, k8sPageVisible]);

  useEffect(() => {
    if (!k8sPageVisible || viewTab !== 'resources') return undefined;
    void loadK8sResources();
    if (refresh <= 0) return undefined;
    const timer = window.setInterval(() => { void loadK8sResources(); }, refresh * 1000);
    return () => window.clearInterval(timer);
  }, [loadK8sResources, refresh, k8sPageVisible, viewTab]);

  // '*' is only a list filter; mutations fall back to 'default' only when an item lacks its own metadata.namespace.
  const workloadNamespace = namespace === '*' ? 'default' : namespace;
  const { filteredPods, filteredDeployments, filteredServices, filteredRoutes } = useMemo(() => {
    const q = query.trim().toLowerCase();
    const matches = (item: Record<string, unknown>) => {
      if (!q) return true;
      const meta = item.metadata as Record<string, unknown> | undefined;
      return `${String(meta?.name ?? '')} ${String(meta?.namespace ?? '')}`.toLowerCase().includes(q);
    };
    return {
      filteredPods: pods.filter(matches),
      filteredDeployments: deployments.filter(matches),
      filteredServices: services.filter(matches),
      filteredRoutes: httpRoutes.filter(matches)
    };
  }, [pods, deployments, services, httpRoutes, query]);

  return (
    <div className="space-y-4">
      <PageHeader
        title="Kubernetes"
        icon="hexagon"
        subtitle="Multi-cluster pods, deployments, services, HTTPRoutes and manifests."
        info="Import a kubeconfig to manage a cluster. The workload list is scoped to the namespace picker; pods support Logs and Exec, deployments support Rollout and Scale."
        actions={
          <>
            <RefreshControl value={refresh} onChange={(next) => { setRefresh(next); if (next > 0) loadWorkloads(); }} />
            <button className="btn-ghost" onClick={loadWorkloads}><Icon name="refreshCw" className="h-4 w-4" /> Refresh</button>
          </>
        }
      />

      <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3">
        <Field label="Cluster">
          <select className="input" value={active ?? ''} onChange={(e) => setActive(e.target.value ? Number(e.target.value) : null)}>
            <option value="">Select cluster…</option>
            {clusters.map((cluster) => (<option key={cluster.id} value={cluster.id}>{cluster.name}</option>))}
          </select>
        </Field>
        <Field
          label="Namespace"
          hint={
            namespaceError
              ? 'Could not load namespaces from the cluster; type one manually.'
              : namespaces.length > 0
                ? `${namespaces.length} namespaces loaded from the cluster`
                : 'Select a cluster to load its namespaces'
          }
        >
          {namespaces.length > 0 ? (
            <select className="input" value={namespace} onChange={(e) => setNamespace(e.target.value)}>
              <option value="*">All namespaces</option>
              {namespaces.map((ns) => (<option key={ns} value={ns}>{ns}</option>))}
            </select>
          ) : (
            <input className="input font-mono" value={namespace} onChange={(e) => setNamespace(e.target.value)} placeholder="default" />
          )}
        </Field>
        <Field label="Filter workloads" className="col-span-2 sm:col-span-1">
          <div className="relative">
            <Icon name="search" className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
            <input data-search-input className="input pl-9" placeholder="Search pods, deployments, services…" value={query} onChange={(e) => setQuery(e.target.value)} />
          </div>
        </Field>
      </div>

      <Tabs
        value={viewTab}
        onChange={setViewTab}
        tabs={[
          { key: 'workloads', label: 'Workloads', icon: 'box', badge: filteredPods.length + filteredDeployments.length },
          { key: 'networking', label: 'Networking', icon: 'network', badge: filteredServices.length + filteredRoutes.length },
          { key: 'resources', label: 'Resources', icon: 'layers' }
        ]}
      />
      {active !== null && (
        <div className="flex flex-wrap items-center gap-2">
          <input className="input w-full text-xs sm:w-48" placeholder="New namespace name" value={newNs} onChange={(e) => setNewNs(e.target.value)} />
          <button
            type="button"
            className="btn-ghost px-2.5 py-1.5 text-xs"
            disabled={!newNs.trim()}
            onClick={async () => {
              try {
                await api.createNamespace(active, newNs.trim());
                notify(`Created namespace ${newNs.trim()}`, 'success');
                setNamespaces((prev) => [...new Set([...prev, newNs.trim()])].sort());
                setNamespace(newNs.trim());
                setNewNs('');
              } catch (e) { notify((e as Error).message, 'error'); }
            }}
          >
            <Icon name="plus" className="h-3.5 w-3.5" /> Create namespace
          </button>
        </div>
      )}

      {viewTab === 'workloads' && (
        <>
          <div className="grid gap-4 lg:grid-cols-2">
            <Section title="Clusters" info="Each entry is a kubeconfig imported into the encrypted store. Test checks connectivity; delete removes it.">
              <div className="space-y-2">
                {clusters.map((cluster) => (
                  <div key={cluster.id} className="flex flex-wrap items-center gap-2 rounded-lg border border-ink-800 bg-ink-900/50 p-2 text-sm">
                    <Icon name="hexagon" className="h-4 w-4 text-slate-400" />
                    <span className="font-medium">{cluster.name}</span>
                    <span className="truncate text-xs text-slate-400">{cluster.serverUrl}</span>
                    <div className="ml-auto flex gap-1">
                      <button className="btn-ghost px-2 py-1 text-xs" onClick={async () => { const online = (await api.testCluster(cluster.id)).online; notify(online ? 'Online' : 'Unreachable', online ? 'success' : 'error'); }}>Test</button>
                      <ConfirmButton label="Delete" confirmLabel="Delete cluster" onConfirm={() => api.deleteCluster(cluster.id).then(loadClusters)} />
                    </div>
                  </div>
                ))}
                {clusters.length === 0 && <div className="text-sm text-slate-400">No clusters imported.</div>}
              </div>
              <div className="mt-3">
                <Expand title="Import kubeconfig" hint="Add a Kubernetes cluster" defaultOpen={clusters.length === 0}>
                  <div className="space-y-2">
                    <Field label="Kubeconfig YAML">
                      <textarea className="input h-28 font-mono text-xs" value={kubeconfig} onChange={(e) => setKubeconfig(e.target.value)} placeholder="apiVersion: v1&#10;clusters: …" />
                    </Field>
                    <div className="flex gap-2">
                      <input className="input" placeholder="cluster name" value={clusterName} onChange={(e) => setClusterName(e.target.value)} />
                      <button className="btn-primary" disabled={!kubeconfig.trim()} onClick={async () => {
                        try {
                          await api.saveCluster({ name: clusterName || 'cluster', enabled: true, kubeConfigYaml: kubeconfig, serverUrl: '' });
                          setKubeconfig('');
                          setClusterName('');
                          loadClusters();
                          notify('Cluster imported', 'success');
                        } catch (error) {
                          notify((error as Error).message, 'error');
                        }
                      }}>Import</button>
                    </div>
                  </div>
                </Expand>
              </div>
            </Section>

            <Section title={`Pods (${filteredPods.length})`} info="Pods in the selected namespace. Logs fetches container output; Exec opens a shell inside the pod.">
              <div className="max-h-80 space-y-1 overflow-y-auto text-xs">
                {filteredPods.map((pod, index) => {
                  const meta = pod.metadata as Record<string, unknown> | undefined;
                  const spec = pod.spec as { containers?: { name?: string }[] } | undefined;
                  const status = pod.status as { phase?: string; containerStatuses?: { ready?: boolean; restartCount?: number }[] } | undefined;
                  const name = (meta?.name as string) ?? `pod-${index}`;
                  const podNs = (meta?.namespace as string | undefined) ?? workloadNamespace;
                  const phase = status?.phase ?? 'Unknown';
                  const cs = status?.containerStatuses ?? [];
                  const readyCount = cs.filter((c) => c.ready).length;
                  const restarts = cs.reduce((sum, c) => sum + (c.restartCount ?? 0), 0);
                  const containerNames = (spec?.containers ?? []).map((c) => c.name ?? '').filter(Boolean);
                  return (
                    <div key={`${podNs}-${name}`} className="flex flex-wrap items-center gap-2 border-b border-ink-800/60 py-1.5">
                      <div className="min-w-0 flex-1">
                        <div className="truncate font-medium text-slate-200">{name}</div>
                        <div className="flex flex-wrap items-center gap-2 text-[10px] text-slate-400">
                          {namespace === '*' && <span className="font-mono">{podNs}</span>}
                          {cs.length > 0 && <span>ready {readyCount}/{cs.length}</span>}
                          {restarts > 0 && <span className="text-amber-300">{restarts} restarts</span>}
                        </div>
                      </div>
                      <StatusPill status={phase} />
                      <div className="flex gap-1">
                        <button
                          type="button"
                          className="btn-ghost px-2 py-0.5 text-[11px]"
                          onClick={() => void openResourceYaml('Pod', podNs, name)}
                        >
                          <Icon name="file" className="h-3 w-3" /> YAML
                        </button>
                        <button
                          type="button"
                          className="btn-ghost px-2 py-0.5 text-[11px]"
                          onClick={() => setPodLogTarget({ ns: podNs, name, containers: containerNames })}
                        >
                          <Icon name="file" className="h-3 w-3" /> Logs
                        </button>
                        <button
                          type="button"
                          className="btn-ghost px-2 py-0.5 text-[11px]"
                          onClick={() => openTerminal(name, `${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/ws/k8s-exec/${active}/${encodeURIComponent(podNs)}/${encodeURIComponent(name)}`)}
                        >
                          <Icon name="terminal" className="h-3 w-3" /> Exec
                        </button>
                        <ConfirmButton
                          label="Delete"
                          confirmLabel={`Delete pod ${name}`}
                          onConfirm={async () => {
                            if (active === null) return;
                            try {
                              await api.deletePod(active, podNs, name, true);
                              notify(`Deleted pod ${podNs}/${name}`, 'success');
                              void loadWorkloads();
                            } catch (e) { notify((e as Error).message, 'error'); }
                          }}
                        />
                      </div>
                    </div>
                  );
                })}
                {filteredPods.length === 0 && <div className="py-4 text-slate-400">No pods.</div>}
              </div>
            </Section>
          </div>

          <Section title={`Deployments (${filteredDeployments.length})`} info="Scale changes the replica count; rollout restart recreates the pods in each deployment's own namespace. The manifest box applies raw YAML.">
            <div className="space-y-1 text-xs">
              {filteredDeployments.map((deployment, index) => {
                const meta = deployment.metadata as Record<string, unknown> | undefined;
                const spec = deployment.spec as Record<string, unknown> | undefined;
                const status = deployment.status as { readyReplicas?: number } | undefined;
                const name = (meta?.name as string) ?? `deployment-${index}`;
                const depNs = (meta?.namespace as string | undefined) ?? workloadNamespace;
                const desired = Number(spec?.replicas ?? 0);
                const ready = Number(status?.readyReplicas ?? 0);
                return (
                  <div key={`${depNs}-${name}`} className="flex flex-wrap items-center gap-2 border-b border-ink-800/60 py-1.5">
                    <span className="truncate font-medium text-slate-200">{name}</span>
                    {namespace === '*' && <span className="badge border border-ink-700 bg-ink-800 font-mono text-[10px] text-slate-300">{depNs}</span>}
                    <span className="text-slate-400">ready {ready}/{desired}</span>
                    <div className="ml-auto flex gap-1">
                      <button
                        type="button"
                        className="btn-ghost px-2 py-0.5 text-[11px]"
                        onClick={() => void openResourceYaml('Deployment', depNs, name)}
                      >
                        <Icon name="file" className="h-3 w-3" /> YAML
                      </button>
                      <button
                        type="button"
                        className="btn-ghost px-2 py-0.5 text-[11px]"
                        onClick={async () => {
                          if (active === null) return;
                          try {
                            await api.restartDeployment(active, depNs, name);
                            notify(`Rollout restart triggered for ${depNs}/${name}`, 'success');
                            void loadWorkloads();
                          } catch (error) {
                            notify((error as Error).message, 'error');
                          }
                        }}
                      >
                        <Icon name="rotateCw" className="h-3 w-3" /> Rollout
                      </button>
                      <button
                        type="button"
                        className="btn-ghost px-2 py-0.5 text-[11px]"
                        onClick={() => { setScaleTarget({ name, ns: depNs }); setReplicas(desired || 1); }}
                      >
                        <Icon name="sliders" className="h-3 w-3" /> Scale
                      </button>
                      <button
                        type="button"
                        className="btn-ghost px-2 py-0.5 text-[11px]"
                        onClick={() => {
                          const tpl = (spec?.template as { spec?: { containers?: { image?: string }[] } } | undefined);
                          setImageTarget({ name, ns: depNs, image: tpl?.spec?.containers?.[0]?.image ?? '' });
                        }}
                      >
                        Image
                      </button>
                      <ConfirmButton
                        label="Delete"
                        confirmLabel={`Delete ${name}`}
                        onConfirm={async () => {
                          if (active === null) return;
                          try {
                            await api.deleteDeployment(active, depNs, name, true);
                            notify(`Deleted deployment ${depNs}/${name}`, 'success');
                            void loadWorkloads();
                          } catch (e) { notify((e as Error).message, 'error'); }
                        }}
                      />
                    </div>
                  </div>
                );
              })}
              {filteredDeployments.length === 0 && <div className="py-4 text-slate-400">No deployments.</div>}
            </div>

            <div className="mt-4">
              <Field label="Deploy manifest"><textarea className="input h-40 font-mono text-xs" value={manifest} onChange={(e) => setManifest(e.target.value)} /></Field>
              <button className="btn-primary mt-2" disabled={active === null} onClick={async () => {
                if (active === null) return;
                try {
                  const result = await api.applyManifest(active, manifest, workloadNamespace);
                  notify(`Applied: ${result.applied.join(', ') || 'nothing'}`, 'success');
                  void loadWorkloads();
                } catch (error) {
                  notify((error as Error).message, 'error');
                }
              }}>Apply</button>
            </div>
          </Section>
        </>
      )}

      {viewTab === 'networking' && (
        <div className="grid gap-4 lg:grid-cols-2">
          <Section title={`Services (${filteredServices.length})`} info="Kubernetes Services in the selected namespace (ClusterIP, NodePort, LoadBalancer).">
            <div className="max-h-96 space-y-1.5 overflow-y-auto text-xs">
              {filteredServices.map((svc, idx) => {
                const meta = svc.metadata as Record<string, unknown> | undefined;
                const spec = svc.spec as { type?: string; clusterIP?: string; ports?: { port?: number; nodePort?: number; protocol?: string }[] } | undefined;
                const name = (meta?.name as string) ?? `service-${idx}`;
                const svcNs = (meta?.namespace as string | undefined) ?? workloadNamespace;
                const ports = (spec?.ports ?? []).map((p) => `${p.port}${p.nodePort ? `:${p.nodePort}` : ''}/${(p.protocol ?? 'TCP').toLowerCase()}`);
                return (
                  <div key={`${svcNs}-${name}`} className="rounded-lg border border-ink-800/70 bg-ink-900/40 p-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium text-slate-200">{name}</span>
                      {namespace === '*' && <span className="font-mono text-[10px] text-slate-400">{svcNs}</span>}
                      <span className="badge border border-ink-700 bg-ink-800 text-[10px] text-slate-300">{spec?.type ?? 'ClusterIP'}</span>
                      {spec?.clusterIP && <code className="ml-auto text-[11px] text-slate-400">{spec.clusterIP}</code>}
                    </div>
                    {ports.length > 0 && (
                      <div className="mt-1 flex flex-wrap gap-1">
                        {ports.map((p) => (
                          <span key={p} className="badge border border-ink-700 bg-ink-800/60 font-mono text-[10px] text-slate-300">{p}</span>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })}
              {filteredServices.length === 0 && <div className="py-4 text-slate-400">No services found.</div>}
            </div>
          </Section>

          <Section title={`Gateway API HTTPRoutes (${filteredRoutes.length})`} info="Gateway API HTTPRoutes discovered in the selected namespace.">
            <div className="max-h-96 space-y-1.5 overflow-y-auto text-xs">
              {filteredRoutes.map((route, idx) => {
                const meta = route.metadata as Record<string, unknown> | undefined;
                const spec = route.spec as { hostnames?: string[]; parentRefs?: { name?: string }[] } | undefined;
                const name = (meta?.name as string) ?? `route-${idx}`;
                const routeNs = (meta?.namespace as string | undefined) ?? workloadNamespace;
                return (
                  <div key={`${routeNs}-${name}`} className="rounded-lg border border-ink-800/70 bg-ink-900/40 p-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium text-slate-200">{name}</span>
                      {namespace === '*' && <span className="font-mono text-[10px] text-slate-400">{routeNs}</span>}
                      {spec?.parentRefs?.[0]?.name && (
                        <span className="ml-auto text-[10px] text-slate-400">gw: {spec.parentRefs[0].name}</span>
                      )}
                    </div>
                    {(spec?.hostnames ?? []).length > 0 && (
                      <div className="mt-1 flex flex-wrap gap-1">
                        {(spec?.hostnames ?? []).map((host) => (
                          <span key={host} className="badge border border-cyan-800/60 bg-cyan-950/50 font-mono text-[10px] text-cyan-300">{host}</span>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })}
              {filteredRoutes.length === 0 && <div className="py-4 text-slate-400">No HTTPRoutes found.</div>}
            </div>
          </Section>
        </div>
      )}

      {viewTab === 'resources' && (
        <Section
          title="Cluster resources & events"
          info="Browse StatefulSets, DaemonSets, Jobs, CronJobs, ConfigMaps, Secrets (metadata and key names only), Ingresses, Nodes, PVCs, and Events."
          actions={
            <select
              className="input w-44 py-1 text-xs"
              value={k8sResourceKind}
              onChange={(e) => setK8sResourceKind(e.target.value as typeof k8sResourceKind)}
              aria-label="Resource kind"
            >
              <option value="statefulsets">StatefulSets</option>
              <option value="daemonsets">DaemonSets</option>
              <option value="jobs">Jobs</option>
              <option value="cronjobs">CronJobs</option>
              <option value="configmaps">ConfigMaps</option>
              <option value="secrets">Secrets (metadata)</option>
              <option value="ingresses">Ingresses</option>
              <option value="nodes">Nodes</option>
              <option value="pvcs">PVCs</option>
              <option value="events">Events</option>
            </select>
          }
        >
          <div className="max-h-[32rem] space-y-1.5 overflow-y-auto text-xs">
            {k8sResources.map((item, idx) => {
              const meta = item.metadata as Record<string, unknown> | undefined;
              const name = (item.name as string | undefined) ?? (meta?.name as string | undefined) ?? `item-${idx}`;
              const itemNs = (item.namespace as string | undefined) ?? (meta?.namespace as string | undefined);
              const keys = (item.keys as string[] | undefined);
              const reason = (item.reason as string | undefined);
              const message = (item.message as string | undefined);
              return (
                <div key={`${itemNs ?? 'cluster'}-${name}-${idx}`} className="flex flex-wrap items-center gap-2 rounded-lg border border-ink-800/70 bg-ink-900/40 p-2">
                  <span className="font-mono font-medium text-slate-200">{name}</span>
                  {itemNs && <span className="badge border border-ink-700 bg-ink-800 font-mono text-[10px] text-slate-300">{itemNs}</span>}
                  {keys && <span className="text-[11px] text-slate-400">keys: {keys.join(', ') || 'none'}</span>}
                  {reason && <span className="text-[11px] text-amber-300">{reason}</span>}
                  {message && <span className="truncate text-[11px] text-slate-400">{message}</span>}
                  {k8sResourceKind === 'statefulsets' && active !== null && (
                    <button
                      type="button"
                      className="btn-ghost ml-auto px-2 py-0.5 text-[11px]"
                      onClick={async () => {
                        try {
                          await api.restartStatefulset(active, itemNs ?? workloadNamespace, name);
                          notify(`Triggered restart for StatefulSet ${name}`, 'success');
                        } catch (e) { notify((e as Error).message, 'error'); }
                      }}
                    >
                      <Icon name="rotateCw" className="h-3 w-3" /> Restart
                    </button>
                  )}
                </div>
              );
            })}
            {k8sResources.length === 0 && <div className="py-6 text-center text-slate-400">No {k8sResourceKind} found.</div>}
          </div>
        </Section>
      )}

      {imageTarget && (
        <Modal title={`Update image for ${imageTarget.ns}/${imageTarget.name}`} onClose={() => setImageTarget(null)}>
          <div className="space-y-3">
            <Field label="Container image">
              <input className="input font-mono text-xs" value={imageTarget.image} onChange={(e) => setImageTarget((t) => (t ? { ...t, image: e.target.value } : t))} />
            </Field>
            <div className="flex justify-end gap-2">
              <button type="button" className="btn-ghost" onClick={() => setImageTarget(null)}>Cancel</button>
              <button
                type="button"
                className="btn-primary"
                disabled={!imageTarget.image.trim() || active === null}
                onClick={async () => {
                  if (active === null) return;
                  try {
                    await api.setDeploymentImage(active, imageTarget.ns, imageTarget.name, imageTarget.image.trim());
                    notify(`Updated image for ${imageTarget.ns}/${imageTarget.name}`, 'success');
                    setImageTarget(null);
                    void loadWorkloads();
                  } catch (e) { notify((e as Error).message, 'error'); }
                }}
              >
                Update image
              </button>
            </div>
          </div>
        </Modal>
      )}

      {scaleTarget && (
        <Modal title={`Scale ${scaleTarget.ns}/${scaleTarget.name}`} onClose={() => setScaleTarget(null)}>
          <Field label="Replicas"><input className="input" type="number" min={0} value={replicas} onChange={(e) => setReplicas(Number(e.target.value))} /></Field>
          <div className="mt-3 flex justify-end gap-2">
            <button className="btn-ghost" onClick={() => setScaleTarget(null)}>Cancel</button>
            <button
              className="btn-primary"
              onClick={async () => {
                if (active === null) return;
                try {
                  await api.scaleDeployment(active, scaleTarget.ns, scaleTarget.name, replicas);
                  notify(`Scaled ${scaleTarget.ns}/${scaleTarget.name} to ${replicas}`, 'success');
                  setScaleTarget(null);
                  void loadWorkloads();
                } catch (error) {
                  notify((error as Error).message, 'error');
                }
              }}
            >
              Scale
            </button>
          </div>
        </Modal>
      )}

      {podLogTarget && active !== null && (
        <PodLogsModal
          clusterId={active}
          namespace={podLogTarget.ns}
          pod={podLogTarget.name}
          containers={podLogTarget.containers}
          notify={notify}
          onClose={() => setPodLogTarget(null)}
        />
      )}

      {yamlModal && active !== null && (
        <Modal title={`${yamlModal.kind} YAML — ${yamlModal.ns}/${yamlModal.name}`} onClose={() => setYamlModal(null)} wide>
          <div className="space-y-3 text-xs">
            <textarea
              className="input h-96 font-mono text-xs"
              value={yamlModal.yaml}
              onChange={(e) => setYamlModal({ ...yamlModal, yaml: e.target.value })}
              spellCheck={false}
            />
            <div className="flex flex-wrap items-center justify-end gap-2">
              <button
                type="button"
                className="btn-ghost"
                onClick={() => {
                  void navigator.clipboard?.writeText(yamlModal.yaml);
                  notify('Resource YAML copied', 'success');
                }}
              >
                <Icon name="copy" className="h-3.5 w-3.5" /> Copy
              </button>
              <button type="button" className="btn-ghost" onClick={() => setYamlModal(null)}>Close</button>
              <button
                type="button"
                className="btn-primary"
                disabled={yamlModal.saving}
                onClick={async () => {
                  setYamlModal({ ...yamlModal, saving: true });
                  try {
                    await api.applyManifest(active, yamlModal.yaml, yamlModal.ns);
                    notify(`Applied ${yamlModal.kind} ${yamlModal.ns}/${yamlModal.name}`, 'success');
                    setYamlModal(null);
                    void loadWorkloads();
                  } catch (e) {
                    notify((e as Error).message, 'error');
                    setYamlModal((m) => (m ? { ...m, saving: false } : null));
                  }
                }}
              >
                {yamlModal.saving ? 'Applying…' : 'Apply YAML'}
              </button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
}

function PodLogsModal({
  clusterId,
  namespace,
  pod,
  containers,
  notify,
  onClose
}: {
  clusterId: number;
  namespace: string;
  pod: string;
  containers: string[];
  notify: Notify;
  onClose: () => void;
}) {
  const [container, setContainer] = useState(containers[0] ?? '');
  const [timestamps, setTimestamps] = usePersistentState<boolean>('ehdm.logs.timestamps', true);
  const [text, setText] = useState('');
  const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState('');
  const [logExclude, setLogExclude] = useState('');
  const [logSeverity, setLogSeverity] = useState<'all' | 'error' | 'warn' | '5xx'>('all');
  const [logWrap, setLogWrap] = useState(true);

  const load = useCallback(() => {
    setLoading(true);
    api.podLogs(clusterId, namespace, pod, container || undefined, timestamps)
      .then(setText)
      .catch((error) => notify((error as Error).message, 'error'))
      .finally(() => setLoading(false));
  }, [clusterId, namespace, pod, container, timestamps, notify]);

  useEffect(load, [load]);

  const lines = useMemo(() => {
    const raw = text ? text.split('\n') : [];
    if (!filter) return raw;
    try {
      const re = new RegExp(filter, 'i');
      return raw.filter((l) => re.test(l));
    } catch {
      return raw.filter((l) => l.toLowerCase().includes(filter.toLowerCase()));
    }
  }, [text, filter]);

  return (
    <Modal title={`Pod logs · ${namespace}/${pod}`} onClose={onClose} wide>
      <div className="space-y-2">
        <div className="flex flex-wrap items-center gap-2">
          {containers.length > 1 && (
            <select className="input w-44 py-1 text-xs" value={container} onChange={(e) => setContainer(e.target.value)} aria-label="Pod container">
              {containers.map((c) => <option key={c} value={c}>{c}</option>)}
            </select>
          )}
          <input className="input min-w-[10rem] flex-1 py-1 text-xs" placeholder="Filter logs (text or regex)…" value={filter} onChange={(e) => setFilter(e.target.value)} />
          <label className="flex items-center gap-1.5 text-xs text-slate-400">
            <input type="checkbox" checked={timestamps} onChange={(e) => setTimestamps(e.target.checked)} />
            Timestamps
          </label>
          <button type="button" className="btn-ghost px-2 py-1 text-xs" onClick={load} disabled={loading}>
            <Icon name="refreshCw" className="h-3.5 w-3.5" /> Refresh
          </button>
          <button type="button" className="btn-ghost px-2 py-1 text-xs" onClick={() => { void navigator.clipboard?.writeText(lines.join('\n')); notify('Logs copied', 'success'); }}>
            <Icon name="copy" className="h-3.5 w-3.5" /> Copy
          </button>
          <button type="button" className="btn-ghost px-2 py-1 text-xs" onClick={() => downloadTextFile(`${pod}.log`, lines.join('\n'))}>
            <Icon name="download" className="h-3.5 w-3.5" /> .log
          </button>
        </div>
        <pre className="max-h-[60vh] overflow-auto rounded-lg bg-ink-950 p-3 font-mono text-xs text-slate-300">
          {loading ? 'Loading pod logs…' : lines.length === 0 ? 'No matching log lines.' : lines.map((line, idx) => (
            <div key={idx}>
              {parseAnsiSegments(line).map((seg, i) => <span key={i} className={seg.className}>{seg.text}</span>)}
            </div>
          ))}
        </pre>
      </div>
    </Modal>
  );
}

// ────────────────────────────────────────────────────────────────────────────
// View 6 — Images & registries
// ────────────────────────────────────────────────────────────────────────────
function imageTag(image: DockerImageSummary): string | null {
  const tag = (image.RepoTags ?? []).find((value) => value && !value.startsWith('<none>'));
  return tag ?? null;
}

function imageHintName(image: DockerImageSummary, containers: DockerContainerSummary[]): string | null {
  const digest = (image.RepoDigests ?? []).find((value) => value && !value.startsWith('<none>'));
  if (digest) {
    const repo = digest.split('@')[0]?.trim();
    if (repo) return repo;
  }
  const labels = image.Labels ?? {};
  const service = labels['com.docker.compose.service'];
  const project = labels['com.docker.compose.project'];
  const title =
    labels['org.opencontainers.image.title'] ||
    labels['org.label-schema.name'] ||
    (service ? (project ? `${project}/${service}` : service) : '') ||
    labels['org.opencontainers.image.source']?.replace(/^https?:\/\/(?:github\.com\/)?/i, '') ||
    labels['name'] ||
    '';
  if (title.trim()) return title.trim();
  const used = containers.find((c) => c.ImageID === image.Id);
  if (used) {
    if (used.Image && !used.Image.startsWith('sha256:')) return used.Image;
    return containerName(used);
  }
  return null;
}

function imageShortId(image: DockerImageSummary): string {
  return image.Id.replace(/^sha256:/, '').slice(0, 12);
}

type ResourcesTabKey = 'images' | 'volumes' | 'networks' | 'topology';

function ResourcesView({
  activeHost,
  notify,
  setView,
  onAskAi,
  activeTab,
  onTabChange
}: {
  activeHost?: number;
  notify: Notify;
  setView: (view: ViewKey, extra?: Partial<Omit<RouteState, 'view'>>) => void;
  onAskAi?: (prompt?: string) => void;
  activeTab?: string;
  onTabChange?: (tab: ResourcesTabKey) => void;
}) {
  const [localTab, setLocalTab] = useState<ResourcesTabKey>('images');
  const validTabs: readonly ResourcesTabKey[] = ['images', 'volumes', 'networks', 'topology'];
  const tab: ResourcesTabKey = activeTab && (validTabs as readonly string[]).includes(activeTab)
    ? (activeTab as ResourcesTabKey)
    : localTab;
  const setTab = (next: ResourcesTabKey) => {
    setLocalTab(next);
    onTabChange?.(next);
  };

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Workloads"
        title="Docker Resources"
        icon="hardDrive"
        subtitle="Container images, private registries, persistent volumes, Docker networks and live topology."
        info="Unified resource management for the selected Docker host: pull/build/prune images, manage registry credentials, inspect/backup/prune persistent volumes, manage networks, and inspect live topology."
      />

      <Tabs
        value={tab}
        onChange={setTab}
        tabs={[
          { key: 'images', label: 'Images & Registries', icon: 'disc' },
          { key: 'volumes', label: 'Volumes', icon: 'hardDrive' },
          { key: 'networks', label: 'Networks', icon: 'network' },
          { key: 'topology', label: 'Topology', icon: 'gitBranch' }
        ]}
      />

      {tab === 'images' && <ImagesAndRegistriesView embedded activeHost={activeHost} notify={notify} setView={setView} />}
      {tab === 'volumes' && <VolumesView embedded activeHost={activeHost} notify={notify} setView={setView} onAskAi={onAskAi} />}
      {tab === 'networks' && <NetworksView embedded activeHost={activeHost} notify={notify} setView={setView} onAskAi={onAskAi} />}
      {tab === 'topology' && (
        <Suspense fallback={null}>
          <TopologyView activeHost={activeHost} onInspectContainer={(id) => setView('containers', { inspect: id })} />
        </Suspense>
      )}
    </div>
  );
}

function ImagesAndRegistriesView({
  activeHost,
  notify,
  setView,
  embedded = false
}: {
  activeHost?: number;
  notify: Notify;
  setView: (view: ViewKey, extra?: Partial<Omit<RouteState, 'view'>>) => void;
  embedded?: boolean;
}) {
  const [images, setImages] = useState<DockerImageSummary[]>([]);
  const [containers, setContainers] = useState<DockerContainerSummary[]>([]);
  const [registries, setRegistries] = useState<RegistryInfo[]>([]);
  const [pullImage, setPullImage] = useState('nginx:latest');
  const [pullRegistryId, setPullRegistryId] = useState<number | undefined>(undefined);
  const [pullProgress, setPullProgress] = useState<string[]>([]);
  const [pulling, setPulling] = useState(false);
  const pullAbortRef = useRef<AbortController | null>(null);
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [runTarget, setRunTarget] = useState<DockerImageSummary | null>(null);
  const [buildOpen, setBuildOpen] = useState(false);
  const [buildTag, setBuildTag] = useState('custom-app:latest');
  const [buildDockerfile, setBuildDockerfile] = useState('FROM alpine:latest\nRUN echo "hello"\n');
  const [buildNoCache, setBuildNoCache] = useState(false);
  const [building, setBuilding] = useState(false);
  const [buildLog, setBuildLog] = useState<string[]>([]);
  const [pushTarget, setPushTarget] = useState<DockerImageSummary | null>(null);
  const [pushRepo, setPushRepo] = useState('');
  const [pushTag, setPushTag] = useState('latest');
  const [pushRegistryId, setPushRegistryId] = useState<number | undefined>(undefined);
  const [pushing, setPushing] = useState(false);
  const [pushLog, setPushLog] = useState<string[]>([]);
  const [refresh, setRefresh] = usePersistentState<number>('ehdm.refresh.images', 0);

  const load = useCallback(() => {
    api.images(activeHost).then(setImages).catch(() => undefined);
    api.containers(activeHost).then(setContainers).catch(() => undefined);
    api.registries().then(setRegistries).catch(() => undefined);
  }, [activeHost]);

  const imagesPageVisible = usePageVisible();

  useEffect(() => () => pullAbortRef.current?.abort(), []);

  useEffect(() => {
    if (imagesPageVisible) load();
    if (!imagesPageVisible || refresh <= 0) return undefined;
    const timer = window.setInterval(load, refresh * 1000);
    return () => window.clearInterval(timer);
  }, [load, refresh, imagesPageVisible]);

  // Docker reports -1 for image "Containers"; derive usage from the container list instead.
  const usage = useMemo(() => {
    const map = new Map<string, number>();
    for (const container of containers) map.set(container.ImageID, (map.get(container.ImageID) ?? 0) + 1);
    return map;
  }, [containers]);
  const usedBy = (image: DockerImageSummary) => usage.get(image.Id) ?? 0;

  const startPull = async () => {
    const trimmed = pullImage.trim();
    if (!trimmed) return;
    // Support registry ports (e.g. host:5000/repo:tag): split tag on the last ':' after the last '/'.
    const lastSlash = trimmed.lastIndexOf('/');
    const lastColon = trimmed.lastIndexOf(':');
    const hasTag = lastColon > lastSlash;
    const name = hasTag ? trimmed.slice(0, lastColon) : trimmed;
    const tag = hasTag ? trimmed.slice(lastColon + 1) : 'latest';

    pullAbortRef.current?.abort();
    const controller = new AbortController();
    pullAbortRef.current = controller;
    setPullProgress([`Pulling ${name}:${tag}…`]);
    setPulling(true);
    let streamError: string | undefined;
    try {
      await api.pullImageStream(
        { image: name, tag, registryId: pullRegistryId },
        activeHost,
        (raw) => {
          const formatted = formatPullEvent(raw);
          if (formatted.error) streamError = formatted.error;
          setPullProgress((prev) => [...prev, formatted.line].slice(-80));
        },
        controller.signal
      );
      if (streamError) notify(`Pull failed: ${streamError}`, 'error');
      else {
        notify(`Pulled ${name}:${tag}`, 'success');
        load();
      }
    } catch (error) {
      if ((error as Error).name === 'AbortError') {
        setPullProgress((prev) => [...prev, 'Pull cancelled.']);
      } else {
        const msg = (error as Error).message;
        setPullProgress((prev) => [...prev, `Error: ${msg}`]);
        notify(msg, 'error');
      }
    } finally {
      setPulling(false);
      if (pullAbortRef.current === controller) pullAbortRef.current = null;
    }
  };

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return images.filter((image) => {
      if (!q) return true;
      const labels = image.Labels ? Object.keys(image.Labels).join(' ') : '';
      const hint = imageHintName(image, containers) ?? '';
      return `${imageTag(image) ?? ''} ${hint} ${imageShortId(image)} ${image.RepoTags?.join(' ') ?? ''} ${labels}`
        .toLowerCase()
        .includes(q);
    });
  }, [images, containers, query]);
  const { totalBytes, unused } = useMemo(() => {
    let bytes = 0;
    let unusedCount = 0;
    for (const image of images) {
      bytes += image.Size;
      if ((usage.get(image.Id) ?? 0) === 0) unusedCount += 1;
    }
    return { totalBytes: bytes, unused: unusedCount };
  }, [images, usage]);
  const allFilteredSelected = filtered.length > 0 && filtered.every((image) => selected.has(image.Id));

  const toggleOne = (id: string) =>
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  const clearSelection = () => setSelected(new Set());
  const selectAllUnused = () => setSelected(new Set(images.filter((image) => usedBy(image) === 0).map((image) => image.Id)));
  const toggleAllFiltered = (checked: boolean) =>
    setSelected((prev) => {
      const next = new Set(prev);
      for (const image of filtered) {
        if (checked) next.add(image.Id);
        else next.delete(image.Id);
      }
      return next;
    });
  const deleteSelected = async () => {
    const ids = [...selected];
    let removed = 0;
    const failures: string[] = [];
    for (const id of ids) {
      try {
        await api.removeImage(id, activeHost);
        removed += 1;
      } catch (error) {
        failures.push((error as Error).message);
      }
    }
    clearSelection();
    load();
    if (failures.length === 0) notify(`Removed ${removed} image${removed === 1 ? '' : 's'}`, 'success');
    else notify(`Removed ${removed}; ${failures.length} could not be removed (in use).`, 'error');
  };

  return (
    <div className="space-y-4">
      {embedded ? (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p className="text-xs text-fg-muted">
            Pull, build, push and prune local container images or manage private registry credentials.
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <RefreshControl value={refresh} onChange={(next) => { setRefresh(next); if (next > 0) load(); }} />
            <button className="btn-ghost" onClick={() => { setBuildLog([]); setBuildOpen(true); }}><Icon name="plus" className="h-4 w-4" /> Build</button>
            <button className="btn-ghost" onClick={load}><Icon name="refreshCw" className="h-4 w-4" /> Refresh</button>
          </div>
        </div>
      ) : (
        <PageHeader
          eyebrow="Workloads"
          title="Images & registries"
          icon="disc"
          subtitle="Local container images, builds, pulls and private registry credentials."
          info="An image is a read-only template; containers are created from it. 'Untagged' (dangling) images have no repository name — they are usually replaced builds and safe to prune. Pull by name:tag or add private registry credentials below."
          actions={
            <>
              <RefreshControl value={refresh} onChange={(next) => { setRefresh(next); if (next > 0) load(); }} />
              <button className="btn-ghost" onClick={() => { setBuildLog([]); setBuildOpen(true); }}><Icon name="plus" className="h-4 w-4" /> Build</button>
              <button className="btn-ghost" onClick={load}><Icon name="refreshCw" className="h-4 w-4" /> Refresh</button>
            </>
          }
        />
      )}

      <div className="grid gap-3 sm:grid-cols-3">
        <StatTile label="Local Images" value={String(images.length)} icon="disc" compact />
        <StatTile label="Disk Footprint" value={formatBytes(totalBytes)} icon="hardDrive" tone="ok" compact />
        <StatTile label="Unused (Prunable)" value={String(unused)} icon="trash" tone={unused > 0 ? 'warn' : 'ok'} compact />
      </div>

      <Section title="Pull & prune" info="Pull accepts name:tag (including private registry hosts) and streams progress from the active Docker host. Prune removes unused images.">
        <div className="flex flex-wrap items-center gap-2">
          <input
            className="input min-w-[12rem] flex-1"
            value={pullImage}
            onChange={(e) => setPullImage(e.target.value)}
            onKeyDown={(e) => { if (e.key === 'Enter' && !pulling) void startPull(); }}
            placeholder="image:tag"
            aria-label="Image name and tag to pull"
          />
          {registries.length > 0 && (
            <select
              className="input w-full text-xs sm:w-44"
              value={pullRegistryId ?? ''}
              onChange={(e) => setPullRegistryId(e.target.value ? Number(e.target.value) : undefined)}
              aria-label="Registry credentials"
            >
              <option value="">Auto / Public</option>
              {registries.map((reg) => (
                <option key={reg.id} value={reg.id}>{reg.name}</option>
              ))}
            </select>
          )}
          {pulling ? (
            <button type="button" className="btn-ghost" onClick={() => pullAbortRef.current?.abort()}>
              <Icon name="x" className="h-4 w-4" /> Cancel pull
            </button>
          ) : (
            <button type="button" className="btn-primary" disabled={!pullImage.trim()} onClick={() => void startPull()}>
              <Icon name="download" className="h-4 w-4" /> Pull image
            </button>
          )}
          <ConfirmButton
            className="btn-ghost"
            icon="trash"
            label="Prune unused"
            confirmLabel="Prune unused images"
            busyLabel="Pruning…"
            onConfirm={async () => {
              try {
                const result = await api.pruneImages(false, activeHost);
                notify(`Pruned ${result.ImagesDeleted?.length ?? 0} images; reclaimed ${formatBytes(result.SpaceReclaimed ?? 0)}`, 'success');
                load();
              } catch (error) {
                notify((error as Error).message, 'error');
              }
            }}
          />
        </div>
        {pullProgress.length > 0 && <pre className="mt-3 max-h-44 overflow-auto rounded-lg bg-ink-950 p-3 font-mono text-[11px] text-slate-300">{pullProgress.join('\n')}</pre>}
      </Section>

      <div className="flex flex-col gap-2 sm:flex-row sm:flex-wrap sm:items-center">
        <div className="relative w-full sm:min-w-[10rem] sm:flex-1">
          <Icon name="search" className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
          <input type="search" data-search-input className="input w-full pl-9" placeholder="Filter by repository, tag, ID or label…" value={query} onChange={(e) => setQuery(e.target.value)} />
        </div>
        <button className="btn-ghost" disabled={unused === 0} onClick={selectAllUnused}>
          <Icon name="check" className="h-4 w-4" /> Select unused ({unused})
        </button>
      </div>

      {selected.size > 0 && (
        <div className="card flex flex-wrap items-center gap-2 border-accent-soft/40 p-3">
          <span className="text-sm font-medium">{selected.size} selected</span>
          <button className="btn-ghost px-2 py-1 text-xs" onClick={clearSelection}>Clear</button>
          <ConfirmButton
            className="ml-auto"
            label={`Delete selected (${selected.size})`}
            confirmLabel={`Delete ${selected.size} image${selected.size === 1 ? '' : 's'}`}
            busyLabel="Deleting…"
            onConfirm={deleteSelected}
          />
        </div>
      )}

      <div className="card hidden overflow-hidden p-0 xl:block">
        <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead className="text-left text-xs uppercase tracking-wide text-slate-400">
            <tr className="border-b border-ink-800">
              <th className="w-8 px-3 py-2">
                <input
                  type="checkbox"
                  className="h-4 w-4 rounded border-ink-600 bg-ink-900 accent-sky-500"
                  checked={allFilteredSelected}
                  onChange={(e) => toggleAllFiltered(e.target.checked)}
                  aria-label="Select all images"
                />
              </th>
              <th className="px-3 py-2">Repository</th>
              <th className="px-3 py-2">Image ID</th>
              <th className="px-3 py-2">Created</th>
              <th className="px-3 py-2">Size</th>
              <th className="px-3 py-2">Used by</th>
              <th className="px-3 py-2 text-right">Actions</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((image) => {
              const tag = imageTag(image);
              const hint = tag ? null : imageHintName(image, containers);
              const labels = image.Labels ? Object.entries(image.Labels) : [];
              return (
                <tr key={image.Id} className="table-row">
                  <td className="px-3 py-2">
                    <input
                      type="checkbox"
                      className="h-4 w-4 rounded border-ink-600 bg-ink-900 accent-sky-500"
                      checked={selected.has(image.Id)}
                      onChange={() => toggleOne(image.Id)}
                      aria-label={`Select ${tag ?? hint ?? imageShortId(image)}`}
                    />
                  </td>
                  <td className="px-3 py-2">
                    <div className="flex items-center gap-2">
                      <Icon name="disc" className="h-4 w-4 shrink-0 text-slate-400" />
                      <div className="min-w-0">
                        {tag ? (
                          <div className="truncate font-mono text-xs text-slate-200">{tag}</div>
                        ) : (
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="badge border border-amber-800/60 bg-amber-950/60 text-amber-300">untagged</span>
                            <span className={classNames('truncate font-mono text-[11px]', hint ? 'text-slate-300' : 'text-slate-400')}>
                              {hint ?? 'no repository'}
                            </span>
                          </div>
                        )}
                        {labels.length > 0 && (
                          <div className="mt-0.5 flex items-center gap-1 text-[10px] text-slate-400">
                            <span>{labels.length} label{labels.length === 1 ? '' : 's'}</span>
                            <InfoTip label="Image labels">
                              <div className="max-h-40 space-y-0.5 overflow-y-auto font-mono text-[10px]">
                                {labels.map(([key, value]) => (<div key={key}><span className="text-slate-400">{key}</span>=<span className="text-slate-300">{value}</span></div>))}
                              </div>
                            </InfoTip>
                          </div>
                        )}
                      </div>
                    </div>
                  </td>
                  <td className="px-3 py-2"><code className="text-[11px] text-slate-400">{imageShortId(image)}</code></td>
                  <td className="px-3 py-2 text-xs text-slate-400">{image.Created ? formatRelative(image.Created) : '—'}</td>
                  <td className="px-3 py-2 text-xs text-slate-400">{formatBytes(image.Size)}</td>
                  <td className="px-3 py-2">
                    {usedBy(image) === 0
                      ? <span className="badge border border-amber-800/60 bg-amber-950/60 text-amber-300">unused</span>
                      : <span className="text-xs text-slate-400">{usedBy(image)} container{usedBy(image) === 1 ? '' : 's'}</span>}
                  </td>
                  <td className="px-3 py-2 text-right">
                    <div className="flex justify-end gap-1">
                      <button className="btn-primary px-2 py-1 text-xs" onClick={() => setRunTarget(image)}><Icon name="play" className="h-3.5 w-3.5" /> Run</button>
                      <ConfirmButton label="Remove" confirmLabel="Remove image" busyLabel="Removing…" onConfirm={async () => { try { await api.removeImage(image.Id, activeHost); load(); } catch (e) { notify((e as Error).message, 'error'); } }} />
                    </div>
                  </td>
                </tr>
              );
            })}
            {filtered.length === 0 && <tr><td colSpan={7} className="px-3 py-8 text-center text-slate-400">{images.length === 0 ? 'No images on this host.' : 'No images match the filter.'}</td></tr>}
          </tbody>
        </table>
        </div>
      </div>

      <div className="space-y-3 xl:hidden">
        {filtered.map((image) => {
          const tag = imageTag(image);
          const hint = tag ? null : imageHintName(image, containers);
          const labels = image.Labels ? Object.entries(image.Labels) : [];
          return (
            <div key={image.Id} className="card space-y-2 p-3">
              <div className="flex items-start gap-2">
                <input
                  type="checkbox"
                  className="mt-0.5 h-4 w-4 shrink-0 rounded border-ink-600 bg-ink-900 accent-sky-500"
                  checked={selected.has(image.Id)}
                  onChange={() => toggleOne(image.Id)}
                  aria-label={`Select ${tag ?? hint ?? imageShortId(image)}`}
                />
                <Icon name="disc" className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" />
                <div className="min-w-0 flex-1">
                  {tag
                    ? <div className="truncate font-mono text-xs text-slate-200">{tag}</div>
                    : (
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="badge border border-amber-800/60 bg-amber-950/60 text-amber-300">untagged</span>
                        <span className={classNames('truncate font-mono text-[11px]', hint ? 'text-slate-300' : 'text-slate-400')}>
                          {hint ?? imageShortId(image)}
                        </span>
                      </div>
                    )}
                  <div className="text-[11px] text-slate-400">
                    {formatBytes(image.Size)} · {image.Created ? formatRelative(image.Created) : 'unknown'} · {usedBy(image) === 0 ? 'unused' : `${usedBy(image)} container${usedBy(image) === 1 ? '' : 's'}`}
                  </div>
                  {labels.length > 0 && <div className="text-[10px] text-slate-400">{labels.length} label{labels.length === 1 ? '' : 's'}</div>}
                </div>
              </div>
              <div className="flex items-center gap-1">
                <button className="btn-primary px-2 py-1 text-xs" onClick={() => setRunTarget(image)}><Icon name="play" className="h-3.5 w-3.5" /> Run</button>
                <button className="btn-ghost px-2 py-1 text-xs" onClick={() => { const t = imageTag(image)?.split(':'); setPushRepo(t?.[0] ?? ''); setPushTag(t?.[1] ?? 'latest'); setPushLog([]); setPushTarget(image); }}><Icon name="layers" className="h-3.5 w-3.5" /> Tag/Push</button>
                <ConfirmButton label="Remove image" confirmLabel="Remove image" busyLabel="Removing…" onConfirm={async () => { try { await api.removeImage(image.Id, activeHost); load(); } catch (e) { notify((e as Error).message, 'error'); } }} />
              </div>
            </div>
          );
        })}
        {filtered.length === 0 && <EmptyState icon="disc" title={images.length === 0 ? 'No images on this host' : 'No images match'} hint="Pull an image above to get started." />}
      </div>

      <RegistryManager registries={registries} reload={load} notify={notify} />

      {buildOpen && (
        <Modal title="Build image from Dockerfile" onClose={() => { if (!building) setBuildOpen(false); }} wide>
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-2">
              <Field label="Tag (repo:tag)" className="flex-1">
                <input className="input font-mono text-xs" value={buildTag} onChange={(e) => setBuildTag(e.target.value)} />
              </Field>
              <label className="mt-5 flex items-center gap-2 text-xs text-slate-300">
                <input type="checkbox" checked={buildNoCache} onChange={(e) => setBuildNoCache(e.target.checked)} /> No cache
              </label>
            </div>
            <Field label="Dockerfile">
              <textarea className="input h-40 font-mono text-xs" value={buildDockerfile} onChange={(e) => setBuildDockerfile(e.target.value)} />
            </Field>
            {buildLog.length > 0 && <pre className="max-h-48 overflow-auto rounded-lg bg-ink-950 p-2 font-mono text-[11px] text-slate-300">{buildLog.join('\n')}</pre>}
            <div className="flex justify-end gap-2">
              <button type="button" className="btn-ghost" disabled={building} onClick={() => setBuildOpen(false)}>Close</button>
              <button
                type="button"
                className="btn-primary"
                disabled={building || !buildTag.trim() || !buildDockerfile.trim()}
                onClick={async () => {
                  setBuilding(true);
                  setBuildLog([]);
                  try {
                    await api.buildImageStream({ tag: buildTag.trim(), dockerfile: buildDockerfile, noCache: buildNoCache }, activeHost, (raw) => {
                      setBuildLog((prev) => [...prev.slice(-200), formatPullEvent(raw).line]);
                    });
                    notify(`Built ${buildTag.trim()}`, 'success');
                    load();
                  } catch (e) {
                    notify((e as Error).message, 'error');
                  } finally {
                    setBuilding(false);
                  }
                }}
              >
                {building ? 'Building…' : 'Build image'}
              </button>
            </div>
          </div>
        </Modal>
      )}

      {pushTarget && (
        <Modal title="Tag & Push image" onClose={() => { if (!pushing) setPushTarget(null); }}>
          <div className="space-y-3">
            <Field label="Repository">
              <input className="input font-mono text-xs" value={pushRepo} onChange={(e) => setPushRepo(e.target.value)} placeholder="ghcr.io/user/app" />
            </Field>
            <Field label="Tag">
              <input className="input font-mono text-xs" value={pushTag} onChange={(e) => setPushTag(e.target.value)} placeholder="latest" />
            </Field>
            {registries.length > 0 && (
              <Field label="Registry credentials">
                <select className="input" value={pushRegistryId ?? ''} onChange={(e) => setPushRegistryId(e.target.value ? Number(e.target.value) : undefined)}>
                  <option value="">Auto / Public</option>
                  {registries.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
                </select>
              </Field>
            )}
            {pushLog.length > 0 && <pre className="max-h-40 overflow-auto rounded-lg bg-ink-950 p-2 font-mono text-[11px] text-slate-300">{pushLog.join('\n')}</pre>}
            <div className="flex justify-end gap-2">
              <button type="button" className="btn-ghost" disabled={pushing} onClick={() => setPushTarget(null)}>Close</button>
              <button
                type="button"
                className="btn-ghost"
                disabled={pushing || !pushRepo.trim()}
                onClick={async () => {
                  try {
                    await api.tagImage(pushTarget.Id, { repo: pushRepo.trim(), tag: pushTag.trim() || 'latest' }, activeHost);
                    notify(`Tagged ${pushRepo.trim()}:${pushTag.trim() || 'latest'}`, 'success');
                    load();
                  } catch (e) { notify((e as Error).message, 'error'); }
                }}
              >
                Tag only
              </button>
              <button
                type="button"
                className="btn-primary"
                disabled={pushing || !pushRepo.trim()}
                onClick={async () => {
                  setPushing(true);
                  setPushLog([]);
                  try {
                    await api.tagImage(pushTarget.Id, { repo: pushRepo.trim(), tag: pushTag.trim() || 'latest' }, activeHost);
                    await api.pushImageStream({ image: pushRepo.trim(), tag: pushTag.trim() || 'latest', registryId: pushRegistryId }, activeHost, (raw) => {
                      setPushLog((prev) => [...prev.slice(-200), formatPullEvent(raw).line]);
                    });
                    notify(`Pushed ${pushRepo.trim()}:${pushTag.trim() || 'latest'}`, 'success');
                    load();
                  } catch (e) { notify((e as Error).message, 'error'); }
                  finally { setPushing(false); }
                }}
              >
                {pushing ? 'Pushing…' : 'Tag & Push'}
              </button>
            </div>
          </div>
        </Modal>
      )}

      {runTarget && (
        <RunImageModal
          image={runTarget}
          hostId={activeHost}
          onClose={() => setRunTarget(null)}
          onDone={(name) => {
            setRunTarget(null);
            notify(`Started ${name}`, 'success');
            setView('containers');
          }}
          notify={notify}
        />
      )}
    </div>
  );
}

function RunImageModal({
  image,
  hostId,
  onClose,
  onDone,
  notify
}: {
  image: DockerImageSummary;
  hostId?: number;
  onClose: () => void;
  onDone: (name: string) => void;
  notify: Notify;
}) {
  const reference = imageTag(image) ?? image.Id;
  const suggested = (imageTag(image)?.split('/').pop()?.split(':')[0] ?? 'app')
    .replace(/[^a-z0-9_.-]/gi, '-')
    .toLowerCase() || 'app';
  const [name, setName] = useState(suggested);
  const [command, setCommand] = useState('');
  const [env, setEnv] = useState('');
  const [ports, setPorts] = useState('');
  const [restart, setRestart] = useState('unless-stopped');
  const [start, setStart] = useState(true);
  const [busy, setBusy] = useState(false);

  const run = async () => {
    setBusy(true);
    try {
      const result = await api.runImage({
        image: reference,
        name: name.trim() || undefined,
        command: command.trim() || undefined,
        env: env.split('\n').map((line) => line.trim()).filter(Boolean),
        ports: ports.split('\n').map((line) => line.trim()).filter(Boolean),
        restartPolicy: restart,
        start
      }, hostId);
      onDone(result.name);
    } catch (error) {
      notify((error as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title="Run image" onClose={onClose} wide>
      <div className="space-y-3">
        <div className="flex items-center gap-2 rounded-lg border border-ink-700 bg-ink-900/50 p-2.5">
          <Icon name="disc" className="h-4 w-4 text-slate-400" />
          <span className="truncate font-mono text-xs text-slate-200">{reference}</span>
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Container name" hint="Leave blank to auto-generate.">
            <input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="my-app" />
          </Field>
          <Field label="Restart policy" info="Controls what Docker does if the container exits.">
            <select className="input" value={restart} onChange={(e) => setRestart(e.target.value)}>
              <option value="unless-stopped">Unless stopped</option>
              <option value="always">Always</option>
              <option value="on-failure">On failure</option>
              <option value="no">Never</option>
            </select>
          </Field>
        </div>
        <Field label="Command / args" hint="Leave blank to use the image default. Example: nginx -g 'daemon off;'">
          <input className="input font-mono text-xs" value={command} onChange={(e) => setCommand(e.target.value)} placeholder="(image default)" />
        </Field>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Environment variables" hint="One KEY=VALUE per line.">
            <textarea className="input h-28 font-mono text-xs" value={env} onChange={(e) => setEnv(e.target.value)} placeholder={'TZ=UTC\nPUID=1000'} spellCheck={false} />
          </Field>
          <Field label="Port mappings" hint="One per line: host:container or host:container/udp.">
            <textarea className="input h-28 font-mono text-xs" value={ports} onChange={(e) => setPorts(e.target.value)} placeholder={'8080:80\n53:53/udp'} spellCheck={false} />
          </Field>
        </div>
        <label className="flex items-center gap-2 text-sm">
          <Toggle checked={start} onChange={setStart} label="Start immediately" /> Start immediately
        </label>
        <div className="flex justify-end gap-2 pt-1">
          <button className="btn-ghost" onClick={onClose}>Cancel</button>
          <button className="btn-primary" disabled={busy} onClick={run}>
            <Icon name="play" className="h-4 w-4" /> {busy ? 'Starting…' : 'Run container'}
          </button>
        </div>
      </div>
    </Modal>
  );
}

function RegistryManager({ registries, reload, notify }: { registries: RegistryInfo[]; reload: () => void; notify: Notify }) {
  const [draft, setDraft] = useState({ name: '', url: 'https://index.docker.io/v1/', username: '', password: '', ignoreSslErrors: false, isDefault: false });

  return (
    <Section
      title="Private registries"
      info="Credentials are encrypted at rest in the vault and sent as X-Registry-Auth when pulling. Ignore SSL is for registries with self-signed certificates."
    >
      <div className="space-y-2">
        {registries.map((registry) => (
          <div key={registry.id} className="flex flex-wrap items-center gap-2 rounded-lg border border-ink-800 bg-ink-900/50 p-2 text-sm">
            <Icon name="database" className="h-4 w-4 text-slate-400" />
            <span className="font-medium">{registry.name}</span>
            <span className="truncate text-xs text-slate-400">{registry.url}</span>
            {registry.ignoreSslErrors && <span className="badge border border-amber-800/60 bg-amber-950/60 text-amber-300">ignore SSL</span>}
            {registry.isDefault && <span className="badge border border-sky-800/60 bg-sky-950/60 text-sky-300">default</span>}
            <div className="ml-auto"><ConfirmButton label="Delete" confirmLabel="Delete registry" onConfirm={() => api.deleteRegistry(registry.id).then(reload)} /></div>
          </div>
        ))}
        {registries.length === 0 && <div className="text-sm text-slate-400">No private registries configured.</div>}
      </div>
      <div className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
        <input className="input" placeholder="name" value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} />
        <input className="input" placeholder="url" value={draft.url} onChange={(e) => setDraft({ ...draft, url: e.target.value })} />
        <input className="input" placeholder="username" value={draft.username} onChange={(e) => setDraft({ ...draft, username: e.target.value })} />
        <input className="input" type="password" placeholder="password / token" value={draft.password} onChange={(e) => setDraft({ ...draft, password: e.target.value })} />
        <label className="flex items-center gap-2 text-sm"><Toggle checked={draft.ignoreSslErrors} onChange={(value) => setDraft({ ...draft, ignoreSslErrors: value })} label="Ignore SSL errors" /> Ignore SSL errors</label>
        <label className="flex items-center gap-2 text-sm"><Toggle checked={draft.isDefault} onChange={(value) => setDraft({ ...draft, isDefault: value })} label="Default registry" /> Default</label>
      </div>
      <button className="btn-primary mt-3" onClick={async () => { try { await api.saveRegistry(draft); notify('Registry saved', 'success'); reload(); } catch (error) { notify((error as Error).message, 'error'); } }}>
        <Icon name="plus" className="h-4 w-4" /> Add registry
      </button>
    </Section>
  );
}

// ────────────────────────────────────────────────────────────────────────────
// View 7 — Hosts & webhooks
// ────────────────────────────────────────────────────────────────────────────
const HOST_KINDS = [
  { value: 'UnixSocket', label: 'Local Unix socket', hint: 'The host running DockManager (/var/run/docker.sock).' },
  { value: 'HttpsMutualTls', label: 'Remote over mTLS', hint: 'A remote Docker API over TLS, e.g. https://host:2376. Plain unauthenticated TCP is http://host:2375.' },
  { value: 'AgentMtls', label: 'DockManager agent', hint: 'A remote host running the single-binary agent in --agent mode (https://host:2376).' }
];

function HostsView({
  notify,
  refreshHosts,
  onNavigate
}: {
  notify: Notify;
  refreshHosts: () => void;
  onNavigate?: (view: ViewKey, extra?: Partial<Omit<RouteState, 'view'>>) => void;
}) {
  const [hosts, setHosts] = useState<DockerHostInfo[]>([]);
  const [editing, setEditing] = useState<DockerHostInfo | null>(null);
  const [pendingCerts, setPendingCerts] = useState<{ clientCertPem: string; clientKeyPem: string; caCertPem: string } | undefined>(undefined);
  const [enrollOpen, setEnrollOpen] = useState(false);
  const [enrollment, setEnrollment] = useState<{ compose: string; endpoint: string; clientCertificatePem: string; clientKeyPem: string; caCertificatePem: string } | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<DockerHostInfo | null>(null);
  const [deleteConfirmText, setDeleteConfirmText] = useState('');
  const [deletingHost, setDeletingHost] = useState(false);

  const load = useCallback(() => {
    api.hosts().then(setHosts).catch(() => undefined);
  }, []);

  useEffect(load, [load]);

  const emptyHost: DockerHostInfo = { id: 0, name: '', kind: 'HttpsMutualTls', endpoint: 'https://192.168.1.50:2376', enabled: true, wakeOnLanMac: '', lastSeenAt: null, lastError: null };

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Platform"
        title="Docker Hosts"
        icon="server"
        subtitle="Manage local and remote Docker daemons, mTLS agent enrollment, and Wake-on-LAN."
        info="A Docker host is any machine running the Docker engine that DockManager can control. Add the local socket, a remote host over mTLS, or enrol a single-binary agent."
        actions={
          <>
            {onNavigate && (
              <button type="button" className="btn-ghost" onClick={() => onNavigate('settings', { tab: 'webhooks' })} aria-label="Configure push notifications">
                <Icon name="bell" className="h-4 w-4" /> Notifications
              </button>
            )}
            <button className="btn-ghost" onClick={() => setEnrollOpen(true)} aria-label="Generate agent compose">
              <Icon name="shieldCheck" className="h-4 w-4" /> <span className="sm:hidden">Agent</span><span className="hidden sm:inline">Generate agent</span>
            </button>
            <button className="btn-primary" onClick={() => { setEditing(emptyHost); setPendingCerts(undefined); }}><Icon name="plus" className="h-4 w-4" /> Add host</button>
          </>
        }
      />

      <div className="space-y-3">
        {hosts.length > 0 && (
          <div className="grid gap-2.5 lg:grid-cols-2">
            {hosts.map((host) => (
              <div key={host.id} className="card flex h-full min-w-0 flex-col justify-between gap-2.5 p-3">
                <div className="space-y-1.5">
                  <div className="flex min-w-0 flex-wrap items-center justify-between gap-2">
                    <div className="flex min-w-0 items-center gap-1.5">
                      <Icon name={host.kind === 'UnixSocket' ? 'plug' : 'server'} className="h-4 w-4 shrink-0 text-slate-400" />
                      <span className="min-w-0 truncate text-sm font-semibold" title={host.name}>{host.name}</span>
                      <span className="badge shrink-0 border border-transparent bg-ink-800 text-[10px] text-slate-300">{host.kind}</span>
                    </div>
                    <Toggle
                      checked={host.enabled}
                      onChange={async (value) => { await api.saveHost({ id: host.id, name: host.name, endpoint: host.endpoint, kind: host.kind, enabled: value, wakeOnLanMac: host.wakeOnLanMac }); load(); refreshHosts(); }}
                      label="Enabled"
                    />
                  </div>
                  <div className="flex min-w-0 items-center gap-1.5 text-slate-400">
                    <span className="min-w-0 flex-1 truncate font-mono text-[11px]" title={host.endpoint}>{host.endpoint}</span>
                    <button
                      type="button"
                      className="btn-ghost min-h-0 shrink-0 px-1.5 py-0.5 text-[10px]"
                      onClick={() => { void navigator.clipboard?.writeText(host.endpoint); notify('Endpoint copied', 'success'); }}
                      aria-label={`Copy endpoint for ${host.name}`}
                      title="Copy endpoint"
                    >
                      <Icon name="copy" className="h-3 w-3" />
                    </button>
                  </div>
                  <div className="flex flex-wrap gap-x-3 gap-y-1 text-[11px] text-slate-400">
                    <span className="flex items-center gap-1"><Icon name="wifi" className="h-3 w-3 shrink-0" /> WoL: {host.wakeOnLanMac || 'not set'}</span>
                    <span className="flex items-center gap-1"><Icon name="clock" className="h-3 w-3 shrink-0" /> Seen: {host.lastSeenAt ? formatRelative(host.lastSeenAt) : 'never'}</span>
                  </div>
                  {host.lastError && (
                    <div className="line-clamp-2 flex items-start gap-1 text-[11px] text-red-300" title={host.lastError}>
                      <Icon name="alertTriangle" className="mt-0.5 h-3 w-3 shrink-0" />
                      <span className="min-w-0 break-words">{host.lastError}</span>
                    </div>
                  )}
                </div>
                <div className="flex flex-wrap items-center gap-1.5 border-t border-ink-800/70 pt-2">
                  <button type="button" className="btn-ghost min-h-0 px-2 py-1 text-xs" onClick={async () => { const online = (await api.testHost(host.id)).online; notify(online ? `${host.name} is online` : `${host.name} is unreachable`, online ? 'success' : 'error'); }}><Icon name="activity" className="h-3.5 w-3.5" /> Test</button>
                  {host.wakeOnLanMac && <button type="button" className="btn-ghost min-h-0 px-2 py-1 text-xs" onClick={async () => { const sent = (await api.wakeHost(host.id)).sent; notify(sent ? 'Magic packet sent' : 'Failed to send', sent ? 'success' : 'error'); }}><Icon name="wifi" className="h-3.5 w-3.5" /> Wake</button>}
                  <button type="button" className="btn-ghost min-h-0 px-2 py-1 text-xs" onClick={() => { setEditing(host); setPendingCerts(undefined); }}><Icon name="pencil" className="h-3.5 w-3.5" /> Edit</button>
                  {host.kind !== 'UnixSocket' ? (
                    <button type="button" className="btn-danger ml-auto min-h-0 px-2 py-1 text-xs" onClick={() => { setDeleteTarget(host); setDeleteConfirmText(''); }}>
                      <Icon name="trash" className="h-3.5 w-3.5" /> Remove
                    </button>
                  ) : (
                    <button
                      type="button"
                      className="btn-ghost ml-auto min-h-0 px-2 py-1 text-xs opacity-50"
                      disabled
                      title="The local Docker host that owns DockManager cannot be deleted."
                    >
                      <Icon name="lock" className="h-3.5 w-3.5" /> Local
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
        {hosts.length === 0 && <EmptyState icon="server" title="No Docker hosts yet" hint="Add the local socket or a remote host to start managing containers." action={<button className="btn-primary" onClick={() => { setEditing(emptyHost); setPendingCerts(undefined); }}><Icon name="plus" className="h-4 w-4" /> Add host</button>} />}
        <Expand
          title="Connect a remote Docker engine"
          hint="mTLS agent or TCP setup guide"
          defaultOpen={hosts.length === 0}
        >
          <ol className="list-decimal space-y-1 pl-5 text-sm text-fg-muted">
            <li>On the remote machine, run Docker and make TCP <code>2376</code> reachable from this host.</li>
            <li><strong>Easiest:</strong> click <em>Generate agent</em>, save the three files from the compose comments into <code>./agent-certs</code> (<code>server.crt</code>, <code>server.key</code>, <code>ca.crt</code>) and run the compose file. The agent serves a certificate signed by DockManager's internal CA, so both sides of the mTLS handshake validate with no host-level trust setup.</li>
            <li>In the enrollment dialog click <em>Add as host</em> — the <code>https://</code> endpoint and client certificates are pre-filled.</li>
            <li>Already have a TLS-enabled daemon? Add a <em>Remote over mTLS</em> host with an <code>https://host:2376</code> endpoint and paste the client certificate, key and the server's certificate (or its CA).</li>
            <li>No usable certificates? Run the daemon with plain TCP (<code>-H tcp://0.0.0.0:2375</code>) and use an <code>http://host:2375</code> endpoint. This is unauthenticated — restrict it to a trusted network.</li>
            <li>Click <em>Test</em>, then pick the host in the top-bar host switcher to manage it from this single location.</li>
          </ol>
        </Expand>
      </div>

      {editing && (
        <HostForm
          host={editing}
          initialCerts={pendingCerts}
          onClose={() => { setEditing(null); setPendingCerts(undefined); }}
          onSaved={() => { setEditing(null); setPendingCerts(undefined); load(); refreshHosts(); }}
          notify={notify}
        />
      )}

      {deleteTarget && (
        <Modal title={`Remove host "${deleteTarget.name}"`} onClose={() => { if (!deletingHost) setDeleteTarget(null); }}>
          <div className="space-y-3">
            <p className="text-sm text-slate-300">
              Type <code className="rounded bg-ink-900 px-1.5 py-0.5 font-mono text-xs text-red-300">{deleteTarget.name}</code> to confirm removing this Docker host.
            </p>
            <input
              className="input"
              value={deleteConfirmText}
              onChange={(e) => setDeleteConfirmText(e.target.value)}
              placeholder={deleteTarget.name}
              autoFocus
            />
            <div className="flex justify-end gap-2">
              <button type="button" className="btn-ghost" disabled={deletingHost} onClick={() => setDeleteTarget(null)}>Cancel</button>
              <button
                type="button"
                className="btn-danger"
                disabled={deletingHost || deleteConfirmText.trim() !== deleteTarget.name}
                onClick={async () => {
                  setDeletingHost(true);
                  try {
                    await api.deleteHost(deleteTarget.id);
                    notify(`Removed host ${deleteTarget.name}`, 'success');
                    setDeleteTarget(null);
                    load();
                    refreshHosts();
                  } catch (error) {
                    notify((error as Error).message, 'error');
                  } finally {
                    setDeletingHost(false);
                  }
                }}
              >
                {deletingHost && <Icon name="loader" className="h-3.5 w-3.5 animate-spin" />}
                {deletingHost ? 'Removing…' : 'Remove host'}
              </button>
            </div>
          </div>
        </Modal>
      )}

      {enrollOpen && (
        <EnrollAgentModal
          onClose={() => setEnrollOpen(false)}
          onEnrolled={(result) => {
            setEnrollment(result);
            setEnrollOpen(false);
          }}
          notify={notify}
        />
      )}

      {enrollment && (
        <Modal title="mTLS agent enrollment" onClose={() => setEnrollment(null)} wide>
          <p className="mb-1 text-xs text-slate-400">Endpoint: <code>{enrollment.endpoint}</code></p>
          <p className="mb-2 text-[11px] text-slate-400">
            Save the three certificate files listed in the compose comments into <code>./agent-certs</code> on the
            remote host, then run it and click <em>Add as host</em>. The client certificates are pre-filled for you.
          </p>
          <div className="relative">
            <pre className="max-h-80 overflow-auto rounded-lg bg-ink-950 p-3 font-mono text-[11px] text-slate-300">{enrollment.compose}</pre>
            <button type="button" className="btn-ghost absolute right-2 top-2 px-2 py-1 text-xs" onClick={async () => { try { await navigator.clipboard.writeText(enrollment.compose); notify('Copied to clipboard', 'success'); } catch { notify('Copy failed', 'error'); } }}>
              <Icon name="copy" className="h-3.5 w-3.5" /> Copy
            </button>
          </div>
          <div className="mt-3 flex justify-end gap-2">
            <button className="btn-ghost" onClick={() => setEnrollment(null)}>Close</button>
            <button
              className="btn-primary"
              onClick={() => {
                setPendingCerts({
                  clientCertPem: enrollment.clientCertificatePem,
                  clientKeyPem: enrollment.clientKeyPem,
                  caCertPem: enrollment.caCertificatePem
                });
                setEditing({
                  id: 0,
                  name: 'remote-agent',
                  kind: 'AgentMtls',
                  endpoint: enrollment.endpoint,
                  enabled: true,
                  wakeOnLanMac: '',
                  lastSeenAt: null,
                  lastError: null
                });
                setEnrollment(null);
              }}
            >
              <Icon name="plus" className="h-4 w-4" /> Add as host
            </button>
          </div>
        </Modal>
      )}
    </div>
  );
}

/** Collects the remote host name/address for the mTLS agent enrollment (replaces window.prompt on mobile). */
function EnrollAgentModal({
  onClose,
  onEnrolled,
  notify
}: {
  onClose: () => void;
  onEnrolled: (result: { compose: string; endpoint: string; clientCertificatePem: string; clientKeyPem: string; caCertificatePem: string }) => void;
  notify: Notify;
}) {
  const [name, setName] = useState(`agent-${Date.now().toString(36).slice(-4)}`);
  const [host, setHost] = useState('');
  const [port, setPort] = useState(2376);
  const [busy, setBusy] = useState(false);

  const generate = async () => {
    if (!name.trim() || !host.trim()) {
      notify('Give the agent a name and the remote host address', 'error');
      return;
    }
    setBusy(true);
    try {
      const result = await api.enrollAgent(name.trim(), host.trim(), port);
      notify('Agent enrollment generated', 'success');
      onEnrolled({
        compose: result.compose,
        endpoint: result.endpoint,
        clientCertificatePem: result.clientCertificatePem,
        clientKeyPem: result.clientKeyPem,
        caCertificatePem: result.caCertificatePem
      });
    } catch (error) {
      notify((error as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title="Generate an mTLS agent" onClose={onClose}>
      <div className="space-y-3">
        <p className="text-xs text-slate-400">
          Produces the agent's client and server certificates plus a compose file. Save the certificate files it
          lists into <code>./agent-certs</code> on the remote host and run the compose file, then add it as a Docker
          host. Nothing is created on the remote until you run it.
        </p>
        <Field label="Agent name" hint="A label for this host, e.g. homelab-node-2.">
          <input className="input" autoCapitalize="none" autoCorrect="off" spellCheck={false} value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        <div className="grid gap-3 sm:grid-cols-[2fr_1fr]">
          <Field label="Remote host address" hint="Hostname or IP where the agent will run.">
            <input className="input font-mono text-xs" autoCapitalize="none" autoCorrect="off" spellCheck={false} value={host} onChange={(e) => setHost(e.target.value)} placeholder="192.168.1.50" />
          </Field>
          <Field label="Port" hint="mTLS port.">
            <input className="input" type="number" inputMode="numeric" value={port} onChange={(e) => setPort(Number(e.target.value))} />
          </Field>
        </div>
        <div className="flex justify-end gap-2 pt-1">
          <button className="btn-ghost" onClick={onClose}>Cancel</button>
          <button className="btn-primary" disabled={busy} onClick={generate}>
            <Icon name="shieldCheck" className="h-4 w-4" /> {busy ? 'Generating…' : 'Generate'}
          </button>
        </div>
      </div>
    </Modal>
  );
}

function HostForm({
  host,
  initialCerts,
  onClose,
  onSaved,
  notify
}: {
  host: DockerHostInfo;
  initialCerts?: { clientCertPem: string; clientKeyPem: string; caCertPem: string };
  onClose: () => void;
  onSaved: () => void;
  notify: Notify;
}) {
  const [draft, setDraft] = useState({ ...host, wakeOnLanMac: host.wakeOnLanMac ?? '' });
  const [certs, setCerts] = useState({
    clientCertPem: initialCerts?.clientCertPem ?? '',
    clientKeyPem: initialCerts?.clientKeyPem ?? '',
    caCertPem: initialCerts?.caCertPem ?? ''
  });
  const isNew = host.id === 0;
  const needsCerts = draft.kind !== 'UnixSocket';

  return (
    <Modal title={isNew ? 'Add Docker host' : `Edit ${host.name}`} onClose={onClose} wide>
      <div className="space-y-3">
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Name"><input className="input" value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} placeholder="homelab-node-2" /></Field>
          <Field label="Connection type" hint={HOST_KINDS.find((k) => k.value === draft.kind)?.hint}>
            <select className="input" value={draft.kind} onChange={(e) => setDraft({ ...draft, kind: e.target.value })}>
              {HOST_KINDS.map((kind) => (<option key={kind.value} value={kind.value}>{kind.label}</option>))}
            </select>
          </Field>
        </div>
        <Field label="Endpoint" hint={draft.kind === 'UnixSocket' ? 'unix:///var/run/docker.sock' : 'https://remote-host:2376'}>
          <input className="input font-mono text-xs" value={draft.endpoint} onChange={(e) => setDraft({ ...draft, endpoint: e.target.value })} />
        </Field>
        <div className="flex items-center gap-2"><Toggle checked={draft.enabled} onChange={(value) => setDraft({ ...draft, enabled: value })} label="Enabled" /><span className="text-sm">Enabled</span></div>

        {needsCerts && (
          <div className="space-y-2 rounded-lg border border-ink-700 bg-ink-900/50 p-3">
            <div className="flex items-center gap-1.5 text-sm font-medium">
              mTLS certificates
              <InfoTip label="mTLS certificates">
                Remote Docker hosts must authenticate with a client certificate signed by a CA the remote
                daemon trusts. Paste the PEM blocks here. The <strong>Generate agent</strong> flow creates
                them for you and pre-fills this form.
              </InfoTip>
            </div>
            <p className="text-[11px] text-slate-400">Paste PEM blocks (BEGIN CERTIFICATE / BEGIN … PRIVATE KEY). Leave a field blank to keep the saved certificate.</p>
            <Field label="Client certificate (PEM)">
              <textarea className="input h-20 font-mono text-[10px]" value={certs.clientCertPem} onChange={(e) => setCerts({ ...certs, clientCertPem: e.target.value })} spellCheck={false} />
            </Field>
            <Field label="Client key (PEM)">
              <textarea className="input h-20 font-mono text-[10px]" value={certs.clientKeyPem} onChange={(e) => setCerts({ ...certs, clientKeyPem: e.target.value })} spellCheck={false} />
            </Field>
            <Field label="CA certificate (PEM)">
              <textarea className="input h-20 font-mono text-[10px]" value={certs.caCertPem} onChange={(e) => setCerts({ ...certs, caCertPem: e.target.value })} spellCheck={false} />
            </Field>
          </div>
        )}

        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Wake-on-LAN MAC" hint="e.g. AA:BB:CC:DD:EE:FF"><input className="input font-mono text-xs" value={draft.wakeOnLanMac} onChange={(e) => setDraft({ ...draft, wakeOnLanMac: e.target.value })} /></Field>
          <Field label="WoL broadcast" hint="Defaults to 255.255.255.255"><input className="input font-mono text-xs" value={draft.wakeOnLanBroadcast ?? ''} onChange={(e) => setDraft({ ...draft, wakeOnLanBroadcast: e.target.value })} /></Field>
        </div>
        <div className="flex justify-end gap-2 pt-1">
          <button className="btn-ghost" onClick={onClose}>Cancel</button>
          <button
            className="btn-primary"
            disabled={!draft.name.trim() || !draft.endpoint.trim()}
            onClick={async () => {
              try {
                await api.saveHost({
                  id: draft.id,
                  name: draft.name,
                  endpoint: draft.endpoint,
                  kind: draft.kind,
                  enabled: draft.enabled,
                  wakeOnLanMac: draft.wakeOnLanMac,
                  wakeOnLanBroadcast: draft.wakeOnLanBroadcast,
                  ...(needsCerts
                    ? {
                        clientCertPem: certs.clientCertPem || undefined,
                        clientKeyPem: certs.clientKeyPem || undefined,
                        caCertPem: certs.caCertPem || undefined
                      }
                    : {})
                });
                notify(isNew ? 'Host added' : 'Host saved', 'success');
                onSaved();
              } catch (error) {
                notify((error as Error).message, 'error');
              }
            }}
          >
            Save
          </button>
        </div>
      </div>
    </Modal>
  );
}

type NotificationProviderId = 'Telegram' | 'Ntfy' | 'Gotify' | 'Discord' | 'Slack' | 'GenericHmac';

interface NotificationProviderMeta {
  id: NotificationProviderId;
  label: string;
  tagline: string;
  urlLabel: string;
  urlPlaceholder: string;
  secretLabel?: string;
  secretPlaceholder?: string;
  steps: string[];
}

const NOTIFICATION_PROVIDERS: NotificationProviderMeta[] = [
  {
    id: 'Telegram',
    label: 'Telegram',
    tagline: 'Instant mobile & desktop push via a Telegram bot',
    urlLabel: 'Bot Token',
    urlPlaceholder: '123456789:AAHxxxxxxxxxxxxxxxxxxxxxxxxxxxxx',
    steps: [
      'Open Telegram, message @BotFather, run /newbot, and copy the Bot Token.',
      'Open your new bot in Telegram and tap Start so it is allowed to message you.',
      'Get your numeric Chat ID from @userinfobot (or a group ID starting with -100), paste both below, Save, and click Test.'
    ]
  },
  {
    id: 'Ntfy',
    label: 'ntfy',
    tagline: 'Open-source push to phones & browsers (ntfy.sh or self-hosted)',
    urlLabel: 'Topic URL',
    urlPlaceholder: 'https://ntfy.sh/my-dockmanager-alerts',
    secretLabel: 'Access Token (optional)',
    secretPlaceholder: 'tk_... (only for protected topics)',
    steps: [
      'Pick a hard-to-guess topic name on ntfy.sh or your self-hosted ntfy server.',
      'Subscribe to that topic in the ntfy mobile/web app, then paste the full topic URL below.'
    ]
  },
  {
    id: 'Gotify',
    label: 'Gotify',
    tagline: 'Self-hosted Android & web push server',
    urlLabel: 'Gotify Message URL',
    urlPlaceholder: 'https://gotify.example.com/message',
    secretLabel: 'Application Token',
    secretPlaceholder: 'Axxxxxxxxxxxxxx',
    steps: [
      'In Gotify, create a new Application under Apps and copy its token.',
      'Enter your Gotify /message endpoint URL and paste the token in Application Token.'
    ]
  },
  {
    id: 'Discord',
    label: 'Discord',
    tagline: 'Rich embed alerts into any Discord channel',
    urlLabel: 'Discord Webhook URL',
    urlPlaceholder: 'https://discord.com/api/webhooks/123456789/abcdef...',
    steps: [
      'In Discord, open Channel Settings → Integrations → Webhooks → New Webhook.',
      'Click Copy Webhook URL and paste it below.'
    ]
  },
  {
    id: 'Slack',
    label: 'Slack',
    tagline: 'Channel notifications via Slack Incoming Webhooks',
    urlLabel: 'Slack Webhook URL',
    urlPlaceholder: 'https://hooks.slack.com/services/T000/B000/XXXX',
    steps: [
      'Create an Incoming Webhook in your Slack workspace app settings.',
      'Copy the generated https://hooks.slack.com/services/... URL and paste it below.'
    ]
  },
  {
    id: 'GenericHmac',
    label: 'Generic Webhook',
    tagline: 'JSON POST signed with X-Hub-Signature-256',
    urlLabel: 'Endpoint URL',
    urlPlaceholder: 'https://hooks.example.com/dockmanager',
    secretLabel: 'HMAC Signing Secret (optional)',
    secretPlaceholder: 'Shared secret for X-Hub-Signature-256',
    steps: [
      'Enter any HTTPS/HTTP endpoint that accepts JSON POST payloads.',
      'Optionally set a signing secret to verify payloads via the X-Hub-Signature-256 header.'
    ]
  }
];

interface NotificationEventMeta {
  id: string;
  label: string;
  desc: string;
}

const NOTIFICATION_EVENT_GROUPS: { group: string; events: NotificationEventMeta[] }[] = [
  {
    group: 'Uptime & Health',
    events: [
      { id: 'app.down', label: 'App Down', desc: 'Portal app failed health check' },
      { id: 'app.recovered', label: 'App Recovered', desc: 'Portal app came back online' },
      { id: 'host.alert', label: 'Host Alert', desc: 'CPU, memory, or disk threshold crossed' },
      { id: 'cve.alert', label: 'CVE Alert', desc: 'New container image vulnerability found' }
    ]
  },
  {
    group: 'Stacks & Updates',
    events: [
      { id: 'stack.deploy', label: 'Stack Deployed', desc: 'Compose stack deployed or redeployed' },
      { id: 'stack.update', label: 'Stack Updated', desc: 'Stack images pulled and updated' },
      { id: 'stack.rollback', label: 'Stack Rolled Back', desc: 'Stack restored to a previous revision' },
      { id: 'system.self_update', label: 'Self-Update', desc: 'DockManager update started' }
    ]
  },
  {
    group: 'Backups',
    events: [
      { id: 'backup.completed', label: 'Backup Completed', desc: 'Scheduled backup succeeded' },
      { id: 'backup.failed', label: 'Backup Failed', desc: 'Scheduled backup encountered an error' }
    ]
  },
  {
    group: 'Security, Vault & Access',
    events: [
      { id: 'user.pending', label: 'User Pending', desc: 'New user waiting for admin approval' },
      { id: 'session.revoke', label: 'Session Revoked', desc: 'User session forcibly signed out' },
      { id: 'rbac.change', label: 'RBAC Changed', desc: 'Role or team permissions modified' },
      { id: 'vault.secret.reveal', label: 'Secret Revealed', desc: 'Vault secret value was viewed' },
      { id: 'vault.secret.delete', label: 'Secret Deleted', desc: 'Vault secret was deleted' },
      { id: 'vault.secret.expiring', label: 'Secret Expiring', desc: 'Vault secret approaching expiry' },
      { id: 'vault.container.fetch_denied', label: 'Fetch Denied', desc: 'Container secret fetch rejected' },
      { id: 'vault.backup.export', label: 'Vault Exported', desc: 'Encrypted vault backup exported' }
    ]
  }
];

const ALL_NOTIFICATION_EVENTS = NOTIFICATION_EVENT_GROUPS.flatMap((g) => g.events.map((e) => e.id));
const RECOMMENDED_NOTIFICATION_EVENTS = [
  'app.down',
  'app.recovered',
  'host.alert',
  'cve.alert',
  'backup.failed',
  'stack.deploy',
  'stack.update',
  'stack.rollback',
  'system.self_update',
  'user.pending',
  'vault.secret.expiring'
];

function extractTelegramToken(url: string): string {
  const m = url.match(/api\.telegram\.org\/bot([^/]+)/i);
  return m ? m[1] : url;
}

function maskWebhookEndpoint(hook: WebhookInfo): string {
  if (hook.kind === 'Telegram') {
    return hook.chatId ? `Telegram chat ${hook.chatId}` : 'Telegram bot (missing Chat ID)';
  }
  try {
    const u = new URL(hook.url);
    return `${u.origin}${u.pathname.length > 28 ? `${u.pathname.slice(0, 28)}…` : u.pathname}`;
  } catch {
    return hook.url;
  }
}

interface DevicePushPrefs {
  enabled: boolean;
  events: string[];
  onlyWhenHidden: boolean;
}

const DEFAULT_DEVICE_PUSH_PREFS: DevicePushPrefs = {
  enabled: false,
  events: [...RECOMMENDED_NOTIFICATION_EVENTS],
  onlyWhenHidden: false
};

async function showBrowserPushNotification(title: string, body: string, tag?: string): Promise<boolean> {
  if (typeof window === 'undefined' || !('Notification' in window) || Notification.permission !== 'granted') {
    return false;
  }
  const options: NotificationOptions = {
    body,
    icon: '/icon-192.png',
    badge: '/icon-192.png',
    tag: tag || 'ehdm-push'
  };
  try {
    if ('serviceWorker' in navigator) {
      const reg = await navigator.serviceWorker.getRegistration();
      if (reg?.showNotification) {
        await reg.showNotification(title, options);
        return true;
      }
    }
  } catch {
    /* fall back to Window Notification */
  }
  try {
    new Notification(title, options);
    return true;
  } catch {
    return false;
  }
}

function DevicePushCard({ notify }: { notify: Notify }) {
  const supported = typeof window !== 'undefined' && 'Notification' in window;
  const [permission, setPermission] = useState<NotificationPermission>(
    supported ? Notification.permission : 'denied'
  );
  const [prefs, setPrefs] = usePersistentState<DevicePushPrefs>('ehdm.push.device', DEFAULT_DEVICE_PUSH_PREFS);
  const [testing, setTesting] = useState(false);

  const selectedSet = useMemo(() => new Set(prefs.events), [prefs.events]);
  const isActive = supported && prefs.enabled && permission === 'granted';

  const handleToggle = async (next: boolean) => {
    if (!supported) {
      notify('This browser does not support native push notifications.', 'error');
      return;
    }
    if (!next) {
      setPrefs({ ...prefs, enabled: false });
      notify('App push notifications paused on this device', 'info');
      return;
    }
    let perm = Notification.permission;
    if (perm === 'default') {
      try {
        perm = await Notification.requestPermission();
      } catch {
        perm = 'denied';
      }
    }
    setPermission(perm);
    if (perm !== 'granted') {
      setPrefs({ ...prefs, enabled: false });
      notify('Browser blocked notifications — allow notifications for this site in browser settings.', 'error');
      return;
    }
    setPrefs({ ...prefs, enabled: true });
    notify('App push notifications enabled on this device!', 'success');
  };

  const handleTest = async () => {
    if (!supported) return;
    let perm = Notification.permission;
    if (perm === 'default') {
      perm = await Notification.requestPermission();
      setPermission(perm);
    }
    if (perm !== 'granted') {
      notify('Please allow notifications in your browser first.', 'error');
      return;
    }
    setTesting(true);
    try {
      const ok = await showBrowserPushNotification(
        'eh.DockManager Test Push',
        'App push notifications are working on this device.',
        'ehdm-test'
      );
      if (ok) notify('Test push notification sent to this device', 'success');
      else notify('Could not display browser notification — check OS Do Not Disturb / site permissions.', 'error');
    } finally {
      setTesting(false);
    }
  };

  const toggleEvent = (eventId: string) => {
    const next = new Set(prefs.events);
    if (next.has(eventId)) next.delete(eventId);
    else next.add(eventId);
    setPrefs({ ...prefs, events: [...next] });
  };

  return (
    <Section
      title="This Device — App Push Notifications"
      info="Native OS, desktop, and installed PWA notifications directly from DockManager — no Telegram bot or external server needed."
      actions={
        <div className="flex flex-wrap items-center gap-2">
          <span
            className={classNames(
              'badge border text-[11px]',
              isActive
                ? 'border-emerald-500/35 bg-emerald-500/15 text-emerald-300'
                : permission === 'denied' && supported
                  ? 'border-rose-500/35 bg-rose-500/15 text-rose-300'
                  : 'border-ink-700 bg-ink-800 text-slate-300'
            )}
          >
            {!supported
              ? 'Not supported'
              : permission === 'denied'
                ? 'Blocked in browser'
                : isActive
                  ? 'Active on this device'
                  : 'Off'}
          </span>
          <button
            type="button"
            className="btn-ghost px-2.5 py-1 text-xs"
            disabled={!supported || testing}
            onClick={() => void handleTest()}
          >
            <Icon name="send" className="h-3.5 w-3.5" /> {testing ? 'Sending…' : 'Test push'}
          </button>
        </div>
      }
    >
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-ink-800 bg-ink-900/50 p-3">
          <label className="flex cursor-pointer items-center gap-2.5 text-sm">
            <Toggle checked={isActive} onChange={(v) => void handleToggle(v)} label="Enable app push notifications on this device" />
            <span>
              <span className="font-semibold text-slate-100">Enable push notifications on this device</span>
              <span className="block text-[11px] text-slate-400">
                Works in this browser and installed PWA while open or in the background. For alerts when the browser is closed, add Telegram or ntfy below.
              </span>
            </span>
          </label>
          <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-300">
            <Toggle
              checked={prefs.onlyWhenHidden}
              onChange={(v) => setPrefs({ ...prefs, onlyWhenHidden: v })}
              label="Only notify in background"
            />
            <span>Only when tab is in background</span>
          </label>
        </div>

        {permission === 'denied' && supported && (
          <Callout tone="warn" title="Notifications blocked by browser">
            Click the lock/site-settings icon next to the URL bar, set Notifications to <strong>Allow</strong>, and reload this page.
          </Callout>
        )}

        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span className="text-xs font-semibold uppercase tracking-wide text-slate-400">Events pushed to this device</span>
              <span className="badge border border-ink-700 bg-ink-800 text-[11px] text-slate-200">
                {selectedSet.size} / {ALL_NOTIFICATION_EVENTS.length}
              </span>
            </div>
            <div className="flex flex-wrap gap-1.5">
              <button type="button" className="btn-ghost px-2 py-1 text-xs" onClick={() => setPrefs({ ...prefs, events: [...RECOMMENDED_NOTIFICATION_EVENTS] })}>
                Recommended
              </button>
              <button type="button" className="btn-ghost px-2 py-1 text-xs" onClick={() => setPrefs({ ...prefs, events: [...ALL_NOTIFICATION_EVENTS] })}>
                Select all
              </button>
              <button type="button" className="btn-ghost px-2 py-1 text-xs" onClick={() => setPrefs({ ...prefs, events: [] })}>
                Clear
              </button>
            </div>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {NOTIFICATION_EVENT_GROUPS.flatMap((g) => g.events).map((ev) => {
              const checked = selectedSet.has(ev.id);
              return (
                <button
                  key={ev.id}
                  type="button"
                  onClick={() => toggleEvent(ev.id)}
                  title={ev.desc}
                  className={classNames(
                    'inline-flex items-center gap-1.5 rounded-lg border px-2 py-1 text-xs transition-colors',
                    checked
                      ? 'border-accent-soft/60 bg-accent-soft/15 text-slate-100'
                      : 'border-ink-800 bg-ink-950/40 text-slate-400 hover:border-ink-700 hover:text-slate-200'
                  )}
                >
                  {checked && <Icon name="check" className="h-3 w-3 text-accent-soft" />}
                  <span>{ev.label}</span>
                </button>
              );
            })}
          </div>
        </div>
      </div>
    </Section>
  );
}

function WebhookManager({ webhooks, reload, notify }: { webhooks: WebhookInfo[]; reload: () => void; notify: Notify }) {
  const emptyDraft = {
    id: 0,
    name: '',
    kind: 'Telegram' as NotificationProviderId,
    url: '',
    chatId: '',
    secret: '',
    enabled: true,
    events: RECOMMENDED_NOTIFICATION_EVENTS
  };

  const [draft, setDraft] = useState(emptyDraft);
  const [editingHasSecret, setEditingHasSecret] = useState(false);
  const [saving, setSaving] = useState(false);
  const [testingId, setTestingId] = useState<number | null>(null);
  const [togglingId, setTogglingId] = useState<number | null>(null);

  const provider = NOTIFICATION_PROVIDERS.find((p) => p.id === draft.kind) ?? NOTIFICATION_PROVIDERS[0];
  const selectedSet = useMemo(() => new Set(draft.events), [draft.events]);

  const toggleEvent = (eventId: string) => {
    setDraft((prev) => {
      const next = new Set(prev.events);
      if (next.has(eventId)) next.delete(eventId);
      else next.add(eventId);
      return { ...prev, events: [...next] };
    });
  };

  const startEdit = (hook: WebhookInfo) => {
    const parsedEvents = hook.events.trim() === '*'
      ? [...ALL_NOTIFICATION_EVENTS]
      : hook.events.split(',').map((s) => s.trim()).filter(Boolean);
    const kind = (NOTIFICATION_PROVIDERS.some((p) => p.id === hook.kind) ? hook.kind : 'GenericHmac') as NotificationProviderId;
    setDraft({
      id: hook.id,
      name: hook.name,
      kind,
      url: kind === 'Telegram' ? extractTelegramToken(hook.url) : hook.url,
      chatId: hook.chatId ?? '',
      secret: '',
      enabled: hook.enabled,
      events: parsedEvents.length > 0 ? parsedEvents : [...RECOMMENDED_NOTIFICATION_EVENTS]
    });
    setEditingHasSecret(hook.hasSecret);
  };

  const resetForm = () => {
    setDraft(emptyDraft);
    setEditingHasSecret(false);
  };

  const handleSave = async () => {
    const rawUrl = draft.url.trim();
    if (!rawUrl) {
      notify(draft.kind === 'Telegram' ? 'Please enter your Telegram Bot Token.' : `Please enter the ${provider.urlLabel}.`, 'error');
      return;
    }
    if (draft.kind === 'Telegram' && !draft.chatId.trim()) {
      notify('Please enter your Telegram Chat ID so the bot knows where to send messages.', 'error');
      return;
    }
    if (draft.events.length === 0) {
      notify('Select at least one event to push.', 'error');
      return;
    }

    let finalUrl = rawUrl;
    if (draft.kind === 'Telegram') {
      if (!/^https?:\/\//i.test(rawUrl)) {
        const cleanToken = rawUrl.replace(/^bot/i, '');
        finalUrl = `https://api.telegram.org/bot${cleanToken}`;
      }
    }

    const finalName = draft.name.trim() || `${provider.label} Alerts`;
    setSaving(true);
    try {
      await api.saveWebhook({
        id: draft.id > 0 ? draft.id : undefined,
        name: finalName,
        kind: draft.kind,
        url: finalUrl,
        chatId: draft.kind === 'Telegram' ? draft.chatId.trim() : (draft.chatId.trim() || undefined),
        secret: draft.secret.trim() || undefined,
        enabled: draft.enabled,
        events: draft.events.length === ALL_NOTIFICATION_EVENTS.length ? '*' : draft.events.join(',')
      });
      notify(draft.id > 0 ? 'Notification channel updated' : 'Notification channel saved — click Test to verify!', 'success');
      resetForm();
      reload();
    } catch (error) {
      notify((error as Error).message, 'error');
    } finally {
      setSaving(false);
    }
  };

  const handleToggleEnabled = async (hook: WebhookInfo) => {
    setTogglingId(hook.id);
    try {
      await api.saveWebhook({
        id: hook.id,
        name: hook.name,
        kind: hook.kind,
        url: hook.url,
        chatId: hook.chatId ?? undefined,
        enabled: !hook.enabled,
        events: hook.events
      });
      notify(`${hook.name} ${hook.enabled ? 'paused' : 'enabled'}`, 'info');
      reload();
    } catch (error) {
      notify((error as Error).message, 'error');
    } finally {
      setTogglingId(null);
    }
  };

  const handleTest = async (hook: WebhookInfo) => {
    setTestingId(hook.id);
    try {
      const res = await api.testWebhook(hook.id);
      const ok = /ok|200/i.test(res.lastStatus ?? '');
      notify(`${hook.name}: ${res.lastStatus || 'Test sent'}`, ok ? 'success' : 'error');
      reload();
    } catch (error) {
      notify((error as Error).message, 'error');
    } finally {
      setTestingId(null);
    }
  };

  return (
    <div className="space-y-4">
      <DevicePushCard notify={notify} />

      <Section
        title="External Notification Channels (Telegram, ntfy, Gotify, Discord, Slack)"
        info="Configure Telegram, ntfy, Gotify, Discord, Slack, or Generic HMAC webhooks to receive instant push notifications for DockManager events."
      >
        <div className="space-y-2.5">
          {webhooks.map((hook) => {
            const isAll = hook.events.trim() === '*';
            const evList = isAll ? ALL_NOTIFICATION_EVENTS : hook.events.split(',').map((s) => s.trim()).filter(Boolean);
            const statusOk = hook.lastStatus && /ok|200/i.test(hook.lastStatus);
            return (
              <div
                key={hook.id}
                className={classNames(
                  'rounded-xl border p-3 transition-colors',
                  hook.enabled
                    ? 'border-ink-800 bg-ink-900/50'
                    : 'border-ink-800/60 bg-ink-950/40 opacity-75'
                )}
              >
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <Icon name="bell" className={classNames('h-4 w-4 shrink-0', hook.enabled ? 'text-accent-soft' : 'text-slate-500')} />
                      <span className="font-semibold text-slate-100">{hook.name || `${hook.kind} #${hook.id}`}</span>
                      <span className="badge border border-ink-700 bg-ink-800 text-[11px] text-slate-200">{hook.kind}</span>
                      <span
                        className={classNames(
                          'badge border text-[11px]',
                          hook.enabled
                            ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                            : 'border-slate-600/40 bg-slate-800/60 text-slate-400'
                        )}
                      >
                        {hook.enabled ? 'Enabled' : 'Paused'}
                      </span>
                      {hook.lastStatus && (
                        <span
                          className={classNames(
                            'badge border text-[11px]',
                            statusOk
                              ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                              : 'border-rose-500/30 bg-rose-500/10 text-rose-300'
                          )}
                          title={hook.lastFiredAt ? `Last sent ${formatExactTimestamp(hook.lastFiredAt)}` : undefined}
                        >
                          {hook.lastStatus}
                        </span>
                      )}
                    </div>
                    <div className="text-xs text-slate-400 break-all">{maskWebhookEndpoint(hook)}</div>
                    <div className="flex flex-wrap items-center gap-1 pt-1">
                      {isAll ? (
                        <span className="badge border border-accent-soft/30 bg-accent-soft/10 text-[11px] text-accent-soft">
                          All events ({ALL_NOTIFICATION_EVENTS.length})
                        </span>
                      ) : (
                        <>
                          {evList.slice(0, 6).map((ev) => (
                            <span key={ev} className="badge border border-ink-700/80 bg-ink-800/70 text-[10px] font-mono text-slate-300">
                              {ev}
                            </span>
                          ))}
                          {evList.length > 6 && (
                            <span className="badge border border-ink-700/60 bg-ink-900 text-[10px] text-slate-400">
                              +{evList.length - 6} more
                            </span>
                          )}
                        </>
                      )}
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <button
                      type="button"
                      className="btn-ghost px-2.5 py-1 text-xs"
                      disabled={testingId === hook.id}
                      onClick={() => void handleTest(hook)}
                    >
                      <Icon name="send" className="h-3.5 w-3.5" /> {testingId === hook.id ? 'Sending…' : 'Test'}
                    </button>
                    <button
                      type="button"
                      className="btn-ghost px-2.5 py-1 text-xs"
                      onClick={() => startEdit(hook)}
                    >
                      <Icon name="pencil" className="h-3.5 w-3.5" /> Edit
                    </button>
                    <button
                      type="button"
                      className="btn-ghost px-2.5 py-1 text-xs"
                      disabled={togglingId === hook.id}
                      onClick={() => void handleToggleEnabled(hook)}
                    >
                      <Icon name={hook.enabled ? 'stopCircle' : 'play'} className="h-3.5 w-3.5" /> {hook.enabled ? 'Pause' : 'Enable'}
                    </button>
                    <ConfirmButton label="Delete" confirmLabel="Delete channel" onConfirm={() => api.deleteWebhook(hook.id).then(reload)} />
                  </div>
                </div>
              </div>
            );
          })}
          {webhooks.length === 0 && (
            <div className="rounded-xl border border-dashed border-ink-700 bg-ink-900/30 p-4 text-sm text-slate-400">
              No push notification channels configured yet. Pick a provider below (like <strong className="text-slate-200">Telegram</strong>) to start receiving instant alerts.
            </div>
          )}
        </div>
      </Section>

      <Section
        title={draft.id > 0 ? `Edit Notification Channel (#${draft.id})` : 'Add Notification Channel'}
        info="Choose a delivery provider, enter its credentials, and check the exact events you want pushed to you."
        actions={
          draft.id > 0 ? (
            <button type="button" className="btn-ghost px-2.5 py-1 text-xs" onClick={resetForm}>
              <Icon name="x" className="h-3.5 w-3.5" /> Cancel edit
            </button>
          ) : undefined
        }
      >
        <div className="space-y-4">
          {/* Step 1: Provider selection */}
          <div className="space-y-2">
            <div className="text-xs font-semibold uppercase tracking-wide text-slate-400">1. Choose provider</div>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
              {NOTIFICATION_PROVIDERS.map((p) => {
                const active = draft.kind === p.id;
                return (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => setDraft((prev) => ({ ...prev, kind: p.id }))}
                    className={classNames(
                      'flex flex-col items-start rounded-xl border px-3 py-2 text-left transition-all',
                      active
                        ? 'border-accent-soft bg-accent-soft/15 text-slate-100 shadow-sm'
                        : 'border-ink-800 bg-ink-900/50 text-slate-300 hover:border-ink-700 hover:bg-ink-900'
                    )}
                  >
                    <span className="text-sm font-semibold">{p.label}</span>
                    <span className="mt-0.5 line-clamp-2 text-[11px] leading-snug text-slate-400">{p.tagline}</span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Setup guide for selected provider */}
          <div className="rounded-xl border border-sky-500/25 bg-sky-500/5 p-3 text-xs text-slate-300">
            <div className="mb-1.5 flex items-center gap-1.5 font-semibold text-sky-300">
              <Icon name="info" className="h-3.5 w-3.5 shrink-0" /> How to set up {provider.label}
            </div>
            <ol className="list-decimal space-y-1 pl-4 text-slate-300/90">
              {provider.steps.map((step, i) => (
                <li key={i}>{step}</li>
              ))}
            </ol>
          </div>

          {/* Step 2: Provider credentials */}
          <div className="space-y-2">
            <div className="text-xs font-semibold uppercase tracking-wide text-slate-400">2. Channel details</div>
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="Channel name" hint="Friendly label shown in your list">
                <input
                  className="input w-full"
                  placeholder={`My ${provider.label} Alerts`}
                  value={draft.name}
                  onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                />
              </Field>
              <Field
                label={provider.urlLabel}
                hint={draft.kind === 'Telegram' ? 'Paste the raw token from @BotFather (full Telegram Bot API URL also works).' : undefined}
              >
                <input
                  className="input w-full font-mono text-xs"
                  type={draft.kind === 'Telegram' ? 'password' : 'text'}
                  placeholder={provider.urlPlaceholder}
                  value={draft.url}
                  onChange={(e) => setDraft({ ...draft, url: e.target.value })}
                />
              </Field>
              {draft.kind === 'Telegram' && (
                <Field label="Telegram Chat ID" hint="Your user ID (e.g. 123456789) or group/channel ID (e.g. -1001234567890).">
                  <input
                    className="input w-full font-mono text-xs"
                    placeholder="123456789"
                    value={draft.chatId}
                    onChange={(e) => setDraft({ ...draft, chatId: e.target.value })}
                  />
                </Field>
              )}
              {provider.secretLabel && (
                <Field
                  label={provider.secretLabel}
                  hint={editingHasSecret && draft.id > 0 ? 'Leave blank to keep existing saved secret.' : undefined}
                >
                  <input
                    className="input w-full font-mono text-xs"
                    type="password"
                    placeholder={editingHasSecret && draft.id > 0 ? '•••••••• (unchanged)' : provider.secretPlaceholder}
                    value={draft.secret}
                    onChange={(e) => setDraft({ ...draft, secret: e.target.value })}
                  />
                </Field>
              )}
            </div>
          </div>

          {/* Step 3: Events checklist */}
          <div className="space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="text-xs font-semibold uppercase tracking-wide text-slate-400">3. Events to push</span>
                <span className="badge border border-ink-700 bg-ink-800 text-[11px] text-slate-200">
                  {selectedSet.size} / {ALL_NOTIFICATION_EVENTS.length} selected
                </span>
              </div>
              <div className="flex flex-wrap gap-1.5">
                <button
                  type="button"
                  className="btn-ghost px-2 py-1 text-xs"
                  onClick={() => setDraft((prev) => ({ ...prev, events: [...RECOMMENDED_NOTIFICATION_EVENTS] }))}
                >
                  Recommended
                </button>
                <button
                  type="button"
                  className="btn-ghost px-2 py-1 text-xs"
                  onClick={() => setDraft((prev) => ({ ...prev, events: [...ALL_NOTIFICATION_EVENTS] }))}
                >
                  Select all
                </button>
                <button
                  type="button"
                  className="btn-ghost px-2 py-1 text-xs"
                  onClick={() => setDraft((prev) => ({ ...prev, events: [] }))}
                >
                  Clear
                </button>
              </div>
            </div>

            <div className="grid gap-3 md:grid-cols-2">
              {NOTIFICATION_EVENT_GROUPS.map((grp) => (
                <div key={grp.group} className="rounded-xl border border-ink-800 bg-ink-900/40 p-3">
                  <div className="mb-2 text-xs font-semibold text-slate-200">{grp.group}</div>
                  <div className="space-y-1.5">
                    {grp.events.map((ev) => {
                      const checked = selectedSet.has(ev.id);
                      return (
                        <button
                          key={ev.id}
                          type="button"
                          onClick={() => toggleEvent(ev.id)}
                          className={classNames(
                            'flex w-full items-start gap-2.5 rounded-lg border px-2.5 py-2 text-left transition-colors',
                            checked
                              ? 'border-accent-soft/60 bg-accent-soft/10 text-slate-100'
                              : 'border-ink-800/80 bg-ink-950/30 text-slate-400 hover:border-ink-700 hover:text-slate-200'
                          )}
                        >
                          <span
                            className={classNames(
                              'mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded border',
                              checked
                                ? 'border-accent-soft bg-accent-soft text-ink-950'
                                : 'border-ink-600 bg-ink-900'
                            )}
                          >
                            {checked && <Icon name="check" className="h-3 w-3" />}
                          </span>
                          <span className="min-w-0 flex-1">
                            <span className="flex flex-wrap items-center gap-1.5">
                              <span className="text-xs font-medium text-slate-100">{ev.label}</span>
                              <span className="font-mono text-[10px] text-slate-500">{ev.id}</span>
                            </span>
                            <span className="block text-[11px] text-slate-400">{ev.desc}</span>
                          </span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-ink-800 pt-3">
            <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-300">
              <Toggle checked={draft.enabled} onChange={(v) => setDraft({ ...draft, enabled: v })} label="Channel enabled" />
              <span>Enabled immediately</span>
            </label>
            <div className="flex flex-wrap gap-2">
              {draft.id > 0 && (
                <button type="button" className="btn-ghost" onClick={resetForm}>
                  Cancel
                </button>
              )}
              <button type="button" className="btn-primary" disabled={saving} onClick={() => void handleSave()}>
                <Icon name={draft.id > 0 ? 'check' : 'plus'} className="h-4 w-4" />
                {saving ? 'Saving…' : draft.id > 0 ? 'Save changes' : `Add ${provider.label} channel`}
              </button>
            </div>
          </div>
        </div>
      </Section>
    </div>
  );
}

// ────────────────────────────────────────────────────────────────────────────
// View 8 — Users
// ────────────────────────────────────────────────────────────────────────────
const ROLES = ['Admin', 'Viewer'];

type AccessTabKey = 'users' | 'roles' | 'teams' | 'sessions' | 'sso' | 'mcp';

function AccessAndSsoView({
  notify,
  session,
  activeTab,
  onTabChange,
  onNavigate
}: {
  notify: Notify;
  session: SessionUser;
  activeTab?: string;
  onTabChange?: (tab: AccessTabKey) => void;
  onNavigate: (v: ViewKey, extra?: Partial<Omit<RouteState, 'view'>>) => void;
}) {
  const [users, setUsers] = useState<UserInfo[]>([]);
  const [pending, setPending] = useState<UserInfo[]>([]);
  const [roles, setRoles] = useState<CustomRoleInfo[]>([]);
  const [teams, setTeams] = useState<TeamInfo[]>([]);
  const [keys, setKeys] = useState<McpKeyInfo[]>([]);
  const [samlSp, setSamlSp] = useState<Record<string, unknown>>({});
  const [samlIdp, setSamlIdp] = useState<{
    enabled: boolean;
    entityId: string;
    ssoUrl: string;
    assertionLifetimeMinutes: number;
    allowedSps: { entityId: string; acsUrl: string }[];
  }>({ enabled: false, entityId: '', ssoUrl: '', assertionLifetimeMinutes: 5, allowedSps: [] });
  const [oidcTab, setOidcTab] = useState<'google' | 'microsoft'>('google');
  const [oidcGoogle, setOidcGoogle] = useState<Record<string, unknown>>({});
  const [oidcMicrosoft, setOidcMicrosoft] = useState<Record<string, unknown>>({});
  const [keyModalOpen, setKeyModalOpen] = useState(false);
  const [editingKey, setEditingKey] = useState<McpKeyInfo | null>(null);
  const [rotatedKey, setRotatedKey] = useState<{ name: string; token: string } | null>(null);
  const [loading, setLoading] = useState(true);
  const [localTab, setLocalTab] = useState<AccessTabKey>('users');
  const validTabs: readonly AccessTabKey[] = ['users', 'roles', 'teams', 'sessions', 'sso', 'mcp'];
  const tab: AccessTabKey = activeTab && (validTabs as readonly string[]).includes(activeTab)
    ? (activeTab as AccessTabKey)
    : localTab;
  const setTab = (next: AccessTabKey) => {
    setLocalTab(next);
    onTabChange?.(next);
  };
  const [search, setSearch] = useState('');
  const [roleFilter, setRoleFilter] = useState<'all' | 'Admin' | 'Viewer' | 'Disabled'>('all');
  const [addOpen, setAddOpen] = useState(false);
  const [editingUser, setEditingUser] = useState<UserInfo | null>(null);
  const [createRoleSignal, setCreateRoleSignal] = useState(0);
  const [createTeamSignal, setCreateTeamSignal] = useState(0);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [u, p, r, t] = await Promise.all([
        api.users(),
        api.pendingUsers(),
        api.rbacRoles(),
        api.rbacTeams()
      ]);
      setUsers(u);
      setPending(p);
      setRoles(r);
      setTeams(t);
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      setLoading(false);
    }
    api.mcpKeys().then(setKeys).catch(() => undefined);
    api.samlSp().then(setSamlSp).catch(() => undefined);
    api.samlIdp().then((d) => {
      const raw = d as Record<string, unknown>;
      setSamlIdp({
        enabled: Boolean(raw.enabled),
        entityId: (raw.entityId as string) ?? '',
        ssoUrl: (raw.ssoUrl as string) ?? '',
        assertionLifetimeMinutes: Number(raw.assertionLifetimeMinutes ?? 5),
        allowedSps: Array.isArray(raw.allowedSps)
          ? (raw.allowedSps as { entityId?: string; acsUrl?: string }[]).map((sp) => ({
              entityId: sp.entityId ?? '',
              acsUrl: sp.acsUrl ?? ''
            }))
          : []
      });
    }).catch(() => undefined);
    api.oidcProvider('google').then(setOidcGoogle).catch(() => undefined);
    api.oidcProvider('microsoft').then(setOidcMicrosoft).catch(() => undefined);
  }, [notify]);

  const updateKey = async (id: number, payload: { enabled?: boolean; scopes?: string }) => {
    try {
      await api.updateMcpKey(id, payload);
      notify('MCP key updated', 'success');
      void load();
    } catch (error) {
      notify((error as Error).message, 'error');
    }
  };

  const rotateKey = async (key: McpKeyInfo) => {
    try {
      const result = await api.rotateMcpKey(key.id);
      setRotatedKey({ name: result.name, token: result.token });
      void load();
    } catch (error) {
      notify((error as Error).message, 'error');
    }
  };

  useEffect(() => {
    void load();
  }, [load]);

  const roleMap = useMemo(() => new Map(roles.map((r) => [r.id, r])), [roles]);
  const teamMap = useMemo(() => new Map(teams.map((t) => [t.id, t])), [teams]);

  const userTeamIdsMap = useMemo(() => {
    const map = new Map<number, number[]>();
    for (const u of users) {
      map.set(u.id, [...(u.teamIds ?? [])]);
    }
    for (const t of teams) {
      for (const uid of t.memberIds) {
        const list = map.get(uid) ?? [];
        if (!list.includes(t.id)) list.push(t.id);
        map.set(uid, list);
      }
    }
    return map;
  }, [users, teams]);

  const setRole = async (id: number, role: string) => {
    try {
      await api.updateUser(id, { role });
      notify(`Role updated to ${role}`, 'success');
      await load();
    } catch (error) {
      notify((error as Error).message, 'error');
    }
  };

  const approvePending = async (id: number, role: 'Viewer' | 'Admin') => {
    try {
      await api.approveUser(id, role);
      notify(`User approved as ${role}`, 'success');
      await load();
    } catch (error) {
      notify((error as Error).message, 'error');
    }
  };

  const adminCount = users.filter((u) => u.role === 'Admin' && !u.disabled).length;
  const viewerCount = users.filter((u) => u.role === 'Viewer' && !u.disabled).length;
  const disabledCount = users.filter((u) => u.disabled).length;
  const customRoleCount = roles.filter((r) => !r.isBuiltIn).length;
  const builtInRoleCount = roles.filter((r) => r.isBuiltIn).length;

  const filteredUsers = useMemo(() => {
    const q = search.trim().toLowerCase();
    return users.filter((u) => {
      if (roleFilter === 'Admin' && u.role !== 'Admin') return false;
      if (roleFilter === 'Viewer' && u.role !== 'Viewer') return false;
      if (roleFilter === 'Disabled' && !u.disabled) return false;
      if (!q) return true;
      const customRoleName = u.customRoleId ? (roleMap.get(u.customRoleId)?.name ?? '') : '';
      const teamNames = (userTeamIdsMap.get(u.id) ?? []).map((tid) => teamMap.get(tid)?.name ?? '').join(' ');
      return `${u.username} ${u.email} ${u.role} ${customRoleName} ${teamNames}`.toLowerCase().includes(q);
    });
  }, [users, roleFilter, search, roleMap, userTeamIdsMap, teamMap]);

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Platform"
        title="Access & SSO"
        icon="shieldCheck"
        subtitle="Manage users, enterprise RBAC roles, teams, active sessions, OIDC/SAML SSO providers and MCP API keys."
        info="Admins have full control (*:*). Viewers default to Portal read-only unless granted additional scopes via Custom RBAC Roles or Teams. Personal Passkeys, TOTP 2FA and password live under My Account."
        actions={
          <>
            {tab === 'roles' ? (
              <button type="button" className="btn-primary text-xs" onClick={() => setCreateRoleSignal((n) => n + 1)}>
                <Icon name="plus" className="h-4 w-4" /> Create Role
              </button>
            ) : tab === 'teams' ? (
              <button type="button" className="btn-primary text-xs" onClick={() => setCreateTeamSignal((n) => n + 1)}>
                <Icon name="plus" className="h-4 w-4" /> Create Team
              </button>
            ) : tab === 'mcp' ? (
              <button type="button" className="btn-primary text-xs" onClick={() => setKeyModalOpen(true)}>
                <Icon name="plus" className="h-4 w-4" /> Create MCP Key
              </button>
            ) : (
              <button type="button" className="btn-primary text-xs" onClick={() => setAddOpen(true)}>
                <Icon name="plus" className="h-4 w-4" /> Add User
              </button>
            )}
            <button type="button" className="btn-ghost text-xs" onClick={() => onNavigate('account')}>
              <Icon name="user" className="h-4 w-4" /> My Account
            </button>
            <button type="button" className="btn-ghost text-xs" onClick={() => void load()}>
              <Icon name="refreshCw" className={classNames('h-4 w-4', loading && 'animate-spin')} /> Refresh
            </button>
          </>
        }
      />

      <div className="grid sm:grid-cols-2 lg:grid-cols-4">
        <StatTile
          label="Users"
          value={String(users.length)}
          icon="users"
          hint={`${adminCount} admin · ${viewerCount} viewer${disabledCount > 0 ? ` · ${disabledCount} disabled` : ''}`}
          onClick={() => setTab('users')}
          compact
        />
        <StatTile
          label="Pending Approvals"
          value={String(pending.length)}
          icon="clock"
          tone={pending.length > 0 ? 'warn' : 'ok'}
          hint={pending.length > 0 ? 'SSO sign-ins awaiting approval' : 'No pending accounts'}
          onClick={() => setTab('users')}
          compact
        />
        <StatTile
          label="RBAC Roles"
          value={String(roles.length)}
          icon="shieldCheck"
          hint={`${customRoleCount} custom · ${builtInRoleCount} built-in`}
          onClick={() => setTab('roles')}
          compact
        />
        <StatTile
          label="Teams & MCP Keys"
          value={`${teams.length} / ${keys.length}`}
          icon="key"
          hint={`${teams.filter((t) => Boolean(t.externalGroup)).length} SSO mapped · ${keys.filter((k) => k.enabled).length} active keys`}
          onClick={() => setTab('mcp')}
          compact
        />
      </div>

      <Tabs
        value={tab}
        onChange={setTab}
        tabs={[
          { key: 'users', label: 'Users', icon: 'users', badge: users.length },
          { key: 'roles', label: 'Roles (RBAC)', icon: 'shieldCheck', badge: roles.length },
          { key: 'teams', label: 'Teams', icon: 'layers', badge: teams.length },
          { key: 'sessions', label: 'Sessions', icon: 'keyRound' },
          { key: 'sso', label: 'SSO (OIDC & SAML)', icon: 'shield' },
          { key: 'mcp', label: 'MCP API Keys', icon: 'key', badge: keys.length }
        ]}
      />

      {tab === 'users' && (
        <div className="space-y-4">
          <div className="grid gap-3 md:grid-cols-3 md:items-end">
            {(['Admin', 'Viewer', 'Pending'] as const).map((role) => (
              <div key={role} className="card dense-card flex items-start gap-3">
                <span className="shrink-0"><RoleBadge role={role} withLabel={false} /></span>
                <div className="min-w-0 flex-1">
                  <div className="text-sm font-medium">{role}</div>
                  <div className="break-words text-[11px] text-slate-400">{roleBlurb(role)}</div>
                </div>
              </div>
            ))}
          </div>

          {pending.length > 0 && (
            <Section
              title={`Pending approvals (${pending.length})`}
              info="Accounts created by SSO sign-in are held here until an administrator assigns a role."
              className="border-amber-800/50"
            >
              <div className="space-y-2">
                {pending.map((user) => (
                  <div key={user.id} className="flex flex-col gap-2.5 rounded-lg border border-ink-800 bg-ink-900/50 p-3 text-sm sm:flex-row sm:items-center sm:justify-between">
                    <div className="flex min-w-0 flex-1 items-center gap-2.5">
                      <Icon name="clock" className="h-4 w-4 shrink-0 text-amber-300" />
                      <div className="min-w-0 flex-1">
                        <div className="truncate font-medium">{user.email || user.username}</div>
                        <div className="break-words text-[11px] text-slate-400">{user.provider} · {new Date(user.createdAt).toLocaleDateString()}</div>
                      </div>
                    </div>
                    <div className="flex flex-wrap gap-2 sm:shrink-0">
                      <button type="button" className="btn-ghost flex-1 px-2.5 py-1 text-xs sm:flex-none" onClick={() => void approvePending(user.id, 'Viewer')}>Approve as Viewer</button>
                      <button type="button" className="btn-primary flex-1 px-2.5 py-1 text-xs sm:flex-none" onClick={() => void approvePending(user.id, 'Admin')}>Approve as Admin</button>
                    </div>
                  </div>
                ))}
              </div>
            </Section>
          )}

          <Section
            title={`All users (${filteredUsers.length}${filteredUsers.length !== users.length ? ` of ${users.length}` : ''})`}
            info="Adjust base role, assign a custom RBAC role or team memberships via Edit Access, disable an account to revoke sign-in, or delete it."
            actions={
              <button type="button" className="btn-primary text-xs" onClick={() => setAddOpen(true)}>
                <Icon name="plus" className="h-3.5 w-3.5" /> Add User
              </button>
            }
          >
            <div className="mb-3 flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
              <div className="inline-flex flex-wrap gap-1 rounded-lg border border-ink-800 bg-ink-950/60 p-1 text-xs">
                {(
                  [
                    { key: 'all', label: `All (${users.length})` },
                    { key: 'Admin', label: `Admin (${users.filter((u) => u.role === 'Admin').length})` },
                    { key: 'Viewer', label: `Viewer (${users.filter((u) => u.role === 'Viewer').length})` },
                    { key: 'Disabled', label: `Disabled (${disabledCount})` }
                  ] as const
                ).map((opt) => (
                  <button
                    key={opt.key}
                    type="button"
                    onClick={() => setRoleFilter(opt.key)}
                    className={classNames(
                      'rounded-md px-2.5 py-1 text-[11px] font-medium transition-colors',
                      roleFilter === opt.key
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
                  placeholder="Search users, roles, or teams…"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  aria-label="Search users"
                />
              </div>
            </div>

            <div className="space-y-2.5">
              {filteredUsers.map((user) => {
                const isSelf = user.id === session.id;
                const customRole = user.customRoleId ? roleMap.get(user.customRoleId) : undefined;
                const userTeams = (userTeamIdsMap.get(user.id) ?? [])
                  .map((tid) => teamMap.get(tid))
                  .filter((t): t is TeamInfo => Boolean(t));

                return (
                  <div key={user.id} className="flex flex-col gap-3 rounded-xl border border-ink-800 bg-ink-900/50 p-3 xl:flex-row xl:items-center xl:justify-between">
                    <div className="flex min-w-0 flex-1 items-start gap-3">
                      <span className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-full border border-ink-700 bg-ink-850 text-slate-300"><Icon name="user" className="h-4 w-4" /></span>
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="truncate text-sm font-medium">{user.username}</span>
                          {isSelf && <span className="badge border border-ink-700 bg-ink-800 text-slate-400">you</span>}
                          {user.disabled && <span className="badge border border-red-900/60 bg-red-950/50 text-red-300">disabled</span>}
                          {user.totpEnabled && <span className="badge border border-emerald-800/60 bg-emerald-950/60 text-emerald-300">2FA</span>}
                          {(user.passkeys ?? 0) > 0 && (
                            <span className="badge border border-ink-700 bg-ink-950/70 text-slate-300">
                              {user.passkeys} passkey{user.passkeys === 1 ? '' : 's'}
                            </span>
                          )}
                          {customRole && (
                            <span className="badge border border-accent-soft/40 bg-accent-muted/30 text-accent-soft">
                              RBAC: {customRole.name}
                            </span>
                          )}
                          {userTeams.map((t) => (
                            <span key={t.id} className="badge border border-ink-700 bg-ink-950/70 text-slate-300">
                              Team: {t.name}
                            </span>
                          ))}
                        </div>
                        <div className="mt-0.5 break-words text-[11px] text-slate-400">
                          {user.email || 'no email'} · {user.provider} · last login {user.lastLoginAt ? new Date(user.lastLoginAt).toLocaleDateString() : 'never'}
                        </div>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 xl:flex xl:shrink-0 xl:flex-wrap xl:items-center">
                      <select
                        className="input w-full py-1 text-xs xl:w-28"
                        aria-label={`Role for ${user.username}`}
                        value={ROLES.includes(user.role) ? user.role : 'Viewer'}
                        disabled={isSelf}
                        onChange={(e) => void setRole(user.id, e.target.value)}
                      >
                        {ROLES.map((role) => (<option key={role} value={role}>{role}</option>))}
                      </select>
                      {roles.length > 0 && (
                        <select
                          className="input w-full py-1 text-xs xl:w-40"
                          aria-label={`Custom RBAC role for ${user.username}`}
                          value={user.customRoleId ?? ''}
                          disabled={user.role === 'Admin'}
                          title={user.role === 'Admin' ? 'Admins already receive unrestricted *:* access' : undefined}
                          onChange={async (e) => {
                            try {
                              const raw = e.target.value;
                              const crId = raw ? Number(raw) : null;
                              await api.updateUser(user.id, crId ? { customRoleId: crId } : { clearCustomRole: true });
                              notify('Custom RBAC role updated', 'success');
                              await load();
                            } catch (err) {
                              notify(err instanceof Error ? err.message : String(err), 'error');
                            }
                          }}
                        >
                          <option value="">{user.role === 'Admin' ? 'Admin (*:*)' : 'No custom role'}</option>
                          {roles.map((r) => (
                            <option key={r.id} value={r.id}>{r.name}</option>
                          ))}
                        </select>
                      )}
                      <div className="flex flex-wrap items-center justify-between gap-2 sm:col-span-2 xl:col-span-1">
                        <button
                          type="button"
                          className="btn-ghost px-2 py-1 text-xs"
                          onClick={() =>
                            setEditingUser({
                              ...user,
                              teamIds: userTeamIdsMap.get(user.id) ?? []
                            })
                          }
                        >
                          <Icon name="sliders" className="h-3.5 w-3.5" /> Edit Access
                        </button>
                        <label className="flex items-center gap-1.5 text-xs text-slate-400">
                          <Toggle
                            checked={!user.disabled}
                            onChange={async (value) => {
                              try {
                                await api.updateUser(user.id, { disabled: !value });
                                notify(!value ? `Disabled ${user.username}` : `Enabled ${user.username}`, 'info');
                                await load();
                              } catch (err) {
                                notify(err instanceof Error ? err.message : String(err), 'error');
                              }
                            }}
                            label="Enabled"
                          />
                          {user.disabled ? 'Disabled' : 'Enabled'}
                        </label>
                        {!isSelf && (
                          <ConfirmButton
                            label="Delete"
                            confirmLabel="Delete user"
                            onConfirm={async () => {
                              try {
                                await api.deleteUser(user.id);
                                notify('User deleted', 'success');
                                await load();
                              } catch (error) {
                                notify((error as Error).message, 'error');
                              }
                            }}
                          />
                        )}
                      </div>
                    </div>
                  </div>
                );
              })}
              {filteredUsers.length === 0 && (
                <div className="text-sm text-slate-400">No users match the current filter.</div>
              )}
            </div>
          </Section>
        </div>
      )}

      {tab === 'roles' && (
        <RbacRolesPanel
          roles={roles}
          users={users}
          teams={teams}
          onChanged={load}
          notify={notify}
          createSignal={createRoleSignal}
        />
      )}

      {tab === 'teams' && (
        <RbacTeamsPanel
          teams={teams}
          roles={roles}
          users={users}
          onChanged={load}
          notify={notify}
          createSignal={createTeamSignal}
        />
      )}

      {tab === 'sessions' && <AdminUserSessionsPanel users={users} notify={notify} />}

      {tab === 'sso' && (
        <div className="grid gap-4 lg:grid-cols-2">
          <Section title="Google / Microsoft OIDC" info="OAuth2 / OpenID Connect. Unknown emails are created as Pending and must be approved in Users.">
            <div className="mb-3 flex gap-1">
              <button type="button" className={oidcTab === 'google' ? 'btn-primary px-3 py-1 text-xs' : 'btn-ghost px-3 py-1 text-xs'} onClick={() => setOidcTab('google')}>Google</button>
              <button type="button" className={oidcTab === 'microsoft' ? 'btn-primary px-3 py-1 text-xs' : 'btn-ghost px-3 py-1 text-xs'} onClick={() => setOidcTab('microsoft')}>Microsoft</button>
            </div>
            {oidcTab === 'google' ? (
              <>
                <Field label="Google Client ID"><input className="input" value={(oidcGoogle.clientId as string) ?? ''} onChange={(e) => setOidcGoogle({ ...oidcGoogle, clientId: e.target.value })} /></Field>
                <Field label="Google Client Secret" className="mt-2"><input className="input" type="password" placeholder={oidcGoogle.hasSecret ? '(unchanged)' : ''} onChange={(e) => setOidcGoogle({ ...oidcGoogle, clientSecret: e.target.value })} /></Field>
                <label className="mt-2 flex items-center gap-2 text-sm">
                  <Toggle checked={Boolean(oidcGoogle.enabled)} onChange={(value) => setOidcGoogle({ ...oidcGoogle, enabled: value })} label="Google OIDC enabled" /> Enabled
                </label>
                <div className="mt-3 flex flex-wrap items-center gap-2">
                  <button className="btn-primary" onClick={async () => {
                    try { await api.saveOidcProvider('google', oidcGoogle); notify('Google OIDC saved (restart to apply)', 'success'); }
                    catch (error) { notify((error as Error).message, 'error'); }
                  }}>Save Google OIDC</button>
                  <button className="btn-ghost" onClick={async () => {
                    try {
                      const res = await api.testOidcProvider('google');
                      notify(res.ok ? `Google OIDC discovery reachable (${res.statusCode})` : (res.error || `HTTP ${res.statusCode}`), res.ok ? 'success' : 'error');
                    } catch (error) { notify((error as Error).message, 'error'); }
                  }}>Test connection</button>
                </div>
              </>
            ) : (
              <>
                <Field label="Microsoft Client ID"><input className="input" value={(oidcMicrosoft.clientId as string) ?? ''} onChange={(e) => setOidcMicrosoft({ ...oidcMicrosoft, clientId: e.target.value })} /></Field>
                <Field label="Microsoft Client Secret" className="mt-2"><input className="input" type="password" placeholder={oidcMicrosoft.hasSecret ? '(unchanged)' : ''} onChange={(e) => setOidcMicrosoft({ ...oidcMicrosoft, clientSecret: e.target.value })} /></Field>
                <Field label="Tenant ID" className="mt-2" hint="Strongly recommended: pin your Entra ID tenant GUID/domain so accounts from external tenants cannot sign in.">
                  <input className="input font-mono text-xs" placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" value={(oidcMicrosoft.tenantId as string) ?? ''} onChange={(e) => setOidcMicrosoft({ ...oidcMicrosoft, tenantId: e.target.value })} />
                </Field>
                <label className="mt-2 flex items-center gap-2 text-sm">
                  <Toggle checked={Boolean(oidcMicrosoft.enabled)} onChange={(value) => setOidcMicrosoft({ ...oidcMicrosoft, enabled: value })} label="Microsoft OIDC enabled" /> Enabled
                </label>
                <div className="mt-3 flex flex-wrap items-center gap-2">
                  <button className="btn-primary" onClick={async () => {
                    try { await api.saveOidcProvider('microsoft', oidcMicrosoft); notify('Microsoft OIDC saved (restart to apply)', 'success'); }
                    catch (error) { notify((error as Error).message, 'error'); }
                  }}>Save Microsoft OIDC</button>
                  <button className="btn-ghost" onClick={async () => {
                    try {
                      const res = await api.testOidcProvider('microsoft');
                      notify(res.ok ? `Microsoft OIDC discovery reachable (${res.statusCode})` : (res.error || `HTTP ${res.statusCode}`), res.ok ? 'success' : 'error');
                    } catch (error) { notify((error as Error).message, 'error'); }
                  }}>Test connection</button>
                </div>
              </>
            )}
          </Section>

          <Section title="SAML 2.0 Service Provider" info="Connect Microsoft Entra ID, Google Workspace, Okta or JumpCloud. Download the SP metadata to configure your IdP.">
            <Callout tone="info" title="How SAML sign-in works">
              DockManager is the <strong>Service Provider</strong> (SP): users start at DockManager, are sent to your
              identity provider, and come back with a signed assertion. Give the identity provider the{' '}
              <strong>SP metadata</strong> below, then paste the provider's <strong>IdP metadata URL</strong> here.
            </Callout>
            <Field
              label="SP Entity ID"
              className="mt-3"
              info="The unique identifier your identity provider uses for DockManager. Usually the SP metadata URL."
            >
              <input className="input font-mono text-xs" value={(samlSp.entityId as string) ?? ''} onChange={(e) => setSamlSp({ ...samlSp, entityId: e.target.value })} />
            </Field>
            <Field
              label="IdP metadata URL"
              className="mt-2"
              info="A URL the identity provider publishes with its signing certificate and SSO endpoint. DockManager fetches it to validate assertions."
            >
              <input className="input font-mono text-xs" value={(samlSp.idpMetadataUrl as string) ?? ''} onChange={(e) => setSamlSp({ ...samlSp, idpMetadataUrl: e.target.value })} placeholder="https://idp.example.com/app/metadata" />
            </Field>
            <label className="mt-2 flex items-center gap-2 text-sm">
              <Toggle checked={Boolean(samlSp.enabled)} onChange={(value) => setSamlSp({ ...samlSp, enabled: value })} label="SAML SP enabled" /> Enabled
            </label>
            <div className="mt-2 flex flex-wrap items-center gap-2">
              <a className="btn-ghost" href={api.samlMetadataUrl} target="_blank" rel="noreferrer"><Icon name="download" className="h-3.5 w-3.5" /> SP metadata</a>
            </div>
            <div className="mt-3 flex flex-wrap items-center gap-2">
              <button className="btn-primary" onClick={async () => {
                try { await api.saveSamlSp(samlSp); notify('SAML SP saved', 'success'); }
                catch (error) { notify((error as Error).message, 'error'); }
              }}>Save SAML SP</button>
              <button className="btn-ghost" onClick={async () => {
                try {
                  const res = await api.testSamlSp();
                  notify(res.ok ? `SAML IdP metadata reachable (${res.statusCode})` : (res.error || `HTTP ${res.statusCode}`), res.ok ? 'success' : 'error');
                } catch (error) { notify((error as Error).message, 'error'); }
              }}>Test connection</button>
            </div>
          </Section>

          <Section
            className="lg:col-span-2"
            title="SAML 2.0 Identity Provider"
            info="Let self-hosted apps trust DockManager as their SAML 2.0 Identity Provider. Only explicitly registered HTTPS Service Providers can receive signed assertions."
            actions={<a className="btn-ghost px-2 py-1 text-xs" href={api.samlIdpMetadataUrl} target="_blank" rel="noreferrer"><Icon name="download" className="h-3.5 w-3.5" /> IdP metadata</a>}
          >
            <label className="mb-2 flex items-center gap-2 text-sm">
              <Toggle checked={samlIdp.enabled} onChange={(value) => setSamlIdp({ ...samlIdp, enabled: value })} label="SAML IdP enabled" /> Enabled
            </label>
            <div className="grid gap-2 sm:grid-cols-2">
              <Field label="IdP Entity ID">
                <input className="input font-mono text-xs" value={samlIdp.entityId} onChange={(e) => setSamlIdp({ ...samlIdp, entityId: e.target.value })} />
              </Field>
              <Field label="Assertion lifetime (min)">
                <input className="input" type="number" min={1} max={60} value={samlIdp.assertionLifetimeMinutes} onChange={(e) => setSamlIdp({ ...samlIdp, assertionLifetimeMinutes: Number(e.target.value) || 5 })} />
              </Field>
            </div>
            <Field label="IdP SSO URL" className="mt-2">
              <input className="input font-mono text-xs" value={samlIdp.ssoUrl} onChange={(e) => setSamlIdp({ ...samlIdp, ssoUrl: e.target.value })} />
            </Field>
            <div className="mt-3">
              <div className="mb-1.5 flex items-center justify-between">
                <span className="label mb-0">Allowed Service Providers</span>
                <button
                  type="button"
                  className="btn-ghost px-2 py-1 text-xs"
                  onClick={() => setSamlIdp({ ...samlIdp, allowedSps: [...samlIdp.allowedSps, { entityId: '', acsUrl: '' }] })}
                >
                  <Icon name="plus" className="h-3.5 w-3.5" /> Add SP
                </button>
              </div>
              <div className="space-y-2">
                {samlIdp.allowedSps.map((sp, idx) => (
                  <div key={idx} className="grid gap-2 rounded-lg border border-ink-800 bg-ink-900/50 p-2 sm:grid-cols-[1fr_1fr_auto] sm:items-end">
                    <Field label="SP Entity ID">
                      <input
                        className="input font-mono text-xs"
                        placeholder="https://app.example.com/saml"
                        value={sp.entityId}
                        onChange={(e) => {
                          const next = [...samlIdp.allowedSps];
                          next[idx] = { ...next[idx], entityId: e.target.value };
                          setSamlIdp({ ...samlIdp, allowedSps: next });
                        }}
                      />
                    </Field>
                    <Field label="ACS URL (https://)">
                      <input
                        className="input font-mono text-xs"
                        placeholder="https://app.example.com/saml/acs"
                        value={sp.acsUrl}
                        onChange={(e) => {
                          const next = [...samlIdp.allowedSps];
                          next[idx] = { ...next[idx], acsUrl: e.target.value };
                          setSamlIdp({ ...samlIdp, allowedSps: next });
                        }}
                      />
                    </Field>
                    <button
                      type="button"
                      className="btn-ghost px-2 py-2 text-xs text-rose-300"
                      aria-label="Remove allowed SP"
                      onClick={() => setSamlIdp({ ...samlIdp, allowedSps: samlIdp.allowedSps.filter((_, i) => i !== idx) })}
                    >
                      <Icon name="trash" className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ))}
                {samlIdp.allowedSps.length === 0 && (
                  <div className="text-xs text-fg-muted">No Service Providers registered yet — /api/saml/idp/sso rejects all requests until at least one HTTPS SP is added.</div>
                )}
              </div>
            </div>
            <button
              className="btn-primary mt-3"
              onClick={async () => {
                try {
                  await api.saveSamlIdp(samlIdp);
                  notify('SAML IdP saved', 'success');
                } catch (error) {
                  notify((error as Error).message, 'error');
                }
              }}
            >
              Save SAML IdP
            </button>
          </Section>
        </div>
      )}

      {tab === 'mcp' && (
        <div className="space-y-4">
          <Section
            title="MCP API keys"
            info="Scoped bearer tokens (ehdm_…) for the built-in MCP server. Actions are audited and stamped as the MCP actor."
            actions={<button className="btn-primary px-2 py-1 text-xs" onClick={() => setKeyModalOpen(true)}><Icon name="plus" className="h-3.5 w-3.5" /> Create key</button>}
          >
            <Callout tone="info" title="Connect an MCP client">
              Point it at <code>https://{window.location.host}/mcp</code> with the header{' '}
              <code>Authorization: Bearer ehdm_…</code>. DockManager speaks JSON-RPC 2.0 (Streamable HTTP);
              <code>tools/list</code> returns only the tools the key's scopes allow, and users are read-only via MCP
              (Admin accounts are protected). Each key's <strong>name</strong> is what appears in the audit log, so use a
              meaningful one.
            </Callout>
            <div className="mt-3 space-y-2">
              {keys.map((key) => (
                <div key={key.id} className="rounded-lg border border-ink-800 bg-ink-900/50 p-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <Icon name="key" className="h-4 w-4 shrink-0 text-fg-muted" />
                    <span className="min-w-0 break-all text-sm font-medium">{key.name}</span>
                    {!key.enabled && <span className="badge border tone-warn">disabled</span>}
                    <code className="text-[11px] text-fg-muted">{key.prefix}…</code>
                    <span className="ml-auto flex flex-wrap items-center gap-2">
                      <label className="flex items-center gap-1.5 text-xs text-fg-muted">
                        <Toggle checked={key.enabled} onChange={(value) => updateKey(key.id, { enabled: value })} label={`Enable ${key.name}`} />
                        Enabled
                      </label>
                      <button type="button" className="btn-ghost px-2 py-1 text-xs" onClick={() => setEditingKey(key)}>
                        <Icon name="pencil" className="h-3.5 w-3.5" /> Edit
                      </button>
                      <ConfirmButton label="Rotate" confirmLabel="Rotate secret" icon="refreshCw" onConfirm={() => rotateKey(key)} />
                      <ConfirmButton label="Revoke" confirmLabel="Revoke key" onConfirm={() => api.deleteMcpKey(key.id).then(() => void load())} />
                    </span>
                  </div>
                  <div className="mt-2 flex flex-wrap gap-1">
                    {scopeChips(key.scopes).map((chip) => (
                      <span key={chip} className="badge border border-ink-700 bg-ink-800/60 break-all font-mono text-[10px] normal-case text-fg-secondary">{chip}</span>
                    ))}
                    {scopeChips(key.scopes).length === 0 && <span className="text-[11px] text-fg-muted">no scopes</span>}
                  </div>
                  <div className="mt-1 text-[10px] text-fg-muted">
                    {key.lastUsedAt ? `last used ${formatRelative(key.lastUsedAt)}` : 'never used'} · created {formatRelative(key.createdAt)}
                  </div>
                </div>
              ))}
              {keys.length === 0 && <div className="text-sm text-fg-muted">No API keys.</div>}
            </div>
          </Section>

          <Section
            title="AI Assistant, Limitations & Guardrails"
            description="Configure BYOK LLM providers, token budgets, secret redaction, and MCP tool blocklists."
            actions={
              <button type="button" className="btn-ghost text-xs" onClick={() => onNavigate('ai')}>
                <Icon name="sparkles" className="h-4 w-4 text-accent" /> Open AI &amp; Guardrails
              </button>
            }
          >
            <p className="text-xs text-fg-muted">
              Manage OpenAI, Anthropic, Gemini, OpenRouter, LiteLLM, Ollama, and Amazon Bedrock connections alongside prompt length limits and blocked MCP tools.
            </p>
          </Section>
        </div>
      )}

      {keyModalOpen && (
        <McpKeyModal onClose={() => setKeyModalOpen(false)} onSaved={() => void load()} notify={notify} />
      )}
      {editingKey && (
        <McpKeyEditModal
          keyInfo={editingKey}
          onClose={() => setEditingKey(null)}
          onSaved={() => { setEditingKey(null); void load(); }}
          notify={notify}
        />
      )}
      {rotatedKey && (
        <McpTokenModal name={rotatedKey.name} token={rotatedKey.token} onClose={() => setRotatedKey(null)} notify={notify} />
      )}

      {addOpen && (
        <AddUserModal
          roles={roles}
          teams={teams}
          onClose={() => setAddOpen(false)}
          onSaved={() => {
            setAddOpen(false);
            void load();
          }}
          notify={notify}
        />
      )}

      {editingUser && (
        <EditUserAccessModal
          user={editingUser}
          isSelf={editingUser.id === session.id}
          roles={roles}
          teams={teams}
          onClose={() => setEditingUser(null)}
          onSaved={() => {
            setEditingUser(null);
            void load();
          }}
          notify={notify}
        />
      )}
    </div>
  );
}

function AddUserModal({
  roles,
  teams,
  onClose,
  onSaved,
  notify
}: {
  roles: CustomRoleInfo[];
  teams: TeamInfo[];
  onClose: () => void;
  onSaved: () => void;
  notify: Notify;
}) {
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState('Viewer');
  const [customRoleId, setCustomRoleId] = useState<number | ''>('');
  const [teamIds, setTeamIds] = useState<number[]>([]);
  const [busy, setBusy] = useState(false);

  const create = async () => {
    if (!username.trim() || password.length < 8) {
      notify('Username and a password of at least 8 characters are required', 'error');
      return;
    }
    setBusy(true);
    try {
      await api.createUser({
        username: username.trim(),
        password,
        email: email.trim() || undefined,
        role,
        customRoleId: role !== 'Admin' && customRoleId !== '' ? Number(customRoleId) : null,
        teamIds: role !== 'Admin' ? teamIds : []
      });
      notify(`User ${username.trim()} created`, 'success');
      onSaved();
    } catch (error) {
      notify((error as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title="Add user" wide onClose={onClose}>
      <div className="max-h-[75vh] space-y-3 overflow-y-auto pr-1">
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Username" hint="Lowercase; used to sign in.">
            <input
              className="input"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="jane"
              autoComplete="off"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              inputMode="text"
            />
          </Field>
          <Field label="Email" hint="Optional; used for SSO matching and notifications.">
            <input className="input" type="email" inputMode="email" autoCapitalize="none" autoCorrect="off" spellCheck={false} value={email} onChange={(e) => setEmail(e.target.value)} placeholder="jane@example.com" />
          </Field>
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Password" hint="At least 8 characters. The user can add a passkey or TOTP afterwards.">
            <input className="input" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" />
          </Field>
          <Field label="Base Role" info="Admin manages the whole system (*:*); Viewer uses Portal + assigned Custom RBAC Role and Teams.">
            <select className="input" value={role} onChange={(e) => setRole(e.target.value)}>
              {ROLES.map((value) => (<option key={value} value={value}>{value}</option>))}
            </select>
          </Field>
        </div>

        {role !== 'Admin' && roles.length > 0 && (
          <Field label="Custom RBAC Role (optional)" hint="Grants additional granular permissions beyond Portal read-only.">
            <select
              className="input text-xs"
              value={customRoleId}
              onChange={(e) => setCustomRoleId(e.target.value ? Number(e.target.value) : '')}
            >
              <option value="">None (Portal read-only baseline)</option>
              {roles.map((r) => (
                <option key={r.id} value={r.id}>{r.name}</option>
              ))}
            </select>
          </Field>
        )}

        {role !== 'Admin' && teams.length > 0 && (
          <div className="space-y-1.5">
            <div className="text-xs font-medium text-slate-300">Assign to Teams (optional)</div>
            <div className="flex flex-wrap gap-1.5">
              {teams.map((t) => {
                const checked = teamIds.includes(t.id);
                return (
                  <label
                    key={t.id}
                    className={classNames(
                      'inline-flex max-w-full min-w-0 cursor-pointer items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs',
                      checked
                        ? 'border-accent bg-accent-muted/35 text-slate-100'
                        : 'border-ink-700 bg-ink-900/50 text-slate-300'
                    )}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() =>
                        setTeamIds((prev) => (checked ? prev.filter((x) => x !== t.id) : [...prev, t.id]))
                      }
                    />
                    <span className="truncate">{t.name}</span>
                  </label>
                );
              })}
            </div>
          </div>
        )}

        <div className="flex justify-end gap-2 border-t border-ink-800 pt-3">
          <button type="button" className="btn-ghost" onClick={onClose}>Cancel</button>
          <button type="button" className="btn-primary" disabled={busy} onClick={create}>{busy ? 'Creating…' : 'Create user'}</button>
        </div>
      </div>
    </Modal>
  );
}

function EditUserAccessModal({
  user,
  isSelf,
  roles,
  teams,
  onClose,
  onSaved,
  notify
}: {
  user: UserInfo;
  isSelf: boolean;
  roles: CustomRoleInfo[];
  teams: TeamInfo[];
  onClose: () => void;
  onSaved: () => void;
  notify: Notify;
}) {
  const [role, setRole] = useState<string>(ROLES.includes(user.role) ? user.role : 'Viewer');
  const [disabled, setDisabled] = useState(user.disabled);
  const [customRoleId, setCustomRoleId] = useState<number | ''>(user.customRoleId ?? '');
  const [teamIds, setTeamIds] = useState<number[]>(user.teamIds ?? []);
  const [busy, setBusy] = useState(false);

  const roleMap = useMemo(() => new Map(roles.map((r) => [r.id, r])), [roles]);

  const effectivePreview = useMemo(() => {
    if (disabled) return ['Account disabled — all permissions revoked'];
    if (role === 'Admin') return ['*:* (Full unrestricted Admin access)'];
    const parts = ['portal:read', 'system:read'];
    if (customRoleId !== '') {
      const cr = roleMap.get(Number(customRoleId));
      if (cr?.scopes) parts.push(...splitScopeTokens(cr.scopes));
    }
    for (const tid of teamIds) {
      const team = teams.find((t) => t.id === tid);
      if (!team) continue;
      if (team.scopes) parts.push(...splitScopeTokens(team.scopes));
      if (team.roleId) {
        const tr = roleMap.get(team.roleId);
        if (tr?.scopes) parts.push(...splitScopeTokens(tr.scopes));
      }
    }
    return Array.from(new Set(parts));
  }, [disabled, role, customRoleId, teamIds, teams, roleMap]);

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await api.updateUser(user.id, {
        role: isSelf ? undefined : role,
        disabled: isSelf ? undefined : disabled,
        customRoleId: role !== 'Admin' && customRoleId !== '' ? Number(customRoleId) : undefined,
        clearCustomRole: role === 'Admin' || customRoleId === '',
        teamIds: role !== 'Admin' ? teamIds : []
      });
      notify(`Updated access for ${user.username}`, 'success');
      onSaved();
    } catch (error) {
      notify((error as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title={`Edit Access · ${user.username}`} wide onClose={onClose}>
      <form onSubmit={save} className="space-y-4">
        <div className="rounded-lg border border-ink-800 bg-ink-900/50 px-3 py-2 text-xs text-slate-400">
          <span className="font-semibold text-slate-200">{user.username}</span>
          {user.email ? ` · ${user.email}` : ''} · {user.provider}
        </div>

        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Base Role" hint={isSelf ? 'You cannot demote your own Admin role.' : undefined}>
            <select
              className="input text-xs"
              value={role}
              disabled={isSelf}
              onChange={(e) => setRole(e.target.value)}
            >
              {ROLES.map((r) => (
                <option key={r} value={r}>{r}</option>
              ))}
            </select>
          </Field>

          <div className="flex items-end pb-1">
            <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-200">
              <Toggle
                checked={!disabled}
                onChange={(v) => {
                  if (!isSelf) setDisabled(!v);
                }}
                label="Account Enabled"
              />
              <span>{disabled ? 'Account Disabled (sign-in blocked)' : 'Account Enabled'}</span>
            </label>
          </div>
        </div>

        {role !== 'Admin' && (
          <>
            <Field label="Custom RBAC Role">
              <select
                className="input text-xs"
                value={customRoleId}
                onChange={(e) => setCustomRoleId(e.target.value ? Number(e.target.value) : '')}
              >
                <option value="">None (baseline + team scopes only)</option>
                {roles.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.name} {r.isBuiltIn ? '(Built-in)' : '(Custom)'}
                  </option>
                ))}
              </select>
            </Field>

            <div className="space-y-1.5">
              <div className="text-xs font-medium text-slate-200">Team Memberships</div>
              {teams.length === 0 ? (
                <div className="text-xs text-slate-400">No teams created yet. Create teams under the Teams tab.</div>
              ) : (
                <div className="flex flex-wrap gap-1.5">
                  {teams.map((t) => {
                    const checked = teamIds.includes(t.id);
                    return (
                      <label
                        key={t.id}
                        className={classNames(
                          'inline-flex max-w-full min-w-0 cursor-pointer items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs',
                          checked
                            ? 'border-accent bg-accent-muted/35 text-slate-100'
                            : 'border-ink-700 bg-ink-900/50 text-slate-300'
                        )}
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() =>
                            setTeamIds((prev) => (checked ? prev.filter((x) => x !== t.id) : [...prev, t.id]))
                          }
                        />
                        <span className="truncate">{t.name}</span>
                      </label>
                    );
                  })}
                </div>
              )}
            </div>
          </>
        )}

        <div className="space-y-1.5 rounded-xl border border-ink-800 bg-ink-950/60 p-3">
          <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-400">
            Effective Permissions Preview
          </div>
          <div className="flex flex-wrap gap-1">
            {effectivePreview.map((tok) => (
              <span key={tok} className="max-w-full break-all rounded border border-ink-800 bg-ink-900 px-1.5 py-0.5 font-mono text-[10px] text-accent">
                {tok}
              </span>
            ))}
          </div>
        </div>

        <div className="flex justify-end gap-2 border-t border-ink-800 pt-3">
          <button type="button" className="btn-ghost text-xs" onClick={onClose}>Cancel</button>
          <button type="submit" disabled={busy} className="btn-primary text-xs">
            <Icon name={busy ? 'loader' : 'check'} className={classNames('h-3.5 w-3.5', busy && 'animate-spin')} />
            {busy ? 'Saving…' : 'Save Access'}
          </button>
        </div>
      </form>
    </Modal>
  );
}

// ────────────────────────────────────────────────────────────────────────────
// View 9 — Security & SSO
// ────────────────────────────────────────────────────────────────────────────
type McpAction = 'list' | 'read' | 'write' | 'delete';

const MCP_ACTIONS: McpAction[] = ['list', 'read', 'write', 'delete'];

const MCP_RESOURCES: { key: string; label: string; hint: string; actions: McpAction[] }[] = [
  { key: 'stack', label: 'Stacks', hint: 'Deploy, start/stop/restart/down, edit YAML, settings, auto-update, secrets and delete.', actions: ['list', 'read', 'write', 'delete'] },
  { key: 'container', label: 'Containers', hint: 'List, inspect, start/stop/restart/pause, recreate, remove and read logs.', actions: ['list', 'read', 'write', 'delete'] },
  { key: 'exec', label: 'Exec', hint: 'Run a command inside a container.', actions: ['write'] },
  { key: 'image', label: 'Images', hint: 'List, build, tag, push, pull, remove and prune unused images.', actions: ['list', 'read', 'write', 'delete'] },
  { key: 'volume', label: 'Volumes', hint: 'List, inspect, create, remove and prune Docker volumes.', actions: ['list', 'read', 'write', 'delete'] },
  { key: 'network', label: 'Networks', hint: 'List, inspect, create, connect/disconnect containers and remove Docker networks.', actions: ['list', 'read', 'write', 'delete'] },
  { key: 'registry', label: 'Registries', hint: 'Private registry credentials.', actions: ['list', 'write', 'delete'] },
  { key: 'host', label: 'Docker hosts', hint: 'List hosts, metrics, alerts, alert rules, test connectivity, Wake-on-LAN and delete remote hosts.', actions: ['list', 'read', 'write', 'delete'] },
  { key: 'cluster', label: 'Kubernetes', hint: 'Namespaces, pods, deployments, services, scale, restart, apply manifests and deletes.', actions: ['list', 'read', 'write', 'delete'] },
  { key: 'webhook', label: 'Webhooks', hint: 'Notification targets.', actions: ['list', 'write', 'delete'] },
  { key: 'portal', label: 'Portal apps', hint: 'List, edit, hide, reorder, read proxy logs, delete and rediscover published apps.', actions: ['list', 'read', 'write', 'delete'] },
  { key: 'user', label: 'Users', hint: 'Non-admin user management (list, pending, create, update, disable only — cannot activate, approve or delete users; Admin accounts are protected).', actions: ['list', 'read', 'write'] },
  { key: 'system', label: 'System settings', hint: 'Portal hostname, LAN IP, backup/restore, ACME, self-update and certificate regeneration.', actions: ['read', 'write'] },
  { key: 'audit', label: 'Audit & events', hint: 'Read the activity log and event history.', actions: ['list', 'read'] },
  { key: 'convert', label: 'Converters', hint: 'docker run ↔ Compose ↔ Kubernetes conversion.', actions: ['read'] },
  { key: 'vault', label: 'Secret Vault (metadata & sync)', hint: 'List secret metadata and re-sync RAM mounts only (plaintext reveal and backups are blocked for MCP).', actions: ['list', 'read', 'write'] }
];

/** Turns the stored scope string back into a `resource:action` set for the editor. */
function scopesToSet(raw: string): Set<string> {
  const set = new Set<string>();
  const text = (raw ?? '').trim();
  if (!text) return set;
  for (const token of text.replace(/;/g, ',').split(',')) {
    const trimmed = token.trim();
    if (!trimmed) continue;
    if (trimmed === '*' || trimmed === '*:*') {
      for (const resource of MCP_RESOURCES) for (const action of resource.actions) set.add(`${resource.key}:${action}`);
      continue;
    }
    if (!trimmed.includes(':')) {
      const actions: McpAction[] = trimmed === 'write' ? ['write'] : ['list', 'read'];
      for (const resource of MCP_RESOURCES) for (const action of resource.actions) if (actions.includes(action)) set.add(`${resource.key}:${action}`);
      continue;
    }
    const [resource, actions] = trimmed.split(':');
    for (const action of actions.split('+')) {
      const normalized = action.trim() as McpAction;
      if (MCP_ACTIONS.includes(normalized)) set.add(`${resource}:${normalized}`);
    }
  }
  return set;
}

/** Splits a stored scope string into readable chips for the key list. */
function scopeChips(raw: string): string[] {
  const text = (raw ?? '').trim();
  if (!text) return [];
  if (text === '*' || text === '*:*') return ['*:*'];
  if (text === 'write') return ['*:write'];
  if (text === 'read') return ['*:read'];
  const entries = text.includes(';') ? text.split(';') : text.split(',');
  return entries.map((entry) => entry.trim()).filter(Boolean);
}

/** Serialises the editor set into the server's `resource:action+action;…` grammar. */
function setToScopes(set: Set<string>): string {
  const byResource = new Map<string, McpAction[]>();
  for (const entry of set) {
    const [resource, action] = entry.split(':') as [string, McpAction];
    const list = byResource.get(resource) ?? [];
    list.push(action);
    byResource.set(resource, list);
  }
  return [...byResource.entries()]
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([resource, actions]) => `${resource}:${MCP_ACTIONS.filter((action) => actions.includes(action)).join('+')}`)
    .join(';');
}

function McpKeyModal({ onClose, onSaved, notify }: { onClose: () => void; onSaved: () => void; notify: Notify }) {
  const [name, setName] = useState('');
  const [selected, setSelected] = useState<Set<string>>(
    () => new Set(['stack:list', 'stack:read', 'container:list', 'container:read'])
  );
  const [search, setSearch] = useState('');
  const [busy, setBusy] = useState(false);
  const [created, setCreated] = useState<{ name: string; token: string } | null>(null);
  const [copied, setCopied] = useState(false);
  const [wildcard, setWildcard] = useState(false);

  const scopes = wildcard ? '*:*' : setToScopes(selected);
  const filtered = MCP_RESOURCES.filter(
    (resource) => `${resource.label} ${resource.key} ${resource.hint}`.toLowerCase().includes(search.toLowerCase())
  );

  const toggle = (resource: string, action: McpAction) =>
    setSelected((prev) => {
      const next = new Set(prev);
      const key = `${resource}:${action}`;
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });

  const actionAllOn = (action: McpAction) =>
    MCP_RESOURCES.filter((resource) => resource.actions.includes(action)).every((resource) =>
      selected.has(`${resource.key}:${action}`)
    );

  const toggleAction = (action: McpAction) => {
    const on = actionAllOn(action);
    setSelected((prev) => {
      const next = new Set(prev);
      for (const resource of MCP_RESOURCES) {
        if (!resource.actions.includes(action)) continue;
        if (on) next.delete(`${resource.key}:${action}`);
        else next.add(`${resource.key}:${action}`);
      }
      return next;
    });
  };

  const preset = (kind: 'read' | 'operate' | 'full') => {
    setWildcard(false);
    const next = new Set<string>();
    for (const resource of MCP_RESOURCES) {
      if (kind === 'read') {
        if (resource.actions.includes('list')) next.add(`${resource.key}:list`);
        else if (resource.actions.includes('read')) next.add(`${resource.key}:read`);
      } else if (kind === 'operate') {
        if (resource.actions.includes('write')) next.add(`${resource.key}:write`);
        else if (resource.actions.includes('list')) next.add(`${resource.key}:list`);
      } else {
        for (const action of resource.actions) next.add(`${resource.key}:${action}`);
      }
    }
    setSelected(next);
  };

  const create = async () => {
    if (!name.trim()) {
      notify('Give the key a name', 'error');
      return;
    }
    if (selected.size === 0) {
      notify('Pick at least one permission', 'error');
      return;
    }
    setBusy(true);
    try {
      const result = await api.createMcpKey(name.trim(), scopes);
      setCreated({ name: result.name, token: result.token });
      onSaved();
    } catch (error) {
      notify((error as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };

  if (created) {
    return (
      <Modal title={`MCP key “${created.name}” created`} onClose={onClose}>
        <Callout tone="warn" title="Copy this token now — it is shown only once">
          Store it in your MCP client configuration. DockManager keeps only a hash; if you lose it, revoke the
          key and create a new one.
        </Callout>
        <div className="mt-3 rounded-lg border border-ink-700 bg-ink-950 p-3">
          <code className="block break-all font-mono text-xs text-emerald-300">{created.token}</code>
        </div>
        <div className="mt-3 flex flex-wrap items-center justify-end gap-2">
          <button
            className="btn-ghost"
            onClick={async () => {
              try {
                await navigator.clipboard.writeText(created.token);
                setCopied(true);
              } catch {
                notify('Copy failed — select the text and copy manually', 'error');
              }
            }}
          >
            <Icon name={copied ? 'check' : 'copy'} className="h-4 w-4" /> {copied ? 'Copied' : 'Copy'}
          </button>
          <button className="btn-primary" onClick={onClose}>OK, I saved it</button>
        </div>
      </Modal>
    );
  }

  return (
    <Modal title="Create MCP key" wide onClose={onClose}>
      <div className="space-y-3">
        <Field label="Key name" hint="A label for this token, e.g. “claude-desktop” or “ci-bot”.">
          <input className="input" value={name} onChange={(event) => setName(event.target.value)} placeholder="claude-desktop" />
        </Field>

        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs text-slate-400">Presets:</span>
          <button type="button" className="btn-ghost px-2 py-1 text-xs" onClick={() => preset('read')}>
            <Icon name="eye" className="h-3.5 w-3.5" /> Read-only
          </button>
          <button type="button" className="btn-ghost px-2 py-1 text-xs" onClick={() => preset('operate')}>
            <Icon name="sliders" className="h-3.5 w-3.5" /> Operate
          </button>
          <button type="button" className="btn-ghost px-2 py-1 text-xs" onClick={() => preset('full')}>
            <Icon name="crown" className="h-3.5 w-3.5" /> Full access
          </button>
          <label className="ml-auto flex items-center gap-2 text-[11px] text-slate-400">
            <input type="checkbox" checked={wildcard} onChange={(event) => setWildcard(event.target.checked)} />
            Unrestricted (*:*)
          </label>
          <span className="text-[11px] text-slate-400">write implies read + list · delete is separate</span>
        </div>

        <div className="relative">
          <Icon name="search" className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
          <input className="input pl-9" placeholder="Filter services…" value={search} onChange={(event) => setSearch(event.target.value)} />
        </div>

        <div className="max-h-72 overflow-y-auto rounded-lg border border-ink-800">
          <div className="sticky top-0 z-10 flex items-center gap-2 border-b border-ink-800 bg-ink-900/95 px-3 py-2 backdrop-blur">
            <span className="flex-1 text-xs font-semibold uppercase tracking-wide text-slate-400">All services</span>
            {MCP_ACTIONS.map((action) => (
              <label key={action} className="flex w-12 flex-col items-center gap-0.5 text-[10px] uppercase text-slate-400">
                <input type="checkbox" checked={actionAllOn(action)} onChange={() => toggleAction(action)} />
                {action}
              </label>
            ))}
          </div>
          {filtered.map((resource) => (
            <div key={resource.key} className="flex items-center gap-2 border-b border-ink-800/60 px-3 py-2 last:border-b-0">
              <div className="min-w-0 flex-1">
                <div className="truncate text-sm text-slate-200">{resource.label}</div>
                <div className="truncate text-[11px] text-slate-400" title={resource.hint}>{resource.hint}</div>
              </div>
              {MCP_ACTIONS.map((action) => {
                const supported = resource.actions.includes(action);
                const checked = selected.has(`${resource.key}:${action}`);
                return (
                  <label key={action} className={classNames('flex w-12 flex-col items-center gap-0.5 text-[10px] uppercase', supported ? 'text-slate-400' : 'text-slate-700')}>
                    <input
                      type="checkbox"
                      disabled={!supported}
                      checked={supported && checked}
                      onChange={() => toggle(resource.key, action)}
                      aria-label={`${action} ${resource.label}`}
                    />
                    {action}
                  </label>
                );
              })}
            </div>
          ))}
          {filtered.length === 0 && <div className="px-3 py-6 text-center text-sm text-slate-400">No services match.</div>}
        </div>

        <div>
          <div className="mb-1 flex items-center gap-2">
            <span className="label mb-0">Scopes</span>
            <InfoTip label="Scopes">
              Sent to the server as <code>resource:actions</code> grants. <code>tools/list</code> returns only the
              tools these scopes allow, and every call is checked. Use <code>*:*</code> for unrestricted access.
            </InfoTip>
            <button
              type="button"
              className="btn-ghost ml-auto px-2 py-0.5 text-[11px]"
              onClick={async () => {
                try {
                  await navigator.clipboard.writeText(scopes);
                  notify('Scopes copied', 'success');
                } catch {
                  notify('Copy failed', 'error');
                }
              }}
            >
              <Icon name="copy" className="h-3 w-3" /> Copy
            </button>
          </div>
          <code className="block break-all rounded-lg border border-ink-700 bg-ink-950 p-2 font-mono text-[11px] text-slate-300">
            {scopes || 'read'}
          </code>
        </div>

        <div className="flex justify-end gap-2 pt-1">
          <button className="btn-ghost" onClick={onClose}>Cancel</button>
          <button className="btn-primary" disabled={busy} onClick={create}>
            <Icon name="plus" className="h-4 w-4" /> {busy ? 'Creating…' : 'Create key'}
          </button>
        </div>
      </div>
    </Modal>
  );
}

/** One-time reveal of an MCP secret (used after rotating a key). */
function McpTokenModal({ name, token, onClose, notify }: { name: string; token: string; onClose: () => void; notify: Notify }) {
  const [copied, setCopied] = useState(false);
  return (
    <Modal title={`New secret for “${name}”`} onClose={onClose}>
      <Callout tone="warn" title="Copy this token now — it is shown only once">
        The previous secret for this key has stopped working. Store the new one in your MCP client configuration.
      </Callout>
      <div className="mt-3 rounded-lg border border-ink-700 bg-ink-950 p-3">
        <code className="block break-all font-mono text-xs text-emerald-300">{token}</code>
      </div>
      <div className="mt-3 flex justify-end gap-2">
        <button
          className="btn-ghost"
          onClick={async () => {
            try {
              await navigator.clipboard.writeText(token);
              setCopied(true);
            } catch {
              notify('Copy failed — select the text and copy manually', 'error');
            }
          }}
        >
          <Icon name={copied ? 'check' : 'copy'} className="h-4 w-4" /> {copied ? 'Copied' : 'Copy'}
        </button>
        <button className="btn-primary" onClick={onClose}>OK, I saved it</button>
      </div>
    </Modal>
  );
}

/** Edit an existing MCP key: rename, enable/disable and re-scope. The secret is never shown here. */
function McpKeyEditModal({
  keyInfo,
  onClose,
  onSaved,
  notify
}: {
  keyInfo: McpKeyInfo;
  onClose: () => void;
  onSaved: () => void;
  notify: Notify;
}) {
  const [name, setName] = useState(keyInfo.name);
  const [enabled, setEnabled] = useState(keyInfo.enabled);
  const [selected, setSelected] = useState<Set<string>>(() => scopesToSet(keyInfo.scopes));
  const [search, setSearch] = useState('');
  const [busy, setBusy] = useState(false);

  const scopes = setToScopes(selected);
  const filtered = MCP_RESOURCES.filter(
    (resource) => `${resource.label} ${resource.key} ${resource.hint}`.toLowerCase().includes(search.toLowerCase())
  );

  const toggle = (resource: string, action: McpAction) =>
    setSelected((prev) => {
      const next = new Set(prev);
      const key = `${resource}:${action}`;
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });

  const actionAllOn = (action: McpAction) =>
    MCP_RESOURCES.filter((resource) => resource.actions.includes(action)).every((resource) =>
      selected.has(`${resource.key}:${action}`)
    );

  const toggleAction = (action: McpAction) => {
    const on = actionAllOn(action);
    setSelected((prev) => {
      const next = new Set(prev);
      for (const resource of MCP_RESOURCES) {
        if (!resource.actions.includes(action)) continue;
        if (on) next.delete(`${resource.key}:${action}`);
        else next.add(`${resource.key}:${action}`);
      }
      return next;
    });
  };

  const save = async () => {
    if (!name.trim()) {
      notify('Give the key a name', 'error');
      return;
    }
    setBusy(true);
    try {
      await api.updateMcpKey(keyInfo.id, { name: name.trim(), enabled, scopes });
      notify('MCP key updated', 'success');
      onSaved();
    } catch (error) {
      notify((error as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title={`Edit "${keyInfo.name}"`} wide onClose={onClose}>
      <div className="max-h-[72vh] space-y-3 overflow-y-auto pr-1">
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Key name" hint="Appears in the audit log next to every action this key performs.">
            <input className="input" value={name} onChange={(event) => setName(event.target.value)} />
          </Field>
          <div className="flex items-end">
            <label className="flex items-center gap-2 text-sm">
              <Toggle checked={enabled} onChange={setEnabled} label="Enabled" /> Enabled
            </label>
          </div>
        </div>

        <div className="relative">
          <Icon name="search" className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
          <input className="input pl-9" placeholder="Filter services…" value={search} onChange={(event) => setSearch(event.target.value)} />
        </div>

        <div className="max-h-64 overflow-y-auto rounded-lg border border-ink-800">
          <div className="sticky top-0 z-10 flex items-center gap-2 border-b border-ink-800 bg-ink-900/95 px-3 py-2 backdrop-blur">
            <span className="flex-1 text-xs font-semibold uppercase tracking-wide text-slate-400">All services</span>
            {MCP_ACTIONS.map((action) => (
              <label key={action} className="flex w-12 flex-col items-center gap-0.5 text-[10px] uppercase text-slate-400">
                <input type="checkbox" checked={actionAllOn(action)} onChange={() => toggleAction(action)} aria-label={`Toggle ${action} on every service`} />
                {action}
              </label>
            ))}
          </div>
          {filtered.map((resource) => (
            <div key={resource.key} className="flex items-center gap-2 border-b border-ink-800/60 px-3 py-2 last:border-b-0">
              <div className="min-w-0 flex-1">
                <div className="truncate text-sm text-slate-200">{resource.label}</div>
                <div className="truncate text-[11px] text-slate-400">{resource.hint}</div>
              </div>
              {MCP_ACTIONS.map((action) => {
                const supported = resource.actions.includes(action);
                const checked = selected.has(`${resource.key}:${action}`);
                return (
                  <label key={action} className={classNames('flex w-12 flex-col items-center gap-0.5 text-[10px] uppercase', supported ? 'text-slate-400' : 'text-slate-700')}>
                    <input
                      type="checkbox"
                      disabled={!supported}
                      checked={supported && checked}
                      onChange={() => toggle(resource.key, action)}
                      aria-label={`${action} ${resource.label}`}
                    />
                    {action}
                  </label>
                );
              })}
            </div>
          ))}
          {filtered.length === 0 && <div className="px-3 py-6 text-center text-sm text-slate-400">No services match.</div>}
        </div>

        <div>
          <span className="label">Scopes</span>
          <code className="block break-all rounded-lg border border-ink-700 bg-ink-950 p-2 font-mono text-[11px] text-slate-300">
            {scopes || '(no permissions)'}
          </code>
        </div>

        <div className="flex justify-end gap-2 pt-1">
          <button className="btn-ghost" onClick={onClose}>Cancel</button>
          <button className="btn-primary" disabled={busy} onClick={save}>
            {busy && <Icon name="loader" className="h-3.5 w-3.5 animate-spin" />}
            {busy ? 'Saving…' : 'Save changes'}
          </button>
        </div>
      </div>
    </Modal>
  );
}

function MyAccountView({
  session,
  notify,
  onNavigate
}: {
  session: SessionUser;
  notify: Notify;
  onNavigate: (v: ViewKey, extra?: Partial<Omit<RouteState, 'view'>>) => void;
}) {
  const [passkeys, setPasskeys] = useState<PasskeyInfo[]>([]);
  const [totpSetup, setTotpSetup] = useState<{ secret: string; qrSvg: string; otpauthUri: string } | null>(null);
  const [totpCode, setTotpCode] = useState('');
  const [totpDisableOpen, setTotpDisableOpen] = useState(false);
  const [totpDisableCode, setTotpDisableCode] = useState('');
  const [curPassword, setCurPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [pwTotp, setPwTotp] = useState('');

  const load = useCallback(() => {
    api.passkeys().then(setPasskeys).catch(() => undefined);
  }, []);

  useEffect(load, [load]);

  const registerPasskey = async () => {
    try {
      const begin = await api.passkeyRegisterBegin();
      const credential = await navigator.credentials.create({ publicKey: decodeCredentialCreationOptions(begin.options) });
      if (!credential) return;
      await api.passkeyRegisterComplete(begin.flowId, encodeCredential(credential as PublicKeyCredential), 'Passkey');
      notify('Passkey registered', 'success');
      load();
    } catch (error) {
      notify((error as Error).message, 'error');
    }
  };

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Account"
        title="My Account & Security"
        icon="user"
        subtitle={`Signed in as ${session.username}${session.email ? ` · ${session.email}` : ''}`}
        info="Manage your personal password, hardware Passkeys, TOTP two-factor authentication, and active browser sessions."
        actions={
          session.role === 'Admin' ? (
            <button type="button" className="btn-ghost text-xs" onClick={() => onNavigate('access')}>
              <Icon name="shieldCheck" className="h-4 w-4" /> Access &amp; SSO
            </button>
          ) : undefined
        }
      />

      <Section title="Profile & Permissions">
        <div className="flex flex-wrap items-center gap-3">
          <span className="inline-flex h-11 w-11 shrink-0 items-center justify-center rounded-full border border-ink-700 bg-ink-900 text-fg-secondary">
            <Icon name="user" className="h-5 w-5" />
          </span>
          <div className="min-w-0 flex-1 space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="min-w-0 break-all text-sm font-semibold text-fg-primary">{session.username}</span>
              <RoleBadge role={session.role} />
              {session.customRole && <span className="badge border tone-info">Role: {session.customRole}</span>}
              {(session.teams ?? []).map((team) => (
                <span key={team} className="badge border tone-neutral">Team: {team}</span>
              ))}
            </div>
            <p className="text-xs text-fg-muted">{roleBlurb(session.role)}</p>
          </div>
        </div>
      </Section>

      <div className="grid gap-4 lg:grid-cols-2">
        <Section
          title="Passkeys (WebAuthn)"
          info="Passwordless sign-in with a fingerprint, face or hardware key. You can register several and remove them individually."
          actions={<button className="btn-primary px-2 py-1 text-xs" onClick={registerPasskey}><Icon name="plus" className="h-3.5 w-3.5" /> Register</button>}
        >
          <Callout tone="info" title="Passkeys require a trusted certificate">
            Browsers only offer passkeys on a secure origin whose TLS certificate is valid — a
            self-signed warning blocks <code>navigator.credentials</code>. Open this portal by its
            hostname (not an IP address), install the DockManager root CA on the device
            (<a className="text-accent underline decoration-accent/40 underline-offset-2 hover:decoration-accent" href={api.sslDownloadUrl}>download ca.crt</a>),
            then reload before registering.
          </Callout>
          <div className="mt-3 space-y-1">
            {passkeys.map((passkey) => (
              <div key={passkey.id} className="flex flex-wrap items-center gap-2 rounded-lg border border-ink-800 bg-ink-900/50 p-2 text-sm">
                <div className="flex min-w-0 flex-1 items-center gap-2">
                  <Icon name="key" className="h-4 w-4 shrink-0 text-fg-muted" />
                  <span className="min-w-0 truncate">{passkey.name}</span>
                  <span className="shrink-0 text-xs text-fg-muted">{new Date(passkey.createdAt).toLocaleDateString()}</span>
                </div>
                <ConfirmButton className="ml-auto" label="Remove" confirmLabel="Remove passkey" onConfirm={() => api.deletePasskey(passkey.id).then(load)} />
              </div>
            ))}
            {passkeys.length === 0 && <div className="text-sm text-fg-muted">No passkeys registered.</div>}
          </div>
        </Section>

        <Section
          title="TOTP authenticator"
          info="Time-based one-time codes (RFC 6238, 6 digits, 30-second period). Used as a second factor for password logins and destructive action step-up."
        >
          <div className="mb-3 text-xs text-fg-muted">
            {session.totpEnabled
              ? 'Two-factor authentication is active on your account.'
              : 'Add an authenticator app to protect sign-in and destructive operations.'}
          </div>
          <div className="flex flex-wrap gap-2">
            <button className="btn-primary" onClick={async () => { setTotpCode(''); setTotpSetup(await api.totpSetup()); }}>
              <Icon name="lock" className="h-4 w-4" /> Set up TOTP
            </button>
            <button className="btn-ghost" onClick={() => { setTotpDisableCode(''); setTotpDisableOpen(true); }}>Disable</button>
          </div>
        </Section>

        <Section
          className="lg:col-span-2"
          title="Change password"
          info="Rotate your local DockManager password. Requires your current password (and current TOTP code if 2FA is active)."
        >
          <div className="grid gap-3 md:grid-cols-3 md:items-end">
            <Field label="Current password">
              <input className="input" type="password" autoComplete="current-password" value={curPassword} onChange={(e) => setCurPassword(e.target.value)} />
            </Field>
            <Field label="New password" hint="At least 8 characters.">
              <input className="input" type="password" autoComplete="new-password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} />
            </Field>
            <Field label="TOTP code (if 2FA enabled)">
              <input className="input tracking-[0.3em]" placeholder="000000" inputMode="numeric" autoComplete="one-time-code" value={pwTotp} onChange={(e) => setPwTotp(e.target.value)} />
            </Field>
          </div>
          <button
            className="btn-primary mt-3"
            disabled={!curPassword || newPassword.length < 8}
            onClick={async () => {
              try {
                await api.changePassword(curPassword, newPassword, pwTotp.trim() || undefined);
                notify('Password updated', 'success');
                setCurPassword('');
                setNewPassword('');
                setPwTotp('');
              } catch (error) {
                notify((error as Error).message, 'error');
              }
            }}
          >
            Update password
          </button>
        </Section>
      </div>

      <MySessionsPanel notify={notify} />

      {totpDisableOpen && (
        <Modal title="Disable two-factor authentication" onClose={() => setTotpDisableOpen(false)}>
          <div className="space-y-3">
            <p className="text-xs text-fg-muted">
              Enter the current 6-digit code from your authenticator app to confirm disabling two-factor authentication.
            </p>
            <Field label="Current 6-digit code">
              <input
                className="input tracking-[0.4em]"
                placeholder="000000"
                value={totpDisableCode}
                onChange={(e) => setTotpDisableCode(e.target.value)}
                inputMode="numeric"
                autoComplete="one-time-code"
              />
            </Field>
            <div className="flex justify-end gap-2">
              <button className="btn-ghost" onClick={() => setTotpDisableOpen(false)}>Cancel</button>
              <button
                className="btn-primary"
                disabled={totpDisableCode.trim().length !== 6}
                onClick={async () => {
                  try {
                    await api.totpDisable(totpDisableCode.trim());
                    notify('TOTP disabled', 'success');
                    setTotpDisableOpen(false);
                    setTotpDisableCode('');
                  } catch (error) {
                    notify((error as Error).message, 'error');
                  }
                }}
              >
                Confirm disable
              </button>
            </div>
          </div>
        </Modal>
      )}

      {totpSetup && (
        <Modal title="Set up two-factor authentication" onClose={() => setTotpSetup(null)}>
          <div className="max-h-[70vh] space-y-3 overflow-y-auto pr-1">
            <p className="text-xs text-fg-muted">
              Scan the QR code with Google Authenticator, Microsoft Authenticator, 1Password or any RFC 6238
              app, then enter the 6-digit code it shows to finish.
            </p>
            <div
              className="mx-auto w-full max-w-[240px] overflow-hidden rounded-lg bg-white p-3 [&>svg]:h-auto [&>svg]:w-full"
              dangerouslySetInnerHTML={{ __html: totpSetup.qrSvg }}
            />
            <div>
              <div className="label">Manual entry key</div>
              <div className="break-all rounded-lg border border-ink-700 bg-ink-950 p-2 font-mono text-xs text-fg-secondary">{totpSetup.secret}</div>
            </div>
            <Field label="6-digit code" hint="Refreshes every 30 seconds.">
              <input className="input tracking-[0.4em]" placeholder="000000" value={totpCode} onChange={(e) => setTotpCode(e.target.value)} inputMode="numeric" autoComplete="one-time-code" />
            </Field>
            <div className="flex justify-end gap-2">
              <button className="btn-ghost" onClick={() => setTotpSetup(null)}>Cancel</button>
              <button className="btn-primary" disabled={totpCode.trim().length !== 6} onClick={async () => {
                try { await api.totpEnable(totpCode); notify('TOTP enabled', 'success'); setTotpSetup(null); setTotpCode(''); }
                catch (error) { notify((error as Error).message, 'error'); }
              }}>Enable two-factor</button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
}

// ────────────────────────────────────────────────────────────────────────────
// Settings & Platform Configuration
// ────────────────────────────────────────────────────────────────────────────
function certCovers(cert: CertificateInfo | undefined, domain: string): boolean {
  if (!cert || !domain) return false;
  const dns = cert.dnsNames.map((d) => d.toLowerCase());
  if (dns.includes(domain.toLowerCase())) return true;
  const parts = domain.split('.');
  if (parts.length < 2) return false;
  return dns.includes(`*.${parts.slice(1).join('.')}`);
}

/** Grouped display preferences (kept in localStorage, applied by every relevant view). */
function SelfUpdateSection({ notify }: { notify: Notify }) {
  const [status, setStatus] = useState<SelfUpdateStatus | null>(null);
  const [history, setHistory] = useState<UpdateHistoryEntry[]>([]);
  const [rollbackImages, setRollbackImages] = useState<SelfRollbackImageInfo[]>([]);
  const [enabled, setEnabled] = useState(false);
  const [interval, setInterval] = useState(1440);
  const [dailyTime, setDailyTime] = useState('04:00');
  const [schedule, setSchedule] = useState<{ day: number; time: string }[]>(DEFAULT_WEEKLY_SCHEDULE);
  const [prune, setPrune] = useState(true);
  const [keepRollbackImages, setKeepRollbackImages] = useState(2);
  const [rollbackBusy, setRollbackBusy] = useState(false);
  const [busy, setBusy] = useState<'check' | 'apply' | 'save' | null>(null);

  const syncFrom = useCallback((s: SelfUpdateStatus) => {
    setStatus(s);
    setEnabled(s.enabled);
    setInterval(s.intervalMinutes);
    setDailyTime(s.dailyTime || '04:00');
    setSchedule(s.schedule && s.schedule.length > 0 ? s.schedule : DEFAULT_WEEKLY_SCHEDULE);
    setPrune(s.pruneOldImages);
    setKeepRollbackImages(s.keepRollbackImages ?? 2);
  }, []);

  const loadHistory = useCallback(() => {
    api.selfUpdateHistory(50)
      .then((res) => {
        setHistory(res.history ?? []);
        setRollbackImages(res.rollbackImages ?? []);
      })
      .catch(() => undefined);
  }, []);

  useEffect(() => {
    api.selfUpdateStatus().then(syncFrom).catch(() => undefined);
    loadHistory();
  }, [syncFrom, loadHistory]);

  const toggleDay = (day: number) => {
    setSchedule((prev) => {
      const exists = prev.some((slot) => slot.day === day);
      if (exists) {
        if (prev.length <= 1) return prev;
        return prev.filter((slot) => slot.day !== day);
      }
      return [...prev, { day, time: '04:00' }].sort((a, b) => a.day - b.day);
    });
  };

  const checkNow = async () => {
    setBusy('check');
    try {
      const next = await api.checkSelfUpdate();
      syncFrom(next);
      loadHistory();
      if (next.lastError) notify(next.lastError, 'error');
      else notify(next.updateAvailable ? 'A new DockManager image is available' : 'DockManager is up to date', next.updateAvailable ? 'info' : 'success');
    } catch (error) {
      notify((error as Error).message, 'error');
    } finally {
      setBusy(null);
    }
  };

  const applyNow = async () => {
    setBusy('apply');
    try {
      const res = await api.applySelfUpdate();
      notify(res.message || 'Self-update started; DockManager will restart shortly.', 'success', 8000);
    } catch (error) {
      notify((error as Error).message, 'error');
    } finally {
      setBusy(null);
    }
  };

  const saveSchedule = async () => {
    setBusy('save');
    try {
      const next = await api.saveSelfUpdate({
        enabled,
        intervalMinutes: interval,
        dailyTime,
        schedule: interval === 10080 ? schedule : DEFAULT_WEEKLY_SCHEDULE,
        pruneOldImages: prune,
        keepRollbackImages
      });
      syncFrom(next);
      notify('Self-update schedule saved', 'success');
    } catch (error) {
      notify((error as Error).message, 'error');
    } finally {
      setBusy(null);
    }
  };

  return (
    <Section
      title="Self-update"
      description="Check for newer DockManager container images and update automatically or on demand."
      info="Pulls the configured DockManager image via the local Docker socket and recreates this container using a short-lived helper container from the new image. The UI reloads automatically once the new container is healthy."
    >
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-xs text-slate-300">
        {status && (
          <StatusPill
            status={!status.supported ? 'unavailable' : status.updateAvailable ? 'update available' : 'up to date'}
          />
        )}
        {status?.imageName && <span className="min-w-0">Image <code className="break-all font-mono text-slate-200">{status.imageName}</code></span>}
        <span className="text-slate-400">
          Last check:{' '}
          {status?.lastCheckedAt ? (
            <span className="text-slate-300 font-mono tabular-nums" title={status.lastCheckedAt}>
              {formatExactTimestamp(status.lastCheckedAt)} ({formatRelative(status.lastCheckedAt)})
            </span>
          ) : (
            'Never'
          )}
        </span>
        {status?.lastUpdatedAt && (
          <span className="text-slate-400" title={status.lastUpdatedAt}>
            Last updated: <span className="font-mono text-slate-300 tabular-nums">{formatExactTimestamp(status.lastUpdatedAt)}</span>
          </span>
        )}
        {status?.lastRollbackAt && (
          <span className="text-slate-400" title={status.lastRollbackAt}>
            Last rollback: <span className="font-mono text-amber-300 tabular-nums">{formatExactTimestamp(status.lastRollbackAt)}</span>
          </span>
        )}
      </div>

      {status && (
        <div className="mt-3 grid grid-cols-2 gap-2 rounded-lg border border-ink-800 bg-ink-900/40 p-2.5 text-xs sm:grid-cols-4">
          <div>
            <div className="text-[10px] uppercase tracking-wide text-slate-500">Update Existed on Last Check?</div>
            <div className="font-medium">
              {status.lastUpdateFound === true ? (
                <span className="text-amber-300">Yes (update existed)</span>
              ) : status.lastUpdateFound === false ? (
                <span className="text-emerald-300">No (already latest)</span>
              ) : (
                <span className="text-slate-400">Not checked yet</span>
              )}
            </div>
          </div>
          <div>
            <div className="text-[10px] uppercase tracking-wide text-slate-500">Previous Image Deleted?</div>
            <div className="font-medium">
              {status.lastPreviousImageDeleted === true ? (
                <span className="text-amber-300">Yes · {formatExactTimestamp(status.lastPreviousImageDeletedAt)}</span>
              ) : status.lastPreviousImageDeleted === false ? (
                <span className="text-slate-200">No (retained for rollback)</span>
              ) : (
                <span className="text-slate-400">—</span>
              )}
            </div>
          </div>
          <div>
            <div className="text-[10px] uppercase tracking-wide text-slate-500">Old Containers Policy</div>
            <div className="text-slate-200">Removed immediately after 25s health check</div>
          </div>
          <div>
            <div className="text-[10px] uppercase tracking-wide text-slate-500">Rollback Image Retention</div>
            <div className="text-slate-200">Keep last {status.keepRollbackImages ?? 2} image(s)</div>
          </div>
        </div>
      )}

      <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2">
        <div className="rounded-lg border border-ink-800 bg-ink-900/60 px-3 py-2">
          <div className="text-[10px] uppercase tracking-wide text-slate-400">Current version</div>
          <div className="mt-0.5 flex flex-wrap items-baseline gap-2">
            <code className="break-all font-mono text-sm font-semibold text-slate-100">
              {status ? `v${status.currentVersion}` : '—'}
            </code>
            {status?.currentImageId && (
              <span className="font-mono text-[11px] text-slate-400">
                {status.currentImageId.replace(/^sha256:/, '').slice(0, 12)}
              </span>
            )}
          </div>
        </div>
        <div className={classNames(
          'rounded-lg border px-3 py-2',
          status?.updateAvailable ? 'border-emerald-700/60 bg-emerald-950/30' : 'border-ink-800 bg-ink-900/60'
        )}>
          <div className="text-[10px] uppercase tracking-wide text-slate-400">
            {status?.updateAvailable ? 'New version available' : 'Latest checked version'}
          </div>
          <div className="mt-0.5 flex flex-wrap items-baseline gap-2">
            <code className={classNames(
              'break-all font-mono text-sm font-semibold',
              status?.updateAvailable ? 'text-emerald-300' : 'text-slate-200'
            )}>
              {!status
                ? '—'
                : status.updateAvailable
                  ? (status.latestVersion ? `v${status.latestVersion}` : (status.latestImageId ? status.latestImageId.replace(/^sha256:/, '').slice(0, 12) : 'new image'))
                  : status.lastCheckedAt
                    ? `v${status.latestVersion ?? status.currentVersion}`
                    : 'Not checked yet'}
            </code>
            {status?.latestImageId && (status.updateAvailable || status.lastCheckedAt) && (
              <span className="font-mono text-[11px] text-slate-400">
                {status.latestImageId.replace(/^sha256:/, '').slice(0, 12)}
              </span>
            )}
          </div>
        </div>
      </div>

      {status && !status.supported && status.unsupportedReason && (
        <div className="mt-3">
          <Callout tone="warn" title="Self-update unavailable">{status.unsupportedReason}</Callout>
        </div>
      )}

      {status?.lastError && (
        <div className="mt-3">
          <Callout tone="bad" title="Last self-update error">{status.lastError}</Callout>
        </div>
      )}

      <div className="mt-3 flex flex-wrap items-center gap-2">
        <button type="button" className="btn-ghost" disabled={busy !== null || !status?.supported} onClick={checkNow}>
          <Icon name="refreshCw" className={classNames('h-4 w-4', busy === 'check' && 'animate-spin')} /> {busy === 'check' ? 'Checking…' : 'Check for new version'}
        </button>
        {status?.updateAvailable && (
          <ConfirmButton
            tone="primary"
            icon="downloadCloud"
            label="Update now"
            confirmLabel="Confirm self-update"
            busyLabel="Updating…"
            disabled={busy !== null}
            busy={busy === 'apply'}
            onConfirm={applyNow}
          />
        )}
      </div>

      <div className="mt-4 space-y-3 border-t border-ink-800/80 pt-3">
        <div className="flex flex-col gap-3 text-sm sm:flex-row sm:flex-wrap sm:items-center sm:gap-4">
          <label className="flex items-center gap-2">
            <Toggle checked={enabled} onChange={setEnabled} label="Automatic self-update enabled" /> Automatic updates
          </label>
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-slate-300">Schedule</span>
            <select
              className="input min-w-[8.5rem] flex-1 py-1 sm:w-36 sm:flex-none"
              value={INTERVAL_PRESETS.some((p) => p.minutes === interval) ? String(interval) : 'custom'}
              aria-label="Self-update schedule interval"
              onChange={(e) => { if (e.target.value !== 'custom') setInterval(Number(e.target.value)); }}
            >
              {INTERVAL_PRESETS.map((preset) => (
                <option key={preset.minutes} value={preset.minutes}>{preset.label}</option>
              ))}
              <option value="custom">Custom…</option>
            </select>
            <div className="flex items-center gap-1.5">
              <input
                className="input w-20 py-1"
                type="number"
                min={1}
                value={interval}
                aria-label="Self-update interval in minutes"
                onChange={(e) => setInterval(Number(e.target.value))}
              />
              <span className="text-slate-400">min</span>
            </div>
          </div>
          {interval === 1440 && (
            <label className="flex items-center gap-2 text-xs text-slate-300">
              Time
              <input
                type="time"
                className="input w-28 py-1 text-xs"
                value={dailyTime}
                aria-label="Daily self-update time"
                onChange={(e) => setDailyTime(e.target.value || '04:00')}
              />
            </label>
          )}
          <label className="flex items-center gap-2">
            <Toggle checked={prune} onChange={setPrune} label="Prune old DockManager images" /> Prune old images
          </label>
          <div className="flex items-center gap-1.5" title="Number of superseded DockManager images to retain for 1-click rollback (0–10)">
            <span className="text-xs text-slate-300">Keep rollback images</span>
            <input
              type="number"
              min={0}
              max={10}
              className="input w-16 py-1 text-xs"
              aria-label="Keep DockManager rollback images"
              value={keepRollbackImages}
              onChange={(e) => setKeepRollbackImages(Math.max(0, Math.min(10, Number(e.target.value) || 0)))}
            />
          </div>
          <button type="button" className="btn-primary w-full justify-center px-3 py-1.5 text-xs sm:w-auto" disabled={busy !== null} onClick={saveSchedule}>
            {busy === 'save' && <Icon name="loader" className="h-3.5 w-3.5 animate-spin" />}
            {busy === 'save' ? 'Saving…' : 'Save schedule'}
          </button>
        </div>

        {interval === 10080 && (
          <div className="space-y-2 border-t border-ink-800/60 pt-2">
            <div className="text-xs text-slate-400">Weekly schedule (days and local run time):</div>
            <div className="flex flex-wrap gap-1.5">
              {WEEK_DAYS.map((d) => {
                const active = schedule.some((s) => s.day === d.day);
                return (
                  <button
                    key={d.day}
                    type="button"
                    onClick={() => toggleDay(d.day)}
                    aria-pressed={active}
                    className={classNames(
                      'rounded-full border px-2.5 py-1 text-xs transition-colors',
                      active
                        ? 'border-accent-soft/60 bg-accent-muted/40 text-white'
                        : 'border-ink-700 bg-ink-900/60 text-slate-400 hover:text-slate-200'
                    )}
                  >
                    {d.short}
                  </button>
                );
              })}
            </div>
            <div className="flex flex-wrap gap-2">
              {schedule.map((slot) => {
                const info = WEEK_DAYS.find((d) => d.day === slot.day);
                return (
                  <label key={slot.day} className="flex w-full items-center justify-between gap-2 rounded-lg border border-ink-800 bg-ink-950/60 px-2.5 py-1 text-xs sm:w-auto sm:justify-start">
                    <span className="text-slate-300">{info?.name ?? slot.day}</span>
                    <input
                      type="time"
                      className="input w-28 py-0.5 text-xs"
                      value={slot.time}
                      aria-label={`${info?.name ?? slot.day} self-update time`}
                      onChange={(e) => setSchedule((prev) => prev.map((s) => (s.day === slot.day ? { ...s, time: e.target.value || '04:00' } : s)))}
                    />
                  </label>
                );
              })}
            </div>
          </div>
        )}
      </div>

      <div className="mt-4 border-t border-ink-800/80 pt-3">
        <UpdateTimeline
          entries={history}
          rollbackCandidates={rollbackImages.map((img) => ({
            imageId: img.imageId,
            label: img.version ? `v${img.version}` : (img.repoTag ?? img.imageId.slice(0, 12)),
            detail: `${img.repoTag ?? ''} · ${formatBytes(img.sizeBytes)}`,
            isCurrent: img.isCurrent
          }))}
          rollbackBusy={rollbackBusy}
          onRollback={async (imageId) => {
            setRollbackBusy(true);
            try {
              const res = await api.rollbackSelfUpdate(imageId);
              notify(res.message || 'DockManager rollback started; restarting…', 'success', 8000);
            } catch (e) {
              notify((e as Error).message, 'error');
            } finally {
              setRollbackBusy(false);
            }
          }}
        />
      </div>
    </Section>
  );
}

function DisplaySettings() {
  const [portalRefresh, setPortalRefresh] = usePersistentState<number>('ehdm.refresh.portal', 30);
  const [dashboardRefresh, setDashboardRefresh] = usePersistentState<number>('ehdm.refresh.dashboard', 10);
  const [containerRefresh, setContainerRefresh] = usePersistentState<number>('ehdm.refresh.containers', 5);
  const [stackRefresh, setStackRefresh] = usePersistentState<number>('ehdm.refresh.stacks', 30);
  const [logTimestamps, setLogTimestamps] = usePersistentState<boolean>('ehdm.logs.timestamps', true);
  const [menuPrefs, setMenuPrefs] = usePersistentState<MenuIndicatorPrefs>('ehdm.menu.indicators', DEFAULT_MENU_INDICATOR_PREFS);

  return (
    <Section
      title="Display settings"
      description="Defaults for auto-refresh and log presentation. Stored in this browser only."
      info="Each view can still override its own refresh interval while you are on it; these are the defaults a new visit starts with."
    >
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div>
          <div className="label">Portal refresh</div>
          <RefreshControl value={portalRefresh} onChange={setPortalRefresh} label="Portal" />
        </div>
        <div>
          <div className="label">Dashboard refresh</div>
          <RefreshControl value={dashboardRefresh} onChange={setDashboardRefresh} label="Dashboard" />
        </div>
        <div>
          <div className="label">Containers refresh</div>
          <RefreshControl value={containerRefresh} onChange={setContainerRefresh} label="Containers" />
        </div>
        <div>
          <div className="label">Stacks refresh</div>
          <RefreshControl value={stackRefresh} onChange={setStackRefresh} label="Stacks" />
        </div>
      </div>
      <label className="mt-4 flex items-center gap-2 text-sm">
        <Toggle checked={logTimestamps} onChange={setLogTimestamps} label="Show log timestamps by default" />
        Show log timestamps by default
      </label>
      <p className="mt-1 text-[11px] text-slate-400">
        Applies to container logs and stack service logs. Turn it off for a cleaner view; you can still toggle it per session.
      </p>

      <div className="mt-5 border-t border-ink-800 pt-4">
        <div className="text-xs font-semibold uppercase tracking-wide text-slate-300">Sidebar &amp; Menu Indicators</div>
        <p className="mt-0.5 text-[11px] text-slate-400">
          Choose what appears on the main menu. Powered by existing in-memory caches with zero extra CPU or Docker load.
        </p>
        <div className="mt-3 space-y-2.5">
          <label className="flex items-start gap-2.5 text-sm">
            <Toggle
              checked={menuPrefs.stateAndIssues}
              onChange={(v) => setMenuPrefs({ ...menuPrefs, stateAndIssues: v })}
              label="State and issue badges"
            />
            <span>
              <span className="font-medium text-slate-200">State &amp; issue badges</span>
              <span className="block text-[11px] text-slate-400">
                Vault Sealed/Open, available App Updates, degraded stacks, down apps, pending users, TLS expiry, host errors &amp; high load.
              </span>
            </span>
          </label>
          <label className="flex items-start gap-2.5 text-sm">
            <Toggle
              checked={menuPrefs.counters}
              onChange={(v) => setMenuPrefs({ ...menuPrefs, counters: v })}
              label="Live item counters"
            />
            <span>
              <span className="font-medium text-slate-200">Live counters</span>
              <span className="block text-[11px] text-slate-400">
                Subtle count pills for running Containers, Compose Stacks, published Portal apps, and enabled Hosts.
              </span>
            </span>
          </label>
          <label className="flex items-start gap-2.5 text-sm">
            <Toggle
              checked={menuPrefs.liveResources}
              onChange={(v) => setMenuPrefs({ ...menuPrefs, liveResources: v })}
              label="Live host CPU percentage"
            />
            <span>
              <span className="font-medium text-slate-200">Live host CPU % on Monitor</span>
              <span className="block text-[11px] text-slate-400">
                Shows the latest host CPU percentage directly on the Monitor menu item even when load is normal.
              </span>
            </span>
          </label>
        </div>
      </div>
    </Section>
  );
}

type SettingsTabKey = 'general' | 'webhooks' | 'backup' | 'system';

function SettingsView({
  notify,
  activeTab,
  onTabChange,
  onServerDefaultsUpdated
}: {
  notify: Notify;
  activeTab?: string;
  onTabChange?: (tab: SettingsTabKey) => void;
  onServerDefaultsUpdated?: (theme: ThemeMode) => void;
}) {
  const [localTab, setLocalTab] = useState<SettingsTabKey>('general');
  const validTabs: readonly SettingsTabKey[] = ['general', 'webhooks', 'backup', 'system'];
  const tab: SettingsTabKey = activeTab && (validTabs as readonly string[]).includes(activeTab)
    ? (activeTab as SettingsTabKey)
    : localTab;
  const setTab = (next: SettingsTabKey) => {
    setLocalTab(next);
    onTabChange?.(next);
  };
  const [settings, setSettings] = useState<SystemSettings | null>(null);
  const [info, setInfo] = useState<SystemInfo | null>(null);
  const [webhooks, setWebhooks] = useState<WebhookInfo[]>([]);
  const [domain, setDomain] = useState('');
  const [lanIp, setLanIp] = useState('');
  const [auditRetentionDays, setAuditRetentionDays] = useState(90);
  const [defaultTheme, setDefaultTheme] = useState<ThemeMode>('dark');
  const [regenerate, setRegenerate] = useState(true);
  const [busy, setBusy] = useState(false);
  const [acme, setAcme] = useState<AcmeSettings | null>(null);
  const [acmeDomain, setAcmeDomain] = useState('');
  const [acmeEmail, setAcmeEmail] = useState('');
  const [acmeEnabled, setAcmeEnabled] = useState(false);
  const [acmeStaging, setAcmeStaging] = useState(false);
  const [acmeChallengeType, setAcmeChallengeType] = useState<'http-01' | 'dns-01'>('http-01');
  const [acmeDnsProvider, setAcmeDnsProvider] = useState('cloudflare');
  const [acmeDnsPropagation, setAcmeDnsPropagation] = useState(30);
  const [acmeDnsZoneId, setAcmeDnsZoneId] = useState('');
  const [acmeDnsRegion, setAcmeDnsRegion] = useState('us-east-1');
  const [acmeDnsWebhookUrl, setAcmeDnsWebhookUrl] = useState('');
  const [acmeDnsApiKey, setAcmeDnsApiKey] = useState('');
  const [acmeDnsApiSecret, setAcmeDnsApiSecret] = useState('');
  const [acmeBusy, setAcmeBusy] = useState(false);
  const [acmeMessage, setAcmeMessage] = useState<{ tone: 'ok' | 'bad' | 'warn'; text: string } | null>(null);
  const [restoreFile, setRestoreFile] = useState<File | null>(null);
  const [restorePreview, setRestorePreview] = useState<{
    entryCount: number;
    entries: string[];
    hasVaultBundle?: boolean;
    hasMasterKeyEnvelope?: boolean;
    hasPkiBundle?: boolean;
  } | null>(null);
  const [restoreBusy, setRestoreBusy] = useState(false);
  const [backupPassphrase, setBackupPassphrase] = useState('');
  const [backupIncludePki, setBackupIncludePki] = useState(false);
  const [backupDownloading, setBackupDownloading] = useState(false);
  const [restoreMode, setRestoreMode] = useState<'all' | 'vault-only'>('all');
  const [restorePassphrase, setRestorePassphrase] = useState('');

  const loadAcme = useCallback(() => {
    api.acmeSettings()
      .then((value) => {
        setAcme(value);
        setAcmeDomain(value.config.domain);
        setAcmeEmail(value.config.email);
        setAcmeEnabled(value.config.enabled);
        setAcmeStaging(value.config.useStaging);
        setAcmeChallengeType(value.config.challengeType === 'dns-01' ? 'dns-01' : 'http-01');
        setAcmeDnsProvider(value.config.dnsProvider || 'cloudflare');
        setAcmeDnsPropagation(value.config.dnsPropagationSeconds ?? 30);
        setAcmeDnsZoneId(value.config.dnsZoneId ?? '');
        setAcmeDnsRegion(value.config.dnsRegion ?? 'us-east-1');
        setAcmeDnsWebhookUrl(value.config.dnsWebhookUrl ?? '');
        setAcmeDnsApiKey('');
        setAcmeDnsApiSecret('');
      })
      .catch(() => undefined);
  }, []);

  const loadWebhooks = useCallback(() => {
    api.webhooks().then(setWebhooks).catch(() => undefined);
  }, []);

  const load = useCallback(() => {
    api.systemSettings().then((value) => {
      setSettings(value);
      setDomain(value.portalDomain);
      setLanIp(value.lanIp);
      setAuditRetentionDays(value.auditRetentionDays ?? 90);
      setDefaultTheme((value.defaultTheme as ThemeMode) ?? 'dark');
    }).catch((e) => notify((e as Error).message, 'error'));
    api.systemInfo().then(setInfo).catch(() => undefined);
    loadAcme();
    loadWebhooks();
  }, [notify, loadAcme, loadWebhooks]);

  useEffect(load, [load]);

  const saveAcmeConfig = async () => {
    setAcmeBusy(true);
    try {
      await api.saveAcme({
        enabled: acmeEnabled,
        email: acmeEmail,
        domain: acmeDomain,
        useStaging: acmeStaging,
        directoryUrl: acme?.config.directoryUrl ?? '',
        challengeType: acmeChallengeType,
        dnsProvider: acmeDnsProvider,
        dnsPropagationSeconds: acmeDnsPropagation,
        dnsZoneId: acmeDnsZoneId.trim() || null,
        dnsRegion: acmeDnsRegion.trim() || null,
        dnsWebhookUrl: acmeDnsWebhookUrl.trim() || null,
        dnsApiKey: acmeDnsApiKey.trim() || undefined,
        dnsApiSecret: acmeDnsApiSecret.trim() || undefined
      });
      notify('Let’s Encrypt settings saved', 'success');
      loadAcme();
    } catch (error) {
      notify((error as Error).message, 'error');
    } finally {
      setAcmeBusy(false);
    }
  };

  const issueAcmeCertificate = async () => {
    setAcmeBusy(true);
    setAcmeMessage({ tone: 'warn', text: 'Contacting the certificate authority… this can take up to a minute.' });
    try {
      const result = await api.issueAcme();
      if (result.ok) {
        setAcmeMessage({
          tone: 'ok',
          text: `Issued for ${result.domains.join(', ')}${result.notAfter ? ` · expires ${new Date(result.notAfter).toLocaleDateString()}` : ''}. Hot-swapped into Kestrel.`
        });
        notify('Certificate issued', 'success');
      } else {
        setAcmeMessage({ tone: 'bad', text: result.error ?? 'Issuance failed.' });
        notify('Issuance failed', 'error');
      }
      load();
    } catch (error) {
      setAcmeMessage({ tone: 'bad', text: (error as Error).message });
      notify((error as Error).message, 'error');
    } finally {
      setAcmeBusy(false);
    }
  };

  const apply = async () => {
    setBusy(true);
    try {
      const saved = await api.saveSystemSettings({
        portalDomain: domain,
        lanIp,
        regenerateCertificate: regenerate,
        auditRetentionDays,
        defaultTheme
      });
      if (saved.defaultTheme) {
        onServerDefaultsUpdated?.((saved.defaultTheme as ThemeMode) ?? defaultTheme);
      }
      notify('Settings applied (including audit retention & org theme default)', 'success');
      load();
    } catch (error) {
      notify((error as Error).message, 'error');
    } finally {
      setBusy(false);
    }
  };

  const covered = certCovers(settings?.certificate, domain);
  const caDomain = (settings?.portalDomain || domain || 'dock.lan').trim().toLowerCase().replace(/[^a-z0-9.-]+/g, '-').replace(/^[.-]+|[.-]+$/g, '') || 'dock.lan';
  const caFileName = `${caDomain}-ca.crt`;
  const uptimeHours = Math.floor((info?.uptimeSeconds ?? 0) / 3600);
  const sourceLabel = settings?.portalDomainSource === 'EHDM_PORTAL_DOMAIN'
    ? 'EHDM_PORTAL_DOMAIN (environment)'
    : settings?.portalDomainSource === 'database'
      ? 'Saved in DockManager'
      : 'Built-in default';

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Platform"
        title="Settings"
        icon="settings"
        subtitle="Server identity, TLS certificate, Let’s Encrypt, push notifications, disaster-recovery backups and system information."
        info="Set the hostname DockManager publishes under so portal links and TLS line up with DNS, configure push notifications (Telegram, ntfy, Gotify, Discord, Slack, HMAC), or back up and restore your SQLite + Vault + stack data."
      />

      <Tabs
        value={tab}
        onChange={setTab}
        tabs={[
          { key: 'general', label: 'General & TLS', icon: 'globe' },
          { key: 'webhooks', label: 'Notifications', icon: 'bell', badge: webhooks.length },
          { key: 'backup', label: 'Backup & Restore', icon: 'database' },
          { key: 'system', label: 'Display & System', icon: 'monitor' }
        ]}
      />

      {tab === 'general' && (
        <div className="space-y-4">
          <Section
            title="Server identity & hostname"
            info="The portal domain is the base hostname for every published app: an app with route /nextcloud is served at https://<domain>/nextcloud/. It must resolve in DNS (an A record) and be covered by the TLS certificate."
          >
            <div className="grid gap-4 lg:grid-cols-[1fr_1fr]">
              <div className="space-y-3">
                <Field label="Portal domain" hint="For example dock.lan or home.example.com.">
                  <input className="input font-mono" value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="dock.lan" />
                </Field>
                <Field label="LAN IP address" hint="Used for the certificate and Wake-on-LAN guidance.">
                  <input className="input font-mono" value={lanIp} onChange={(e) => setLanIp(e.target.value)} placeholder="10.10.1.1" />
                </Field>
                <div className="grid gap-3 sm:grid-cols-2">
                  <Field label="Audit Retention (days)" hint="7–3650 days">
                    <input
                      type="number"
                      min={7}
                      max={3650}
                      className="input"
                      value={auditRetentionDays}
                      onChange={(e) => setAuditRetentionDays(Math.max(7, Math.min(3650, Number(e.target.value) || 90)))}
                    />
                  </Field>
                  <Field label="Org Default Theme">
                    <select className="input" value={defaultTheme} onChange={(e) => setDefaultTheme(e.target.value as ThemeMode)}>
                      <option value="dark">Dark</option>
                      <option value="light">Light</option>
                      <option value="system">System</option>
                    </select>
                  </Field>
                </div>
            <label className="flex items-start gap-2 text-sm">
              <input type="checkbox" className="mt-1" checked={regenerate} onChange={(e) => setRegenerate(e.target.checked)} />
              <span>Regenerate the TLS certificate for this domain (recommended)<span className="block text-[11px] text-slate-400">Adds <code>{domain || 'domain'}</code> and <code>*.{domain || 'domain'}</code> to the certificate SANs and hot-swaps it with no downtime.</span></span>
            </label>
            <div className="flex flex-wrap items-center gap-2">
              <button className="btn-primary" disabled={busy} onClick={apply}><Icon name="check" className="h-4 w-4" /> {busy ? 'Applying…' : 'Apply'}</button>
              <span className="min-w-0 break-all text-xs text-slate-400">Currently: <span className="text-slate-300">{settings?.portalDomain ?? '…'}</span> · source: {sourceLabel}</span>
            </div>
          </div>

          <div className="space-y-3">
            <Callout tone={covered ? 'ok' : 'warn'} title={covered ? 'Certificate covers this domain' : 'Certificate may not cover this domain'}>
              {covered
                ? `The active certificate includes ${domain}. Browsers will trust portal links without warnings (once the internal CA is trusted).`
                : `The active certificate does not include ${domain}. Enable the regeneration option and Apply, or a browser warning will appear.`}
            </Callout>
            <div className="rounded-lg border border-ink-800 bg-ink-900/50 p-3 text-xs text-slate-400">
              <div className="mb-1 font-semibold text-slate-300">DNS checklist</div>
              <ul className="list-disc space-y-1 pl-4">
                <li>Create an <code>A</code> record for <code>{domain || 'dock.lan'}</code> → {lanIp || 'your server IP'}.</li>
                <li>Create a wildcard <code>A</code> record for <code>*.{domain || 'dock.lan'}</code> → {lanIp || 'your server IP'}.</li>
                <li>Point clients at the DNS server that hosts these records, or add them to <code>/etc/hosts</code>.</li>
              </ul>
              <button type="button" className="btn-ghost mt-2 px-2 py-1 text-xs" onClick={async () => { try { await navigator.clipboard.writeText(`*.${domain} A ${lanIp}`); notify('Copied record', 'success'); } catch { notify('Copy failed', 'error'); } }}>
                <Icon name="copy" className="h-3.5 w-3.5" /> Copy wildcard record
              </button>
            </div>
          </div>
        </div>
      </Section>

      <Section
        title="TLS certificate"
        info="An ECDSA P-256 leaf signed by the internal root CA. Regenerating hot-swaps it into Kestrel without dropping connections. Download ca.crt to trust the internal CA on your devices."
      >
        <div className="grid gap-3 sm:grid-cols-2">
          <div className="min-w-0 text-sm">
            <div className="text-xs uppercase tracking-wide text-slate-400">Subject</div>
            <div className="truncate font-mono text-xs text-slate-300">{settings?.certificate.subject || '—'}</div>
            <div className="mt-2 text-xs uppercase tracking-wide text-slate-400">Expires</div>
            <div className="text-xs text-slate-300">{settings?.certificate.notAfter ? new Date(settings.certificate.notAfter).toLocaleString() : '—'}</div>
            <div className="mt-2 text-xs uppercase tracking-wide text-slate-400">Thumbprint</div>
            <div className="truncate font-mono text-[11px] text-slate-400">{settings?.certificate.thumbprint || '—'}</div>
          </div>
          <div className="min-w-0">
            <div className="text-xs uppercase tracking-wide text-slate-400">Subject alternative names</div>
            <div className="mt-1 flex flex-wrap gap-1">
              {(settings?.certificate.dnsNames ?? []).map((name) => (<span key={name} className="badge border border-ink-700 bg-ink-800/60 break-all font-mono text-[10px] normal-case text-slate-300">{name}</span>))}
              {(settings?.certificate.ipAddresses ?? []).map((ip) => (<span key={ip} className="badge border border-ink-700 bg-ink-800/60 break-all font-mono text-[10px] normal-case text-slate-400">{ip}</span>))}
              {(settings?.certificate.dnsNames?.length ?? 0) === 0 && <span className="text-xs text-slate-400">none</span>}
            </div>
            <div className="mt-3 flex flex-wrap gap-2">
              <button className="btn-ghost" onClick={async () => { const result = await api.sslRegenerate([domain, `*.${domain}`, 'localhost'], [lanIp, '127.0.0.1', '::1'].filter(Boolean)); notify(`New certificate ${result.thumbprint.slice(0, 12)}… (hot-swapped)`, 'success'); load(); }}>
                <Icon name="refreshCw" className="h-4 w-4" /> Regenerate now
              </button>
              <a className="btn-ghost" href={api.sslDownloadUrl} download={caFileName}><Icon name="download" className="h-4 w-4" /> <span className="min-w-0 break-all">Download {caFileName}</span></a>
            </div>
          </div>
        </div>
        <div className="mt-4 rounded-lg border border-ink-800 bg-ink-900/50 p-3 text-xs text-slate-400">
          <div className="mb-1 font-semibold text-slate-300">Trust this certificate on your devices</div>
          <p className="mb-2 break-words">
            Browsers warn until the internal root CA is trusted, and passkeys are blocked outright on a
            certificate-error origin. Download{' '}
            <a className="break-all text-accent underline decoration-accent/40 underline-offset-2 hover:decoration-accent" href={api.sslDownloadUrl} download={caFileName}>{caFileName}</a>, then:
          </p>
          <ul className="grid gap-1.5 break-words sm:grid-cols-2">
            <li><strong className="text-slate-300">Windows</strong> — double-click the file → Install Certificate → Local Machine → Trusted Root Certification Authorities. (Firefox keeps its own store: Settings → Certificates → Authorities → Import.)</li>
            <li><strong className="text-slate-300">macOS</strong> — open the file in Keychain, then set Trust → Always Trust (or <code>sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ca.crt</code>).</li>
            <li><strong className="text-slate-300">Linux</strong> — <code>sudo cp ca.crt /usr/local/share/ca-certificates/dockmanager-ca.crt &amp;&amp; sudo update-ca-certificates</code>; Chrome also needs it in NSS (<code>certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n DockManager -i ca.crt</code>).</li>
            <li><strong className="text-slate-300">iPhone / iPad</strong> — open the file in <em>Safari</em> → Settings → Profile Downloaded → Install, then Settings → General → About → Certificate Trust Settings → enable full trust.</li>
            <li><strong className="text-slate-300">Android</strong> — Settings → Security → Encryption &amp; credentials → Install a certificate → CA certificate.</li>
            <li className="text-amber-300 sm:col-span-2">Use the hostname, not the IP (passkeys need a domain RP ID), and fully restart the browser afterwards.</li>
          </ul>
        </div>
      </Section>

      <Section
        title="Let’s Encrypt (automatic HTTPS)"
        info="Requests a publicly trusted certificate over ACME v2 using either HTTP-01 (requires inbound TCP/80) or optional DNS-01 (supports *.wildcard and private LAN-only domains without opening port 80). Renewal runs automatically ~30 days before expiry."
      >
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Domain(s)" hint={acmeChallengeType === 'dns-01' ? 'Comma-separated; supports wildcards with DNS-01, e.g. home.example.com,*.home.example.com' : 'Comma-separated; the first is the CN. Example: home.example.com,cloud.example.com'}>
            <input className="input font-mono" value={acmeDomain} onChange={(e) => setAcmeDomain(e.target.value)} placeholder={acmeChallengeType === 'dns-01' ? 'home.example.com,*.home.example.com' : 'home.example.com'} />
          </Field>
          <Field label="Contact email" hint="Used by the CA for expiry notices.">
            <input className="input" value={acmeEmail} onChange={(e) => setAcmeEmail(e.target.value)} placeholder="you@example.com" />
          </Field>
        </div>
        <div className="mt-3 grid gap-3 sm:grid-cols-3">
          <Field label="Challenge type" hint="DNS-01 enables wildcard certs and private LAN HTTPS without port 80.">
            <select
              className="input text-xs"
              value={acmeChallengeType}
              onChange={(e) => setAcmeChallengeType(e.target.value === 'dns-01' ? 'dns-01' : 'http-01')}
            >
              <option value="http-01">HTTP-01 (port 80, default)</option>
              <option value="dns-01">DNS-01 (wildcard &amp; LAN-only)</option>
            </select>
          </Field>
          {acmeChallengeType === 'dns-01' && (
            <>
              <Field label="DNS provider">
                <select
                  className="input text-xs"
                  value={acmeDnsProvider}
                  onChange={(e) => setAcmeDnsProvider(e.target.value)}
                >
                  <option value="cloudflare">Cloudflare</option>
                  <option value="route53">AWS Route 53 (SigV4)</option>
                  <option value="duckdns">DuckDNS</option>
                  <option value="digitalocean">DigitalOcean</option>
                  <option value="porkbun">Porkbun</option>
                  <option value="webhook">Generic HTTP Webhook</option>
                </select>
              </Field>
              <Field label="Propagation delay (s)" hint="Wait 5–300s after publishing TXT record.">
                <input
                  type="number"
                  min={5}
                  max={300}
                  className="input text-xs"
                  value={acmeDnsPropagation}
                  onChange={(e) => setAcmeDnsPropagation(Math.max(5, Math.min(300, Number(e.target.value) || 30)))}
                />
              </Field>
            </>
          )}
        </div>
        {acmeChallengeType === 'dns-01' && (
          <div className="mt-3 grid gap-3 rounded-xl border border-ink-800 bg-ink-900/40 p-3 sm:grid-cols-2">
            {acmeDnsProvider === 'webhook' ? (
              <Field label="Webhook URL" hint="POST { action: 'present'|'cleanup', domain, fqdn, value }">
                <input className="input font-mono text-xs" value={acmeDnsWebhookUrl} onChange={(e) => setAcmeDnsWebhookUrl(e.target.value)} placeholder="https://dns-hook.example.com/acme" />
              </Field>
            ) : (
              <Field
                label={acmeDnsProvider === 'route53' ? 'AWS Access Key ID' : acmeDnsProvider === 'porkbun' ? 'Porkbun API Key' : 'API Token'}
                hint={acme?.config.hasDnsApiKey ? 'Saved (encrypted). Leave blank to keep.' : 'Stored encrypted at rest.'}
              >
                <input
                  type="password"
                  className="input font-mono text-xs"
                  value={acmeDnsApiKey}
                  onChange={(e) => setAcmeDnsApiKey(e.target.value)}
                  placeholder={acme?.config.hasDnsApiKey ? '•••••••• (saved)' : 'Enter token / key…'}
                />
              </Field>
            )}
            {(acmeDnsProvider === 'route53' || acmeDnsProvider === 'porkbun' || acmeDnsProvider === 'webhook') && (
              <Field
                label={acmeDnsProvider === 'route53' ? 'AWS Secret Access Key' : acmeDnsProvider === 'porkbun' ? 'Porkbun Secret API Key' : 'Optional Bearer Secret'}
                hint={acme?.config.hasDnsApiSecret ? 'Saved (encrypted). Leave blank to keep.' : 'Stored encrypted at rest.'}
              >
                <input
                  type="password"
                  className="input font-mono text-xs"
                  value={acmeDnsApiSecret}
                  onChange={(e) => setAcmeDnsApiSecret(e.target.value)}
                  placeholder={acme?.config.hasDnsApiSecret ? '•••••••• (saved)' : 'Enter secret…'}
                />
              </Field>
            )}
            {(acmeDnsProvider === 'cloudflare' || acmeDnsProvider === 'route53') && (
              <Field label={acmeDnsProvider === 'route53' ? 'Hosted Zone ID (required)' : 'Zone ID (optional)'} hint={acmeDnsProvider === 'cloudflare' ? 'Auto-detected from root domain if blank.' : 'e.g. Z1234567890ABC'}>
                <input className="input font-mono text-xs" value={acmeDnsZoneId} onChange={(e) => setAcmeDnsZoneId(e.target.value)} placeholder="Zone ID…" />
              </Field>
            )}
            {acmeDnsProvider === 'route53' && (
              <Field label="AWS Region">
                <input className="input font-mono text-xs" value={acmeDnsRegion} onChange={(e) => setAcmeDnsRegion(e.target.value)} placeholder="us-east-1" />
              </Field>
            )}
          </div>
        )}
        <div className="mt-2 flex flex-wrap items-center gap-x-5 gap-y-2 text-sm">
          <label className="flex items-center gap-2">
            <Toggle checked={acmeEnabled} onChange={setAcmeEnabled} label="Let’s Encrypt enabled" /> Enabled
          </label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={acmeStaging} onChange={(e) => setAcmeStaging(e.target.checked)} />
            Use the staging CA (for testing)
          </label>
          <span className="text-[11px] text-slate-400">
            {acme?.active ? 'Active certificate is from ACME' : 'Currently using the internal CA'}
            {acme?.directory ? ` · ${acme.directory}` : ''}
          </span>
        </div>
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <button className="btn-primary" disabled={acmeBusy} onClick={saveAcmeConfig}>
            <Icon name="check" className="h-4 w-4" /> Save
          </button>
          <button className="btn-ghost" disabled={acmeBusy} onClick={issueAcmeCertificate}>
            <Icon name="lock" className="h-4 w-4" /> {acmeBusy ? 'Working…' : 'Issue / renew now'}
          </button>
          {acme?.config.lastIssuedAt && (
            <span className="text-xs text-slate-400">Last issued {formatRelative(acme.config.lastIssuedAt)}</span>
          )}
        </div>
        {(acmeMessage || acme?.config.lastError) && (
          <div className="mt-3">
            <Callout
              tone={acmeMessage?.tone === 'ok' ? 'ok' : acmeMessage?.tone === 'bad' || acme?.config.lastError ? 'bad' : 'warn'}
              title={acmeMessage?.tone === 'ok' ? 'Success' : 'Issuance problem'}
            >
              {acmeMessage?.text ?? acme?.config.lastError}
            </Callout>
          </div>
        )}
      </Section>
        </div>
      )}

      {tab === 'webhooks' && <WebhookManager webhooks={webhooks} reload={loadWebhooks} notify={notify} />}

      {tab === 'system' && (
        <div className="space-y-4">
          <DisplaySettings />
          <Suspense fallback={null}><ScheduledCvePanel notify={notify} /></Suspense>

          <div className="grid gap-4 lg:grid-cols-2">
            <Section title="System information" info="Runtime facts reported by the server.">
              <dl className="grid grid-cols-2 gap-x-3 gap-y-2 text-sm">
                <dt className="text-slate-400">App version</dt><dd className="min-w-0 break-all text-right font-mono text-xs">{info?.version ? `v${info.version}` : '—'}</dd>
                <dt className="text-slate-400">Build token</dt><dd className="min-w-0 truncate text-right font-mono text-[10px] text-slate-400" title={info?.appVersion}>{info?.appVersion ?? '—'}</dd>
                <dt className="text-slate-400">Boot ID</dt><dd className="min-w-0 break-all text-right font-mono text-xs">{info?.bootId ?? '—'}</dd>
                <dt className="text-slate-400">Portal domain</dt><dd className="min-w-0 break-all text-right font-mono text-xs">{info?.portalDomain ?? '—'}</dd>
                <dt className="text-slate-400">Data directory</dt><dd className="min-w-0 break-all text-right font-mono text-xs">{info?.dataDirectory ?? '—'}</dd>
                <dt className="text-slate-400">Uptime</dt><dd className="text-right text-xs">{uptimeHours}h</dd>
                <dt className="text-slate-400">Proxy routes</dt><dd className="text-right text-xs">{info?.routes ?? 0}</dd>
                <dt className="text-slate-400">Docker hosts</dt><dd className="text-right text-xs">{info?.dockerHosts ?? 0}</dd>
                <dt className="text-slate-400">Kubernetes clusters</dt><dd className="text-right text-xs">{info?.kubeClusters ?? 0}</dd>
                <dt className="text-slate-400">SAML SP / IdP</dt><dd className="text-right text-xs">{info?.samlSpEnabled ? 'on' : 'off'} / {info?.samlIdpEnabled ? 'on' : 'off'}</dd>
              </dl>
            </Section>

            <Section title="About" info="eh.DockManager is the control plane for home servers and enterprise container hosts.">
              <p className="text-sm text-slate-400">
                Port 443 reverse proxy and app portal, Docker and Kubernetes management, health-guarded
                auto-updates and a built-in MCP server. The public landing page lives at{' '}
                <a className="text-accent underline decoration-accent/40 underline-offset-2 hover:decoration-accent" href="/">the portal</a>.
              </p>
              <div className="mt-3 flex flex-wrap gap-2">
                <a className="btn-ghost" href={api.samlIdpMetadataUrl} target="_blank" rel="noreferrer">IdP metadata</a>
                <a className="btn-ghost" href={api.sslDownloadUrl}>Root CA</a>
              </div>
            </Section>
          </div>
        </div>
      )}

      {tab === 'backup' && (
      <div className="space-y-4">
      <Suspense fallback={null}><ScheduledBackupPanel notify={notify} /></Suspense>
      <Section title="Manual Backup & Restore" info="Download a consistent SQLite + compose stack backup zip (optionally encrypted with Vault + master key + PKI for full cross-host disaster recovery), or restore All vs Vault Only.">
        <div className="grid gap-4 lg:grid-cols-2">
          <div className="space-y-2 rounded-lg border border-ink-800 bg-ink-900/50 p-3 text-xs">
            <div className="font-semibold text-slate-200">Create Full System Backup ("All")</div>
            <Field label="Optional Vault / Master-Key Backup Passphrase (min 8 chars)" hint="Recommended: embeds encrypted .master.key + portable .ehvault inside the archive so restoring on a new host decrypts everything.">
              <input
                type="password"
                className="input text-xs"
                value={backupPassphrase}
                onChange={(e) => setBackupPassphrase(e.target.value)}
                placeholder="Passphrase (leave empty for unencrypted DB+stacks zip)…"
              />
            </Field>
            <label className="inline-flex cursor-pointer items-center gap-1.5 text-slate-300">
              <input
                type="checkbox"
                checked={backupIncludePki}
                disabled={backupPassphrase.trim().length < 8}
                onChange={(e) => setBackupIncludePki(e.target.checked)}
              />
              Include passphrase-wrapped internal Root CA &amp; PKI bundle (for remote agent continuity)
            </label>
            <div className="flex flex-wrap items-center gap-2 pt-1">
              <button
                type="button"
                className="btn-primary text-xs"
                disabled={backupDownloading || (backupPassphrase.length > 0 && backupPassphrase.length < 8)}
                onClick={async () => {
                  setBackupDownloading(true);
                  try {
                    const blob = await api.createSystemBackup({
                      passphrase: backupPassphrase.trim() || undefined,
                      includePki: backupIncludePki && backupPassphrase.trim().length >= 8
                    });
                    const url = URL.createObjectURL(blob);
                    const a = document.createElement('a');
                    a.href = url;
                    a.download = `dockmanager-backup-${new Date().toISOString().slice(0, 10)}.zip`;
                    document.body.appendChild(a);
                    a.click();
                    a.remove();
                    URL.revokeObjectURL(url);
                    notify('Backup zip downloaded', 'success');
                  } catch (err) {
                    notify((err as Error).message, 'error');
                  } finally {
                    setBackupDownloading(false);
                  }
                }}
              >
                <Icon name="download" className="h-4 w-4" /> {backupDownloading ? 'Packaging…' : 'Download backup (.zip)'}
              </button>
              <a className="btn-ghost text-xs" href={api.backupUrl}>
                Quick DB+stacks (.zip)
              </a>
            </div>
          </div>

          <div className="space-y-2 rounded-lg border border-ink-800 bg-ink-900/50 p-3 text-xs">
            <div className="font-semibold text-slate-200">Restore from Backup (.zip)</div>
            <div className="grid gap-2 sm:grid-cols-2">
              <select
                className="input text-xs"
                value={restoreMode}
                onChange={(e) => setRestoreMode(e.target.value as 'all' | 'vault-only')}
                aria-label="Restore mode"
              >
                <option value="all">Restore All (System + Vault + Keys)</option>
                <option value="vault-only">Restore Vault Only (no restart)</option>
              </select>
              <input
                type="password"
                className="input text-xs"
                value={restorePassphrase}
                onChange={(e) => setRestorePassphrase(e.target.value)}
                placeholder="Backup passphrase (if encrypted)…"
              />
            </div>
            <input
              type="file"
              accept=".zip"
              className="block w-full max-w-full overflow-hidden text-xs text-slate-300 file:mr-3 file:rounded-lg file:border file:border-ink-700 file:bg-ink-900 file:px-3 file:py-1.5 file:text-xs file:text-slate-200"
              onChange={async (e) => {
                const file = e.target.files?.[0] ?? null;
                setRestoreFile(file);
                setRestorePreview(null);
                if (!file) return;
                setRestoreBusy(true);
                try {
                  const preview = await api.restoreBackup(file, false, { mode: restoreMode });
                  setRestorePreview({
                    entryCount: preview.entryCount ?? 0,
                    entries: preview.entries ?? [],
                    hasVaultBundle: preview.hasVaultBundle,
                    hasMasterKeyEnvelope: preview.hasMasterKeyEnvelope,
                    hasPkiBundle: preview.hasPkiBundle
                  });
                } catch (err) {
                  notify((err as Error).message, 'error');
                } finally {
                  setRestoreBusy(false);
                }
              }}
            />
            {restoreFile && restorePreview && (
              <div className="space-y-2 pt-1">
                <div className="rounded-lg border border-ink-800 bg-ink-950 p-2 text-xs text-slate-300">
                  <div>
                    Preview ({restorePreview.entryCount} entries): {restorePreview.entries.slice(0, 6).join(', ')}
                    {restorePreview.entryCount > 6 ? '…' : ''}
                  </div>
                  {(restorePreview.hasVaultBundle || restorePreview.hasMasterKeyEnvelope || restorePreview.hasPkiBundle) && (
                    <div className="mt-1 text-[11px] text-emerald-300">
                      Encrypted contents detected:{' '}
                      {[
                        restorePreview.hasVaultBundle && 'portable Vault',
                        restorePreview.hasMasterKeyEnvelope && 'wrapped master key',
                        restorePreview.hasPkiBundle && 'PKI bundle'
                      ]
                        .filter(Boolean)
                        .join(', ')}
                    </div>
                  )}
                </div>
                <button
                  type="button"
                  className="btn-danger"
                  disabled={restoreBusy}
                  onClick={async () => {
                    setRestoreBusy(true);
                    try {
                      const res = await api.restoreBackup(restoreFile, true, {
                        mode: restoreMode,
                        passphrase: restorePassphrase.trim() || undefined
                      });
                      notify(
                        res.restarting
                          ? `Restored (${res.preRestoreBackup ?? 'pre-restore saved'}). Restarting…`
                          : `Vault restored cleanly (${res.preRestoreBackup ?? 'pre-snapshot saved'}).`,
                        'success'
                      );
                    } catch (err) {
                      notify((err as Error).message, 'error');
                    } finally {
                      setRestoreBusy(false);
                    }
                  }}
                >
                  {restoreBusy ? 'Restoring…' : `Confirm restore (${restoreMode === 'vault-only' ? 'Vault only' : `${restorePreview.entryCount} files`})`}
                </button>
              </div>
            )}
          </div>
        </div>
      </Section>
      </div>
      )}
    </div>
  );
}

function EventsDrawerModal({
  onClose,
  notify,
  onOpenAudit,
  alerts = [],
  readSignatures,
  alertSignature,
  onToggleRead,
  onMarkAllRead,
  onNavigate,
  onAskAi
}: {
  onClose: () => void;
  notify: Notify;
  onOpenAudit: () => void;
  alerts?: import('./types').SystemAlertItem[];
  readSignatures?: Set<string>;
  alertSignature?: (a: import('./types').SystemAlertItem) => string;
  onToggleRead?: (a: import('./types').SystemAlertItem) => void;
  onMarkAllRead?: () => void;
  onNavigate?: (view: ViewKey, extra?: Partial<Omit<RouteState, 'view'>>) => void;
  onAskAi?: (prompt: string) => void;
}) {
  const isRead = useCallback(
    (a: import('./types').SystemAlertItem) => Boolean(readSignatures && alertSignature && readSignatures.has(alertSignature(a))),
    [readSignatures, alertSignature]
  );
  const unreadAlerts = useMemo(() => alerts.filter((a) => !isRead(a)), [alerts, isRead]);
  const readAlerts = useMemo(() => alerts.filter((a) => isRead(a)), [alerts, isRead]);
  const [showRead, setShowRead] = useState(false);
  const [drawerTab, setDrawerTab] = useState<'alerts' | 'events'>(unreadAlerts.length > 0 ? 'alerts' : 'events');
  const [events, setEvents] = useState<RecentEventItem[]>([]);
  const [level, setLevel] = useState('');
  const [kind, setKind] = useState('');
  const [debouncedKind, setDebouncedKind] = useState('');
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    const t = window.setTimeout(() => setDebouncedKind(kind.trim()), 250);
    return () => window.clearTimeout(t);
  }, [kind]);

  const load = useCallback(() => {
    setLoading(true);
    api.recentEvents({ limit: 100, level: level || undefined, kind: debouncedKind || undefined })
      .then((res) => setEvents(res.events))
      .catch((e) => notify((e as Error).message, 'error'))
      .finally(() => setLoading(false));
  }, [level, debouncedKind, notify]);

  useEffect(() => {
    if (drawerTab === 'events') load();
  }, [drawerTab, load]);

  const visibleAlerts = showRead ? alerts : unreadAlerts;

  return (
    <Modal title="Alerts & Recent Activity" onClose={onClose} wide>
      <div className="space-y-3">
        <Tabs
          value={drawerTab}
          onChange={setDrawerTab}
          tabs={[
            { key: 'alerts', label: 'Active Alerts', badge: unreadAlerts.length > 0 ? unreadAlerts.length : undefined, icon: 'alertTriangle' },
            { key: 'events', label: 'Recent Events (7d)', icon: 'bell' }
          ]}
        />

        {drawerTab === 'alerts' && (
          <div className="space-y-2">
            {(unreadAlerts.length > 0 || readAlerts.length > 0) && (
              <div className="flex flex-wrap items-center justify-between gap-2 pb-1 text-xs">
                <span className="text-slate-400">
                  {unreadAlerts.length} unread{readAlerts.length > 0 ? ` · ${readAlerts.length} read` : ''}
                </span>
                <div className="flex flex-wrap items-center gap-1.5">
                  {readAlerts.length > 0 && (
                    <button
                      type="button"
                      className="btn-ghost px-2 py-1 text-xs"
                      onClick={() => setShowRead((v) => !v)}
                    >
                      <Icon name={showRead ? 'eyeOff' : 'eye'} className="h-3.5 w-3.5" />
                      {showRead ? 'Hide read' : `Show read (${readAlerts.length})`}
                    </button>
                  )}
                  {unreadAlerts.length > 0 && onMarkAllRead && (
                    <button
                      type="button"
                      className="btn-ghost px-2 py-1 text-xs"
                      onClick={onMarkAllRead}
                    >
                      <Icon name="check" className="h-3.5 w-3.5" /> Mark all read
                    </button>
                  )}
                </div>
              </div>
            )}

            {visibleAlerts.length === 0 ? (
              <EmptyState
                icon="check"
                title={readAlerts.length > 0 ? 'All alerts marked read' : 'All clear'}
                hint={
                  readAlerts.length > 0
                    ? `${readAlerts.length} dismissed alert(s) hidden. Click "Show read" above to review them.`
                    : 'No active health, certificate, backup, or stack alerts.'
                }
              />
            ) : (
              visibleAlerts.map((al) => {
                const alreadyRead = isRead(al);
                return (
                  <div
                    key={al.id}
                    className={classNames(
                      'flex flex-wrap items-start justify-between gap-2 rounded-xl border p-3 text-xs transition-opacity',
                      alreadyRead && 'opacity-65',
                      al.severity === 'bad'
                        ? 'border-rose-500/35 bg-rose-500/10'
                        : al.severity === 'warn'
                          ? 'border-amber-500/35 bg-amber-500/10'
                          : 'border-sky-500/35 bg-sky-500/10'
                    )}
                  >
                    <div className="min-w-0 flex-1 space-y-0.5">
                      <div className="font-semibold text-fg-primary">{al.title}</div>
                      <div className="text-slate-300">{al.detail}</div>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      {onToggleRead && (
                        <button
                          type="button"
                          className="btn-ghost px-2.5 py-1 text-xs"
                          onClick={() => onToggleRead(al)}
                          title={alreadyRead ? 'Mark as unread' : 'Mark as read and clear bell badge'}
                        >
                          <Icon name={alreadyRead ? 'rotateCcw' : 'check'} className="h-3.5 w-3.5" />
                          {alreadyRead ? 'Unread' : 'Mark read'}
                        </button>
                      )}
                      {onNavigate && (
                        <button
                          type="button"
                          className="btn-primary px-2.5 py-1 text-xs"
                          onClick={() => {
                            onNavigate(al.view, { tab: al.tab, stack: al.stack });
                            onClose();
                          }}
                        >
                          Go to fix
                        </button>
                      )}
                      {onAskAi && al.aiPrompt && (
                        <button
                          type="button"
                          className="btn-ghost px-2.5 py-1 text-xs text-accent"
                          onClick={() => {
                            onAskAi(al.aiPrompt!);
                            onClose();
                          }}
                        >
                          <Icon name="sparkles" className="h-3.5 w-3.5" /> Ask AI
                        </button>
                      )}
                    </div>
                  </div>
                );
              })
            )}
          </div>
        )}

        {drawerTab === 'events' && (
        <div className="space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <select className="input w-full sm:w-32" value={level} onChange={(e) => setLevel(e.target.value)} aria-label="Filter event level">
            <option value="">All levels</option>
            <option value="info">info</option>
            <option value="warn">warn</option>
            <option value="error">error</option>
          </select>
          <input
            type="search"
            className="input w-full sm:min-w-[10rem] sm:flex-1"
            placeholder="Filter by kind or action (e.g. container, stack, volume)…"
            value={kind}
            onChange={(e) => setKind(e.target.value)}
          />
          <button type="button" className="btn-ghost" onClick={load}>
            <Icon name="refreshCw" className="h-4 w-4" /> Refresh
          </button>
          <button type="button" className="btn-primary text-xs" onClick={onOpenAudit}>
            <Icon name="scrollText" className="h-4 w-4" /> Full Activity Logs
          </button>
        </div>
        {loading && <div className="py-4 text-center text-xs text-slate-400">Loading events…</div>}
        {!loading && (
          <div className="max-h-96 space-y-2 overflow-y-auto pr-1 text-xs">
            {events.map((ev) => {
              const readableTarget = ev.displayTarget || ev.target;
              return (
                <div key={ev.id} className="rounded-xl border border-ink-800/80 bg-ink-900/55 px-3 py-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className={classNames(
                      'badge text-[10px]',
                      ev.level === 'error' ? 'border-red-800/60 bg-red-950/60 text-red-300'
                        : ev.level === 'warn' ? 'border-amber-800/60 bg-amber-950/60 text-amber-300'
                          : 'border-ink-700 bg-ink-800 text-slate-300'
                    )}>{ev.level}</span>
                    <span className="font-semibold text-slate-100">{ev.title || ev.action}</span>
                    {ev.category && (
                      <span className="rounded bg-ink-800 px-1.5 py-0.5 text-[10px] text-slate-300">{ev.category}</span>
                    )}
                    {readableTarget && (
                      <span className="max-w-full break-all font-mono text-[11px] text-accent" title={ev.target ?? undefined}>
                        {readableTarget}
                      </span>
                    )}
                    <span
                      className="ml-auto font-mono text-[11px] tabular-nums text-slate-400"
                      title={formatExactTimestamp(ev.timestamp)}
                    >
                      {ev.actor}{ev.actorDetail ? ` (${ev.actorDetail})` : ''} · {formatRelative(ev.timestamp)}
                    </span>
                  </div>
                  {(ev.explanation || ev.detail) && (
                    <div className="mt-1 text-[11px] leading-relaxed text-slate-300">
                      {ev.explanation || ev.detail}
                    </div>
                  )}
                </div>
              );
            })}
            {events.length === 0 && <div className="py-6 text-center text-slate-400">No matching events.</div>}
          </div>
        )}
        </div>
        )}
      </div>
    </Modal>
  );
}

// ────────────────────────────────────────────────────────────────────────────
// Terminal drawer + automatic WS -> HTTP-SSE -> HTTP-LongPoll downgrade
// ────────────────────────────────────────────────────────────────────────────
type TerminalTransportKind = 'WS' | 'HTTP-SSE' | 'HTTP-Poll';

function parseTerminalTarget(rawUrl: string): TerminalSessionCreateRequest | null {
  try {
    const parsed = new URL(rawUrl, typeof window !== 'undefined' ? window.location.href : 'https://localhost');
    if (parsed.pathname.startsWith('/ws/exec/')) {
      const containerId = decodeURIComponent(parsed.pathname.slice('/ws/exec/'.length));
      if (!containerId) return null;
      const hostRaw = parsed.searchParams.get('hostId');
      return {
        kind: 'docker',
        containerId,
        cmd: parsed.searchParams.get('cmd') || '/bin/sh',
        hostId: hostRaw ? Number(hostRaw) : null
      };
    }
    if (parsed.pathname.startsWith('/ws/k8s-exec/')) {
      const rest = parsed.pathname.slice('/ws/k8s-exec/'.length).split('/');
      if (rest.length >= 3) {
        return {
          kind: 'k8s',
          clusterId: Number(rest[0]),
          namespace: decodeURIComponent(rest[1]),
          pod: decodeURIComponent(rest[2]),
          container: parsed.searchParams.get('container') || undefined
        };
      }
    }
  } catch {
    return null;
  }
  return null;
}

function decodeBase64Bytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function TerminalDrawer({
  tabs,
  open,
  onOpenChange,
  onClose,
  onReconnect,
  sidebarCollapsed = false
}: {
  tabs: TerminalTab[];
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onClose: (id: string) => void;
  onReconnect: (id: string) => void;
  sidebarCollapsed?: boolean;
}) {
  const [activeId, setActiveId] = useState<string | null>(null);
  const [expanded, setExpanded] = useState(false);
  const [closedIds, setClosedIds] = useState<Set<string>>(new Set());
  const [transports, setTransports] = useState<Record<string, TerminalTransportKind>>({});
  const writersRef = useRef<Map<string, (data: string) => void>>(new Map());
  const previousCount = useRef(tabs.length);

  useEffect(() => {
    // Focus a newly opened terminal tab instead of keeping the previous one active.
    if (tabs.length > previousCount.current) setActiveId(tabs[tabs.length - 1].id);
    previousCount.current = tabs.length;
    if (tabs.length > 0 && !tabs.some((t) => t.id === activeId)) setActiveId(tabs[tabs.length - 1].id);
    if (tabs.length === 0) onOpenChange(false);
  }, [tabs, activeId, onOpenChange]);

  const registerWriter = useCallback((id: string, writer: ((data: string) => void) | null) => {
    if (writer) writersRef.current.set(id, writer);
    else writersRef.current.delete(id);
  }, []);
  const markClosed = useCallback((id: string, closed: boolean) => {
    setClosedIds((prev) => {
      const has = prev.has(id);
      if (has === closed) return prev;
      const next = new Set(prev);
      if (closed) next.add(id);
      else next.delete(id);
      return next;
    });
  }, []);
  const handleTransport = useCallback((id: string, transport: TerminalTransportKind) => {
    setTransports((prev) => (prev[id] === transport ? prev : { ...prev, [id]: transport }));
  }, []);

  if (tabs.length === 0) return null;
  const active = tabs.find((t) => t.id === activeId) ?? tabs[0];

  // Keep every open TerminalPane mounted (using `hidden` when collapsed or inactive)
  // so switching tabs or hiding the drawer never kills active shell sessions.
  return (
    <div
      className={classNames(
        'terminal-surface fixed inset-x-0 bottom-0 z-40 flex flex-col border-t border-ink-700 bg-ink-950 md:bottom-0',
        sidebarCollapsed ? 'md:left-16' : 'md:left-60',
        expanded ? 'h-[85vh]' : 'h-[55vh]',
        !open && 'hidden'
      )}
    >
      <div className="flex items-center gap-1 overflow-x-auto border-b border-ink-800 px-2 py-1">
        <Icon name="terminal" className="ml-1 h-4 w-4 shrink-0 text-slate-400" />
        {tabs.map((tab) => {
          const tx = transports[tab.id] ?? 'WS';
          return (
            <button
              key={tab.id}
              type="button"
              className={classNames('flex shrink-0 items-center gap-1.5 rounded px-2 py-1 text-xs', tab.id === active.id ? 'bg-ink-800 text-white' : 'text-slate-400 hover:bg-ink-800/60')}
              onClick={() => setActiveId(tab.id)}
            >
              <span className={classNames('h-1.5 w-1.5 rounded-full', closedIds.has(tab.id) ? 'bg-red-400' : 'bg-emerald-400')} />
              {tab.title}
              <span
                className={classNames(
                  'rounded px-1 py-0 text-[9px] font-mono',
                  tx === 'WS' ? 'bg-emerald-950/60 text-emerald-300' : 'bg-amber-950/60 text-amber-300'
                )}
                title={tx === 'WS' ? 'Connected via WebSocket' : `Auto-downgraded to ${tx} (WebSocket blocked by network proxy)`}
              >
                {tx}
              </span>
              <span
                className="text-slate-400 hover:text-red-300"
                onClick={(event) => { event.stopPropagation(); onClose(tab.id); }}
              >
                <Icon name="x" className="h-3 w-3" />
              </span>
            </button>
          );
        })}
        <span className="ml-auto flex shrink-0 items-center gap-1">
          {closedIds.has(active.id) && (
            <button
              type="button"
              className="btn-ghost px-2 py-1 text-xs text-amber-300"
              onClick={() => onReconnect(active.id)}
              title="Reconnect this terminal"
            >
              <Icon name="refreshCw" className="h-3.5 w-3.5" /> Reconnect
            </button>
          )}
          <button
            type="button"
            className="btn-ghost px-2 py-1 text-xs"
            onClick={() => setExpanded((e) => !e)}
            title={expanded ? 'Restore drawer height' : 'Expand drawer height'}
            aria-label={expanded ? 'Restore drawer height' : 'Expand drawer height'}
          >
            <Icon name="chevronDown" className={classNames('h-3.5 w-3.5 transition-transform', !expanded && 'rotate-180')} />
            <span className="hidden sm:inline">{expanded ? 'Compact' : 'Expand'}</span>
          </button>
          <button type="button" className="btn-ghost px-2 py-1 text-xs" onClick={() => onOpenChange(false)}>
            <Icon name="chevronDown" className="h-3.5 w-3.5" /> <span className="hidden sm:inline">Hide</span>
          </button>
          <button
            type="button"
            className="btn-ghost px-2 py-1 text-xs"
            onClick={() => { tabs.forEach((tab) => onClose(tab.id)); onOpenChange(false); }}
            aria-label="Close all terminals"
            title="Close all terminals"
          >
            <Icon name="x" className="h-4 w-4" />
          </button>
        </span>
      </div>
      <div className="relative min-h-0 flex-1">
        {tabs.map((tab) => (
          <TerminalPane
            key={`${tab.id}-${tab.nonce ?? 0}`}
            tab={tab}
            visible={open && tab.id === active.id}
            expanded={expanded}
            onRegisterWriter={registerWriter}
            onClosedChange={markClosed}
            onTransportChange={handleTransport}
          />
        ))}
      </div>
      <MobileTouchBar onSend={(data) => writersRef.current.get(active.id)?.(data)} />
    </div>
  );
}

function TerminalPane({
  tab,
  visible,
  expanded,
  onRegisterWriter,
  onClosedChange,
  onTransportChange
}: {
  tab: TerminalTab;
  visible: boolean;
  expanded: boolean;
  onRegisterWriter: (id: string, writer: ((data: string) => void) | null) => void;
  onClosedChange: (id: string, closed: boolean) => void;
  onTransportChange: (id: string, transport: TerminalTransportKind) => void;
}) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const termRef = useRef<Terminal | null>(null);

  useEffect(() => {
    if (!containerRef.current) return undefined;
    const terminal = new Terminal({
      convertEol: true,
      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
      fontSize: 13,
      theme: { background: '#00000000', foreground: '#e5e7eb', cursor: '#38bdf8' },
      scrollback: 5000
    });
    const fit = new FitAddon();
    terminal.loadAddon(fit);
    terminal.open(containerRef.current);
    fit.fit();
    fitRef.current = fit;
    termRef.current = terminal;

    let disposed = false;
    let wsOpened = false;
    let fallbackStarted = false;
    let httpSessionId: string | null = null;
    let lastSeq = 0;
    let sseSource: EventSource | null = null;
    let wsTimer: number | null = null;
    let sseTimer: number | null = null;
    let sendChain = Promise.resolve();

    const activeWriterRef = { current: (_data: string) => {} };
    const dispatchInput = (data: string) => activeWriterRef.current(data);
    terminal.onData((data) => dispatchInput(data));
    onRegisterWriter(tab.id, dispatchInput);
    onClosedChange(tab.id, false);
    onTransportChange(tab.id, 'WS');

    const startLongPolling = async (sid: string) => {
      if (disposed) return;
      onTransportChange(tab.id, 'HTTP-Poll');
      terminal.write('\r\n\x1b[90m[transport] Using HTTP long-poll fallback.\x1b[0m\r\n');
      while (!disposed) {
        try {
          const res = await api.terminalPoll(sid, lastSeq);
          for (const ch of res.chunks) {
            lastSeq = Math.max(lastSeq, ch.seq);
            terminal.write(decodeBase64Bytes(ch.b64));
          }
          if (res.closed) {
            onClosedChange(tab.id, true);
            break;
          }
        } catch {
          if (disposed) break;
          await new Promise((r) => window.setTimeout(r, 1000));
        }
      }
    };

    const startHttpFallback = async () => {
      if (fallbackStarted || disposed) return;
      fallbackStarted = true;
      const target = parseTerminalTarget(tab.url);
      if (!target) {
        onClosedChange(tab.id, true);
        terminal.write('\r\n\x1b[31m[WebSocket blocked and HTTP fallback target unavailable]\x1b[0m\r\n');
        return;
      }

      try {
        terminal.write('\x1b[90m[transport] WebSocket unavailable — downgrading to HTTP-SSE…\x1b[0m\r\n');
        const created = await api.createTerminalSession(target);
        if (disposed) {
          void api.closeTerminalSession(created.sessionId).catch(() => undefined);
          return;
        }
        httpSessionId = created.sessionId;
        const sid = created.sessionId;

        activeWriterRef.current = (data: string) => {
          sendChain = sendChain
            .then(() => api.terminalInput(sid, data).then(() => undefined))
            .catch(() => undefined);
        };

        let sseOpened = false;
        let sseDowngraded = false;
        onTransportChange(tab.id, 'HTTP-SSE');
        sseSource = new EventSource(api.terminalStreamUrl(sid, 0), { withCredentials: true });
        sseSource.onopen = () => {
          sseOpened = true;
          if (sseTimer !== null) {
            window.clearTimeout(sseTimer);
            sseTimer = null;
          }
          fit.fit();
        };
        sseSource.addEventListener('data', (evt: MessageEvent) => {
          try {
            const chunk = JSON.parse(evt.data) as { seq: number; b64: string };
            lastSeq = Math.max(lastSeq, chunk.seq);
            terminal.write(decodeBase64Bytes(chunk.b64));
          } catch { }
        });
        sseSource.addEventListener('close', () => {
          sseSource?.close();
          sseSource = null;
          onClosedChange(tab.id, true);
        });
        const downgradeToPoll = () => {
          if (sseDowngraded || disposed) return;
          sseDowngraded = true;
          if (sseTimer !== null) {
            window.clearTimeout(sseTimer);
            sseTimer = null;
          }
          sseSource?.close();
          sseSource = null;
          void startLongPolling(sid);
        };
        sseSource.onerror = () => {
          if (!sseOpened) downgradeToPoll();
        };
        sseTimer = window.setTimeout(() => {
          if (!sseOpened) downgradeToPoll();
        }, 3000);
      } catch (err) {
        onClosedChange(tab.id, true);
        terminal.write(`\r\n\x1b[31m[fallback failed: ${err instanceof Error ? err.message : String(err)}]\x1b[0m\r\n`);
      }
    };

    const socket = new WebSocket(tab.url);
    socket.binaryType = 'arraybuffer';
    activeWriterRef.current = (data: string) => {
      if (socket.readyState === WebSocket.OPEN) socket.send(new TextEncoder().encode(data));
    };

    wsTimer = window.setTimeout(() => {
      if (!wsOpened && !disposed) {
        try { socket.close(); } catch { }
        void startHttpFallback();
      }
    }, 3500);

    socket.onmessage = (event) => {
      if (typeof event.data === 'string') terminal.write(event.data);
      else terminal.write(new Uint8Array(event.data as ArrayBuffer));
    };
    socket.onopen = () => {
      wsOpened = true;
      if (wsTimer !== null) {
        window.clearTimeout(wsTimer);
        wsTimer = null;
      }
      fit.fit();
    };
    socket.onerror = () => {
      if (!wsOpened) {
        if (wsTimer !== null) {
          window.clearTimeout(wsTimer);
          wsTimer = null;
        }
        try { socket.close(); } catch { }
        void startHttpFallback();
      }
    };
    socket.onclose = (event) => {
      if (wsTimer !== null) {
        window.clearTimeout(wsTimer);
        wsTimer = null;
      }
      if (!wsOpened && !disposed) {
        void startHttpFallback();
        return;
      }
      if (fallbackStarted) return;
      onClosedChange(tab.id, true);
      // 1000 = clean close; 4001 = the server already explained the failure in-band.
      if (event.code === 1000 || event.code === 4001) return;
      terminal.write(`\r\n\x1b[31m[connection closed${event.reason ? `: ${event.reason}` : ''}]\x1b[0m\r\n`);
      terminal.write('\x1b[90mThe container may have no shell. Try /bin/bash or /bin/ash from Inspect → Exec, or use Inspect → Files.\x1b[0m\r\n');
    };

    const onResize = () => fit.fit();
    window.addEventListener('resize', onResize);
    return () => {
      disposed = true;
      if (wsTimer !== null) window.clearTimeout(wsTimer);
      if (sseTimer !== null) window.clearTimeout(sseTimer);
      window.removeEventListener('resize', onResize);
      onRegisterWriter(tab.id, null);
      sseSource?.close();
      socket.close();
      if (httpSessionId) void api.closeTerminalSession(httpSessionId).catch(() => undefined);
      terminal.dispose();
      fitRef.current = null;
      termRef.current = null;
    };
  }, [tab.id, tab.url, tab.nonce, onRegisterWriter, onClosedChange, onTransportChange]);

  useEffect(() => {
    if (!visible) return;
    const raf = requestAnimationFrame(() => {
      fitRef.current?.fit();
      termRef.current?.focus();
    });
    return () => cancelAnimationFrame(raf);
  }, [visible, expanded]);

  return <div ref={containerRef} className={classNames('h-full w-full p-1', !visible && 'hidden')} />;
}

function MobileTouchBar({ onSend }: { onSend: (data: string) => void }) {
  const keys: { label: string; send: string }[] = [
    { label: 'ESC', send: '\x1b' },
    { label: 'TAB', send: '\t' },
    { label: '^C', send: '\x03' },
    { label: '^D', send: '\x04' },
    { label: '^L', send: '\x0c' },
    { label: '↑', send: '\x1b[A' },
    { label: '↓', send: '\x1b[B' },
    { label: '←', send: '\x1b[D' },
    { label: '→', send: '\x1b[C' },
    { label: '/', send: '/' },
    { label: '-', send: '-' },
    { label: '|', send: '|' }
  ];
  return (
    <div className="flex gap-1 overflow-x-auto border-t border-ink-800 bg-ink-900 px-2 py-1 md:hidden">
      {keys.map((key) => (
        <button
          key={key.label}
          type="button"
          className="btn-ghost shrink-0 px-2 py-1 text-xs"
          onPointerDown={(event) => { event.preventDefault(); onSend(key.send); }}
        >
          {key.label}
        </button>
      ))}
    </div>
  );
}

// ────────────────────────────────────────────────────────────────────────────
// WebAuthn encoding helpers
// ────────────────────────────────────────────────────────────────────────────
function base64UrlToBuffer(value: string): ArrayBuffer {
  const padding = '='.repeat((4 - (value.length % 4)) % 4);
  const base64 = (value + padding).replace(/-/g, '+').replace(/_/g, '/');
  const raw = atob(base64);
  const buffer = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i += 1) buffer[i] = raw.charCodeAt(i);
  return buffer.buffer;
}

function bufferToBase64Url(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function decodeCredentialCreationOptions(options: unknown): PublicKeyCredentialCreationOptions {
  const o = options as Record<string, any>;
  return {
    ...o,
    challenge: base64UrlToBuffer(o.challenge),
    user: { ...o.user, id: base64UrlToBuffer(o.user.id) },
    excludeCredentials: (o.excludeCredentials ?? []).map((c: any) => ({ ...c, id: base64UrlToBuffer(c.id) }))
  } as PublicKeyCredentialCreationOptions;
}

function decodePublicKeyRequestOptions(options: unknown): PublicKeyCredentialRequestOptions {
  const o = options as Record<string, any>;
  return {
    ...o,
    challenge: base64UrlToBuffer(o.challenge),
    allowCredentials: (o.allowCredentials ?? []).map((c: any) => ({ ...c, id: base64UrlToBuffer(c.id) }))
  } as PublicKeyCredentialRequestOptions;
}

function encodeCredential(credential: PublicKeyCredential): string {
  const response = credential.response as unknown as {
    attestationObject?: ArrayBuffer;
    clientDataJSON: ArrayBuffer;
    authenticatorData?: ArrayBuffer;
    signature?: ArrayBuffer;
    userHandle?: ArrayBuffer | null;
  };
  const json: Record<string, unknown> = { id: credential.id, rawId: bufferToBase64Url(credential.rawId), type: credential.type };
  if (response.attestationObject) {
    json.response = { attestationObject: bufferToBase64Url(response.attestationObject), clientDataJSON: bufferToBase64Url(response.clientDataJSON) };
  } else {
    json.response = {
      authenticatorData: response.authenticatorData ? bufferToBase64Url(response.authenticatorData) : '',
      clientDataJSON: bufferToBase64Url(response.clientDataJSON),
      signature: response.signature ? bufferToBase64Url(response.signature) : '',
      userHandle: response.userHandle ? bufferToBase64Url(response.userHandle) : null
    };
  }
  return JSON.stringify(json);
}
