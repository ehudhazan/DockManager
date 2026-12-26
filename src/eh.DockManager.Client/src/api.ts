// File: src/eh.DockManager.Client/src/api.ts
import type {
  AcmeConfig,
  AcmeSettings,
  AiChatResponse,
  AiGuardrailsConfig,
  AiUsageReport,
  AiInputMessage,
  AiPageContext,
  AiProviderTestResult,
  AuditLogEntry,
  AuditQueryResponse,
  CertificateInfo,
  ContainerMetricsResponse,
  ContainerNetworkHistory,
  ContainerTopResult,
  ConvertResult,
  CustomRoleInfo,
  CveFinding,
  CveScanResult,
  DashboardResponse,
  DockerContainerSummary,
  DockerHostInfo,
  DockerImageSummary,
  DockerNetworkInfo,
  DockerVolumeInfo,
  GitHubChangelogResponse,
  HostAlertRules,
  HostCapabilities,
  HostHistoryPoint,
  HostHistoryRange,
  HostMetricsSample,
  HealthInfo,
  KubeClusterInfo,
  LandingResponse,
  LlmProviderInfo,
  McpKeyInfo,
  NetworkSummary,
  PasskeyInfo,
  PortalApp,
  PortalAppUptimeSummary,
  PortalUptimeConfig,
  AppTemplateItem,
  AppTemplatesConfig,
  ContainerCveSummaryItem,
  ScheduledCveConfig,
  StackGitOpsCheckResult,
  StackGitOpsConfig,
  StackGitOpsSyncResult,
  StackLogLine,
  SystemAlertItem,
  PortalAppInput,
  PortalCandidatesResponse,
  PortalProxyLogEntry,
  RecentEventItem,
  RecommendationItem,
  RegistryInfo,
  RetainedImageInfo,
  SelfRollbackImageInfo,
  SelfUpdateStatus,
  SessionUser,
  StackAnalyzeResult,
  StackMigrateRequest,
  StackMigrateResult,
  StackSecretMeta,
  StackStats,
  StackSummary,
  StackUpdateCheckResult,
  StackYamlHistoryResponse,
  StackYamlRestoreResponse,
  SystemInfo,
  SystemMenuStatus,
  SystemSettings,
  ScheduledBackupConfig,
  ScheduledBackupFileInfo,
  ScheduledBackupRunResult,
  TarEntryInfo,
  TeamInfo,
  TerminalSessionCreateRequest,
  UpdateHistoryEntry,
  UserInfo,
  UserSessionInfo,
  VaultBackupConflictMode,
  VaultBackupPreviewResult,
  VaultBackupRestoreResult,
  VaultCaRotationStatus,
  VaultContentValidation,
  VaultGenerateRequest,
  VaultGenerateResult,
  VaultLease,
  VaultRevealResult,
  VaultRotationHook,
  VaultSecretDetail,
  VaultSecretKind,
  VaultSecretSummary,
  VaultSettings,
  VaultStatus,
  VaultSyncResult,
  WebhookInfo
} from './types';
import type { YamlIssue } from './yaml';
import { parseSseLines } from './utils';

const jsonHeaders = { 'Content-Type': 'application/json', 'X-Requested-With': 'eh-dockmanager' };

export type StepUpPromptHandler = (context: { action?: string; error?: string }) => Promise<string | null>;

let stepUpHandler: StepUpPromptHandler | null = null;

/** Registers the UI handler invoked when a destructive API call requires TOTP step-up confirmation. */
export function setStepUpHandler(handler: StepUpPromptHandler | null): void {
  stepUpHandler = handler;
}

async function req<T>(path: string, init: RequestInit = {}): Promise<T> {
  let stepUpCode: string | null = null;
  for (let attempt = 0; attempt < 5; attempt += 1) {
    const headers = new Headers(init.headers);
    if (!headers.has('X-Requested-With')) headers.set('X-Requested-With', 'eh-dockmanager');
    if (stepUpCode) headers.set('X-EHDM-Totp', stepUpCode);
    const response = await fetch(path, { credentials: 'same-origin', ...init, headers });
    const text = await response.text();
    const body = text.length > 0 ? safeParse(text) : undefined;
    if (!response.ok) {
      if (response.status === 403 && body?.requiresStepUp === true && stepUpHandler) {
        const action = typeof body.action === 'string' ? body.action : undefined;
        const error = attempt > 0 && typeof body.error === 'string' ? body.error : undefined;
        const code = await stepUpHandler({ action, error });
        if (code === null) throw new Error('Action cancelled.');
        stepUpCode = code;
        continue;
      }
      const message = (body && (body.error || body.title)) || `${response.status} ${response.statusText}`;
      throw new Error(typeof message === 'string' ? message : JSON.stringify(message));
    }
    return body as T;
  }
  throw new Error('TOTP step-up verification failed after multiple attempts.');
}

async function reqBlob(path: string, init: RequestInit = {}): Promise<Blob> {
  let stepUpCode: string | null = null;
  for (let attempt = 0; attempt < 5; attempt += 1) {
    const headers = new Headers(init.headers);
    if (!headers.has('X-Requested-With')) headers.set('X-Requested-With', 'eh-dockmanager');
    if (stepUpCode) headers.set('X-EHDM-Totp', stepUpCode);
    const response = await fetch(path, { credentials: 'same-origin', ...init, headers });
    if (response.ok) return response.blob();
    const text = await response.text().catch(() => '');
    const body = text.length > 0 ? safeParse(text) : undefined;
    if (response.status === 403 && body?.requiresStepUp === true && stepUpHandler) {
      const action = typeof body.action === 'string' ? body.action : undefined;
      const error = attempt > 0 && typeof body.error === 'string' ? body.error : undefined;
      const code = await stepUpHandler({ action, error });
      if (code === null) throw new Error('Action cancelled.');
      stepUpCode = code;
      continue;
    }
    const message = (body && (body.error || body.title)) || `${response.status} ${response.statusText}`;
    throw new Error(typeof message === 'string' ? message : JSON.stringify(message));
  }
  throw new Error('TOTP step-up verification failed after multiple attempts.');
}

/** Raw-text request for endpoints that return YAML/plain text rather than JSON. */
async function reqText(path: string, init: RequestInit = {}): Promise<string> {
  const headers = new Headers(init.headers);
  if (!headers.has('X-Requested-With')) headers.set('X-Requested-With', 'eh-dockmanager');
  const response = await fetch(path, { credentials: 'same-origin', ...init, headers });
  const body = await response.text();
  if (!response.ok) throw new Error(body || `${response.status} ${response.statusText}`);
  return body;
}

function safeParse(text: string): Record<string, unknown> {
  try {
    return JSON.parse(text);
  } catch {
    return { raw: text };
  }
}

const get = <T>(path: string) => req<T>(path);
const post = <T>(path: string, body?: unknown, signal?: AbortSignal) =>
  req<T>(path, {
    method: 'POST',
    headers: jsonHeaders,
    body: body === undefined ? undefined : JSON.stringify(body),
    signal
  });
const put = <T>(path: string, body?: unknown) =>
  req<T>(path, { method: 'PUT', headers: jsonHeaders, body: body === undefined ? undefined : JSON.stringify(body) });
const del = <T>(path: string) => req<T>(path, { method: 'DELETE' });

async function streamPostSse(
  path: string,
  payload: unknown,
  onEvent: (raw: string) => void,
  signal?: AbortSignal
): Promise<void> {
  const response = await fetch(path, {
    method: 'POST',
    credentials: 'same-origin',
    headers: jsonHeaders,
    body: JSON.stringify(payload),
    signal
  });
  if (!response.ok) {
    const text = await response.text().catch(() => '');
    const body = text ? safeParse(text) : undefined;
    const msg = (body && (body.error || body.title)) || `${response.status} ${response.statusText}`;
    throw new Error(typeof msg === 'string' ? msg : JSON.stringify(msg));
  }
  const reader = response.body?.getReader();
  if (!reader) return;
  const decoder = new TextDecoder();
  let carry = '';
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    const chunk = decoder.decode(value, { stream: true });
    const parsed = parseSseLines(chunk, carry);
    carry = parsed.carry;
    for (const evt of parsed.events) onEvent(evt);
  }
  if (carry.trim()) {
    const tail = parseSseLines(`${carry}\n\n`, '');
    for (const evt of tail.events) onEvent(evt);
  }
}

export const api = {
  // ── Auth ────────────────────────────────────────────────────────────────
  me: () => get<SessionUser>('/api/auth/me'),
  login: (username: string, password: string, totpCode?: string) =>
    post<{ authenticated: boolean; requiresTotp?: boolean; role?: string }>('/api/auth/login', {
      username,
      password,
      totpCode
    }),
  logout: () => post<{ ok: boolean }>('/api/auth/logout'),
  changePassword: (currentPassword: string, newPassword: string, totpCode?: string) =>
    post<{ updated: boolean }>('/api/auth/password', { currentPassword, newPassword, totpCode }),
  totpSetup: () => post<{ secret: string; otpauthUri: string; qrSvg: string }>('/api/auth/totp/setup'),
  totpEnable: (code: string) => post<{ enabled: boolean }>('/api/auth/totp/enable', { code }),
  totpDisable: (code?: string) => post<{ enabled: boolean }>('/api/auth/totp/disable', { code }),
  totpStepUp: (code: string) => post<{ verified: boolean; expiresAt?: string | null }>('/api/auth/totp/step-up', { code }),
  passkeys: () => get<PasskeyInfo[]>('/api/auth/passkey/list'),
  passkeyRegisterBegin: () => post<{ flowId: string; options: unknown }>('/api/auth/passkey/register/begin'),
  passkeyRegisterComplete: (flowId: string, credential: string, name: string) =>
    post<{ ok: boolean }>('/api/auth/passkey/register/complete', { flowId, credential, name }),
  passkeyLoginBegin: (username?: string) =>
    post<{ flowId: string; options: unknown }>('/api/auth/passkey/login/begin', { username }),
  passkeyLoginComplete: (flowId: string, credential: string) =>
    post<{ authenticated: boolean }>('/api/auth/passkey/login/complete', { flowId, credential }),
  deletePasskey: (id: number) => del<{ ok: boolean }>(`/api/auth/passkey/${id}`),
  oidcProviders: () => get<{ google: boolean; microsoft: boolean }>('/api/auth/oidc/providers'),
  mySessions: () => get<UserSessionInfo[]>('/api/auth/sessions'),
  revokeMySession: (sid: string) => del<{ revoked: boolean }>(`/api/auth/sessions/${encodeURIComponent(sid)}`),

  // ── System ──────────────────────────────────────────────────────────────
  systemInfo: () => get<SystemInfo>('/api/system/info'),
  changelog: (refresh = false) =>
    get<GitHubChangelogResponse>(`/api/system/changelog${refresh ? '?refresh=true' : ''}`),
  systemAlerts: () => get<{ alerts: SystemAlertItem[]; status?: SystemMenuStatus }>('/api/system/alerts'),
  health: () => get<HealthInfo>('/api/system/health'),
  network: (hostId?: number) => get<NetworkSummary>(`/api/system/network${hostId ? `?hostId=${hostId}` : ''}`),
  dashboard: (hostId?: number, fresh = false) => {
    const params = new URLSearchParams();
    if (hostId) params.set('hostId', String(hostId));
    if (fresh) params.set('fresh', 'true');
    const query = params.toString();
    return get<DashboardResponse>(`/api/system/dashboard${query ? `?${query}` : ''}`);
  },
  audit: (limit = 200) => get<AuditLogEntry[]>(`/api/system/audit?limit=${limit}`),
  auditQuery: (params: {
    limit?: number;
    offset?: number;
    actor?: string;
    category?: string;
    action?: string;
    target?: string;
    filter?: string;
    success?: boolean;
    from?: string;
    to?: string;
  } = {}) => {
    const qs = new URLSearchParams({ envelope: '1' });
    if (params.limit) qs.set('limit', String(params.limit));
    if (params.offset) qs.set('offset', String(params.offset));
    if (params.actor) qs.set('actor', params.actor);
    if (params.category) qs.set('category', params.category);
    if (params.action) qs.set('action', params.action);
    if (params.target) qs.set('target', params.target);
    if (params.filter) qs.set('filter', params.filter);
    if (params.success !== undefined) qs.set('success', String(params.success));
    if (params.from) qs.set('from', params.from);
    if (params.to) qs.set('to', params.to);
    return get<AuditQueryResponse>(`/api/system/audit?${qs.toString()}`);
  },
  auditExportUrl: (
    format: 'csv' | 'jsonl',
    params: { actor?: string; category?: string; action?: string; target?: string; filter?: string; success?: boolean; from?: string; to?: string; limit?: number } = {}
  ) => {
    const qs = new URLSearchParams({ format, limit: String(params.limit ?? 1000) });
    if (params.actor) qs.set('actor', params.actor);
    if (params.category) qs.set('category', params.category);
    if (params.action) qs.set('action', params.action);
    if (params.target) qs.set('target', params.target);
    if (params.filter) qs.set('filter', params.filter);
    if (params.success !== undefined) qs.set('success', String(params.success));
    if (params.from) qs.set('from', params.from);
    if (params.to) qs.set('to', params.to);
    return `/api/system/audit?${qs.toString()}`;
  },
  recommendations: (params?: { view?: string; hostId?: number | null; target?: string | null }) => {
    const qs = new URLSearchParams();
    if (params?.view) qs.set('view', params.view);
    if (params?.hostId) qs.set('hostId', String(params.hostId));
    if (params?.target) qs.set('target', params.target);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return get<RecommendationItem[]>(`/api/system/recommendations${suffix}`);
  },
  updateHistory: (params?: { targetKind?: string; targetName?: string; eventKind?: string; filter?: string; from?: string; limit?: number }) => {
    const qs = new URLSearchParams();
    if (params?.targetKind) qs.set('targetKind', params.targetKind);
    if (params?.targetName) qs.set('targetName', params.targetName);
    if (params?.eventKind) qs.set('eventKind', params.eventKind);
    if (params?.filter) qs.set('filter', params.filter);
    if (params?.from) qs.set('from', params.from);
    if (params?.limit) qs.set('limit', String(params.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return get<UpdateHistoryEntry[]>(`/api/updates/history${suffix}`);
  },
  sslRegenerate: (dnsNames: string[], ipAddresses: string[]) =>
    post<{ ok: boolean; subject: string; thumbprint: string; expires: string }>('/api/system/ssl/regenerate', {
      dnsNames,
      ipAddresses
    }),
  sslDownloadUrl: '/api/system/ssl/download',
  systemSettings: () => get<SystemSettings>('/api/system/settings'),
  saveSystemSettings: (payload: {
    portalDomain?: string;
    lanIp?: string;
    regenerateCertificate?: boolean;
    auditRetentionDays?: number;
    defaultTheme?: 'dark' | 'light' | 'system';
    defaultDensity?: 'compact' | 'comfortable';
  }) =>
    put<{
      ok: boolean;
      portalDomain: string;
      auditRetentionDays: number;
      defaultTheme?: 'dark' | 'light' | 'system';
      defaultDensity?: 'compact' | 'comfortable';
      certificate: CertificateInfo;
    }>('/api/system/settings', payload),

  // ── Let's Encrypt (ACME) ────────────────────────────────────────────────
  acmeSettings: () => get<AcmeSettings>('/api/system/acme'),
  saveAcme: (payload: Partial<AcmeConfig>) =>
    put<{ saved: boolean; directory: string }>('/api/system/acme', payload),
  issueAcme: () =>
    post<{ ok: boolean; domains: string[]; notAfter?: string | null; error?: string | null }>('/api/system/acme/issue'),

  // ── Self-update ─────────────────────────────────────────────────────────
  selfUpdateStatus: () => get<SelfUpdateStatus>('/api/system/self-update'),
  saveSelfUpdate: (payload: {
    enabled: boolean;
    intervalMinutes: number;
    dailyTime: string;
    schedule: { day: number; time: string }[];
    pruneOldImages: boolean;
    keepRollbackImages?: number;
  }) => put<SelfUpdateStatus>('/api/system/self-update', payload),
  checkSelfUpdate: () => post<SelfUpdateStatus>('/api/system/self-update/check'),
  applySelfUpdate: () => post<{ started: boolean; message: string }>('/api/system/self-update/apply'),
  selfUpdateHistory: (limit = 50) =>
    get<{ history: UpdateHistoryEntry[]; rollbackImages: SelfRollbackImageInfo[] }>(`/api/system/self-update/history?limit=${limit}`),
  rollbackSelfUpdate: (imageId: string) =>
    post<{ started: boolean; message: string }>('/api/system/self-update/rollback', { imageId }),

  // ── Portal ──────────────────────────────────────────────────────────────
  landing: (includeHidden = false) =>
    get<LandingResponse>(`/api/portal/landing${includeHidden ? '?includeHidden=true' : ''}`),
  portalApps: () => get<PortalApp[]>('/api/portal/apps'),
  savePortalApp: (app: Partial<PortalApp>) => put<{ id: number; subdomain: string }>('/api/portal/apps', app),
  deletePortalApp: (subdomain: string) => del<{ deleted: boolean }>(`/api/portal/apps/${subdomain}`),
  portalAppIconUrl: (subdomain: string) => `/api/portal/apps/${encodeURIComponent(subdomain)}/icon`,
  portalAppLogs: (subdomain: string, limit = 100) =>
    get<PortalProxyLogEntry[]>(`/api/portal/apps/${encodeURIComponent(subdomain)}/logs?limit=${limit}`),
  clearPortalAppLogs: (subdomain: string) =>
    del<{ cleared: boolean }>(`/api/portal/apps/${encodeURIComponent(subdomain)}/logs`),
  reorderPortalApps: (order: string[]) => post<{ reordered: number }>('/api/portal/apps/reorder', { order }),
  refreshPortal: () => post<{ refreshed: boolean }>('/api/portal/refresh'),
  portalUptime: () => get<{ config: PortalUptimeConfig; summaries: PortalAppUptimeSummary[] }>('/api/portal/uptime'),
  savePortalUptime: (payload: Partial<PortalUptimeConfig>) =>
    put<{ saved: boolean; config: PortalUptimeConfig }>('/api/portal/uptime', payload),
  probePortalUptime: () => post<{ summaries: PortalAppUptimeSummary[] }>('/api/portal/uptime/probe'),
  stackGitOps: (name: string) => get<StackGitOpsConfig>(`/api/stacks/${encodeURIComponent(name)}/gitops`),
  saveStackGitOps: (name: string, payload: Partial<StackGitOpsConfig>) =>
    put<{ saved: boolean; config: StackGitOpsConfig }>(`/api/stacks/${encodeURIComponent(name)}/gitops`, payload),
  checkStackGitOps: (name: string) =>
    post<StackGitOpsCheckResult>(`/api/stacks/${encodeURIComponent(name)}/gitops/check`),
  syncStackGitOps: (name: string, deploy: boolean, hostId?: number) => {
    const qs = new URLSearchParams({ deploy: String(deploy) });
    if (hostId) qs.set('hostId', String(hostId));
    return post<StackGitOpsSyncResult>(`/api/stacks/${encodeURIComponent(name)}/gitops/sync?${qs.toString()}`);
  },
  stackLogs: (name: string, opts?: { tail?: number; timestamps?: boolean; hostId?: number }) => {
    const qs = new URLSearchParams();
    if (opts?.tail) qs.set('tail', String(opts.tail));
    if (opts?.timestamps) qs.set('timestamps', '1');
    if (opts?.hostId) qs.set('hostId', String(opts.hostId));
    const q = qs.toString();
    return get<{ stack: string; services: string[]; lines: StackLogLine[] }>(
      `/api/stacks/${encodeURIComponent(name)}/logs${q ? `?${q}` : ''}`
    );
  },
  renameContainer: (id: string, newName: string, hostId?: number) =>
    post<{ renamed: boolean; newName: string }>(
      `/api/containers/${encodeURIComponent(id)}/rename${hostId ? `?hostId=${hostId}` : ''}`,
      { newName }
    ),
  updateContainerResources: (id: string, payload: { memoryMb?: number; cpus?: number; pidsLimit?: number }, hostId?: number) =>
    post<{ updated: boolean }>(
      `/api/containers/${encodeURIComponent(id)}/resources${hostId ? `?hostId=${hostId}` : ''}`,
      payload
    ),
  cveSchedule: () =>
    get<{ config: ScheduledCveConfig; items: ContainerCveSummaryItem[] }>('/api/system/cve-schedule'),
  saveCveSchedule: (payload: Partial<ScheduledCveConfig>) =>
    put<{ saved: boolean; config: ScheduledCveConfig }>('/api/system/cve-schedule', payload),
  runCveScan: () =>
    post<{ config: ScheduledCveConfig; items: ContainerCveSummaryItem[] }>('/api/system/cve-schedule/run'),
  templates: () =>
    get<{ config: AppTemplatesConfig; templates: AppTemplateItem[] }>('/api/templates'),
  saveTemplatesConfig: (payload: AppTemplatesConfig) =>
    put<{ saved: boolean; config: AppTemplatesConfig }>('/api/templates/config', payload),
  renderTemplate: (templateId: string, values: Record<string, string>) =>
    post<{ templateId: string; stackName: string; yaml: string }>('/api/templates/render', { templateId, values }),
  portalCandidates: (params: { hostId?: number; clusterId?: number }) =>
    get<PortalCandidatesResponse>(
      `/api/portal/available?${params.hostId !== undefined ? `hostId=${params.hostId}` : `clusterId=${params.clusterId}`}`
    ),
  bulkAddPortalApps: (apps: PortalAppInput[]) => post<{ added: number }>('/api/portal/apps/bulk', { apps }),

  // ── Stacks ──────────────────────────────────────────────────────────────
  stacks: (hostId?: number) => get<StackSummary[]>(`/api/stacks${hostId ? `?hostId=${hostId}` : ''}`),
  stack: (name: string) => get<{ name: string; yaml: string; env?: string; meta: unknown }>(`/api/stacks/${encodeURIComponent(name)}`),
  stackStats: (name: string, hostId?: number) =>
    get<StackStats>(`/api/stacks/${encodeURIComponent(name)}/stats${hostId ? `?hostId=${hostId}` : ''}`),
  validateStack: (yaml: string) =>
    post<{ valid: boolean; name?: string | null; serviceCount: number; issues: YamlIssue[] }>(
      '/api/stacks/validate',
      { yaml }
    ),
  saveStack: (name: string, payload: Record<string, unknown> & { changeNote?: string }) =>
    put<{ saved: boolean }>(`/api/stacks/${encodeURIComponent(name)}`, payload),
  stackYamlHistory: (name: string, limit = 50) =>
    get<StackYamlHistoryResponse>(`/api/stacks/${encodeURIComponent(name)}/yaml-history?limit=${limit}`),
  restoreStackYamlRevision: (name: string, id: number, deploy = false, hostId?: number) =>
    post<StackYamlRestoreResponse>(
      `/api/stacks/${encodeURIComponent(name)}/yaml-history/${id}/restore`,
      { deploy, hostId }
    ),
  deleteStackYamlRevision: (name: string, id: number) =>
    del<{ deleted: boolean; id: number }>(`/api/stacks/${encodeURIComponent(name)}/yaml-history/${id}`),
  clearStackYamlHistory: (name: string) =>
    del<{ deleted: number }>(`/api/stacks/${encodeURIComponent(name)}/yaml-history`),
  deleteStack: (name: string) => del<{ deleted: boolean }>(`/api/stacks/${encodeURIComponent(name)}`),
  deployStack: (name: string, hostId?: number) =>
    post<unknown>(`/api/stacks/${encodeURIComponent(name)}/deploy${hostId ? `?hostId=${hostId}` : ''}`),
  stackAction: (name: string, action: string, hostId?: number) =>
    post<unknown>(`/api/stacks/${encodeURIComponent(name)}/action${hostId ? `?hostId=${hostId}` : ''}`, { action }),
  setAutoUpdate: (name: string, payload: Record<string, unknown>) =>
    put<{ saved: boolean; keepRollbackImages?: number }>(`/api/stacks/${encodeURIComponent(name)}/autoupdate`, payload),
  checkStackUpdates: (name: string, hostId?: number) =>
    post<StackUpdateCheckResult>(`/api/stacks/${encodeURIComponent(name)}/check-updates${hostId ? `?hostId=${hostId}` : ''}`),
  stackUpdateHistory: (name: string, hostId?: number, limit = 50) =>
    get<{ name: string; meta: unknown; rollbackImages: RetainedImageInfo[]; history: UpdateHistoryEntry[] }>(
      `/api/stacks/${encodeURIComponent(name)}/update-history?limit=${limit}${hostId ? `&hostId=${hostId}` : ''}`
    ),
  rollbackStack: (name: string, payload?: { imageId?: string; serviceName?: string }, hostId?: number) =>
    post<{ rolledBack: boolean; name: string; imageId?: string | null }>(
      `/api/stacks/${encodeURIComponent(name)}/rollback${hostId ? `?hostId=${hostId}` : ''}`,
      payload ?? {}
    ),
  setStackSettings: (name: string, payload: { startDelayAfterRebootSeconds: number }) =>
    put<{ saved: boolean; startDelayAfterRebootSeconds: number }>(`/api/stacks/${encodeURIComponent(name)}/settings`, payload),
  convertDockerRun: (command: string) => post<ConvertResult>('/api/stacks/convert/docker-run', { source: command }),
  convertToK8s: (payload: { source?: string; name?: string }) =>
    reqText('/api/stacks/convert/compose-to-k8s', {
      method: 'POST',
      headers: jsonHeaders,
      body: JSON.stringify(payload)
    }),
  importStack: (name: string, url: string) => post<{ imported: boolean }>('/api/stacks/import', { name, url }),
  stackSecrets: (stack?: string) =>
    get<StackSecretMeta[]>(`/api/stacks/secrets${stack ? `?stack=${encodeURIComponent(stack)}` : ''}`),
  saveSecret: (name: string, value: string, stack?: string) =>
    post<{ saved: boolean }>('/api/stacks/secrets', { name, value, stack }),
  deleteSecret: (name: string, stack?: string) =>
    del<{ deleted: boolean }>(
      `/api/stacks/secrets/${encodeURIComponent(name)}${stack ? `?stack=${encodeURIComponent(stack)}` : ''}`
    ),

  // ── Containers ──────────────────────────────────────────────────────────
  containers: (hostId?: number | 'all') =>
    get<DockerContainerSummary[]>(
      `/api/containers${hostId === 'all' ? '?hostId=all' : hostId ? `?hostId=${hostId}` : ''}`
    ),
  container: (id: string, hostId?: number) =>
    get<Record<string, unknown>>(`/api/containers/${encodeURIComponent(id)}${hostId ? `?hostId=${hostId}` : ''}`),
  containerAction: (id: string, action: string, hostId?: number) =>
    post<{ ok: boolean }>(`/api/containers/${encodeURIComponent(id)}/action${hostId ? `?hostId=${hostId}` : ''}`, {
      action
    }),
  logsUrl: (id: string, tail = 300, timestamps = false, hostId?: number) =>
    `/api/containers/${encodeURIComponent(id)}/logs?tail=${tail}&timestamps=${timestamps ? 1 : 0}${hostId ? `&hostId=${hostId}` : ''}`,
  statsUrl: (id: string, hostId?: number) =>
    `/api/containers/${encodeURIComponent(id)}/stats${hostId ? `?hostId=${hostId}` : ''}`,
  containerMetrics: (id: string, hostId?: number) =>
    get<ContainerMetricsResponse>(`/api/containers/${encodeURIComponent(id)}/metrics${hostId ? `?hostId=${hostId}` : ''}`),
  containerNetwork: (id: string, hostId?: number) =>
    get<ContainerNetworkHistory>(`/api/containers/${encodeURIComponent(id)}/network${hostId ? `?hostId=${hostId}` : ''}`),
  containerTop: (id: string, hostId?: number) =>
    get<ContainerTopResult>(`/api/containers/${encodeURIComponent(id)}/top${hostId ? `?hostId=${hostId}` : ''}`),
  execUrl: (id: string, cmd: string, hostId?: number) =>
    `${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/ws/exec/${encodeURIComponent(id)}?cmd=${encodeURIComponent(cmd)}${hostId ? `&hostId=${hostId}` : ''}`,
  archiveList: (id: string, path: string, hostId?: number) =>
    get<TarEntryInfo[]>(`/api/containers/${encodeURIComponent(id)}/archive?path=${encodeURIComponent(path)}${hostId ? `&hostId=${hostId}` : ''}`),
  archiveFileUrl: (id: string, path: string, hostId?: number) =>
    `/api/containers/${encodeURIComponent(id)}/archive/file?path=${encodeURIComponent(path)}${hostId ? `&hostId=${hostId}` : ''}`,
  readArchiveFileText: async (
    id: string,
    path: string,
    hostId?: number,
    maxBytes = 512 * 1024
  ): Promise<{ text?: string; binary: boolean; size: number; tooLarge?: boolean }> => {
    const response = await fetch(
      `/api/containers/${encodeURIComponent(id)}/archive/file?path=${encodeURIComponent(path)}${hostId ? `&hostId=${hostId}` : ''}`,
      { credentials: 'same-origin', headers: { 'X-Requested-With': 'eh-dockmanager' } }
    );
    if (!response.ok) {
      const msg = await response.text().catch(() => '');
      throw new Error(msg || `${response.status} ${response.statusText}`);
    }
    const buf = new Uint8Array(await response.arrayBuffer());
    if (buf.byteLength > maxBytes) return { binary: false, size: buf.byteLength, tooLarge: true };
    const sample = buf.subarray(0, Math.min(buf.byteLength, 8192));
    for (let i = 0; i < sample.length; i += 1) {
      if (sample[i] === 0) return { binary: true, size: buf.byteLength };
    }
    return { text: new TextDecoder('utf-8', { fatal: false }).decode(buf), binary: false, size: buf.byteLength };
  },
  uploadArchiveFile: async (
    id: string,
    dirPath: string,
    fileName: string,
    content: Blob | string,
    hostId?: number
  ): Promise<{ uploaded: boolean }> => {
    const query = `path=${encodeURIComponent(dirPath)}&fileName=${encodeURIComponent(fileName)}${hostId ? `&hostId=${hostId}` : ''}`;
    const response = await fetch(`/api/containers/${encodeURIComponent(id)}/archive?${query}`, {
      method: 'PUT',
      credentials: 'same-origin',
      headers: { 'X-Requested-With': 'eh-dockmanager' },
      body: content
    });
    const text = await response.text();
    const body = text.length > 0 ? safeParse(text) : undefined;
    if (!response.ok) {
      const message = (body && (body.error || body.title)) || `${response.status} ${response.statusText}`;
      throw new Error(typeof message === 'string' ? message : JSON.stringify(message));
    }
    return (body as { uploaded: boolean }) ?? { uploaded: true };
  },
  exportCompose: (id: string, hostId?: number) =>
    post<ConvertResult>(`/api/containers/${encodeURIComponent(id)}/export-compose${hostId ? `?hostId=${hostId}` : ''}`),
  cveScan: async (id: string, hostId?: number): Promise<CveScanResult> => {
    const res = await post<CveScanResult | CveFinding[]>(
      `/api/containers/${encodeURIComponent(id)}/cve-scan${hostId ? `?hostId=${hostId}` : ''}`
    );
    if (Array.isArray(res)) {
      return { inventoryFound: true, packagesScanned: 0, count: res.length, findings: res };
    }
    return res;
  },
  recreateContainer: (id: string, payload: { image?: string; env?: string[]; ports?: string[]; restartPolicy?: string }, hostId?: number) =>
    post<{ recreated: boolean; id: string; backupName: string; wasRunning: boolean }>(
      `/api/containers/${encodeURIComponent(id)}/recreate${hostId ? `?hostId=${hostId}` : ''}`,
      payload
    ),

  // ── Images & registries ─────────────────────────────────────────────────
  images: (hostId?: number) =>
    get<DockerImageSummary[]>(`/api/images${hostId ? `?hostId=${hostId}` : ''}`),
  pruneImages: (dangling: boolean, hostId?: number) =>
    post<{ ImagesDeleted?: unknown[]; SpaceReclaimed?: number }>(`/api/images/prune?dangling=${dangling}${hostId ? `&hostId=${hostId}` : ''}`),
  volumes: (hostId?: number) =>
    get<{ volumes: DockerVolumeInfo[] }>(`/api/volumes${hostId ? `?hostId=${hostId}` : ''}`),
  createVolume: (payload: { name: string; driver?: string }, hostId?: number) =>
    post<Record<string, unknown>>(`/api/volumes${hostId ? `?hostId=${hostId}` : ''}`, payload),
  removeVolume: (name: string, confirm: boolean, hostId?: number) =>
    del<{ removed?: boolean; dryRun?: boolean }>(`/api/volumes/${encodeURIComponent(name)}?confirm=${confirm}${hostId ? `&hostId=${hostId}` : ''}`),
  pruneVolumes: (confirm: boolean, hostId?: number) =>
    post<{ dryRun?: boolean; count?: number; reclaimableBytes?: number; volumes?: { name: string; sizeBytes: number }[]; VolumesDeleted?: string[]; SpaceReclaimed?: number }>(
      `/api/volumes/prune?confirm=${confirm}${hostId ? `&hostId=${hostId}` : ''}`
    ),
  volumeFiles: (name: string, path = '/', hostId?: number) =>
    get<{ volume: string; path: string; entries: TarEntryInfo[] }>(
      `/api/volumes/${encodeURIComponent(name)}/files?path=${encodeURIComponent(path)}${hostId ? `&hostId=${hostId}` : ''}`
    ),
  volumeBackupUrl: (name: string, hostId?: number) =>
    `/api/volumes/${encodeURIComponent(name)}/backup${hostId ? `?hostId=${hostId}` : ''}`,
  restoreVolume: (name: string, file: File, hostId?: number) => {
    const qs = new URLSearchParams({ filename: file.name });
    if (hostId) qs.set('hostId', String(hostId));
    return req<{ restored: boolean; name: string }>(
      `/api/volumes/${encodeURIComponent(name)}/restore?${qs.toString()}`,
      {
        method: 'POST',
        headers: { 'Content-Type': file.type || 'application/octet-stream' },
        body: file
      }
    );
  },
  networks: (hostId?: number) =>
    get<DockerNetworkInfo[]>(`/api/networks${hostId ? `?hostId=${hostId}` : ''}`),
  createNetwork: (payload: { name: string; driver?: string; internal?: boolean; attachable?: boolean; subnet?: string; gateway?: string }, hostId?: number) =>
    post<Record<string, unknown>>(`/api/networks${hostId ? `?hostId=${hostId}` : ''}`, payload),
  connectNetwork: (id: string, payload: { containerId: string; ipv4Address?: string }, hostId?: number) =>
    post<{ connected: boolean }>(`/api/networks/${encodeURIComponent(id)}/connect${hostId ? `?hostId=${hostId}` : ''}`, payload),
  disconnectNetwork: (id: string, payload: { containerId: string; force?: boolean }, hostId?: number) =>
    post<{ disconnected: boolean }>(`/api/networks/${encodeURIComponent(id)}/disconnect${hostId ? `?hostId=${hostId}` : ''}`, payload),
  removeNetwork: (id: string, confirm: boolean, hostId?: number) =>
    del<{ removed?: boolean; dryRun?: boolean }>(`/api/networks/${encodeURIComponent(id)}?confirm=${confirm}${hostId ? `&hostId=${hostId}` : ''}`),
  pullImageStream: (
    payload: { image: string; tag?: string; registryId?: number },
    hostId: number | undefined,
    onEvent: (raw: string) => void,
    signal?: AbortSignal
  ) => streamPostSse(`/api/images/pull${hostId ? `?hostId=${hostId}` : ''}`, payload, onEvent, signal),
  buildImageStream: (
    payload: { tag: string; dockerfile: string; noCache?: boolean },
    hostId: number | undefined,
    onEvent: (raw: string) => void,
    signal?: AbortSignal
  ) => streamPostSse(`/api/images/build${hostId ? `?hostId=${hostId}` : ''}`, payload, onEvent, signal),
  tagImage: (id: string, payload: { repo: string; tag?: string }, hostId?: number) =>
    post<{ tagged: boolean; repo: string; tag: string }>(`/api/images/${encodeURIComponent(id)}/tag${hostId ? `?hostId=${hostId}` : ''}`, payload),
  pushImageStream: (
    payload: { image: string; tag?: string; registryId?: number },
    hostId: number | undefined,
    onEvent: (raw: string) => void,
    signal?: AbortSignal
  ) => streamPostSse(`/api/images/push${hostId ? `?hostId=${hostId}` : ''}`, payload, onEvent, signal),
  pullImage: (image: string, tag: string, registryId?: number, hostId?: number) =>
    post<unknown>(`/api/images/pull${hostId ? `?hostId=${hostId}` : ''}`, { image, tag, registryId }),
  removeImage: (id: string, hostId?: number) =>
    del<{ removed: boolean }>(`/api/images/${encodeURIComponent(id)}${hostId ? `?hostId=${hostId}` : ''}`),
  runImage: (payload: {
    image: string;
    name?: string;
    command?: string;
    env?: string[];
    ports?: string[];
    restartPolicy?: string;
    start?: boolean;
  }, hostId?: number) => post<{ id: string; name: string }>(`/api/containers${hostId ? `?hostId=${hostId}` : ''}`, payload),
  registries: () => get<RegistryInfo[]>('/api/registries'),
  saveRegistry: (payload: Record<string, unknown>) => post<{ id: number }>('/api/registries', payload),
  deleteRegistry: (id: number) => del<{ deleted: boolean }>(`/api/registries/${id}`),

  // ── Hosts ───────────────────────────────────────────────────────────────
  hosts: () => get<DockerHostInfo[]>('/api/hosts'),
  saveHost: (payload: Record<string, unknown>) => post<{ id: number }>('/api/hosts', payload),
  deleteHost: (id: number) => del<{ deleted: boolean }>(`/api/hosts/${id}`),
  testHost: (id: number) => post<{ online: boolean }>(`/api/hosts/${id}/test`),
  wakeHost: (id: number) => post<{ sent: boolean }>(`/api/hosts/${id}/wake`),
  enrollAgent: (name: string, host?: string, port?: number) =>
    post<{
      clientCertificatePem: string;
      clientKeyPem: string;
      caCertificatePem: string;
      endpoint: string;
      compose: string;
    }>('/api/hosts/agent/enroll', { name, host, port }),

  // ── Kubernetes ──────────────────────────────────────────────────────────
  clusters: () => get<KubeClusterInfo[]>('/api/clusters'),
  saveCluster: (payload: Record<string, unknown>) => post<{ id: number }>('/api/clusters', payload),
  deleteCluster: (id: number) => del<{ deleted: boolean }>(`/api/clusters/${id}`),
  testCluster: (id: number) => post<{ online: boolean }>(`/api/clusters/${id}/test`),
  namespaces: (id: number) => get<{ items?: unknown[] }>(`/api/clusters/${id}/namespaces`),
  pods: (id: number, namespace = '') =>
    get<{ items?: unknown[] }>(`/api/clusters/${id}/pods${namespace ? `?namespace=${namespace}` : ''}`),
  deployments: (id: number, namespace = '') =>
    get<{ items?: unknown[] }>(`/api/clusters/${id}/deployments${namespace ? `?namespace=${namespace}` : ''}`),
  services: (id: number, namespace = '') =>
    get<{ items?: unknown[] }>(`/api/clusters/${id}/services${namespace ? `?namespace=${namespace}` : ''}`),
  httpRoutes: (id: number, namespace = '') =>
    get<{ items?: unknown[] }>(`/api/clusters/${id}/httproutes${namespace ? `?namespace=${namespace}` : ''}`),
  statefulsets: (id: number, namespace = '') =>
    get<{ items?: unknown[] }>(`/api/clusters/${id}/statefulsets${namespace ? `?namespace=${namespace}` : ''}`),
  daemonsets: (id: number, namespace = '') =>
    get<{ items?: unknown[] }>(`/api/clusters/${id}/daemonsets${namespace ? `?namespace=${namespace}` : ''}`),
  jobs: (id: number, namespace = '') =>
    get<{ items?: unknown[] }>(`/api/clusters/${id}/jobs${namespace ? `?namespace=${namespace}` : ''}`),
  cronjobs: (id: number, namespace = '') =>
    get<{ items?: unknown[] }>(`/api/clusters/${id}/cronjobs${namespace ? `?namespace=${namespace}` : ''}`),
  configmaps: (id: number, namespace = '') =>
    get<{ items?: unknown[] }>(`/api/clusters/${id}/configmaps${namespace ? `?namespace=${namespace}` : ''}`),
  k8sSecrets: (id: number, namespace = '') =>
    get<{ name: string; namespace: string; type: string; createdAt?: string; keys: string[] }[]>(
      `/api/clusters/${id}/secrets${namespace ? `?namespace=${namespace}` : ''}`
    ),
  ingresses: (id: number, namespace = '') =>
    get<{ items?: unknown[] }>(`/api/clusters/${id}/ingresses${namespace ? `?namespace=${namespace}` : ''}`),
  nodes: (id: number) => get<{ items?: unknown[] }>(`/api/clusters/${id}/nodes`),
  pvcs: (id: number, namespace = '') =>
    get<{ items?: unknown[] }>(`/api/clusters/${id}/pvcs${namespace ? `?namespace=${namespace}` : ''}`),
  k8sEvents: (id: number, namespace = '') =>
    get<{ items?: unknown[] }>(`/api/clusters/${id}/events${namespace ? `?namespace=${namespace}` : ''}`),
  k8sResourceYaml: (id: number, kind: string, ns: string, name: string) =>
    get<{ kind: string; namespace: string; name: string; yaml: string }>(
      `/api/clusters/${id}/yaml?kind=${encodeURIComponent(kind)}&namespace=${encodeURIComponent(ns)}&name=${encodeURIComponent(name)}`
    ),
  createNamespace: (id: number, name: string) =>
    post<{ ok: boolean }>(`/api/clusters/${id}/namespaces`, { name }),
  deletePod: (id: number, ns: string, name: string, confirm = true) =>
    del<{ ok?: boolean; dryRun?: boolean }>(`/api/clusters/${id}/pods/${encodeURIComponent(ns)}/${encodeURIComponent(name)}?confirm=${confirm}`),
  deleteDeployment: (id: number, ns: string, name: string, confirm = true) =>
    del<{ ok?: boolean; dryRun?: boolean }>(`/api/clusters/${id}/deployments/${encodeURIComponent(ns)}/${encodeURIComponent(name)}?confirm=${confirm}`),
  restartStatefulset: (id: number, ns: string, name: string) =>
    post<{ ok: boolean }>(`/api/clusters/${id}/statefulsets/${encodeURIComponent(ns)}/${encodeURIComponent(name)}/restart`),
  setDeploymentImage: (id: number, ns: string, name: string, image: string, container?: string) =>
    post<{ ok: boolean }>(`/api/clusters/${id}/deployments/${encodeURIComponent(ns)}/${encodeURIComponent(name)}/image`, { image, container }),
  applyManifest: (id: number, yaml: string, namespace = 'default') =>
    post<{ applied: string[] }>(`/api/clusters/${id}/apply`, { yaml, namespace }),
  restartDeployment: (id: number, ns: string, name: string) =>
    post<{ ok: boolean }>(`/api/clusters/${id}/deployments/${ns}/${name}/restart`),
  scaleDeployment: (id: number, ns: string, name: string, replicas: number) =>
    post<{ ok: boolean }>(`/api/clusters/${id}/deployments/${encodeURIComponent(ns)}/${encodeURIComponent(name)}/scale`, { replicas }),
  podLogs: (id: number, ns: string, pod: string, container?: string, timestamps = true) => {
    const params = new URLSearchParams();
    if (container) params.set('container', container);
    params.set('timestamps', timestamps ? '1' : '0');
    return reqText(`/api/clusters/${id}/pods/${encodeURIComponent(ns)}/${encodeURIComponent(pod)}/logs?${params.toString()}`);
  },

  // ── Webhooks ────────────────────────────────────────────────────────────
  webhooks: () => get<WebhookInfo[]>('/api/webhooks'),
  saveWebhook: (payload: Record<string, unknown>) => post<{ id: number }>('/api/webhooks', payload),
  deleteWebhook: (id: number) => del<{ deleted: boolean }>(`/api/webhooks/${id}`),
  testWebhook: (id: number) => post<{ lastStatus: string }>(`/api/webhooks/${id}/test`),

  // ── Users & MCP keys ────────────────────────────────────────────────────
  users: () => get<UserInfo[]>('/api/users'),
  pendingUsers: () => get<UserInfo[]>('/api/users/pending'),
  approveUser: (id: number, role: string) => post<{ approved: boolean }>(`/api/users/${id}/approve`, { role }),
  updateUser: (
    id: number,
    payload: { role?: string; disabled?: boolean; customRoleId?: number | null; clearCustomRole?: boolean; teamIds?: number[] }
  ) =>
    put<{ updated: boolean; role: string; disabled: boolean; customRoleId?: number | null }>(`/api/users/${id}`, payload),
  createUser: (payload: { username: string; password: string; email?: string; role?: string; customRoleId?: number | null; teamIds?: number[] }) =>
    post<{ id: number; username: string; role: string }>('/api/users', payload),
  deleteUser: (id: number) => del<{ deleted: boolean }>(`/api/users/${id}`),
  userSessions: (id: number) => get<UserSessionInfo[]>(`/api/users/${id}/sessions`),
  revokeAllUserSessions: (id: number) => del<{ revoked: number }>(`/api/users/${id}/sessions`),
  revokeUserSession: (id: number, sid: string) => del<{ revoked: boolean }>(`/api/users/${id}/sessions/${encodeURIComponent(sid)}`),

  // ── Enterprise RBAC (Roles & Teams) ─────────────────────────────────────
  rbacRoles: () => get<CustomRoleInfo[]>('/api/rbac/roles'),
  createRbacRole: (payload: { name: string; description: string; scopes: string }) =>
    post<CustomRoleInfo>('/api/rbac/roles', payload),
  updateRbacRole: (id: number, payload: { name?: string; description?: string; scopes?: string }) =>
    put<CustomRoleInfo>(`/api/rbac/roles/${id}`, payload),
  deleteRbacRole: (id: number) => del<{ deleted: boolean }>(`/api/rbac/roles/${id}`),
  rbacTeams: () => get<TeamInfo[]>('/api/rbac/teams'),
  createRbacTeam: (payload: { name: string; description: string; roleId?: number | null; scopes?: string; externalGroup?: string; memberIds?: number[] }) =>
    post<TeamInfo>('/api/rbac/teams', payload),
  updateRbacTeam: (id: number, payload: { name?: string; description?: string; roleId?: number | null; scopes?: string; externalGroup?: string; memberIds?: number[] }) =>
    put<TeamInfo>(`/api/rbac/teams/${id}`, payload),
  deleteRbacTeam: (id: number) => del<{ deleted: boolean }>(`/api/rbac/teams/${id}`),

  // ── Contextual AI / LLM Connections ─────────────────────────────────────
  aiProviders: () => get<LlmProviderInfo[]>('/api/ai/providers'),
  aiGuardrails: () => get<AiGuardrailsConfig>('/api/ai/guardrails'),
  saveAiGuardrails: (payload: AiGuardrailsConfig) => put<AiGuardrailsConfig>('/api/ai/guardrails', payload),
  aiUsage: (params?: { days?: number; user?: string; provider?: string; model?: string; limit?: number; offset?: number }) => {
    const qs = new URLSearchParams();
    if (params?.days) qs.set('days', String(params.days));
    if (params?.user) qs.set('user', params.user);
    if (params?.provider) qs.set('provider', params.provider);
    if (params?.model) qs.set('model', params.model);
    if (params?.limit) qs.set('limit', String(params.limit));
    if (params?.offset) qs.set('offset', String(params.offset));
    const q = qs.toString();
    return get<AiUsageReport>(`/api/ai/usage${q ? `?${q}` : ''}`);
  },
  aiUsageExportUrl: (
    format: 'csv' | 'jsonl',
    params?: { days?: number; user?: string; provider?: string; model?: string }
  ) => {
    const qs = new URLSearchParams({ format });
    if (params?.days) qs.set('days', String(params.days));
    if (params?.user) qs.set('user', params.user);
    if (params?.provider) qs.set('provider', params.provider);
    if (params?.model) qs.set('model', params.model);
    return `/api/ai/usage?${qs.toString()}`;
  },
  saveAiProvider: (payload: {
    id?: number | null;
    name: string;
    kind: string;
    baseUrl?: string | null;
    model: string;
    region?: string | null;
    accessKeyId?: string | null;
    apiKey?: string | null;
    secretKey?: string | null;
    sessionToken?: string | null;
    isDefault: boolean;
    enabled: boolean;
    allowToolExecution: boolean;
    mcpScopeCap?: string;
    maxToolSteps?: number;
  }) => post<LlmProviderInfo>('/api/ai/providers', payload),
  deleteAiProvider: (id: number) => del<{ deleted: boolean }>(`/api/ai/providers/${id}`),
  testAiProvider: (id: number) => post<AiProviderTestResult>(`/api/ai/providers/${id}/test`),
  testAiProviderDraft: (payload: import('./types').AiProviderProbeRequest) =>
    post<AiProviderTestResult>('/api/ai/providers/test', payload),
  listAiModels: (payload: import('./types').AiProviderProbeRequest) =>
    post<import('./types').AiModelListResult>('/api/ai/providers/models', payload),
  aiTools: () => get<import('./types').AiToolDescriptor[]>('/api/ai/tools'),
  aiChat: (
    payload: { providerId?: number | null; messages: AiInputMessage[]; context?: AiPageContext },
    signal?: AbortSignal
  ) => post<AiChatResponse>('/api/ai/chat', payload, signal),
  aiChatStream: async (
    payload: { providerId?: number | null; messages: AiInputMessage[]; context?: AiPageContext },
    handlers: { onStatus?: (message: string) => void; onDelta?: (text: string) => void },
    signal?: AbortSignal
  ): Promise<AiChatResponse> => {
    const res = await fetch('/api/ai/chat/stream', {
      method: 'POST',
      credentials: 'include',
      headers: { ...jsonHeaders, Accept: 'text/event-stream' },
      body: JSON.stringify(payload),
      signal
    });
    if (!res.ok || !res.body) {
      return post<AiChatResponse>('/api/ai/chat', payload, signal);
    }
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    let finalResponse: AiChatResponse | null = null;
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const parts = buffer.split('\n\n');
      buffer = parts.pop() ?? '';
      for (const block of parts) {
        for (const line of block.split('\n')) {
          if (!line.startsWith('data:')) continue;
          const raw = line.slice(5).trim();
          if (!raw) continue;
          try {
            const ev = JSON.parse(raw) as { type: string; message?: string; text?: string; response?: AiChatResponse };
            if (ev.type === 'status' && ev.message) handlers.onStatus?.(ev.message);
            else if (ev.type === 'delta' && ev.text) handlers.onDelta?.(ev.text);
            else if (ev.type === 'done' && ev.response) finalResponse = ev.response;
          } catch { /* ignore malformed frame */ }
        }
      }
    }
    if (finalResponse) return finalResponse;
    throw new Error('AI stream closed before completing.');
  },
  aiConfirm: (token: string, approved: boolean, signal?: AbortSignal) =>
    post<AiChatResponse>('/api/ai/chat/confirm', { token, approved }, signal),

  // ── HTTP Fallback Interactive Terminal ───────────────────────────────────
  createTerminalSession: (payload: TerminalSessionCreateRequest) =>
    post<{ sessionId: string; label: string }>('/api/terminal/sessions', payload),
  terminalStreamUrl: (sid: string, afterSeq = 0) =>
    `/api/terminal/sessions/${encodeURIComponent(sid)}/stream?afterSeq=${afterSeq}`,
  terminalPoll: (sid: string, afterSeq = 0) =>
    get<{ chunks: { seq: number; b64: string }[]; closed: boolean }>(`/api/terminal/sessions/${encodeURIComponent(sid)}/poll?afterSeq=${afterSeq}`),
  terminalInput: (sid: string, data: string) =>
    post<{ ok: boolean }>(`/api/terminal/sessions/${encodeURIComponent(sid)}/input`, { data }),
  closeTerminalSession: (sid: string) =>
    del<{ closed: boolean }>(`/api/terminal/sessions/${encodeURIComponent(sid)}`),
  mcpKeys: () =>
    get<{ id: number; name: string; prefix: string; scopes: string; enabled: boolean; createdAt: string }[]>(
      '/api/mcp/keys'
    ),
  createMcpKey: (name: string, scopes: string) =>
    post<{ id: number; name: string; token: string }>('/api/mcp/keys', { name, scopes }),
  updateMcpKey: (id: number, payload: { name?: string; enabled?: boolean; scopes?: string }) =>
    put<{ updated: boolean; id: number; name: string; scopes: string; enabled: boolean }>(`/api/mcp/keys/${id}`, payload),
  rotateMcpKey: (id: number) =>
    post<{ id: number; name: string; token: string }>(`/api/mcp/keys/${id}/rotate`),
  deleteMcpKey: (id: number) => del<{ deleted: boolean }>(`/api/mcp/keys/${id}`),

  // ── SSO configuration ───────────────────────────────────────────────────
  oidcProvider: (provider: string) =>
    get<{ provider: string; enabled: boolean; clientId: string; authority?: string; tenantId?: string; displayName?: string; hasSecret: boolean }>(
      `/api/security/oidc/${provider}`
    ),
  saveOidcProvider: (provider: string, payload: Record<string, unknown>) =>
    put<{ saved: boolean }>(`/api/security/oidc/${provider}`, payload),
  testOidcProvider: (provider: string) =>
    post<{ ok: boolean; statusCode: number; url: string; error?: string }>(`/api/security/oidc/${provider}/test`),
  samlSp: () => get<Record<string, unknown>>('/api/security/saml/sp'),
  saveSamlSp: (payload: Record<string, unknown>) => put<{ saved: boolean }>('/api/security/saml/sp', payload),
  testSamlSp: () => post<{ ok: boolean; statusCode: number; url: string; error?: string }>('/api/security/saml/sp/test'),
  samlIdp: () => get<Record<string, unknown>>('/api/security/saml/idp'),
  saveSamlIdp: (payload: Record<string, unknown>) => put<{ saved: boolean }>('/api/security/saml/idp', payload),
  samlMetadataUrl: '/api/auth/saml2/metadata',
  samlIdpMetadataUrl: '/api/saml/idp/metadata',
  ssoLoginUrl: '/api/auth/saml2/login?returnUrl=%2F',

  // ── Events & Backup/Restore (P4.5–P4.6) ────────────────────────────────
  recentEvents: (params?: { sinceId?: number; limit?: number; kind?: string; level?: string }) => {
    const qs = new URLSearchParams();
    if (params?.sinceId) qs.set('sinceId', String(params.sinceId));
    if (params?.limit) qs.set('limit', String(params.limit));
    if (params?.kind) qs.set('kind', params.kind);
    if (params?.level) qs.set('level', params.level);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return get<{
      latestId: number;
      truncated: boolean;
      events: RecentEventItem[];
    }>(`/api/events/recent${suffix}`);
  },
  backupUrl: '/api/system/backup',
  backupSchedule: () =>
    get<{ config: ScheduledBackupConfig; files: ScheduledBackupFileInfo[] }>('/api/system/backup/schedule'),
  saveBackupSchedule: (payload: Partial<ScheduledBackupConfig>) =>
    put<{ saved: boolean; config: ScheduledBackupConfig }>('/api/system/backup/schedule', payload),
  runScheduledBackup: () =>
    post<ScheduledBackupRunResult>('/api/system/backup/schedule/run'),
  testBackupS3: (draft?: Partial<ScheduledBackupConfig>) =>
    post<{ ok: boolean; message: string }>('/api/system/backup/schedule/test-s3', draft ?? {}),
  backupFileDownloadUrl: (name: string) =>
    `/api/system/backup/files/${encodeURIComponent(name)}`,
  deleteBackupFile: (name: string) =>
    del<{ deleted: boolean; name: string }>(`/api/system/backup/files/${encodeURIComponent(name)}`),
  createSystemBackup: (opts?: { pin?: boolean; passphrase?: string; includePki?: boolean }) =>
    reqBlob('/api/system/backup', {
      method: 'POST',
      headers: jsonHeaders,
      body: JSON.stringify(opts ?? {})
    }),
  restoreBackup: (file: Blob, confirm: boolean, opts?: { mode?: 'all' | 'vault-only'; passphrase?: string }) => {
    const qs = new URLSearchParams({ confirm: String(confirm) });
    if (opts?.mode) qs.set('mode', opts.mode);
    const headers: Record<string, string> = {};
    if (opts?.passphrase) headers['X-Backup-Passphrase'] = opts.passphrase;
    return req<{
      dryRun?: boolean;
      restored?: boolean;
      mode?: string;
      vaultRestored?: boolean;
      hasDatabase?: boolean;
      hasConfig?: boolean;
      hasVaultBundle?: boolean;
      hasMasterKeyEnvelope?: boolean;
      hasPkiBundle?: boolean;
      entryCount?: number;
      entries?: string[];
      preRestoreBackup?: string;
      restarting?: boolean;
    }>(`/api/system/restore?${qs.toString()}`, { method: 'POST', headers, body: file });
  },

  // ── Built-in Secret Vault ───────────────────────────────────────────────
  vault: {
    status: () => get<VaultStatus>('/api/vault/status'),
    settings: () => get<VaultSettings>('/api/vault/settings'),
    saveSettings: (payload: VaultSettings) => put<VaultSettings>('/api/vault/settings', payload),
    list: (params?: { scope?: string; stack?: string; kind?: string; health?: string; query?: string }) => {
      const qs = new URLSearchParams();
      if (params?.scope) qs.set('scope', params.scope);
      if (params?.stack) qs.set('stack', params.stack);
      if (params?.kind) qs.set('kind', params.kind);
      if (params?.health) qs.set('health', params.health);
      if (params?.query) qs.set('query', params.query);
      const suffix = qs.toString() ? `?${qs.toString()}` : '';
      return get<VaultSecretSummary[]>(`/api/vault/secrets${suffix}`);
    },
    get: (id: number) => get<VaultSecretDetail>(`/api/vault/secrets/${id}`),
    audit: (id: number) => get<AuditLogEntry[]>(`/api/vault/secrets/${id}/audit`),
    create: (payload: {
      scope: 'global' | 'stack';
      stackName?: string | null;
      name: string;
      kind: VaultSecretKind | string;
      value: string;
      description?: string | null;
      tags?: string[];
      expiresAt?: string | null;
      rotationIntervalDays?: number | null;
      defaultHook?: VaultRotationHook | string;
      changeNote?: string | null;
    }) => post<VaultSecretSummary>('/api/vault/secrets', payload),
    update: (
      id: number,
      payload: {
        value?: string | null;
        kind?: VaultSecretKind | string;
        description?: string | null;
        tags?: string[];
        expiresAt?: string | null;
        clearExpiresAt?: boolean;
        rotationIntervalDays?: number | null;
        defaultHook?: VaultRotationHook | string;
        changeNote?: string | null;
        syncNow?: boolean;
      }
    ) => put<{ detail: VaultSecretDetail; syncResults: VaultSyncResult[] }>(`/api/vault/secrets/${id}`, payload),
    reveal: (id: number, version?: number) =>
      post<VaultRevealResult>(`/api/vault/secrets/${id}/reveal`, version ? { version } : {}),
    logCopy: (id: number) => post<{ logged: boolean }>(`/api/vault/secrets/${id}/copy`, {}),
    rollback: (id: number, version: number, syncNow = true) =>
      post<{ detail: VaultSecretDetail; syncResults: VaultSyncResult[] }>(`/api/vault/secrets/${id}/rollback`, {
        version,
        syncNow
      }),
    prune: (id: number, keepLatest = 5) =>
      post<{ deleted: number }>(`/api/vault/secrets/${id}/prune`, { keepLatest }),
    delete: (id: number, force = false) =>
      del<{ deleted: boolean }>(`/api/vault/secrets/${id}?force=${force}`),
    generate: (payload: VaultGenerateRequest) => post<VaultGenerateResult>('/api/vault/generate', payload),
    validate: (kind: VaultSecretKind | string, value: string) =>
      post<VaultContentValidation>('/api/vault/validate', { kind, value }),
    analyzeStack: (payload: { stackName?: string; yaml: string; envContent?: string | null }) =>
      post<StackAnalyzeResult>('/api/vault/analyze-stack', payload),
    migrateStack: (payload: StackMigrateRequest) => post<StackMigrateResult>('/api/vault/migrate-stack', payload),
    syncStack: (name: string, hostId?: number | null) =>
      post<VaultSyncResult>(`/api/vault/stacks/${encodeURIComponent(name)}/sync${hostId ? `?hostId=${hostId}` : ''}`, {}),
    leases: (includeInactive = false, stack?: string) => {
      const qs = new URLSearchParams();
      if (includeInactive) qs.set('includeInactive', '1');
      if (stack) qs.set('stack', stack);
      const suffix = qs.toString() ? `?${qs.toString()}` : '';
      return get<VaultLease[]>(`/api/vault/leases${suffix}`);
    },
    revokeLease: (id: string) => del<{ revoked: boolean }>(`/api/vault/leases/${encodeURIComponent(id)}`),
    seal: () => post<{ sealed: boolean }>('/api/vault/seal', {}),
    unseal: (passphrase?: string) => post<{ unsealed: boolean }>('/api/vault/unseal', { passphrase }),
    setSealMode: (enableSealedMode: boolean, passphrase?: string) =>
      post<{ sealedMode: boolean; kekId: string }>('/api/vault/seal-mode', { enableSealedMode, passphrase }),
    rotateMasterKek: (passphrase?: string) =>
      post<{ rotated: boolean; kekId: string; rotatedAt?: string }>('/api/vault/keys/rotate-master', { passphrase }),
    rotateCa: (graceDays = 7) =>
      post<{ caStatus: VaultCaRotationStatus; resyncedStacks: number }>('/api/vault/ca/rotate', { graceDays }),
    retireCa: () => post<VaultCaRotationStatus>('/api/vault/ca/retire', {}),
    exportBackup: (payload: {
      passphrase: string;
      scopeFilter?: string;
      stacks?: string[];
      includeHistory?: boolean;
      includeBindings?: boolean;
    }) =>
      reqBlob('/api/vault/backup/export', {
        method: 'POST',
        headers: jsonHeaders,
        body: JSON.stringify(payload)
      }),
    previewBackup: (archiveBase64: string, passphrase: string, mode: VaultBackupConflictMode) =>
      post<VaultBackupPreviewResult>('/api/vault/backup/preview', { archiveBase64, passphrase, mode }),
    restoreBackup: (archiveBase64: string, passphrase: string, mode: VaultBackupConflictMode, syncStacks = true) =>
      post<VaultBackupRestoreResult>('/api/vault/backup/restore', { archiveBase64, passphrase, mode, syncStacks })
  },

  // ── Host Monitor (P5.5–P5.9) ────────────────────────────────────────────
  hostCapabilities: (id: number) => get<HostCapabilities>(`/api/hosts/${id}/capabilities`),
  hostMetrics: (id: number) => get<{ sample: HostMetricsSample; alerts: string[] }>(`/api/hosts/${id}/metrics`),
  hostHistory: (id: number, range: HostHistoryRange) =>
    get<{ hostId: number; range: string; sinceUtc?: string | null; points: HostHistoryPoint[] }>(`/api/hosts/${id}/metrics/history?range=${encodeURIComponent(range)}`),
  hostAlertRules: (id: number) => get<HostAlertRules>(`/api/hosts/${id}/alert-rules`),
  saveHostAlertRules: (id: number, rules: HostAlertRules) =>
    put<{ saved: boolean }>(`/api/hosts/${id}/alert-rules`, rules),
  signalHostProcess: (id: number, pid: number, signal: string, confirm: boolean) =>
    post<{ ok?: boolean; dryRun?: boolean }>(`/api/hosts/${id}/processes/${pid}/signal`, { signal, confirm })
};

export type Api = typeof api;
export { McpKeyInfo };
