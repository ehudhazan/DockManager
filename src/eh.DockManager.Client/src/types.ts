// File: src/eh.DockManager.Client/src/types.ts

export type Role = 'Pending' | 'Viewer' | 'Admin';

export interface SessionUser {
  authenticated: boolean;
  id?: number;
  username?: string;
  email?: string;
  role?: Role;
  provider?: string;
  amr?: string;
  sessionId?: string;
  customRole?: string | null;
  teams?: string[];
  effectiveScopes?: string;
  canAccessVault?: boolean;
  canReadVault?: boolean;
  canRevealVault?: boolean;
  canEditVault?: boolean;
  canDeleteVault?: boolean;
  canBackupVault?: boolean;
  totpEnabled?: boolean;
  stepUpExpiresAt?: string | null;
}

export interface PortalApp {
  id: number;
  subdomain: string;
  name: string;
  icon?: string | null;
  category: string;
  auth: 'Public' | 'Sso' | 'Admin';
  autoscale: 'None' | 'Idle15m' | 'Idle1h';
  targetPort?: number | null;
  targetScheme?: 'http' | 'https' | null;
  ignoreSslErrors?: boolean;
  expectedHost?: string | null;
  containerName?: string | null;
  containerState?: string | null;
  externalUrl?: string | null;
  sortOrder: number;
  hidden: boolean;
  disableOpen?: boolean;
  manual: boolean;
  autoDiscovered: boolean;
  createdAt?: string | null;
  updatedAt?: string | null;
  ipAllowlist?: string | null;
  customRequestHeaders?: string | null;
  customResponseHeaders?: string | null;
  stripPrefix?: string | null;
  rateLimitPerMinute?: number;
  uptimeCheckEnabled?: boolean;
  /** True when this is DockManager's own catalogue entry (its own container). */
  self?: boolean;
  url?: string;
}

export interface PortalUptimeConfig {
  enabled: boolean;
  intervalSeconds: number;
  timeoutSeconds: number;
  notifyOnDown: boolean;
  notifyOnRecover: boolean;
}

export interface PortalUptimeSample {
  timestamp: string;
  up: boolean;
  statusCode: number;
  latencyMs: number;
}

export interface PortalAppUptimeSummary {
  subdomain: string;
  up: boolean;
  uptimePercent: number;
  lastStatusCode?: number | null;
  lastLatencyMs?: number | null;
  lastCheckedAt?: string | null;
  samples: PortalUptimeSample[];
}

export interface StackGitOpsConfig {
  enabled: boolean;
  repoUrl: string;
  branch: string;
  filePath: string;
  pollIntervalMinutes: number;
  autoDeploy: boolean;
  authToken?: string;
  webhookSecret?: string;
  hasAuthToken?: boolean;
  hasWebhookSecret?: boolean;
  lastCheckedAt?: string | null;
  lastSyncedAt?: string | null;
  lastRemoteHash?: string | null;
  hasDrift: boolean;
  lastError?: string | null;
}

export interface StackGitOpsCheckResult {
  success: boolean;
  hasDrift: boolean;
  localHash?: string | null;
  remoteHash?: string | null;
  remoteYaml?: string | null;
  localYaml?: string | null;
  error?: string | null;
}

export interface StackGitOpsSyncResult {
  success: boolean;
  deployed: boolean;
  remoteHash?: string | null;
  error?: string | null;
}

export interface StackLogLine {
  service: string;
  container: string;
  containerId: string;
  stream: 'stdout' | 'stderr' | string;
  line: string;
}

export interface ScheduledCveConfig {
  enabled: boolean;
  intervalMinutes: number;
  notifyOnNewCriticalOrHigh: boolean;
  lastRunAt?: string | null;
  lastContainersScanned: number;
  lastTotalVulnerabilities: number;
  lastCriticalOrHighCount: number;
  lastError?: string | null;
}

export interface ContainerCveSummaryItem {
  containerId: string;
  containerName: string;
  total: number;
  criticalOrHigh: number;
  scannedAt: string;
}

export interface AppTemplateVariable {
  key: string;
  label: string;
  defaultValue: string;
  isSecret?: boolean;
  hint?: string | null;
}

export interface AppTemplateItem {
  id: string;
  name: string;
  category: string;
  description: string;
  defaultStackName: string;
  variables: AppTemplateVariable[];
  composeTemplate: string;
}

export interface AppTemplatesConfig {
  enabled: boolean;
  customCatalogUrl?: string | null;
}

export interface SystemAlertItem {
  id: string;
  severity: 'bad' | 'warn' | 'info' | string;
  title: string;
  detail: string;
  view: CanonicalViewKey;
  tab?: string;
  stack?: string;
  aiPrompt?: string;
}

export interface PortalProxyLogEntry {
  timestamp: string;
  subdomain: string;
  method: string;
  path: string;
  statusCode: number;
  durationMs: number;
  clientIp?: string | null;
  user?: string | null;
  protocol: string;
}

export interface LandingResponse {
  domain: string;
  authenticated: boolean;
  apps: PortalApp[];
}

export type PortalCandidateSource = 'container' | 'service' | 'ingress' | 'httproute';

/** One app the portal could still add, from a Docker host or Kubernetes cluster. */
export interface PortalCandidate {
  key: string;
  source: PortalCandidateSource;
  name: string;
  subdomain: string;
  category: string;
  containerId?: string | null;
  containerName?: string | null;
  hostId?: number | null;
  targetPort?: number | null;
  externalUrl?: string | null;
  detail: string;
  present: boolean;
}

export interface PortalCandidatesResponse {
  kind: 'docker' | 'k8s';
  id: number;
  label: string;
  items: PortalCandidate[];
}

/** The editable payload sent by the bulk-add dialog. */
export interface PortalAppInput {
  subdomain: string;
  name: string;
  category: string;
  auth: PortalApp['auth'];
  autoscale: PortalApp['autoscale'];
  targetPort?: number | null;
  containerId?: string | null;
  containerName?: string | null;
  hostId?: number | null;
  externalUrl?: string | null;
}

export interface StackSecretMeta {
  name: string;
  scope: 'global' | 'stack';
  stack?: string | null;
}

export interface WeeklyScheduleSlot {
  day: number; // 0 = Sunday .. 5 = Friday .. 6 = Saturday
  time: string; // HH:mm
}

export interface SelfRollbackImageInfo {
  imageId: string;
  repoTag?: string | null;
  version?: string | null;
  createdAt: string;
  sizeBytes: number;
  isCurrent: boolean;
}

export interface SelfUpdateStatus {
  supported: boolean;
  unsupportedReason?: string | null;
  currentVersion: string;
  containerName?: string | null;
  imageName?: string | null;
  currentImageId?: string | null;
  latestImageId?: string | null;
  latestVersion?: string | null;
  updateAvailable: boolean;
  enabled: boolean;
  intervalMinutes: number;
  dailyTime: string;
  schedule: WeeklyScheduleSlot[];
  pruneOldImages: boolean;
  keepRollbackImages: number;
  lastCheckedAt?: string | null;
  lastUpdateFound?: boolean | null;
  lastUpdatedAt?: string | null;
  lastRollbackAt?: string | null;
  lastPreviousImageDeleted?: boolean | null;
  lastPreviousImageDeletedAt?: string | null;
  lastPreviousImageId?: string | null;
  lastError?: string | null;
}

export interface StackSummary {
  name: string;
  state: string;
  serviceCount?: number;
  autoUpdateEnabled: boolean;
  autoUpdateIntervalMinutes: number;
  autoUpdateSchedule?: WeeklyScheduleSlot[] | null;
  pruneOldImages: boolean;
  keepRollbackImages: number;
  rollbackOnFailure: boolean;
  startDelayAfterRebootSeconds?: number;
  lastDeployedAt?: string | null;
  lastUpdateCheckAt?: string | null;
  lastUpdateFound?: boolean | null;
  lastUpdatedAt?: string | null;
  lastRollbackAt?: string | null;
  lastPreviousImageDeleted?: boolean | null;
  lastPreviousImageDeletedAt?: string | null;
  lastPreviousImageId?: string | null;
  updateCount: number;
  rollbackCount: number;
  lastError?: string | null;
  hasContainerIssues?: boolean;
  containerIssueSummary?: string | null;
}

export interface StackServiceUpdateCheck {
  serviceName: string;
  containerName: string;
  image?: string | null;
  currentImageId?: string | null;
  latestImageId?: string | null;
  updateAvailable: boolean;
  error?: string | null;
}

export interface StackUpdateCheckResult {
  stackName: string;
  checkedAt: string;
  updateAvailable: boolean;
  services: StackServiceUpdateCheck[];
  error?: string | null;
}

export interface RetainedImageInfo {
  imageId: string;
  imageRef: string;
  containerName: string;
  capturedAt: string;
  isCurrent: boolean;
}

export interface UpdateHistoryEntry {
  id: number;
  targetKind: 'stack' | 'self' | 'container' | string;
  targetName: string;
  hostId?: number | null;
  eventKind: 'check' | 'apply' | 'rollback' | 'prune' | string;
  checkedAt?: string | null;
  updateAvailable?: boolean | null;
  appliedAt?: string | null;
  rolledBackAt?: string | null;
  previousImageRef?: string | null;
  previousImageId?: string | null;
  newImageRef?: string | null;
  newImageId?: string | null;
  previousImageDeleted: boolean;
  previousImageDeletedAt?: string | null;
  deletedImagesJson?: string | null;
  keptRollbackImagesJson?: string | null;
  success: boolean;
  outcome: string;
  detail?: string | null;
  actor: string;
  actorDetail?: string | null;
  createdAt: string;
}

export interface StackYamlRevision {
  id: number;
  stackName: string;
  version: number;
  yamlContent: string;
  contentHash: string;
  serviceCount: number;
  byteLength: number;
  actor: string;
  actorDetail?: string | null;
  source: string;
  changeNote?: string | null;
  createdAt: string;
}

export interface StackYamlHistoryResponse {
  stack: string;
  currentHash?: string | null;
  revisions: StackYamlRevision[];
}

export interface StackYamlRestoreResponse {
  restored: boolean;
  stack: string;
  restoredFromVersion: number;
  currentVersion?: number | null;
  yaml: string;
  deploy?: { success: boolean; error?: string | null } | null;
}

export interface DockerContainerSummary {
  Id: string;
  Names: string[];
  Image: string;
  ImageID: string;
  State: string;
  Status: string;
  Created?: number;
  SizeRw?: number;
  SizeRootFs?: number;
  Labels?: Record<string, string>;
  Ports?: { PrivatePort?: number; PublicPort?: number; Type?: string; IP?: string }[];
}

export interface DockerImageSummary {
  Id: string;
  RepoTags?: string[] | null;
  RepoDigests?: string[] | null;
  Created?: number;
  Size: number;
  SharedSize?: number;
  VirtualSize?: number;
  Containers: number;
  ContainersNames?: string[];
  Labels?: Record<string, string> | null;
}

export interface RegistryInfo {
  id: number;
  name: string;
  url: string;
  username?: string | null;
  ignoreSslErrors: boolean;
  isDefault: boolean;
  hasPassword: boolean;
}

export interface DockerHostInfo {
  id: number;
  name: string;
  kind: string;
  endpoint: string;
  enabled: boolean;
  wakeOnLanMac?: string | null;
  wakeOnLanBroadcast?: string | null;
  wakeOnLanPort?: number | null;
  lastSeenAt?: string | null;
  lastError?: string | null;
}

export interface KubeClusterInfo {
  id: number;
  name: string;
  enabled: boolean;
  serverUrl: string;
  context?: string | null;
  lastSeenAt?: string | null;
  lastError?: string | null;
}

export interface WebhookInfo {
  id: number;
  name: string;
  kind: string;
  url: string;
  chatId?: string | null;
  enabled: boolean;
  events: string;
  hasSecret: boolean;
  lastFiredAt?: string | null;
  lastStatus?: string | null;
}

export interface UserInfo {
  id: number;
  username: string;
  email: string;
  role: Role;
  provider: string;
  approved: boolean;
  disabled: boolean;
  customRoleId?: number | null;
  teamIds?: number[];
  totpEnabled: boolean;
  createdAt: string;
  lastLoginAt?: string | null;
  passkeys?: number;
}

export interface McpKeyInfo {
  id: number;
  name: string;
  prefix: string;
  scopes: string;
  enabled: boolean;
  createdAt: string;
  lastUsedAt?: string | null;
}

export interface AuditLogEntry {
  id: number;
  actor: string;
  actorDetail?: string | null;
  action: string;
  target?: string | null;
  displayTarget?: string | null;
  detail?: string | null;
  success: boolean;
  timestamp: string;
  category?: string;
  title?: string;
  explanation?: string;
  severity?: 'info' | 'warning' | 'critical' | string;
}

export interface AuditQueryResponse {
  total: number;
  offset: number;
  limit: number;
  items: AuditLogEntry[];
  facets: {
    total: number;
    failures: number;
    byActor: Record<string, number>;
  };
  categories: string[];
}

export interface PasskeyInfo {
  id: number;
  name: string;
  createdAt: string;
  lastUsedAt?: string | null;
  backupEligible: boolean;
}

export interface MetricSample {
  containerId: string;
  cpuPercent: number;
  cpuCores: number;
  perCorePercent?: number[] | null;
  memoryMb: number;
  memoryLimitMb: number;
  memoryPeakMb: number | null;
  pidsCurrent: number;
  pidsLimit: number;
  blockReadBytes: number;
  blockWriteBytes: number;
  networkRxBytes: number;
  networkTxBytes: number;
  networkRxPackets: number;
  networkTxPackets: number;
  timestamp: string;
}

export interface TarEntryInfo {
  name: string;
  isDirectory: boolean;
  size: number;
  modified: string;
  mode: string;
}

export interface CveFinding {
  id: string;
  package: string;
  version: string;
  summary?: string | null;
  severity?: string | null;
}

export interface CveScanResult {
  container?: string;
  inventoryFound: boolean;
  packagesScanned: number;
  ecosystem?: string | null;
  reason?: string | null;
  count: number;
  findings: CveFinding[];
}

export interface ConvertResult {
  yaml: string;
  name?: string;
}

export interface SystemInfo {
  version: string;
  appVersion?: string;
  bootId?: string;
  portalDomain: string;
  dataDirectory: string;
  uptimeSeconds: number;
  routes: number;
  dockerHosts: number;
  kubeClusters: number;
  samlSpEnabled: boolean;
  samlIdpEnabled: boolean;
  authentication: boolean;
}

export interface HealthInfo {
  status: string;
  time: string;
  version: string;
  appVersion: string;
  bootId: string;
}

export interface CertificateInfo {
  subject: string;
  thumbprint: string;
  notAfter: string;
  dnsNames: string[];
  ipAddresses: string[];
}

export interface SystemSettings {
  portalDomain: string;
  portalDomainSource: string;
  portalDomainFromEnv: string;
  lanIp: string;
  auditRetentionDays?: number;
  defaultTheme?: 'dark' | 'light' | 'system';
  defaultDensity?: 'compact' | 'comfortable';
  dataDirectory: string;
  version: string;
  certificate: CertificateInfo;
}

export interface AcmeConfig {
  enabled: boolean;
  email: string;
  directoryUrl: string;
  domain: string;
  useStaging: boolean;
  challengeType?: 'http-01' | 'dns-01' | string;
  dnsProvider?: 'cloudflare' | 'route53' | 'duckdns' | 'digitalocean' | 'porkbun' | 'webhook' | string;
  dnsPropagationSeconds?: number;
  dnsZoneId?: string | null;
  dnsRegion?: string | null;
  dnsWebhookUrl?: string | null;
  dnsApiKey?: string;
  dnsApiSecret?: string;
  hasDnsApiKey?: boolean;
  hasDnsApiSecret?: boolean;
  lastError?: string | null;
  lastIssuedAt?: string | null;
}

export interface ScheduledBackupConfig {
  enabled: boolean;
  intervalMinutes: number;
  retentionCount: number;
  localDirectory?: string | null;
  includeVault: boolean;
  includePki: boolean;
  s3Enabled: boolean;
  s3Endpoint?: string | null;
  s3Bucket?: string | null;
  s3Region: string;
  s3Prefix: string;
  s3ForcePathStyle: boolean;
  notifyOnFailure: boolean;
  notifyOnSuccess: boolean;
  backupPassphrase?: string;
  s3AccessKey?: string;
  s3SecretKey?: string;
  hasBackupPassphrase?: boolean;
  hasS3Credentials?: boolean;
  lastRunAt?: string | null;
  lastStatus?: string | null;
  lastError?: string | null;
  lastFile?: string | null;
  lastBytes?: number | null;
  lastS3Key?: string | null;
}

export interface ScheduledBackupFileInfo {
  name: string;
  bytes: number;
  createdAt: string;
}

export interface ScheduledBackupRunResult {
  success: boolean;
  fileName?: string | null;
  bytes: number;
  s3Key?: string | null;
  prunedCount: number;
  error?: string | null;
}

export interface AcmeSettings {
  config: AcmeConfig;
  directory: string;
  active: boolean;
  certificate: { subject: string; notAfter: string; dnsNames: string[]; ipAddresses: string[] };
}

export interface DashboardContainerInfo {
  id: string;
  name: string;
  image: string;
  state: string;
  status: string;
  cpuPercent: number;
  cpuCores: number;
  cpuThrottledPeriods: number;
  cpuThrottledMs: number;
  memoryMb: number;
  memoryLimitMb: number;
  memoryPeakMb: number | null;
  memoryFailCount: number;
  pidsCurrent: number;
  pidsLimit: number;
  blockReadBytes: number;
  blockWriteBytes: number;
  networkRxBytes: number;
  networkTxBytes: number;
  networkRxPackets: number;
  networkTxPackets: number;
  networkRxErrors: number;
  networkTxErrors: number;
  networkRxDropped: number;
  networkTxDropped: number;
  sizeRwBytes: number;
  sizeRootFsBytes: number;
  ports: string[];
  created: string;
}

export interface DashboardOverall {
  containersTotal: number;
  containersRunning: number;
  containersPaused: number;
  containersStopped: number;
  images: number;
  cpuPercent: number;
  cpuCores: number;
  memoryUsedMb: number;
  memoryTotalMb: number;
  networkRxBytes: number;
  networkTxBytes: number;
  publishedPorts: number;
  diskImagesBytes: number;
  diskContainersBytes: number;
  diskVolumesBytes: number;
  diskBuildCacheBytes: number;
  diskTotalBytes: number;
}

export interface NetworkInterfaceMetric {
  name: string;
  rxBytes: number;
  txBytes: number;
  rxPackets: number;
  txPackets: number;
  rxErrors: number;
  txErrors: number;
  rxDropped: number;
  txDropped: number;
}

export interface NetworkHistoryPoint {
  timestamp: string;
  rxBytes: number;
  txBytes: number;
  rxBytesPerSec: number;
  txBytesPerSec: number;
  rxErrors: number;
  txErrors: number;
  rxDropped: number;
  txDropped: number;
}

export interface HostTcpCounters {
  currEstab: number;
  activeOpens: number;
  passiveOpens: number;
  attemptFails: number;
  estabResets: number;
  retransSegs: number;
  inErrs: number;
  outRsts: number;
}

export interface HostSystemCounters {
  load1: number;
  load5: number;
  load15: number;
  processesRunning: number;
  processesTotal: number;
  processesBlocked: number;
  forks: number;
  memoryTotalKb: number;
  memoryAvailableKb: number;
  swapTotalKb: number;
  swapFreeKb: number;
  cpuCores: number;
}

export interface NetworkSummary {
  rxLast1hBytes: number;
  txLast1hBytes: number;
  rxLast24hBytes: number;
  txLast24hBytes: number;
  trackingMinutes: number;
  trackingSince?: string | null;
  rxPackets: number;
  txPackets: number;
  rxErrors: number;
  txErrors: number;
  rxDropped: number;
  txDropped: number;
  hostTcp?: HostTcpCounters | null;
  hostInterfaces: NetworkInterfaceMetric[];
  system?: HostSystemCounters | null;
  history: NetworkHistoryPoint[];
}

export interface ContainerNetworkHistory {
  containerId: string;
  rxLast1hBytes: number;
  txLast1hBytes: number;
  rxLast24hBytes: number;
  txLast24hBytes: number;
  trackingMinutes: number;
  trackingSince?: string | null;
  history: NetworkHistoryPoint[];
}

export interface ExtendedContainerMetric {
  containerId: string;
  cpuPercent: number;
  cpuCores: number;
  cpuThrottledPeriods: number;
  cpuThrottledMs: number;
  memoryMb: number;
  memoryLimitMb: number;
  memoryPeakMb: number | null;
  memoryFailCount: number;
  pidsCurrent: number;
  pidsLimit: number;
  blockReadBytes: number;
  blockWriteBytes: number;
  networkRxBytes: number;
  networkTxBytes: number;
  networkRxPackets: number;
  networkTxPackets: number;
  networkRxErrors: number;
  networkTxErrors: number;
  networkRxDropped: number;
  networkTxDropped: number;
  interfaces: NetworkInterfaceMetric[];
  perCorePercent?: number[] | null;
}

export interface ContainerTopResult {
  titles: string[];
  processes: string[][];
  running: boolean;
  note?: string | null;
}

export interface ContainerMetricsResponse {
  stats?: ExtendedContainerMetric | null;
  network: ContainerNetworkHistory;
}

export interface StackServiceStats {
  name: string;
  container: string;
  image?: string | null;
  state: string;
  status: string;
  health: string;
  startedAt?: string | null;
  restartCount: number;
  cpuPercent: number;
  cpuCores: number;
  memoryMb: number;
  memoryLimitMb: number;
  memoryPeakMb: number | null;
  pidsCurrent: number;
  sizeRwBytes: number;
  networkRxBytes: number;
  networkTxBytes: number;
  networkRxErrors: number;
  networkTxErrors: number;
  networkRxDropped: number;
  networkTxDropped: number;
  ports: string[];
}

export interface StackStats {
  name: string;
  state: string;
  services: StackServiceStats[];
  totals: {
    servicesTotal: number;
    servicesRunning: number;
    cpuPercent: number;
    memoryMb: number;
    memoryLimitMb: number;
    networkRxBytes: number;
    networkTxBytes: number;
    sizeRwBytes: number;
    restartCount: number;
  };
  autoUpdate: {
    enabled: boolean;
    intervalMinutes: number;
    schedule?: WeeklyScheduleSlot[] | null;
    pruneOldImages: boolean;
    rollbackOnFailure: boolean;
    lastDeployedAt?: string | null;
    lastUpdatedAt?: string | null;
    lastUpdateCheckAt?: string | null;
    updateCount: number;
    rollbackCount: number;
    lastError?: string | null;
  };
}

export interface DashboardHostPanel {
  id?: number | null;
  name: string;
  kind: string;
  enabled: boolean;
  online: boolean;
  containersTotal: number;
  containersRunning: number;
  images: number;
  cpuPercent: number;
  cpuCores: number;
  memoryUsedMb: number;
  memoryTotalMb: number;
  diskUsedBytes: number;
  error?: string | null;
}

export interface DashboardResponse {
  generatedAt: string;
  hostId?: number | null;
  hostName: string;
  overall: DashboardOverall;
  containers: DashboardContainerInfo[];
  hosts: DashboardHostPanel[];
  network?: NetworkSummary;
}

export interface DockerVolumeInfo {
  name: string;
  driver: string;
  mountpoint: string;
  createdAt?: string | null;
  scope?: string | null;
  sizeBytes: number;
  refCount: number;
}

export interface DockerNetworkInfo {
  Id: string;
  Name: string;
  Driver: string;
  Scope: string;
  Internal: boolean;
  Attachable: boolean;
  IPAM?: { Config?: { Subnet?: string; Gateway?: string }[] };
  Containers?: Record<string, { Name?: string; IPv4Address?: string }>;
}

export interface CapabilityField {
  available: boolean;
  reason?: string | null;
  sourcePath?: string | null;
}

export interface HostMountUsage {
  sizeBytes: number;
  usedBytes: number;
  availBytes: number;
  usedPercent: number;
  inodesTotal?: number | null;
  inodesUsed?: number | null;
  inodePercent?: number | null;
  fsId?: string | null;
}

export interface HostCapabilities {
  sourceKind: string;
  cpu: CapabilityField;
  memory: CapabilityField;
  pressure: CapabilityField;
  load: CapabilityField;
  diskIo: CapabilityField;
  mounts: CapabilityField;
  network: CapabilityField;
  sensors: CapabilityField;
  identity: CapabilityField;
  processes: CapabilityField;
}

export interface HostMetricsSample {
  hostId: number;
  timestampUtc: string;
  capabilities: HostCapabilities;
  cpu?: {
    total: number; user: number; system: number; nice: number; iowait: number;
    irq: number; softirq: number; steal: number; guest: number;
    perCore: { core: number; total: number; user: number; system: number; iowait: number; steal: number }[];
    physicalCores: number; logicalCores: number; model?: string | null; currentMhz?: number | null;
  } | null;
  mem?: {
    totalBytes: number; usedBytes: number; availableBytes: number; freeBytes: number;
    buffersBytes: number; cachedBytes: number; sharedBytes: number;
    swapTotalBytes: number; swapUsedBytes: number; dirtyBytes: number; writebackBytes: number;
    usedPercent: number; swapPercent: number;
  } | null;
  pressure?: {
    cpuSome10?: number | null; cpuSome60?: number | null;
    memSome10?: number | null; memFull10?: number | null;
    ioSome10?: number | null; ioFull10?: number | null;
  } | null;
  load?: { load1: number; load5: number; load15: number; runningThreads: number; totalThreads: number; pidMax: number } | null;
  diskIo?: { device: string; readBps: number; writeBps: number; readIops: number; writeIops: number; busyPercent: number; avgQueue: number; awaitMs: number }[] | null;
  mounts?: {
    path: string; device: string; fsType: string;
    sizeBytes?: number | null; usedBytes?: number | null; availBytes?: number | null;
    usedPercent?: number | null; inodePercent?: number | null; warn: boolean; crit: boolean;
    options?: string | null; majorMinor?: string | null;
    usage?: HostMountUsage | null; usageReason?: string | null;
    fsId?: string | null; identityVerified?: boolean; readOnly?: boolean;
  }[] | null;
  network?: {
    interface: string; rxBps: number; txBps: number; rxPps: number; txPps: number;
    rxErrors: number; txErrors: number; rxDrops: number; txDrops: number;
    speedMbps?: number | null; operState: string; isDefaultRoute: boolean;
    role?: string; mtu?: number | null; address?: string | null;
  }[] | null;
  sensors?: { name: string; type: string; valueCelsius: number; highCelsius?: number | null; criticalCelsius?: number | null }[] | null;
  identity?: { uptimeSeconds: number; kernel?: string | null; distro?: string | null; hostname?: string | null; virtualization?: string | null; bootTimeUtc?: string | null } | null;
  processes?: { pid: number; ppid: number; name: string; user: string; state: string; cpuPercent: number; memPercent: number; rssBytes: number; threads: number; startTimeTicks: number }[] | null;
}

export type HostHistoryRange = '1m' | '5m' | '15m' | '30m' | '1h' | '12h' | '1d' | '7d' | '1M';

export interface HostHistoryPoint {
  timestampUtc: string;
  cpuMin?: number | null; cpuAvg?: number | null; cpuMax?: number | null;
  cpuUserAvg?: number | null; cpuSystemAvg?: number | null; cpuIowaitAvg?: number | null; cpuStealAvg?: number | null;
  memAvg?: number | null; swapAvg?: number | null;
  load1Avg?: number | null;
  netRxBpsAvg?: number | null; netTxBpsAvg?: number | null;
  diskReadBpsAvg?: number | null; diskWriteBpsAvg?: number | null;
  pressureCpu10Avg?: number | null; maxTempAvg?: number | null;
  perCoreAvg?: number[] | null;
}

export interface HostAlertRules {
  cpuWarnPercent: number;
  memWarnPercent: number;
  swapWarnPercent: number;
  mountWarnPercent: number;
  mountCritPercent: number;
  tempWarnCelsius: number;
  pressureSomeWarn: number;
  forwardToWebhooks: boolean;
}

export type CanonicalViewKey =
  | 'portal'
  | 'dashboard'
  | 'stacks'
  | 'containers'
  | 'kubernetes'
  | 'resources'
  | 'vault'
  | 'monitor'
  | 'audit'
  | 'hosts'
  | 'access'
  | 'ai'
  | 'updates'
  | 'settings'
  | 'account';

export type LegacyViewKey =
  | 'images'
  | 'volumes'
  | 'networks'
  | 'users'
  | 'security'
  | 'webhooks';

export type ViewKey = CanonicalViewKey | LegacyViewKey;

export interface RecommendationItem {
  id: string;
  view: string;
  target?: string | null;
  severity: 'critical' | 'warning' | 'info' | string;
  category: string;
  title: string;
  detail: string;
  actionLabel?: string | null;
  actionView?: ViewKey | string | null;
  aiPrompt?: string | null;
}

export interface UserSessionInfo {
  sessionId: string;
  userId?: number;
  username: string;
  ipAddress?: string | null;
  userAgent?: string | null;
  authMethod: string;
  createdAt: string;
  lastSeenAt: string;
  expiresAt: string;
  revokedAt?: string | null;
  current?: boolean;
}

export interface CustomRoleInfo {
  id: number;
  name: string;
  description: string;
  scopes: string;
  isBuiltIn: boolean;
  createdAt: string;
}

export interface StackYamlRevision {
  id: number;
  stackName: string;
  version: number;
  yamlContent: string;
  contentHash: string;
  serviceCount: number;
  byteLength: number;
  actor: string;
  actorDetail?: string | null;
  source: string;
  changeNote?: string | null;
  createdAt: string;
}

export interface StackYamlHistoryResponse {
  stack: string;
  currentHash?: string | null;
  revisions: StackYamlRevision[];
}

export interface StackYamlRestoreResponse {
  restored: boolean;
  stack: string;
  restoredFromVersion: number;
  currentVersion?: number | null;
  yaml: string;
  deploy?: { success: boolean; error?: string | null } | null;
}

export interface TeamInfo {
  id: number;
  name: string;
  description: string;
  roleId?: number | null;
  scopes: string;
  externalGroup?: string | null;
  createdAt: string;
  memberIds: number[];
}

export type LlmProviderKind = 'OpenAI' | 'Anthropic' | 'Gemini' | 'OpenRouter' | 'LiteLLM' | 'Ollama' | 'Bedrock';

export interface LlmProviderInfo {
  id: number;
  name: string;
  kind: LlmProviderKind | string;
  baseUrl?: string | null;
  model: string;
  region?: string | null;
  accessKeyId?: string | null;
  hasApiKey?: boolean;
  hasSecretKey?: boolean;
  hasSessionToken?: boolean;
  isDefault: boolean;
  enabled: boolean;
  allowToolExecution: boolean;
  mcpScopeCap?: string;
  maxToolSteps?: number;
  createdAt?: string;
  updatedAt?: string | null;
}

export interface AiPageContext {
  view: string;
  hostId?: number | null;
  clusterId?: number | null;
  selectedStack?: string | null;
  selectedContainer?: string | null;
  selectedApp?: string | null;
  monitorTab?: string | null;
  clientSummary?: string | null;
}

export interface AiInputMessage {
  role: 'user' | 'assistant';
  content: string;
}

export interface AiToolTraceItem {
  name: string;
  argumentsJson: string;
  isError: boolean;
  approvedByUser: boolean;
  outputPreview: string;
}

export interface AiPendingChangeField {
  label: string;
  before?: string | null;
  after?: string | null;
  isSecret?: boolean;
}

export interface AiPendingChangePreview {
  target?: string | null;
  contentLabel?: string | null;
  beforeContent?: string | null;
  afterContent?: string | null;
  fields?: AiPendingChangeField[] | null;
}

export interface AiPendingToolCall {
  token: string;
  toolName: string;
  resource: string;
  action: string;
  isDestructive: boolean;
  argumentsJson: string;
  summary: string;
  changePreview?: AiPendingChangePreview | null;
}

export interface AiTurnUsage {
  promptTokens: number;
  completionTokens: number;
  cachedTokens: number;
  totalTokens: number;
  isEstimated: boolean;
  llmCalls: number;
  latencyMs: number;
}

export interface AiChatResponse {
  ok: boolean;
  reply?: string | null;
  providerName?: string | null;
  model?: string | null;
  toolTrace: AiToolTraceItem[];
  pendingToolCall?: AiPendingToolCall | null;
  error?: string | null;
  usage?: AiTurnUsage | null;
  stepLimitReached?: boolean;
}

export interface AiProviderTestResult {
  ok: boolean;
  latencyMs: number;
  model?: string | null;
  message: string;
}

export interface AiModelOption {
  id: string;
  displayName?: string | null;
  ownedBy?: string | null;
  contextLength?: number | null;
  details?: string | null;
}

export interface AiModelListResult {
  ok: boolean;
  models: AiModelOption[];
  error?: string | null;
  source?: string | null;
}

export interface AiProviderProbeRequest {
  id?: number | null;
  kind: string;
  baseUrl?: string | null;
  model?: string | null;
  region?: string | null;
  accessKeyId?: string | null;
  apiKey?: string | null;
  secretKey?: string | null;
  sessionToken?: string | null;
}

export interface AiToolDescriptor {
  name: string;
  resource: string;
  action: string;
  isDestructive: boolean;
  description: string;
}

export interface AiGuardrailsConfig {
  enabled: boolean;
  allowNonAdminUsers: boolean;
  readOnlyMode: boolean;
  blockDestructiveTools: boolean;
  requireApprovalForWrites: boolean;
  requireTotpForDestructive: boolean;
  redactSecretsInPrompts: boolean;
  maxToolStepsCap: number;
  maxMessagesPerConversation: number;
  maxPromptChars: number;
  maxOutputTokensPerCall: number;
  dailyTokenBudgetOrg: number;
  dailyTokenBudgetPerUser: number;
  monthlyTokenBudgetOrg: number;
  blockedTools: string[];
  customSystemInstructions?: string | null;
  blockCloudMetadataSsrf: boolean;
}

export interface AiTokenUsageRecord {
  id: number;
  userId: number;
  username: string;
  providerId?: number | null;
  providerName: string;
  providerKind: LlmProviderKind | string | number;
  model: string;
  operation: string;
  view: string;
  promptTokens: number;
  completionTokens: number;
  cachedTokens: number;
  totalTokens: number;
  isEstimated: boolean;
  llmCalls: number;
  toolCalls: number;
  latencyMs: number;
  success: boolean;
  error?: string | null;
  timestamp: string;
}

export interface AiUsageSummary {
  totalRequests: number;
  successfulRequests: number;
  failedRequests: number;
  totalTokens: number;
  promptTokens: number;
  completionTokens: number;
  cachedTokens: number;
  estimatedRequests: number;
  totalToolCalls: number;
  avgLatencyMs: number;
  avgTokensPerRequest: number;
}

export interface AiUsageBudgets {
  todayOrgTokens: number;
  dailyTokenBudgetOrg: number;
  monthOrgTokens: number;
  monthlyTokenBudgetOrg: number;
  todayUserTokens: number;
  dailyTokenBudgetPerUser: number;
}

export interface AiUsageBucket {
  bucketStart: string;
  requests: number;
  failedRequests: number;
  promptTokens: number;
  completionTokens: number;
  cachedTokens: number;
  totalTokens: number;
}

export interface AiUsageProviderBreakdown {
  providerName: string;
  providerKind: LlmProviderKind | string | number;
  requests: number;
  failedRequests: number;
  promptTokens: number;
  completionTokens: number;
  cachedTokens: number;
  totalTokens: number;
  avgLatencyMs: number;
}

export interface AiUsageModelBreakdown {
  model: string;
  providerName: string;
  requests: number;
  promptTokens: number;
  completionTokens: number;
  cachedTokens: number;
  totalTokens: number;
  avgLatencyMs: number;
}

export interface AiUsageUserBreakdown {
  username: string;
  requests: number;
  failedRequests: number;
  totalTokens: number;
  toolCalls: number;
  lastUsedAt: string;
}

export interface AiUsageViewBreakdown {
  view: string;
  requests: number;
  totalTokens: number;
}

export interface AiUsageFacets {
  users: string[];
  providers: string[];
  models: string[];
}

export interface AiUsageRecentPage {
  total: number;
  limit: number;
  offset: number;
  items: AiTokenUsageRecord[];
}

export interface AiUsageReport {
  days: number;
  fromUtc: string;
  toUtc: string;
  granularity: 'hour' | 'day' | string;
  summary: AiUsageSummary;
  budgets: AiUsageBudgets;
  timeSeries: AiUsageBucket[];
  byProvider: AiUsageProviderBreakdown[];
  byModel: AiUsageModelBreakdown[];
  byUser: AiUsageUserBreakdown[];
  byView: AiUsageViewBreakdown[];
  facets: AiUsageFacets;
  recent: AiUsageRecentPage;
}

export interface RecentEventItem {
  id: number;
  level: string;
  kind: string;
  actor: string;
  actorDetail?: string | null;
  action: string;
  target?: string | null;
  displayTarget?: string | null;
  title?: string | null;
  category?: string | null;
  explanation?: string | null;
  detail?: string | null;
  success: boolean;
  timestamp: string;
}

export interface TerminalSessionCreateRequest {
  kind: 'docker' | 'k8s';
  containerId?: string;
  hostId?: number | null;
  clusterId?: number;
  namespace?: string;
  pod?: string;
  container?: string;
  cmd?: string;
}

export type VaultSecretKind = 'Text' | 'File' | 'KeyValue' | 'Template';
export type VaultDeliveryTier = 'Mount' | 'PullApi' | 'EnvBridge';
export type VaultRotationHook = 'None' | 'Sighup' | 'Sigusr1' | 'Restart' | 'Recreate';
export type VaultLeaseAuthType = 'MtlsCert' | 'WrappedToken' | 'LeaseToken';
export type VaultBackupConflictMode = 'SkipExisting' | 'OverwriteAsNewVersion' | 'ReplaceAll';

export interface VaultBindingSummary {
  id: number;
  secretId: number;
  stackName: string;
  serviceName: string;
  deliveryTier: VaultDeliveryTier | string;
  targetPath: string;
  envVarName?: string | null;
  fileMode: string;
  uid?: string | null;
  gid?: string | null;
  rotationHook: VaultRotationHook | string;
  syncedVersion: number;
  currentSecretVersion: number;
  drifted: boolean;
  lastSyncedAt?: string | null;
  lastHostId?: number | null;
}

export interface VaultSecretUsage {
  stackName: string;
  serviceName: string;
  containerName: string;
  deliveryTier: VaultDeliveryTier | string;
  drifted: boolean;
}

export interface VaultSecretSummary {
  id: number;
  scope: 'global' | 'stack' | string;
  stackName?: string | null;
  name: string;
  kind: VaultSecretKind | string;
  description?: string | null;
  tags: string[];
  currentVersion: number;
  valueSha256Prefix: string;
  byteLength: number;
  expiresAt?: string | null;
  rotationIntervalDays?: number | null;
  lastRotatedAt?: string | null;
  defaultHook: VaultRotationHook | string;
  createdBy?: string | null;
  createdAt: string;
  updatedAt: string;
  bindingCount: number;
  driftedBindingCount: number;
  isExpired: boolean;
  isExpiringSoon: boolean;
  isRotationDue: boolean;
  usedBy?: VaultSecretUsage[];
}

export interface VaultSecretVersion {
  id: number;
  version: number;
  valueSha256Prefix: string;
  byteLength: number;
  changeNote?: string | null;
  createdBy?: string | null;
  createdAt: string;
  isCurrent: boolean;
}

export interface VaultSecretDetail {
  summary: VaultSecretSummary;
  versions: VaultSecretVersion[];
  bindings: VaultBindingSummary[];
}

export interface VaultGenerateRequest {
  kind: 'password' | 'token' | 'hex' | 'base64' | 'uuid' | 'ecdsa-p256' | 'ecdsa-p384' | 'rsa-2048' | 'rsa-4096' | string;
  length?: number;
  includeSymbols?: boolean;
}

export interface VaultGenerateResult {
  kind: string;
  value: string;
  publicKey?: string | null;
}

export interface VaultCertInspection {
  isCertificate: boolean;
  subject?: string | null;
  issuer?: string | null;
  notBefore?: string | null;
  notAfter?: string | null;
  sans: string[];
  thumbprint?: string | null;
}

export interface VaultContentValidation {
  valid: boolean;
  errors: string[];
  warnings: string[];
  templateReferences: string[];
  certificate?: VaultCertInspection | null;
}

export interface VaultRevealResult {
  secretId: number;
  name: string;
  scope: string;
  stackName?: string | null;
  version: number;
  kind: VaultSecretKind | string;
  value: string;
  certificate?: VaultCertInspection | null;
}

export interface VaultLease {
  id: string;
  stackName: string;
  serviceName: string;
  containerId?: string | null;
  authType: VaultLeaseAuthType | string;
  certSerial?: string | null;
  wrapConsumed: boolean;
  allowedSecretIds: number[];
  expiresAt: string;
  revokedAt?: string | null;
  createdAt: string;
  lastAccessedAt?: string | null;
  accessCount: number;
  active: boolean;
}

export interface VaultCaRotationStatus {
  currentCaThumbprint: string;
  currentCaSerial: string;
  currentCaNotAfter: string;
  dualCaActive: boolean;
  previousCaThumbprint?: string | null;
  previousCaSerial?: string | null;
  graceExpiresAt?: string | null;
}

export interface VaultSettings {
  kv2CompatEnabled: boolean;
  fetchAuditCoalesceSeconds: number;
  requireTotpForReveal: boolean;
  webhookOnReveal: boolean;
  webhookOnFetchDenied: boolean;
  webhookOnBackupExport: boolean;
  webhookOnDelete: boolean;
  webhookOnExpiring: boolean;
}

export interface VaultStatus {
  sealed: boolean;
  sealedMode: boolean;
  kekId: string;
  algorithm: string;
  kekCreatedAt?: string | null;
  kekRotatedAt?: string | null;
  totalSecrets: number;
  globalSecrets: number;
  stackSecrets: number;
  activeBindings: number;
  driftedBindings: number;
  expiredSecrets: number;
  expiringSoonSecrets: number;
  activeLeases: number;
  secretsDir: string;
  hostSecretsDir: string;
  secretsDirWritable: boolean;
  secretsDirIsRamBacked: boolean;
  secretsDirHostMapped?: boolean;
  vaultPort: number;
  vaultTlsCertificate: { subject: string; thumbprint: string; notAfter: string; dnsNames: string[]; ipAddresses: string[] };
  caStatus: VaultCaRotationStatus;
  settings: VaultSettings;
}

export interface VaultSyncResult {
  success: boolean;
  stackName: string;
  materializedServices: number;
  syncedBindings: number;
  hooksExecuted: string[];
  warnings: string[];
}

export interface VaultBackupPreviewItem {
  scope: string;
  stackName?: string | null;
  name: string;
  kind: VaultSecretKind | string;
  importedVersionCount: number;
  importedActiveVersion: number;
  existingActiveVersion?: number | null;
  action: string;
}

export interface VaultBackupPreviewResult {
  valid: boolean;
  error?: string | null;
  createdAtUtc?: string | null;
  sourceInstanceId?: string | null;
  secretCount: number;
  bindingCount: number;
  includeHistory: boolean;
  items: VaultBackupPreviewItem[];
}

export interface VaultBackupRestoreResult {
  createdCount: number;
  updatedCount: number;
  skippedCount: number;
  unchangedCount: number;
  bindingCount: number;
  preRestoreSnapshot?: string | null;
  affectedStacks: string[];
}

export interface AnalyzedEnvVar {
  serviceName: string;
  image?: string | null;
  key: string;
  sourceLocation: string;
  maskedPreview: string;
  byteLength: number;
  isLegacyVaultRef: boolean;
  legacyVaultName?: string | null;
  isLikelySecret: boolean;
  classificationReason: string;
  suggestedSecretName: string;
  suggestedScope: 'stack' | 'global' | string;
  suggestedMode: 'file_env' | 'mount' | 'env_bridge' | string;
  fileEnvKey?: string | null;
  suggestedTargetPath: string;
  alreadyInVault: boolean;
  existingSecretId?: number | null;
  existingSecretScope?: string | null;
}

export interface StackAnalyzeResult {
  stackName: string;
  stackExists: boolean;
  vaultSealed: boolean;
  items: AnalyzedEnvVar[];
  existingVaultSecrets: VaultSecretSummary[];
}

export interface StackMigrateItemRequest {
  serviceName: string;
  key: string;
  sourceLocation: string;
  mode: 'file_env' | 'mount' | 'env_bridge' | 'skip' | string;
  vaultAction: 'create' | 'link_existing' | string;
  secretName: string;
  scope: 'stack' | 'global' | string;
  existingSecretId?: number | null;
  fileEnvKey?: string | null;
  targetPath?: string | null;
  envVarName?: string | null;
}

export interface StackMigrateRequest {
  stackName?: string;
  isExistingStack: boolean;
  yaml: string;
  envContent?: string;
  previewOnly: boolean;
  deployNow: boolean;
  items: StackMigrateItemRequest[];
}

export interface StackMigrateResult {
  previewOnly: boolean;
  beforeYaml: string;
  afterYaml: string;
  beforeEnv: string;
  afterEnv: string;
  validationIssues: { line: number; column: number; message: string; severity: string; path?: string | null }[];
  secretsCreated: number;
  secretsLinked: number;
  bindingsWritten: number;
  stackSaved: boolean;
  deployed: boolean;
  deployError?: string | null;
  warnings: string[];
}

export interface GitHubReleaseEntry {
  id: number;
  tag: string;
  name: string;
  body: string;
  url: string;
  publishedAt?: string | null;
  prerelease: boolean;
}

export interface GitHubCommitEntry {
  sha: string;
  shortSha: string;
  title: string;
  body: string;
  author: string;
  authorLogin?: string;
  date?: string | null;
  url: string;
}

export interface SystemMenuStatus {
  vaultSealed: boolean;
  updateAvailable: boolean;
  totalStacks?: number;
  degradedStacks: number;
  portalApps?: number;
  downApps: number;
  pendingUsers: number;
  certExpiringSoon: boolean;
  totalHosts?: number;
  errorHosts?: number;
  runningContainers?: number;
  hostCpuPercent?: number | null;
  hostMemPercent?: number | null;
  hostHighLoad?: boolean;
}

export interface GitHubChangelogResponse {
  repo: string;
  repoUrl: string;
  currentVersion: string;
  fetchedAt: string;
  error?: string | null;
  releases: GitHubReleaseEntry[];
  commits: GitHubCommitEntry[];
}
