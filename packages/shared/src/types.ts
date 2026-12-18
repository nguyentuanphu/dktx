// Shared contract types for dktx (Control Plane Server, PWA Web UI, and Windows Helper).
// Aligned with HNMO AdminPanel RBAC roles and Bridge /api/control/* shapes without coupling repos.

export type Role = 'Viewer' | 'Operator' | 'Administrator';

export type OraclePrivilegeMode = 'read_only' | 'operator';
export type OracleProviderMode = 'oci' | 'sandbox_mock';

export type VpsLifecycleState =
  | 'RUNNING'
  | 'STOPPED'
  | 'STARTING'
  | 'STOPPING'
  | 'TERMINATING'
  | 'TERMINATED'
  | 'PROVISIONING'
  | 'UNKNOWN';

export type VpsOsType = 'linux' | 'windows' | 'unknown';

export interface OracleFreeTierQuota {
  /** OCI Always Free A1.Flex monthly OCPU hours cap (1500 current / 3000 legacy). */
  ampereOcpuHoursLimit: number;
  /** OCI Always Free A1.Flex monthly GB hours cap (9000 current / 18000 legacy). */
  ampereGbHoursLimit: number;
  /** Always Free E2.1.Micro VM count cap (default 2). */
  amdMicroCountLimit: number;
  /** Total Boot + Block volume storage cap in GB (default 200). */
  blockStorageGbLimit: number;
  /** Total volume backups count cap in Always Free (default 5). */
  volumeBackupsCountLimit: number;
  /** Monthly outbound egress cap in TB (default 10). */
  outboundEgressTbLimit: number;
}

export const DEFAULT_ALWAYS_FREE_QUOTA: OracleFreeTierQuota = {
  ampereOcpuHoursLimit: 1500,
  ampereGbHoursLimit: 9000,
  amdMicroCountLimit: 2,
  blockStorageGbLimit: 200,
  volumeBackupsCountLimit: 5,
  outboundEgressTbLimit: 10,
};

export interface OracleCompartment {
  id: string;
  name: string;
  description?: string;
  lifecycleState: string;
}

export interface OracleAccountSummary {
  id: string;
  label: string;
  tenancyOcidMasked: string;
  userOcidMasked: string;
  homeRegion: string;
  regions: string[];
  keyFingerprint: string;
  hasPrivateKey: boolean;
  privilegeMode: OraclePrivilegeMode;
  providerMode: OracleProviderMode;
  enabled: boolean;
  quota: OracleFreeTierQuota;
  compartments: OracleCompartment[];
  lastSyncAt: string | null;
  lastSyncStatus: 'ok' | 'error' | 'never';
  lastError: string | null;
  instanceCount: number;
  runningCount: number;
  monthlyCostUsd: number | null;
  currency: string;
  createdAt: string;
  updatedAt: string;
}

export interface OracleAccountCreateInput {
  label: string;
  tenancyOcid: string;
  userOcid: string;
  homeRegion: string;
  regions?: string[];
  keyFingerprint: string;
  /** Write-only PEM key; encrypted at rest and never returned in responses. */
  privateKeyPem?: string;
  /** Server-generated encrypted RSA key handle created via POST /api/accounts/oci-keys/generate. */
  generatedKeyId?: string;
  privilegeMode?: OraclePrivilegeMode;
  providerMode?: OracleProviderMode;
  quota?: Partial<OracleFreeTierQuota>;
}

export interface OracleAccountUpdateInput {
  label?: string;
  homeRegion?: string;
  regions?: string[];
  keyFingerprint?: string;
  /** Provide only when rotating/replacing key manually. */
  privateKeyPem?: string;
  /** Server-generated encrypted RSA key handle created via POST /api/accounts/oci-keys/generate. */
  generatedKeyId?: string;
  privilegeMode?: OraclePrivilegeMode;
  enabled?: boolean;
  quota?: Partial<OracleFreeTierQuota>;
}

export interface GeneratedOciKeySummary {
  keyId: string;
  fingerprint: string;
  publicKeyPem: string;
  createdAt: string;
}

export interface InstanceMetricPoint {
  timestampUtc: string;
  cpuPercent: number | null;
  memoryPercent: number | null;
  /** Optional OS filesystem usage %, sourced from host probe/HNMO bridge (OCI oci_computeagent does not expose df %). */
  diskUsedPercent: number | null;
  diskReadBytesPerSec: number | null;
  diskWriteBytesPerSec: number | null;
  netInBytesPerSec: number | null;
  netOutBytesPerSec: number | null;
  uptimeSeconds: number | null;
}

export interface VolumeSummary {
  id: string;
  displayName: string;
  sizeGb: number;
  isBootVolume: boolean;
  state: string;
  backupsCount: number;
  lastBackupAt: string | null;
}

export interface VolumeBackupSummary {
  id: string;
  volumeId: string;
  isBootVolume: boolean;
  displayName: string;
  lifecycleState: string;
  type: 'FULL' | 'INCREMENTAL';
  sizeGb: number;
  uniqueSizeGb: number | null;
  timeCreated: string;
}

export interface IdleReclamationRisk {
  atRisk: boolean;
  cpuP95_7d: number | null;
  memoryP95_7d: number | null;
  networkUtilP95_7d: number | null;
  reason: string | null;
}

export interface VpsInstance {
  id: string;
  oracleAccountId: string;
  accountLabel: string;
  compartmentId: string;
  compartmentName: string;
  region: string;
  ociInstanceId: string;
  displayName: string;
  shape: string;
  ocpus: number;
  memoryGb: number;
  osType: VpsOsType;
  osName: string;
  lifecycleState: VpsLifecycleState;
  tailscaleNodeId: string | null;
  tailscaleIp: string | null;
  tailscaleHostname: string | null;
  privateIp: string | null;
  publicIp: string | null;
  sshPort: number;
  sshUsername: string;
  rdpPort: number;
  rdpUsername: string;
  isAlwaysFreeCandidate: boolean;
  windowsLicenseNotice: string | null;
  tlsCheckUrl: string | null;
  tlsCertExpiresAt: string | null;
  hnmoLinked: boolean;
  lastSeenAt: string;
  latestMetric: InstanceMetricPoint | null;
  volumes: VolumeSummary[];
  idleRisk: IdleReclamationRisk | null;
}

export interface AccountUsageReport {
  accountId: string;
  accountLabel: string;
  periodStart: string;
  periodEnd: string;
  totalCostUsd: number;
  forecastMonthEndUsd: number | null;
  currency: string;
  ampereOcpuHoursUsed: number;
  ampereGbHoursUsed: number;
  amdMicroCountUsed: number;
  blockStorageGbUsed: number;
  volumeBackupsCountUsed: number;
  outboundEgressGbUsed: number;
  quota: OracleFreeTierQuota;
  usageSource: 'oci_usage_api' | 'estimated_from_inventory' | 'sandbox_mock';
}

export interface DashboardSummary {
  totalAccounts: number;
  enabledAccounts: number;
  totalInstances: number;
  runningInstances: number;
  stoppedInstances: number;
  unhealthyInstances: number;
  activeAlertsCount: number;
  criticalAlertsCount: number;
  pendingSafetyLocksCount: number;
  combinedMonthlyCostUsd: number;
  currency: string;
  accounts: OracleAccountSummary[];
  accountUsages: AccountUsageReport[];
  instances: VpsInstance[];
  recentAlerts: AlertItem[];
  hnmoLinks?: HnmoLinkSummary[];
}

export type InstancePowerAction = 'START' | 'STOP' | 'SOFTSTOP' | 'RESET' | 'SOFTRESET';

export interface StepUpProof {
  totpCode?: string;
  webauthnResponse?: unknown;
  typedConfirmation?: string;
}

export interface UserProfile {
  id: string;
  loginName: string;
  role: Role;
  totpEnabled: boolean;
  passkeyCount: number;
  googleEmail?: string | null;
  hasGoogleLinked?: boolean;
  createdAt: string;
  lastLoginAt: string | null;
  isDisabled: boolean;
}

export interface GoogleAuthConfigSummary {
  enabled: boolean;
  clientId: string;
  hasClientSecret: boolean;
  redirectUri: string;
}

export interface GoogleAuthConfigUpdateInput {
  enabled: boolean;
  clientId: string;
  clientSecret?: string;
}

export interface TailscaleAclFinding {
  severity: 'critical' | 'warning' | 'info';
  ruleSummary: string;
  message: string;
}

export interface TailscaleAclAuditResult {
  safe: boolean;
  checkedAt: string;
  tailnet: string;
  source: 'tailscale_api' | 'preview';
  findings: TailscaleAclFinding[];
  summary: string;
}

export interface TailscaleAclConfigSummary {
  ownerIdentity: string | null;
  tailnet: string | null;
  hasApiToken: boolean;
  generatedAclJson: string;
  lastAudit: TailscaleAclAuditResult | null;
}

export interface LocalStorageFolderCheck {
  label: string;
  path: string;
  exists: boolean;
  userOnly: boolean;
  summary: string;
  issues: string[];
}

export interface LocalStorageSecurityStatus {
  userOnlyOk: boolean;
  checkedAt: string;
  folders: LocalStorageFolderCheck[];
}

export interface SetupChecklistStatus {
  platform: string;
  nodeVersion: string;
  origin: string;
  tailnetSuffix?: string | null;
  isHttps: boolean;
  isLocalhost: boolean;
  googleCallbackUri: string;
  tailscale: {
    installed: boolean;
    running: boolean;
    dnsName: string | null;
    tailscaleIp: string | null;
    aclTokenConfigured?: boolean;
    aclAuditSafe?: boolean | null;
    aclLastCheckedAt?: string | null;
  };
  readiness: {
    twoFactorEnabled: boolean;
    oracleAccountsCount: number;
    realOracleAccountsCount: number;
    sandboxAccountsCount: number;
    pairedDevicesCount: number;
    googleAuthEnabled: boolean;
    hnmoLinksCount: number;
  };
  localSecurity?: LocalStorageSecurityStatus;
}

export interface DiscoveredTailscalePeer {
  nodeId?: string | null;
  hostName: string;
  dnsName: string | null;
  tailscaleIp: string | null;
  os: VpsOsType | 'macos' | 'other';
  online: boolean;
}

export interface DiscoveredHnmoEndpoint {
  kind: 'admin_panel' | 'bridge';
  host: string;
  port: number;
  url: string;
  source: 'localhost' | 'tailscale_peer';
  peerName: string;
  reachable: boolean;
  requiresTunnel: boolean;
  statusCode: number | null;
  note: string;
}

export interface SuggestedInstanceMatch {
  instanceId: string;
  displayName: string;
  peerNodeId?: string | null;
  peerHostName: string;
  tailscaleIp: string;
  tailscaleHostname: string | null;
  matchBasis: 'tailscale_node_id' | 'tailscale_fqdn' | 'tailscale_ip' | 'hostname_with_tailnet';
}

export interface AutoDiscoveryReport {
  scannedAt: string;
  tailscaleAvailable: boolean;
  self: {
    dnsName: string | null;
    tailscaleIp: string | null;
  };
  peers: DiscoveredTailscalePeer[];
  hnmoEndpoints: DiscoveredHnmoEndpoint[];
  suggestedInstanceMatches: SuggestedInstanceMatch[];
}

export interface SessionInfo {
  id: string;
  createdAt: string;
  expiresAt: string;
  lastSeenAt: string;
  ipAddress: string;
  userAgent: string;
  deviceLabel: string;
  current: boolean;
}

export interface PairedHelperDevice {
  id: string;
  deviceName: string;
  publicKeyFingerprint: string;
  roleCap: Role;
  createdAt: string;
  lastUsedAt: string | null;
  revokedAt: string | null;
}

export type AlertSeverity = 'info' | 'warning' | 'critical';

export type AlertCategory =
  | 'instance_down'
  | 'high_cpu'
  | 'high_memory'
  | 'disk_almost_full'
  | 'unusual_cost'
  | 'free_tier_limit'
  | 'idle_reclamation_risk'
  | 'backup_failed'
  | 'cert_expiring'
  | 'hnmo_realm_down'
  | 'hnmo_crash_loop';

export interface AlertItem {
  id: string;
  category: AlertCategory;
  severity: AlertSeverity;
  oracleAccountId: string | null;
  instanceId: string | null;
  instanceName: string | null;
  title: string;
  message: string;
  metricValue: number | null;
  thresholdValue: number | null;
  createdAt: string;
  acknowledgedAt: string | null;
  acknowledgedBy: string | null;
}

export interface AlertRuleConfig {
  cpuHighPercent: number;
  memoryHighPercent: number;
  diskAlmostFullPercent: number;
  unusualDailyCostUsd: number;
  freeTierWarningPercent: number;
  certExpiryWarningDays: number;
  heartbeatStaleSeconds: number;
}

export const DEFAULT_ALERT_RULES: AlertRuleConfig = {
  cpuHighPercent: 90,
  memoryHighPercent: 88,
  diskAlmostFullPercent: 85,
  unusualDailyCostUsd: 5,
  freeTierWarningPercent: 80,
  certExpiryWarningDays: 14,
  heartbeatStaleSeconds: 180,
};

export type SafetyLockStatus = 'pending' | 'confirmed' | 'reverted' | 'revert_failed';
export type SafetyLockKind = 'firewall' | 'tailscale' | 'ssh_config' | 'auth_policy';

export interface SafetyLockRecord {
  id: string;
  instanceId: string | null;
  kind: SafetyLockKind;
  description: string;
  proposedBy: string;
  createdAt: string;
  deadlineAt: string;
  status: SafetyLockStatus;
  resolvedAt: string | null;
  rollbackSummary: string;
  errorMessage: string | null;
}

export interface AuditLogEntry {
  id: string;
  seq: number;
  timestampUtc: string;
  actorUserId: string | null;
  actorLoginName: string;
  actorRole: string;
  sourceIp: string;
  deviceId: string | null;
  operation: string;
  targetType: string;
  targetId: string;
  outcome: 'success' | 'denied' | 'failed';
  detailsJson: string;
  prevHash: string;
  entryHash: string;
}

// HNMO Bridge /api/control/* aligned DTOs (mirrors client/web/bridge/ControlEndpoints.cs)
export interface HnmoRealmStatus {
  season: string;
  name: string;
  enabled: boolean;
  running: boolean;
  webReady: boolean;
  state: 'ready' | 'starting' | 'restarting' | 'stopped' | 'off';
  downReason: string | null;
  onlinePlayers?: number;
}

export interface HnmoBackupEntry {
  fileName: string;
  sizeBytes: number;
  createdAtUtc: string;
  hasDatabaseDump?: boolean;
}

export interface HnmoControlStatus {
  webGame: boolean;
  webGameState: string | null;
  webGameReason: string | null;
  desktopReady: boolean | null;
  database: boolean;
  gameServer: boolean;
  gameServerDownReason: string | null;
  adminPanel: boolean;
  realmStatuses: HnmoRealmStatus[];
  backups: HnmoBackupEntry[];
  backupTotalBytes: number;
  disk: {
    freeMb: number;
    totalMb: number;
    usedPercent: number;
    lowDiskWarning: boolean;
  } | null;
  crashWatch: {
    autoRestartOnCrash: boolean;
    maxRestartsPerHour: number;
    delaySeconds: number;
    unacknowledgedCount: number;
    incidents: Array<{
      id: string;
      timeUtc: string;
      reason: string;
      acknowledged: boolean;
    }>;
  } | null;
  scheduledRestart?: {
    active: boolean;
    targetUtc: string | null;
    remainingSeconds: number | null;
  };
  version?: string;
  os?: string;
  adminUrl?: string;
  emergencyLocked?: boolean;
  updateAvailable?: {
    version: string;
    phase?: string;
  } | null;
  ports?: {
    web: number;
    admin: number;
    connectServer: number;
    database: number;
  };
  totalOnlinePlayers?: number;
}

export interface HnmoLinkSummary {
  instanceId: string;
  bridgeBaseUrl: string;
  hasHostToken: boolean;
  enabled: boolean;
  lastPolledAt: string | null;
  lastStatus: HnmoControlStatus | null;
  lastError: string | null;
}

// Windows Helper local loopback & dktx:// URI contract
export interface HelperKeyMetadata {
  id: string;
  label: string;
  algorithm: string;
  fingerprintSha256: string;
  createdAt: string;
}

export interface HelperRdpLaunchRequest {
  instanceId: string;
  displayName: string;
  host: string;
  port: number;
  username: string;
  fullScreen?: boolean;
}

export interface HelperSshConnectRequest {
  instanceId: string;
  displayName: string;
  host: string;
  port: number;
  username: string;
  keyId?: string;
  cols?: number;
  rows?: number;
}

export interface HvrUpdateStatus {
  ok: boolean;
  updateAvailable: boolean;
  currentVersion: string;
  latestVersion: string | null;
  manifestVerified: boolean;
  commit: string | null;
  keyId: string | null;
  notesEn: string | null;
  notesVi: string | null;
  publishedAt: string | null;
  platform: string;
  canSelfUpdateServer: boolean;
  downloads: {
    windowsExe: string | null;
    windowsZip: string | null;
    linuxTar: string | null;
  } | null;
  statusMessage: string;
}
