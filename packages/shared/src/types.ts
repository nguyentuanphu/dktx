// Shared contract types for dktx (Control Plane Server, PWA Web UI, and Windows Helper).
// Aligned with HNMO AdminPanel RBAC roles and Bridge /api/control/* shapes without coupling repos.

export type Role = 'Viewer' | 'Operator' | 'Administrator';

export type OraclePrivilegeMode = 'read_only' | 'operator';
export type OracleProviderMode = 'oci' | 'sandbox_mock';
/**
 * `oracle`: a real Oracle (or sandbox) account added by the user.
 * `hnmo_direct`: hidden local holder for machines paired straight with HNMO (no Oracle account).
 */
export type OracleAccountKind = 'oracle' | 'hnmo_direct';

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

export interface OracleRegionSuggestion {
  suggestedRegions: string[];
  suggestedHomeRegion: string | null;
  missingRegions: string[];
  detectedAt: string;
}

export interface OracleAccountSummary {
  id: string;
  label: string;
  tenancyOcidMasked: string;
  userOcidMasked: string;
  homeRegion: string;
  regions: string[];
  regionSuggestion?: OracleRegionSuggestion | null;
  keyFingerprint: string;
  hasPrivateKey: boolean;
  privilegeMode: OraclePrivilegeMode;
  providerMode: OracleProviderMode;
  /** Missing means `oracle` (older servers). */
  accountKind?: OracleAccountKind;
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
  ready: boolean;
  mode: 'hub_relay';
  hubOrigin: string;
  keyPinned: boolean;
  keyId: string | null;
  redirectUri: string;
}

export interface GoogleAuthConfigUpdateInput {
  enabled: boolean;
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

export interface HubLinkedServerSummary {
  machine: string;
  name: string;
  version: string;
  seasons: string[];
  lastReport: string | null;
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
  | 'hnmo_crash_loop'
  | 'region_discovery';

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

// HNMO Bridge /api/control/v2/* contract DTOs (validated against contracts/control-v2/*.schema.json)
export type ControlV2RealmKey = 's6' | 's9' | 'arena' | 'classic';
export type ControlV2DeviceRole = 'Viewer' | 'Operator' | 'Administrator';

export type ControlV2ErrorCode =
  | 'unauthorized'
  | 'forbidden_peer'
  | 'insufficient_role'
  | 'invalid_realm'
  | 'invalid_log_file'
  | 'invalid_role'
  | 'invalid_backup_filename'
  | 'invalid_minutes'
  | 'invalid_json'
  | 'confirmation_required'
  | 'launcher_disabled'
  | 'operation_not_found'
  | 'device_not_found'
  | 'backup_not_found'
  | 'not_found'
  | 'update_in_progress'
  | 'restore_in_progress'
  | 'backup_in_progress'
  | 'install_id_choice_required'
  | 'restore_missing_realms'
  | 'backup_failed'
  | 'update_failed'
  | 'restore_failed'
  | 'operation_failed'
  | 'payload_too_large'
  | 'rate_limited'
  | 'invalid_name'
  | 'pairing_expired'
  | 'invalid_pairing_code';

export interface ControlV2ErrorResponse {
  apiVersion: 'v2';
  ok: false;
  error: ControlV2ErrorCode | string;
  message: string;
  messageVi: string;
  details: Record<string, unknown>;
}

export interface ControlV2RealmStatus {
  realm: ControlV2RealmKey;
  displayName: string;
  enabled: boolean;
  running: boolean;
  webReady: boolean;
  desktopReady: boolean;
  state: string;
  onlineCount: number;
  connectServerPort: number;
  adminPort: number;
  uptimeSeconds?: number;
  crashRestarts24h?: number;
  visible?: boolean;
}

export interface HnmoCrashState {
  crashed: boolean;
  reasonCode?: string | null;
  messageEn?: string | null;
  messageVi?: string | null;
  stoppedAtUtc?: string | null;
}

export interface HnmoFaultEntry {
  code: string;
  reasonCode?: string | null;
  severity: 'error' | 'warn';
  target?: string | null;
  messageEn: string;
  messageVi: string;
  fixEn?: string | null;
  fixVi?: string | null;
}

export interface HnmoBrandColors {
  accent?: string | null;
  background?: string | null;
  surface?: string | null;
  text?: string | null;
}

export interface HnmoConnectionCheckPortResult {
  name: string;
  port: number;
  ok: boolean;
  blockedAt?: 'none' | 'firewall' | 'isp' | 'closed' | 'unknown';
  detail?: string | null;
}

export interface HnmoConnectionCheckResult {
  ok: boolean;
  checkedAtUtc: string;
  scope: 'local' | 'external';
  tested?: boolean;
  testedFrom?: string | null;
  targetHost?: string | null;
  notTestedReason?: string | null;
  notTestedReasonVi?: string | null;
  website: HnmoConnectionCheckPortResult;
  webGame: HnmoConnectionCheckPortResult;
  clientPorts: HnmoConnectionCheckPortResult[];
}

export interface ControlV2DiskSummary {
  freeBytes: number;
  totalBytes: number;
  saveBytes: number;
  lowDiskWarning: boolean;
}

export interface ControlV2CrashWatchSummary {
  autoRestartOnCrash: boolean;
  unacknowledgedCount: number;
  totalIncidents: number;
}

export interface ControlV2ScheduledRestartState {
  active: boolean;
  minutes: number | null;
  targetUtc: string | null;
  remainingSeconds: number | null;
}

export interface ControlV2HostWindowState {
  maintenance: boolean;
  weekendBoost: boolean;
  scheduledRestart: ControlV2ScheduledRestartState;
}

export interface ControlV2StatusResponse {
  apiVersion: 'v2';
  version: string;
  adminUrl: string;
  websiteAdminPath: string;
  healthy: boolean;
  uptimeSeconds: number;
  disk: ControlV2DiskSummary;
  lastBackupUtc: string | null;
  crashWatch: ControlV2CrashWatchSummary;
  updateAvailable: boolean;
  locked?: boolean;
  mode?: 'shared' | 'dedicated' | string;
  sharedHost?: Record<string, unknown> | null;
  hostWindow: ControlV2HostWindowState;
  realms: ControlV2RealmStatus[];
  theme?: 'green' | 'blue' | 'gold' | 'red' | 'violet';
  brand?: HnmoBrandColors | null;
  autostartEnabled?: boolean;
  crashState?: HnmoCrashState | null;
  faults?: HnmoFaultEntry[];
}

export interface ControlV2PlayerEntry {
  realm: ControlV2RealmKey;
  name: string;
  account: string;
  map: string;
  serverId: number;
}

export interface ControlV2PlayersResponse {
  apiVersion: 'v2';
  realms: ControlV2RealmKey[];
  players: ControlV2PlayerEntry[];
}

export interface ControlV2LogFileEntry {
  fileName: string;
  sizeBytes: number;
  modifiedSydney: string;
  compressed: boolean;
}

export interface ControlV2LogsResponse {
  apiVersion: 'v2';
  realm: ControlV2RealmKey | 'all';
  files: ControlV2LogFileEntry[];
  lines: string[];
}

export interface ControlV2BackupEntry {
  fileName: string;
  sizeBytes: number;
  createdUtc: string;
  hasDatabaseDump: boolean;
  databases: string[];
  realms: ControlV2RealmKey[];
}

export interface ControlV2BackupsResponse {
  apiVersion: 'v2';
  totalBytes: number;
  backups: ControlV2BackupEntry[];
}

export interface ControlV2BackupCreateResponse {
  apiVersion: 'v2';
  ok: true;
  backup: {
    fileName: string;
    sizeBytes: number;
    createdSydney: string;
    hasDatabaseDump: boolean;
    databases: string[] | null;
  };
  summary: {
    totalKept: number;
    totalBytes: number;
    removedCount: number;
  };
  databaseDump: boolean;
}

export interface ControlV2OperationResponse {
  apiVersion: 'v2';
  operationId: string;
  action: 'start' | 'stop' | 'restart';
  season: string | null;
  state: string;
  status: string;
  accepted: boolean;
  ok: boolean;
  error: string | null;
  message: string | null;
  startedUtc: string;
  completedUtc: string | null;
  messageKey: string | null;
  messageEn: string | null;
  messageVi: string | null;
}

export interface ControlV2UpdateResponse {
  apiVersion: 'v2';
  available: boolean;
  currentVersion: string;
  targetVersion: string | null;
  notesEn: string | null;
  notesVi: string | null;
  state: string;
  percent: number;
  message: string | null;
  offerSigned: boolean;
}

export interface ControlV2UpdateTriggerResponse {
  apiVersion: 'v2';
  ok: true;
  message: string;
}

export interface ControlV2EmergencyLockResponse {
  apiVersion: 'v2';
  locked: true;
  databaseKeptUp: true;
  maintenanceRealms: ControlV2RealmKey[];
  stoppedRealms: ControlV2RealmKey[];
  errors: string[];
}

export interface ControlV2RestoreResponse {
  apiVersion: 'v2';
  ok: true;
  fileName: string;
  dbRestored: boolean;
  restarted?: boolean;
  message?: string;
  messageVi?: string;
}

export interface ControlV2HostWindowResponse {
  apiVersion: 'v2';
  ok: boolean;
  enabled?: boolean;
  realms?: ControlV2RealmKey[];
  errors?: string[];
  minutes?: 5 | 10 | 30;
  scheduledRestart?: {
    active: boolean;
    minutes?: number | null;
    targetUtc?: string | null;
    remainingSeconds?: number | null;
  };
}

export interface HnmoPairingRedeemResult {
  deviceId: string;
  name: string;
  role: ControlV2DeviceRole;
  token: string;
  createdUtc: string;
  /** Optional non-secret key ID & saved status reported by HNMO (the key itself never leaves HNMO). */
  backupKeyId?: string | null;
  backupKeySaved?: boolean;
  /** The HNMO server's own name, when its pairing response reports one. */
  serverName?: string | null;
}

// Normalized HNMO control status summary persisted per link
export interface HnmoRealmStatus {
  season: ControlV2RealmKey | string;
  name: string;
  enabled: boolean;
  running: boolean;
  webReady: boolean;
  desktopReady?: boolean;
  state: 'ready' | 'starting' | 'restarting' | 'stopped' | 'off';
  downReason: string | null;
  onlinePlayers?: number;
  connectServerPort?: number;
  adminPort?: number;
  visible?: boolean;
}

export interface HnmoBackupEntry {
  fileName: string;
  sizeBytes: number;
  createdAtUtc: string;
  hasDatabaseDump?: boolean;
  databases?: string[];
  realms?: ControlV2RealmKey[];
}

export interface HnmoControlStatus {
  apiVersion?: 'v2';
  healthy?: boolean;
  uptimeSeconds?: number;
  lastBackupUtc?: string | null;
  webGame: boolean;
  webGameState: string | null;
  webGameReason: string | null;
  desktopReady: boolean | null;
  database: boolean;
  gameServer: boolean;
  gameServerDownReason: string | null;
  adminPanel: boolean;
  realms?: ControlV2RealmStatus[];
  realmStatuses: HnmoRealmStatus[];
  backups: HnmoBackupEntry[];
  backupTotalBytes: number;
  disk: {
    freeBytes?: number;
    totalBytes?: number;
    saveBytes?: number;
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
    totalIncidents?: number;
    incidents: Array<{
      id: string;
      timeUtc: string;
      reason: string;
      acknowledged: boolean;
    }>;
  } | null;
  scheduledRestart?: {
    active: boolean;
    minutes?: number | null;
    targetUtc: string | null;
    remainingSeconds: number | null;
  };
  version?: string;
  os?: string;
  adminUrl?: string;
  websiteAdminPath?: string;
  maintenance?: boolean;
  weekendBoost?: boolean;
  emergencyLocked?: boolean;
  updateAvailableBool?: boolean;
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
  theme?: 'green' | 'blue' | 'gold' | 'red' | 'violet';
  brand?: HnmoBrandColors | null;
  autostartEnabled?: boolean;
  crashState?: HnmoCrashState | null;
  faults?: HnmoFaultEntry[];
}

export interface HnmoEncryptedBackupEntry {
  id: string;
  instanceId: string;
  fileName: string;
  sha256: string;
  sizeBytes: number;
  createdUtc: string;
  keyId?: string | null;
  source?: 'nightly' | 'manual';
}

export interface OrphanEncryptedBackupEntry extends HnmoEncryptedBackupEntry {
  instanceLabel: string | null;
}

export interface HnmoEncryptedBackupStatus {
  nightlyEnabled: boolean;
  keyId?: string | null;
  recoveryKeyConfirmedAt?: string | null;
  lastBackupAt?: string | null;
  lastBackupSha256?: string | null;
  lastAttemptAt?: string | null;
  consecutiveFailures?: number;
  lastError?: string | null;
  retainedCount: number;
  maxRetained: number;
}

export interface HnmoLinkSummary {
  instanceId: string;
  bridgeBaseUrl: string;
  hasHostToken: boolean;
  hasPairedDevice?: boolean;
  rePairRequired?: boolean;
  rePairReason?: string | null;
  pairedDeviceId?: string | null;
  pairedDeviceName?: string | null;
  pairedRole?: ControlV2DeviceRole | null;
  authMode?: 'bearer';
  enabled: boolean;
  lastPolledAt: string | null;
  lastStatus: HnmoControlStatus | null;
  lastError: string | null;
  encryptedBackup?: HnmoEncryptedBackupStatus;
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
  ticket?: string;
  cols?: number;
  rows?: number;
}

export interface HelperSshTicketClaims {
  v: 1;
  jti: string;
  keyId: string;
  purpose?: 'ssh' | 'admin_tunnel';
  sub: string;
  loginName: string;
  role: Role;
  instanceId: string;
  displayName: string;
  host: string;
  port: number;
  username: string;
  remoteAdminPort?: number;
  iat: number;
  exp: number;
}

export interface HelperSshTicketResponse {
  ticket: string;
  keyId: string;
  expiresAt: string;
  connectInfo: {
    instanceId: string;
    displayName: string;
    host: string;
    port: number;
    username: string;
    remoteAdminPort?: number;
  };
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
    windowsArm64Zip?: string | null;
    linuxTar: string | null;
  } | null;
  statusMessage: string;
}
