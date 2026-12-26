import type {
  AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
} from '@simplewebauthn/browser';
import {
  isLoopbackHost,
  isPrivateMeshHost,
  type AccountUsageReport,
  type AlertItem,
  type AlertRuleConfig,
  type AuditLogEntry,
  type AutoDiscoveryReport,
  type ControlV2BackupsResponse,
  type ControlV2OperationResponse,
  type ControlV2PlayersResponse,
  type ControlV2StatusResponse,
  type DashboardSummary,
  type DiscoveredAccountRegionsResponse,
  type DiscoveredHnmoEndpoint,
  type DiscoveredTailscalePeer,
  type GeneratedOciKeySummary,
  type GoogleAuthConfigSummary,
  type GoogleAuthConfigUpdateInput,
  type GroupedOciRegions,
  type HelperKeyMetadata,
  type HelperRdpLaunchRequest,
  type HelperSshConnectRequest,
  type HelperSshTicketResponse,
  type HnmoConnectionCheckResult,
  type HnmoControlStatus,
  type HnmoEncryptedBackupEntry,
  type HnmoEncryptedBackupStatus,
  type HnmoLinkSummary,
  type HubLinkedServerSummary,
  type HvrUpdateStatus,
  type InstanceMetricPoint,
  type InstancePowerAction,
  type LocalStorageSecurityStatus,
  type OciSdkRegionEntry,
  type OracleAccountCreateInput,
  type OracleAccountSummary,
  type OracleAccountUpdateInput,
  type OracleCompartment,
  type PairedHelperDevice,
  type Role,
  type SafetyLockKind,
  type SafetyLockRecord,
  type SessionInfo,
  type SetupChecklistStatus,
  type StepUpProof,
  type SuggestedInstanceMatch,
  type TailscaleAclAuditResult,
  type TailscaleAclConfigSummary,
  type UserProfile,
  type VolumeBackupSummary,
  type VpsInstance,
  type VpsLifecycleState,
} from '@dktx/shared';

export type AppTab = 'dashboard' | 'accounts' | 'hnmo' | 'alerts' | 'security' | 'guide' | 'whats-new';

export interface DashboardPageProps {
  user: UserProfile;
  onOpenInstance: (instanceId: string) => void;
  onNavigate: (tab: AppTab, subView?: string) => void;
}

export interface AccountsPageProps {
  user: UserProfile;
  initialSubView?: 'list' | 'add' | 'control';
  onChanged?: () => void;
  onNavigate?: (tab: AppTab, subView?: string) => void;
}

export interface InstanceDetailPageProps {
  user: UserProfile;
  instanceId: string;
  onBack: () => void;
  onNavigate?: (tab: AppTab, subView?: string) => void;
  helperBridge: HelperBridge;
}

export interface HnmoPageProps {
  user: UserProfile;
  instances: VpsInstance[];
}

export interface AlertsPageProps {
  user: UserProfile;
  onNavigate?: (tab: AppTab, subView?: string) => void;
}

export interface AuditSecurityPageProps {
  user: UserProfile;
  onUserUpdated: (updatedUser?: UserProfile) => void;
}

export interface AuthStatusResponse {
  authenticated: boolean;
  user: UserProfile | null;
  bootstrapRequired: boolean;
  ownPc?: boolean;
  hubLinkedServers?: HubLinkedServerSummary[];
}

export interface TotpSetupResponse {
  secret: string;
  otpauthUrl: string;
  qrDataUrl?: string;
  qrSvg?: string;
}

export interface BootstrapResponse {
  user: UserProfile;
  totpSetup?: TotpSetupResponse;
}

export interface LoginInput {
  loginName: string;
  password: string;
  totpCode?: string;
  deviceLabel?: string;
}

export interface LoginResponse {
  authenticated: boolean;
  user: UserProfile | null;
  requiresTwoFactor?: boolean;
  methods?: Array<'totp' | 'passkey'>;
  pendingToken?: string;
}

export interface PasskeySummary {
  id: string;
  label: string;
  createdAt: string;
  lastUsedAt: string | null;
}

export interface AuditVerifyResult {
  valid: boolean;
  totalEntries: number;
  checkedEntries: number;
  brokenAtSeq?: number | null;
  reason?: string;
}

export interface AuditQueryParams {
  limit?: number;
  offset?: number;
  operation?: string;
  actor?: string;
  outcome?: 'success' | 'denied' | 'failed';
}

export interface TlsCheckResult {
  url: string;
  valid: boolean;
  expiresAt: string | null;
  daysRemaining: number | null;
  issuer?: string;
  error?: string;
}

export interface HelperBridgeStatus {
  available: boolean;
  version?: string;
  deviceName?: string;
  keys: HelperKeyMetadata[];
  lastCheckedAt: string;
  error?: string;
}

export interface LocalHnmoDetection {
  found: boolean;
  adminUrl?: string | null;
  bridgeUrl?: string | null;
  adminUrls: string[];
  bridgeUrls: string[];
}

export interface HelperAdminTunnelRequest {
  ticket: string;
  keyId?: string;
  password?: string;
}

export interface HelperAdminTunnelResponse {
  ok: boolean;
  localUrl: string;
  localPort: number;
  remoteAdminPort: number;
  reused: boolean;
}

export interface HelperUpdateCheckResult {
  ok: boolean;
  updateAvailable: boolean;
  currentVersion: string;
  latestVersion?: string | null;
  manifestVerified: boolean;
  commit?: string | null;
  keyId?: string | null;
  notesEn?: string | null;
  notesVi?: string | null;
  downloadZipUrl?: string | null;
  downloadExeUrl?: string | null;
  statusMessage?: string | null;
}

export interface HelperUpdateApplyResult {
  ok: boolean;
  message: string;
  restartVersion?: string | null;
}

export interface HelperFolderSecurityReport {
  ok: boolean;
  directoryPath: string;
  exists: boolean;
  userOnly: boolean;
  summary: string;
  issues: string[];
}

export interface HelperBridge {
  baseUrl: string;
  getStatus(): Promise<HelperBridgeStatus>;
  listKeys(): Promise<HelperKeyMetadata[]>;
  launchRdp(req: HelperRdpLaunchRequest): Promise<{ ok: boolean; mode: 'loopback' | 'uri'; message?: string }>;
  openRdpUri(req: HelperRdpLaunchRequest): string;
  getSshWsUrl(req: HelperSshConnectRequest): string;
  buildDktxUri(
    action: 'rdp' | 'ssh' | 'pair',
    params: Record<string, string | number | boolean | undefined>,
  ): string;
  testConnection(host: string, port: number): Promise<{ reachable: boolean; latencyMs?: number; error?: string }>;
  detectLocalHnmo(): Promise<LocalHnmoDetection>;
  openAdminTunnel(req: HelperAdminTunnelRequest): Promise<HelperAdminTunnelResponse>;
  setAdminPanelTarget(input: {
    adminUrl: string | null;
    bridgeUrl: string | null;
    serverName: string | null;
  }): Promise<{ ok: boolean }>;
  checkUpdate(): Promise<HelperUpdateCheckResult>;
  applyUpdate(): Promise<HelperUpdateApplyResult>;
  getFolderSecurity(): Promise<HelperFolderSecurityReport>;
  fixFolderPermissions(): Promise<HelperFolderSecurityReport>;
  eraseLocalData(): Promise<{ ok: boolean; message: string }>;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code?: string;
  readonly bridgeErrorCode?: string;
  readonly messageVi?: string;
  readonly details?: unknown;
  readonly requiresStepUp: boolean;
  readonly requiresTypedConfirmation: boolean;

  constructor(
    status: number,
    message: string,
    opts?: {
      code?: string;
      bridgeErrorCode?: string;
      messageVi?: string;
      details?: unknown;
      requiresStepUp?: boolean;
      requiresTypedConfirmation?: boolean;
    },
  ) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = opts?.code;
    this.bridgeErrorCode = opts?.bridgeErrorCode;
    this.messageVi = opts?.messageVi;
    this.details = opts?.details;
    this.requiresStepUp = Boolean(opts?.requiresStepUp);
    this.requiresTypedConfirmation = Boolean(opts?.requiresTypedConfirmation);
  }
}

export type FetchLike = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export interface ApiClientOptions {
  baseUrl?: string;
  fetchImpl?: FetchLike;
}

function getDefaultBaseUrl(): string {
  const meta = import.meta as unknown as { env?: Record<string, string | undefined> };
  const configured = meta?.env?.VITE_API_BASE;
  return configured ? configured.replace(/\/+$/, '') : '';
}

function getDefaultFetch(): FetchLike {
  if (typeof globalThis.fetch !== 'function') {
    throw new Error('Fetch API is unavailable in this environment.');
  }
  return globalThis.fetch.bind(globalThis);
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function unwrapList<T>(data: unknown, ...keys: string[]): T[] {
  if (Array.isArray(data)) {
    return data as T[];
  }
  const rec = asRecord(data);
  if (!rec) return [];
  for (const key of keys) {
    if (Array.isArray(rec[key])) {
      return rec[key] as T[];
    }
  }
  return [];
}

function unwrapWebAuthnOptions<T>(data: unknown): T {
  const rec = asRecord(data);
  if (rec && rec.options && typeof rec.options === 'object') {
    return rec.options as T;
  }
  return data as T;
}

function isUserProfileLike(value: unknown): value is UserProfile {
  const rec = asRecord(value);
  return Boolean(rec && typeof rec.id === 'string' && typeof rec.loginName === 'string' && typeof rec.role === 'string');
}

function buildQuery(params: Record<string, string | number | boolean | undefined>): string {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== '') {
      qs.set(k, String(v));
    }
  }
  const rendered = qs.toString();
  return rendered ? `?${rendered}` : '';
}

async function parseJsonSafe(response: Response): Promise<unknown> {
  const text = await response.text();
  if (!text) return null;
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return text;
  }
}

export function createApiClient(options: ApiClientOptions = {}) {
  const baseUrl = (options.baseUrl ?? getDefaultBaseUrl()).replace(/\/+$/, '');
  const fetchImpl = options.fetchImpl ?? getDefaultFetch();

  async function request<T>(
    path: string,
    init: {
      method?: string;
      body?: unknown;
      headers?: Record<string, string>;
      allowUnauthorized?: boolean;
      signal?: AbortSignal;
    } = {},
  ): Promise<{ status: number; data: T }> {
    const headers: Record<string, string> = {
      Accept: 'application/json',
      ...(init.headers ?? {}),
    };

    let body: BodyInit | undefined;
    if (init.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      body = JSON.stringify(init.body);
    }

    const response = await fetchImpl(`${baseUrl}${path}`, {
      method: init.method ?? 'GET',
      credentials: 'include',
      headers,
      body,
      signal: init.signal,
    });

    const parsed = await parseJsonSafe(response);

    if (!response.ok) {
      if (init.allowUnauthorized && response.status === 401) {
        return { status: response.status, data: parsed as T };
      }

      if (
        response.status === 401 &&
        !path.startsWith('/api/auth/') &&
        typeof window !== 'undefined'
      ) {
        window.dispatchEvent(new CustomEvent('dktx:session-expired'));
      }

      const rec = asRecord(parsed);
      const message =
        (typeof rec?.error === 'string' && rec.error) ||
        (typeof rec?.message === 'string' && rec.message) ||
        (typeof parsed === 'string' && parsed) ||
        `Request failed with HTTP ${response.status}`;

      throw new ApiError(response.status, message, {
        code: typeof rec?.code === 'string' ? rec.code : undefined,
        bridgeErrorCode:
          typeof rec?.bridgeErrorCode === 'string' ? rec.bridgeErrorCode : undefined,
        messageVi: typeof rec?.messageVi === 'string' ? rec.messageVi : undefined,
        details: parsed,
        requiresStepUp: Boolean(rec?.requiresStepUp || response.status === 428),
        requiresTypedConfirmation: Boolean(rec?.requiresTypedConfirmation),
      });
    }

    return { status: response.status, data: parsed as T };
  }

  return {
    baseUrl,

    // Auth & Session
    async getAuthStatus(): Promise<AuthStatusResponse> {
      const { status, data } = await request<unknown>('/api/auth/me', {
        allowUnauthorized: true,
      });
      if (status === 401) {
        const rec = asRecord(data);
        return {
          authenticated: false,
          user: null,
          bootstrapRequired: Boolean(rec?.bootstrapRequired),
        };
      }
      if (isUserProfileLike(data)) {
        return {
          authenticated: true,
          user: data,
          bootstrapRequired: false,
        };
      }
      const rec = asRecord(data);
      const user = isUserProfileLike(rec?.user) ? rec.user : null;
      return {
        authenticated: Boolean(rec?.authenticated ?? user !== null),
        user,
        bootstrapRequired: Boolean(rec?.bootstrapRequired),
      };
    },

    async bootstrapAdmin(input: {
      setupToken: string;
      loginName: string;
      password: string;
      googleEmail?: string;
      deviceLabel?: string;
    }): Promise<BootstrapResponse> {
      const { data } = await request<unknown>('/api/auth/bootstrap', {
        method: 'POST',
        body: input,
      });
      if (isUserProfileLike(data)) {
        return { user: data };
      }
      const rec = asRecord(data);
      const user = isUserProfileLike(rec?.user) ? rec.user : (data as UserProfile);
      const rawTotp = asRecord(rec?.totpSetup);
      return {
        user,
        totpSetup:
          rawTotp && typeof rawTotp.secret === 'string' && typeof rawTotp.otpauthUrl === 'string'
            ? (rawTotp as unknown as TotpSetupResponse)
            : undefined,
      };
    },

    async login(input: LoginInput): Promise<LoginResponse> {
      const { data } = await request<unknown>('/api/auth/login', {
        method: 'POST',
        body: input,
      });
      if (isUserProfileLike(data)) {
        return { authenticated: true, user: data };
      }
      const rec = asRecord(data);
      const user = isUserProfileLike(rec?.user) ? rec.user : null;
      return {
        authenticated: Boolean(rec?.authenticated ?? user !== null),
        user,
        requiresTwoFactor: Boolean(rec?.requiresTwoFactor ?? rec?.requiresTotp),
        methods: Array.isArray(rec?.methods)
          ? (rec.methods as Array<'totp' | 'passkey'>)
          : undefined,
      };
    },

    async logout(): Promise<void> {
      await request('/api/auth/logout', { method: 'POST' });
    },

    async getGoogleAuthConfig(): Promise<GoogleAuthConfigSummary> {
      const { data } = await request<GoogleAuthConfigSummary>('/api/auth/google/config');
      return data;
    },

    async updateGoogleAuthConfig(
      input: GoogleAuthConfigUpdateInput & { stepUp: StepUpProof },
    ): Promise<GoogleAuthConfigSummary> {
      const { data } = await request<GoogleAuthConfigSummary>('/api/auth/google/config', {
        method: 'PUT',
        body: input,
      });
      return data;
    },

    async completeGoogleMfa(input: {
      totpCode?: string;
      recoveryCode?: string;
      pendingToken?: string;
      deviceLabel?: string;
    }): Promise<UserProfile> {
      const { data } = await request<unknown>('/api/auth/google/mfa', {
        method: 'POST',
        body: input,
      });
      const rec = asRecord(data);
      return isUserProfileLike(rec?.user) ? rec.user : (data as UserProfile);
    },

    async startDesktopGoogleSignIn(input?: {
      deviceLabel?: string;
    }): Promise<{
      state: string;
      pollToken: string;
      userCode: string;
      deviceLabel: string;
      launchUrl: string;
    }> {
      const { data } = await request<{
        state: string;
        pollToken: string;
        userCode: string;
        deviceLabel: string;
        launchUrl: string;
      }>('/api/auth/google/desktop-start', {
        method: 'POST',
        body: input?.deviceLabel ? { deviceLabel: input.deviceLabel } : {},
      });
      return data;
    },

    async pollDesktopGoogleSignIn(input: {
      state: string;
      pollToken: string;
      deviceLabel?: string;
    }): Promise<{
      status: 'pending' | 'mfa_required' | 'authenticated' | 'error' | 'expired';
      user?: UserProfile;
      error?: string;
    }> {
      const { data } = await request<unknown>('/api/auth/google/desktop-complete', {
        method: 'POST',
        body: input,
      });
      const rec = asRecord(data);
      const user = isUserProfileLike(rec?.user) ? rec.user : undefined;
      return {
        status: (rec?.status as 'pending' | 'mfa_required' | 'authenticated' | 'error' | 'expired') ?? 'error',
        user,
        error: typeof rec?.error === 'string' ? rec.error : undefined,
      };
    },

    async cancelDesktopGoogleSignIn(input: {
      state: string;
      pollToken: string;
    }): Promise<void> {
      await request<unknown>('/api/auth/google/desktop-cancel', {
        method: 'POST',
        body: input,
      });
    },

    async unlinkOwnGoogle(stepUp: StepUpProof): Promise<UserProfile> {
      const { data } = await request<unknown>('/api/auth/google/link', {
        method: 'DELETE',
        body: { stepUp },
      });
      const rec = asRecord(data);
      return isUserProfileLike(rec?.user) ? rec.user : (data as UserProfile);
    },

    async getWebAuthnLoginOptions(loginName?: string): Promise<PublicKeyCredentialRequestOptionsJSON> {
      const { data } = await request<unknown>('/api/auth/webauthn/login/options', {
        method: 'POST',
        body: loginName ? { loginName } : {},
      });
      return unwrapWebAuthnOptions<PublicKeyCredentialRequestOptionsJSON>(data);
    },

    async verifyWebAuthnLogin(input: {
      loginName?: string;
      response: AuthenticationResponseJSON;
      deviceLabel?: string;
    }): Promise<UserProfile> {
      const { data } = await request<unknown>('/api/auth/webauthn/login/verify', {
        method: 'POST',
        body: input,
      });
      const rec = asRecord(data);
      return isUserProfileLike(rec?.user) ? rec.user : (data as UserProfile);
    },

    async getWebAuthnStepUpOptions(): Promise<PublicKeyCredentialRequestOptionsJSON> {
      const { data } = await request<unknown>('/api/auth/webauthn/stepup/options', {
        method: 'POST',
        body: {},
      });
      return unwrapWebAuthnOptions<PublicKeyCredentialRequestOptionsJSON>(data);
    },

    async listSessions(): Promise<SessionInfo[]> {
      const { data } = await request<unknown>('/api/auth/sessions');
      return unwrapList<SessionInfo>(data, 'sessions');
    },

    async revokeSession(sessionId: string): Promise<void> {
      await request(`/api/auth/sessions/${encodeURIComponent(sessionId)}`, {
        method: 'DELETE',
      });
    },

    async revokeOtherSessions(): Promise<{ revokedCount?: number }> {
      const { data } = await request<{ revokedCount?: number }>('/api/auth/sessions/revoke-others', {
        method: 'POST',
      });
      return data ?? {};
    },

    async setupTotp(): Promise<TotpSetupResponse> {
      const { data } = await request<TotpSetupResponse>('/api/auth/totp/setup', {
        method: 'POST',
      });
      return data;
    },

    async verifyTotpSetup(code: string): Promise<{ enabled: boolean; backupCodes?: string[] }> {
      const { data } = await request<{ enabled: boolean; backupCodes?: string[] }>(
        '/api/auth/totp/verify',
        {
          method: 'POST',
          body: { code },
        },
      );
      return data;
    },

    async disableTotp(stepUp: StepUpProof): Promise<{ enabled: boolean }> {
      const { data } = await request<{ enabled: boolean }>('/api/auth/totp/disable', {
        method: 'POST',
        body: { stepUp },
      });
      return data;
    },

    async getWebAuthnRegisterOptions(): Promise<PublicKeyCredentialCreationOptionsJSON> {
      const { data } = await request<unknown>('/api/auth/webauthn/register/options', {
        method: 'POST',
      });
      return unwrapWebAuthnOptions<PublicKeyCredentialCreationOptionsJSON>(data);
    },

    async verifyWebAuthnRegister(
      response: RegistrationResponseJSON,
      label?: string,
    ): Promise<{ verified: boolean; passkeyCount?: number }> {
      const { data } = await request<{ verified: boolean; passkeyCount?: number }>(
        '/api/auth/webauthn/register/verify',
        {
          method: 'POST',
          body: { response, label },
        },
      );
      return data;
    },

    async listPasskeys(): Promise<PasskeySummary[]> {
      const { data } = await request<unknown>('/api/auth/passkeys');
      return unwrapList<PasskeySummary>(data, 'passkeys');
    },

    async deletePasskey(id: string, stepUp: StepUpProof): Promise<void> {
      await request(`/api/auth/passkeys/${encodeURIComponent(id)}`, {
        method: 'DELETE',
        body: { stepUp },
      });
    },

    // Users & Helper Devices
    async listUsers(): Promise<UserProfile[]> {
      const { data } = await request<unknown>('/api/users');
      return unwrapList<UserProfile>(data, 'users');
    },

    async createUser(input: {
      loginName: string;
      password: string;
      role: Role;
      googleEmail?: string;
      stepUp: StepUpProof;
    }): Promise<UserProfile> {
      const { data } = await request<unknown>('/api/users', {
        method: 'POST',
        body: input,
      });
      const rec = asRecord(data);
      return isUserProfileLike(rec?.user) ? rec.user : (data as UserProfile);
    },

    async updateUser(
      id: string,
      input: {
        role?: Role;
        isDisabled?: boolean;
        password?: string;
        googleEmail?: string | null;
        googleSub?: string | null;
        clearGoogle?: boolean;
        stepUp: StepUpProof;
      },
    ): Promise<UserProfile> {
      const { data } = await request<unknown>(`/api/users/${encodeURIComponent(id)}`, {
        method: 'PATCH',
        body: input,
      });
      const rec = asRecord(data);
      return isUserProfileLike(rec?.user) ? rec.user : (data as UserProfile);
    },

    async listDevices(): Promise<PairedHelperDevice[]> {
      const { data } = await request<unknown>('/api/devices');
      return unwrapList<PairedHelperDevice>(data, 'devices');
    },

    async pairDevice(input: {
      deviceName: string;
      publicKeyPem?: string;
      publicKeyFingerprint?: string;
      roleCap: Role;
      stepUp: StepUpProof;
    }): Promise<{ device: PairedHelperDevice; pairingCode?: string }> {
      const { data } = await request<{ device: PairedHelperDevice; pairingCode?: string }>(
        '/api/devices/pair',
        {
          method: 'POST',
          body: input,
        },
      );
      return data;
    },

    async revokeDevice(id: string, stepUp: StepUpProof): Promise<void> {
      await request(`/api/devices/${encodeURIComponent(id)}/revoke`, {
        method: 'POST',
        body: { stepUp },
      });
    },

    // Dashboard & Oracle Accounts
    async getDashboard(): Promise<DashboardSummary> {
      const { data } = await request<DashboardSummary>('/api/dashboard');
      return data;
    },

    async listAccounts(): Promise<OracleAccountSummary[]> {
      const { data } = await request<unknown>('/api/accounts');
      return unwrapList<OracleAccountSummary>(data, 'accounts');
    },

    async generateOciKey(stepUp: StepUpProof): Promise<GeneratedOciKeySummary> {
      const { data } = await request<unknown>('/api/accounts/oci-keys/generate', {
        method: 'POST',
        body: { stepUp },
      });
      const rec = asRecord(data);
      return (rec?.key as GeneratedOciKeySummary) ?? (data as GeneratedOciKeySummary);
    },

    async createAccount(
      input: OracleAccountCreateInput,
      stepUp: StepUpProof,
    ): Promise<OracleAccountSummary> {
      const { data } = await request<unknown>('/api/accounts', {
        method: 'POST',
        body: { ...input, stepUp },
      });
      const rec = asRecord(data);
      return (rec?.account as OracleAccountSummary) ?? (data as OracleAccountSummary);
    },

    async updateAccount(
      id: string,
      input: OracleAccountUpdateInput,
      stepUp: StepUpProof,
    ): Promise<OracleAccountSummary> {
      const { data } = await request<unknown>(`/api/accounts/${encodeURIComponent(id)}`, {
        method: 'PATCH',
        body: { ...input, stepUp },
      });
      const rec = asRecord(data);
      return (rec?.account as OracleAccountSummary) ?? (data as OracleAccountSummary);
    },

    async deleteAccount(id: string, stepUp: StepUpProof): Promise<void> {
      await request(`/api/accounts/${encodeURIComponent(id)}`, {
        method: 'DELETE',
        body: { stepUp },
      });
    },

    async syncAccount(id: string): Promise<{ account: OracleAccountSummary; syncedAt: string }> {
      const { data } = await request<{ account: OracleAccountSummary; syncedAt: string }>(
        `/api/accounts/${encodeURIComponent(id)}/sync`,
        { method: 'POST' },
      );
      return data;
    },

    async seedSandboxAccounts(stepUp: StepUpProof): Promise<{ accounts: OracleAccountSummary[] }> {
      const { data } = await request<{ accounts: OracleAccountSummary[] }>(
        '/api/accounts/seed-sandbox',
        { method: 'POST', body: { stepUp } },
      );
      return data;
    },

    async getSetupStatus(): Promise<SetupChecklistStatus> {
      const { data } = await request<SetupChecklistStatus>('/api/setup/status');
      return data;
    },

    async autoDiscover(): Promise<AutoDiscoveryReport> {
      const { data } = await request<AutoDiscoveryReport>('/api/setup/auto-discover', {
        method: 'POST',
      });
      return data;
    },

    async applyDiscoveryMatches(
      matches: Array<{
        instanceId: string;
        tailscaleIp?: string | null;
        tailscaleHostname?: string | null;
        tailscaleNodeId?: string | null;
      }>,
      stepUp: StepUpProof,
    ): Promise<{ updatedCount: number; instances: VpsInstance[] }> {
      const { data } = await request<{ updatedCount: number; instances: VpsInstance[] }>(
        '/api/setup/apply-discovery',
        {
          method: 'POST',
          body: { matches, stepUp },
        },
      );
      return data;
    },

    async checkSystemUpdate(): Promise<HvrUpdateStatus> {
      const { data } = await request<HvrUpdateStatus>('/api/setup/update-check');
      return data;
    },

    async applySystemUpdate(
      stepUp: StepUpProof,
    ): Promise<{ ok: boolean; updatedTo?: string; restarted?: boolean; message: string }> {
      const { data } = await request<{
        ok: boolean;
        updatedTo?: string;
        restarted?: boolean;
        message: string;
      }>('/api/setup/update-apply', {
        method: 'POST',
        body: { stepUp },
      });
      return data;
    },

    async getTailscaleAclConfig(gamePorts?: string[]): Promise<TailscaleAclConfigSummary> {
      const query =
        gamePorts && gamePorts.length > 0
          ? buildQuery({ gamePorts: gamePorts.join(',') })
          : '';
      const { data } = await request<TailscaleAclConfigSummary>(
        `/api/setup/tailscale/acl-config${query}`,
      );
      return data;
    },

    async saveTailscaleAclConfig(input: {
      ownerIdentity?: string | null;
      tailnet?: string | null;
      apiToken?: string;
      clearApiToken?: boolean;
      gamePorts?: string[];
      stepUp: StepUpProof;
    }): Promise<TailscaleAclConfigSummary> {
      const { data } = await request<TailscaleAclConfigSummary>('/api/setup/tailscale/acl-config', {
        method: 'PUT',
        body: input,
      });
      return data;
    },

    async auditTailscaleAcl(input?: {
      tailnet?: string;
      apiToken?: string;
      ownerIdentity?: string;
      gamePorts?: string[];
    }): Promise<TailscaleAclAuditResult> {
      const { data } = await request<TailscaleAclAuditResult>('/api/setup/tailscale/acl-audit', {
        method: 'POST',
        body: input ?? {},
      });
      return data;
    },

    async testAccount(
      input: Partial<OracleAccountCreateInput> & { accountId?: string },
    ): Promise<{ ok: boolean; message: string; compartments?: OracleCompartment[] }> {
      const { data } = await request<{
        ok: boolean;
        message: string;
        compartments?: OracleCompartment[];
      }>('/api/accounts/test', {
        method: 'POST',
        body: input,
      });
      return data;
    },

    async getAccountUsage(id: string): Promise<AccountUsageReport> {
      const { data } = await request<AccountUsageReport>(
        `/api/accounts/${encodeURIComponent(id)}/usage`,
      );
      return data;
    },

    async getOciRegions(): Promise<GroupedOciRegions & { catalog: OciSdkRegionEntry[]; apiDiscoveredCount: number }> {
      const { data } = await request<GroupedOciRegions & { catalog: OciSdkRegionEntry[]; apiDiscoveredCount: number }>(
        '/api/accounts/regions',
      );
      return data;
    },

    async discoverAccountRegions(
      id: string,
      opts?: { apply?: boolean; stepUp?: StepUpProof },
    ): Promise<DiscoveredAccountRegionsResponse & GroupedOciRegions & { account: OracleAccountSummary }> {
      const { data } = await request<
        DiscoveredAccountRegionsResponse & GroupedOciRegions & { account: OracleAccountSummary }
      >(`/api/accounts/${encodeURIComponent(id)}/discover-regions`, {
        method: 'POST',
        body: opts ?? {},
      });
      return data;
    },

    // Instances, Telemetry, Power, Snapshots, Diagnostics, SSH
    async listInstances(): Promise<VpsInstance[]> {
      const { data } = await request<unknown>('/api/instances');
      return unwrapList<VpsInstance>(data, 'instances');
    },

    async getInstance(id: string): Promise<{
      instance: VpsInstance;
      metrics?: InstanceMetricPoint[];
      backups?: VolumeBackupSummary[];
    }> {
      const { data } = await request<unknown>(`/api/instances/${encodeURIComponent(id)}`);
      const rec = asRecord(data);
      if (rec && rec.instance && typeof rec.instance === 'object') {
        return {
          instance: rec.instance as VpsInstance,
          metrics: Array.isArray(rec.metrics) ? (rec.metrics as InstanceMetricPoint[]) : undefined,
          backups: Array.isArray(rec.backups) ? (rec.backups as VolumeBackupSummary[]) : undefined,
        };
      }
      return { instance: data as VpsInstance };
    },

    async getInstanceMetrics(id: string, range = '24h'): Promise<InstanceMetricPoint[]> {
      const { data } = await request<unknown>(
        `/api/instances/${encodeURIComponent(id)}/metrics${buildQuery({ range })}`,
      );
      return unwrapList<InstanceMetricPoint>(data, 'metrics', 'points');
    },

    async powerInstance(
      id: string,
      action: InstancePowerAction,
      stepUp: StepUpProof,
    ): Promise<{ ok: boolean; lifecycleState: VpsLifecycleState; message?: string }> {
      const { data } = await request<{
        ok: boolean;
        lifecycleState: VpsLifecycleState;
        message?: string;
      }>(`/api/instances/${encodeURIComponent(id)}/power`, {
        method: 'POST',
        body: { action, stepUp },
      });
      return data;
    },

    async listInstanceBackups(id: string): Promise<VolumeBackupSummary[]> {
      const { data } = await request<unknown>(
        `/api/instances/${encodeURIComponent(id)}/backups`,
      );
      return unwrapList<VolumeBackupSummary>(data, 'backups');
    },

    async createSnapshot(
      id: string,
      input: { volumeId: string; displayName?: string; type?: 'FULL' | 'INCREMENTAL' },
      stepUp: StepUpProof,
    ): Promise<VolumeBackupSummary> {
      const { data } = await request<unknown>(
        `/api/instances/${encodeURIComponent(id)}/snapshots`,
        {
          method: 'POST',
          body: { ...input, stepUp },
        },
      );
      const rec = asRecord(data);
      return (rec?.backup as VolumeBackupSummary) ?? (data as VolumeBackupSummary);
    },

    async checkInstanceTls(id: string): Promise<TlsCheckResult> {
      const { data } = await request<TlsCheckResult>(
        `/api/instances/${encodeURIComponent(id)}/tls-check`,
        { method: 'POST' },
      );
      return data;
    },

    async createSshTicket(
      id: string,
      stepUp: StepUpProof,
    ): Promise<{
      ticket: string;
      wsPath: string;
      expiresAt: string;
      connectInfo?: {
        instanceId: string;
        displayName: string;
        host: string;
        port: number;
        username: string;
        sandboxMode: boolean;
      };
    }> {
      const { data } = await request<{
        ticket: string;
        wsPath: string;
        expiresAt: string;
        connectInfo?: {
          instanceId: string;
          displayName: string;
          host: string;
          port: number;
          username: string;
          sandboxMode: boolean;
        };
      }>(`/api/instances/${encodeURIComponent(id)}/ssh-ticket`, {
        method: 'POST',
        body: { stepUp },
      });
      return data;
    },

    async createHelperSshTicket(
      id: string,
      stepUp: StepUpProof,
    ): Promise<HelperSshTicketResponse> {
      const { data } = await request<HelperSshTicketResponse>(
        `/api/instances/${encodeURIComponent(id)}/helper-ssh-ticket`,
        {
          method: 'POST',
          body: { stepUp },
        },
      );
      return data;
    },

    async createHelperAdminTunnelTicket(
      id: string,
      input: { remoteAdminPort?: number },
      stepUp: StepUpProof,
    ): Promise<HelperSshTicketResponse> {
      const { data } = await request<HelperSshTicketResponse>(
        `/api/instances/${encodeURIComponent(id)}/helper-admin-tunnel-ticket`,
        {
          method: 'POST',
          body: { ...input, stepUp },
        },
      );
      return data;
    },

    async rdpLaunchIntent(
      id: string,
      input: { fullScreen?: boolean },
      stepUp: StepUpProof,
    ): Promise<{
      intent: HelperRdpLaunchRequest;
      dktxUri: string;
      rdpUri: string;
      rdpFileContent: string;
    }> {
      const { data } = await request<{
        intent: HelperRdpLaunchRequest;
        dktxUri: string;
        rdpUri: string;
        rdpFileContent: string;
      }>(`/api/instances/${encodeURIComponent(id)}/rdp-launch-intent`, {
        method: 'POST',
        body: { ...input, stepUp },
      });
      return data;
    },

    getSshWebSocketUrl(instanceId: string, ticket: string, wsPath?: string): string {
      const path =
        wsPath ||
        `/ws/ssh${buildQuery({ instanceId, ticket })}`;
      if (baseUrl.startsWith('http://') || baseUrl.startsWith('https://')) {
        return `${baseUrl.replace(/^http/, 'ws')}${path}`;
      }
      if (typeof window !== 'undefined' && window.location) {
        const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
        return `${proto}//${window.location.host}${path}`;
      }
      return path;
    },

    // Safety Locks
    async listSafetyLocks(status?: string): Promise<SafetyLockRecord[]> {
      const { data } = await request<unknown>(
        `/api/safety-locks${buildQuery({ status })}`,
      );
      return unwrapList<SafetyLockRecord>(data, 'locks', 'safetyLocks');
    },

    async createSafetyLock(
      input: {
        instanceId?: string | null;
        kind: SafetyLockKind;
        description: string;
        rollbackSummary: string;
        ttlSeconds?: number;
      },
      stepUp: StepUpProof,
    ): Promise<SafetyLockRecord> {
      const { data } = await request<unknown>('/api/safety-locks', {
        method: 'POST',
        body: { ...input, stepUp },
      });
      const rec = asRecord(data);
      return (rec?.lock as SafetyLockRecord) ?? (data as SafetyLockRecord);
    },

    async confirmSafetyLock(id: string, stepUp: StepUpProof): Promise<SafetyLockRecord> {
      const { data } = await request<unknown>(
        `/api/safety-locks/${encodeURIComponent(id)}/confirm`,
        {
          method: 'POST',
          body: { stepUp },
        },
      );
      const rec = asRecord(data);
      return (rec?.lock as SafetyLockRecord) ?? (data as SafetyLockRecord);
    },

    async revertSafetyLock(id: string, stepUp?: StepUpProof): Promise<SafetyLockRecord> {
      const { data } = await request<unknown>(
        `/api/safety-locks/${encodeURIComponent(id)}/revert`,
        {
          method: 'POST',
          body: stepUp ? { stepUp } : {},
        },
      );
      const rec = asRecord(data);
      return (rec?.lock as SafetyLockRecord) ?? (data as SafetyLockRecord);
    },

    // HNMO Fleet Control
    async listHnmoLinks(): Promise<HnmoLinkSummary[]> {
      const { data } = await request<unknown>('/api/hnmo');
      return unwrapList<HnmoLinkSummary>(data, 'links', 'hnmoLinks');
    },

    async pairHnmo(
      instanceId: string,
      input: { bridgeBaseUrl: string; pairingCode: string; deviceName?: string; enabled?: boolean },
      stepUp: StepUpProof,
    ): Promise<{
      link: HnmoLinkSummary;
      device?: unknown;
      backupKeyId?: string | null;
      backupKeySaved?: boolean;
    }> {
      const { data } = await request<unknown>(`/api/hnmo/${encodeURIComponent(instanceId)}/pair`, {
        method: 'POST',
        body: { ...input, stepUp },
      });
      const rec = asRecord(data);
      return {
        link: (rec?.link as HnmoLinkSummary) ?? (data as HnmoLinkSummary),
        device: rec?.device,
        backupKeyId: typeof rec?.backupKeyId === 'string' ? rec.backupKeyId : null,
        backupKeySaved: typeof rec?.backupKeySaved === 'boolean' ? rec.backupKeySaved : undefined,
      };
    },

    /**
     * Pairs with an HNMO server that HVR has no machine for yet; the server creates the
     * machine (named after the HNMO server) only once HNMO accepted the code.
     */
    async pairNewHnmo(
      input: { bridgeBaseUrl: string; pairingCode: string; deviceName?: string; serverNameHint?: string | null },
      stepUp?: StepUpProof,
    ): Promise<{ instance: VpsInstance; link: HnmoLinkSummary; serverName: string }> {
      const { data } = await request<unknown>('/api/hnmo/pair-new', {
        method: 'POST',
        body: { ...input, ...(stepUp ? { stepUp } : {}) },
      });
      const rec = asRecord(data);
      const instance = rec?.instance as VpsInstance;
      return {
        instance,
        link: rec?.link as HnmoLinkSummary,
        serverName: typeof rec?.serverName === 'string' ? rec.serverName : instance?.displayName ?? '',
      };
    },

    async linkHnmo(
      instanceId: string,
      input: { bridgeBaseUrl: string; pairingCode?: string; deviceName?: string; enabled?: boolean },
      stepUp?: StepUpProof,
    ): Promise<HnmoLinkSummary> {
      const { data } = await request<unknown>(`/api/hnmo/${encodeURIComponent(instanceId)}/link`, {
        method: 'POST',
        body: stepUp ? { ...input, stepUp } : input,
      });
      const rec = asRecord(data);
      return (rec?.link as HnmoLinkSummary) ?? (data as HnmoLinkSummary);
    },

    async getHnmoV2Status(instanceId: string): Promise<ControlV2StatusResponse> {
      const { data } = await request<ControlV2StatusResponse>(
        `/api/hnmo/${encodeURIComponent(instanceId)}/status`,
      );
      return data;
    },

    async listHnmoPlayers(instanceId: string, realm?: string): Promise<ControlV2PlayersResponse> {
      const query = realm ? buildQuery({ realm }) : '';
      const { data } = await request<ControlV2PlayersResponse>(
        `/api/hnmo/${encodeURIComponent(instanceId)}/players${query}`,
      );
      return data;
    },

    async listHnmoBackups(instanceId: string): Promise<ControlV2BackupsResponse> {
      const { data } = await request<ControlV2BackupsResponse>(
        `/api/hnmo/${encodeURIComponent(instanceId)}/backups`,
      );
      return data;
    },

    async downloadHnmoBackup(
      instanceId: string,
      fileName: string,
      stepUp: StepUpProof,
    ): Promise<Blob> {
      const resp = await fetch(
        `/api/hnmo/${encodeURIComponent(instanceId)}/backups/${encodeURIComponent(fileName)}/download`,
        {
          method: 'POST',
          credentials: 'include',
          headers: {
            'Content-Type': 'application/json',
            'X-DKTX-CSRF': '1',
          },
          body: JSON.stringify({ stepUp }),
        },
      );
      if (!resp.ok) {
        throw new ApiError(resp.status, `Backup download failed (${resp.status}).`);
      }
      return resp.blob();
    },

    async getHnmoOperationStatus(
      instanceId: string,
      operationId: string,
    ): Promise<ControlV2OperationResponse> {
      const { data } = await request<ControlV2OperationResponse>(
        `/api/hnmo/${encodeURIComponent(instanceId)}/operations/${encodeURIComponent(operationId)}`,
      );
      return data;
    },

    async pollHnmo(instanceId: string): Promise<HnmoLinkSummary> {
      const { data } = await request<unknown>(`/api/hnmo/${encodeURIComponent(instanceId)}/poll`, {
        method: 'POST',
      });
      const rec = asRecord(data);
      return (rec?.link as HnmoLinkSummary) ?? (data as HnmoLinkSummary);
    },

    async controlHnmo(
      instanceId: string,
      input: { action: string; season?: string; payload?: Record<string, unknown> },
      stepUp?: StepUpProof,
    ): Promise<{ ok: boolean; message?: string; status?: HnmoControlStatus }> {
      const { data } = await request<{ ok: boolean; message?: string; status?: HnmoControlStatus }>(
        `/api/hnmo/${encodeURIComponent(instanceId)}/action`,
        {
          method: 'POST',
          body: stepUp ? { ...input, stepUp } : input,
        },
      );
      return data;
    },

    async backupHnmo(
      instanceId: string,
      stepUp?: StepUpProof,
    ): Promise<{ ok: boolean; fileName?: string; message?: string }> {
      const { data } = await request<{ ok: boolean; fileName?: string; message?: string }>(
        `/api/hnmo/${encodeURIComponent(instanceId)}/backup`,
        {
          method: 'POST',
          body: stepUp ? { stepUp } : {},
        },
      );
      return data;
    },

    async ackHnmoCrash(instanceId: string, incidentId?: string): Promise<{ ok: boolean }> {
      const { data } = await request<{ ok: boolean }>(
        `/api/hnmo/${encodeURIComponent(instanceId)}/ack-crash`,
        {
          method: 'POST',
          body: incidentId ? { incidentId } : {},
        },
      );
      return data;
    },

    async syncHnmoTheme(
      instanceId: string,
      theme: 'green' | 'blue' | 'gold' | 'red' | 'violet',
    ): Promise<{ ok: boolean; theme: string }> {
      const { data } = await request<{ ok: boolean; theme: string }>(
        `/api/hnmo/${encodeURIComponent(instanceId)}/theme`,
        {
          method: 'POST',
          body: { theme },
        },
      );
      return data;
    },

    async checkHnmoConnection(
      instanceId: string,
      scope: 'local' | 'external' = 'local',
    ): Promise<HnmoConnectionCheckResult> {
      const { data } = await request<HnmoConnectionCheckResult>(
        `/api/hnmo/${encodeURIComponent(instanceId)}/connection-check`,
        {
          method: 'POST',
          body: { scope },
        },
      );
      return data;
    },

    async listEncryptedHnmoBackups(instanceId: string): Promise<{
      status: HnmoEncryptedBackupStatus | null;
      backups: HnmoEncryptedBackupEntry[];
    }> {
      const { data } = await request<{
        status: HnmoEncryptedBackupStatus | null;
        backups: HnmoEncryptedBackupEntry[];
      }>(`/api/hnmo/${encodeURIComponent(instanceId)}/encrypted-backups`);
      return data;
    },

    getEncryptedHnmoBackupDownloadUrl(instanceId: string, backupId: string): string {
      return `${baseUrl}/api/hnmo/${encodeURIComponent(instanceId)}/encrypted-backups/${encodeURIComponent(backupId)}/download`;
    },

    async listOrphanEncryptedBackups(): Promise<{
      backups: Array<HnmoEncryptedBackupEntry & { instanceName?: string | null }>;
    }> {
      const { data } = await request<{
        backups: Array<HnmoEncryptedBackupEntry & { instanceName?: string | null }>;
      }>('/api/hnmo/encrypted-backups/orphans');
      return data;
    },

    async triggerEncryptedHnmoBackup(instanceId: string): Promise<{
      ok: boolean;
      entry: HnmoEncryptedBackupEntry;
      prunedCount: number;
      link?: HnmoLinkSummary | null;
    }> {
      const { data } = await request<{
        ok: boolean;
        entry: HnmoEncryptedBackupEntry;
        prunedCount: number;
        link?: HnmoLinkSummary | null;
      }>(`/api/hnmo/${encodeURIComponent(instanceId)}/encrypted-backup`, {
        method: 'POST',
        body: {},
      });
      return data;
    },

    async updateEncryptedHnmoBackupConfig(
      instanceId: string,
      input: { nightlyEnabled?: boolean; recoveryKeyConfirmed?: boolean },
    ): Promise<{ ok: boolean; link?: HnmoLinkSummary | null }> {
      const { data } = await request<{ ok: boolean; link?: HnmoLinkSummary | null }>(
        `/api/hnmo/${encodeURIComponent(instanceId)}/encrypted-backup-config`,
        {
          method: 'POST',
          body: input,
        },
      );
      return data;
    },

    // Alerts & Web Push
    async listAlerts(includeAcknowledged = true): Promise<AlertItem[]> {
      const { data } = await request<unknown>(
        `/api/alerts${buildQuery({ includeAcknowledged })}`,
      );
      return unwrapList<AlertItem>(data, 'alerts');
    },

    async ackAlert(id: string, stepUp?: StepUpProof): Promise<AlertItem> {
      const { data } = await request<unknown>(`/api/alerts/${encodeURIComponent(id)}/ack`, {
        method: 'POST',
        body: stepUp ? { stepUp } : {},
      });
      const rec = asRecord(data);
      return (rec?.alert as AlertItem) ?? (data as AlertItem);
    },

    async getAlertRules(): Promise<AlertRuleConfig> {
      const { data } = await request<AlertRuleConfig>('/api/alerts/rules');
      return data;
    },

    async updateAlertRules(
      rules: AlertRuleConfig,
      stepUp?: StepUpProof,
    ): Promise<AlertRuleConfig> {
      const { data } = await request<AlertRuleConfig>('/api/alerts/rules', {
        method: 'PUT',
        body: stepUp ? { ...rules, stepUp } : rules,
      });
      return data;
    },

    async getVapidPublicKey(): Promise<{ publicKey: string; enabled: boolean }> {
      const { data } = await request<{ publicKey: string; enabled: boolean }>(
        '/api/push/vapid-public-key',
      );
      return data;
    },

    async subscribePush(
      subscription: PushSubscriptionJSON,
      deviceLabel?: string,
    ): Promise<{ ok: boolean }> {
      const { data } = await request<{ ok: boolean }>('/api/push/subscribe', {
        method: 'POST',
        body: { subscription, deviceLabel },
      });
      return data;
    },

    async unsubscribePush(endpoint: string): Promise<{ ok: boolean }> {
      const { data } = await request<{ ok: boolean }>('/api/push/unsubscribe', {
        method: 'POST',
        body: { endpoint },
      });
      return data;
    },

    async sendTestPush(): Promise<{ ok: boolean; sentCount?: number }> {
      const { data } = await request<{ ok: boolean; sentCount?: number }>('/api/push/test', {
        method: 'POST',
      });
      return data;
    },

    // Audit Logs
    async listAuditLogs(
      params: AuditQueryParams = {},
    ): Promise<{ entries: AuditLogEntry[]; total?: number }> {
      const { data } = await request<unknown>(
        `/api/audit${buildQuery(params as Record<string, string | number | undefined>)}`,
      );
      if (Array.isArray(data)) {
        return { entries: data as AuditLogEntry[], total: data.length };
      }
      const rec = asRecord(data);
      const entries = unwrapList<AuditLogEntry>(data, 'entries', 'logs');
      return {
        entries,
        total: typeof rec?.total === 'number' ? rec.total : entries.length,
      };
    },

    async verifyAuditChain(): Promise<AuditVerifyResult> {
      const { data } = await request<AuditVerifyResult>('/api/audit/verify');
      return data;
    },

    async getLocalHelperBridge(): Promise<{ available: boolean; port?: number; pairingToken?: string }> {
      const { data } = await request<{ available: boolean; port?: number; pairingToken?: string }>(
        '/api/setup/local-helper-bridge',
      );
      return data;
    },

    async getLocalSecurityStatus(): Promise<LocalStorageSecurityStatus> {
      const { data } = await request<LocalStorageSecurityStatus>('/api/security/folder-status');
      return data;
    },

    async eraseLocalData(
      stepUp: StepUpProof,
    ): Promise<{
      ok: boolean;
      erasedAt: string;
      wipedFiles: string[];
      masterKeyFromEnv?: boolean;
      processRestartPending?: boolean;
      warnings?: string[];
    }> {
      const { data } = await request<{
        ok: boolean;
        erasedAt: string;
        wipedFiles: string[];
        masterKeyFromEnv?: boolean;
        processRestartPending?: boolean;
        warnings?: string[];
      }>(
        '/api/security/erase-local-data',
        {
          method: 'POST',
          body: { stepUp },
        },
      );
      return data;
    },
  };
}

export type ApiClient = ReturnType<typeof createApiClient>;

export const api: ApiClient = createApiClient();

export function createHelperBridge(
  baseUrl = 'http://127.0.0.1:47390',
  fetchImpl: FetchLike = getDefaultFetch(),
  pairingToken?: string,
): HelperBridge {
  const normalizedBase = baseUrl.replace(/\/+$/, '');
  const parsed = new URL(normalizedBase);
  if (!isLoopbackHost(parsed.hostname)) {
    throw new Error('Windows Helper bridge URL must target loopback (127.0.0.1 or localhost).');
  }
  let activePairingToken = (pairingToken ?? '').trim();

  function assertPrivateTarget(host: string): void {
    if (!isPrivateMeshHost(host, true)) {
      throw new Error(
        `Refusing helper connection to non-private host "${host}". Connect via Tailscale or WireGuard mesh IP.`,
      );
    }
  }

  function buildDktxUri(
    action: 'rdp' | 'ssh' | 'pair',
    params: Record<string, string | number | boolean | undefined>,
  ): string {
    const qs = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined) {
        qs.set(k, String(v));
      }
    }
    return `dktx://${action}?${qs.toString()}`;
  }

  async function helperFetch<T>(path: string, init?: RequestInit, timeoutMs = 1500): Promise<T> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetchImpl(`${normalizedBase}${path}`, {
        ...init,
        signal: controller.signal,
        headers: {
          'Content-Type': 'application/json',
          ...(activePairingToken ? { 'X-Dktx-Pairing-Token': activePairingToken } : {}),
          ...(init?.headers ?? {}),
        },
      });
      const body = await parseJsonSafe(res);
      if (!res.ok) {
        const rec = asRecord(body);
        throw new Error(
          (typeof rec?.error === 'string' && rec.error) ||
            `Helper responded with HTTP ${res.status}`,
        );
      }
      return body as T;
    } finally {
      clearTimeout(timer);
    }
  }

  return {
    baseUrl: normalizedBase,

    async getStatus(): Promise<HelperBridgeStatus> {
      const checkedAt = new Date().toISOString();
      try {
        const data = await helperFetch<{
          version?: string;
          deviceName?: string;
          keys?: HelperKeyMetadata[];
        }>('/api/status', { method: 'GET' });
        return {
          available: true,
          version: data?.version,
          deviceName: data?.deviceName,
          keys: Array.isArray(data?.keys) ? data.keys : [],
          lastCheckedAt: checkedAt,
        };
      } catch (err) {
        return {
          available: false,
          keys: [],
          lastCheckedAt: checkedAt,
          error: err instanceof Error ? err.message : 'Local helper not running',
        };
      }
    },

    async listKeys(): Promise<HelperKeyMetadata[]> {
      const data = await helperFetch<unknown>('/api/keys', { method: 'GET' });
      return unwrapList<HelperKeyMetadata>(data, 'keys');
    },

    openRdpUri(req: HelperRdpLaunchRequest): string {
      assertPrivateTarget(req.host);
      const uri = buildDktxUri('rdp', {
        instanceId: req.instanceId,
        displayName: req.displayName,
        host: req.host,
        port: req.port,
        username: req.username,
        fullScreen: req.fullScreen,
      });
      if (typeof window !== 'undefined' && window.location) {
        window.location.assign(uri);
      }
      return uri;
    },

    async launchRdp(
      req: HelperRdpLaunchRequest,
    ): Promise<{ ok: boolean; mode: 'loopback' | 'uri'; message?: string }> {
      assertPrivateTarget(req.host);
      try {
        const res = await helperFetch<{ ok?: boolean; message?: string }>('/api/rdp/launch', {
          method: 'POST',
          body: JSON.stringify(req),
        });
        return {
          ok: res?.ok !== false,
          mode: 'loopback',
          message: res?.message ?? 'RDP launched via local Windows Helper.',
        };
      } catch {
        this.openRdpUri(req);
        return {
          ok: true,
          mode: 'uri',
          message: 'Helper loopback unavailable; triggered dktx://rdp protocol launch.',
        };
      }
    },

    getSshWsUrl(req: HelperSshConnectRequest): string {
      const wsBase = normalizedBase.replace(/^http/, 'ws');
      const qs = new URLSearchParams();
      if (req.ticket) qs.set('ticket', req.ticket);
      if (req.keyId) qs.set('keyId', req.keyId);
      if (req.cols) qs.set('cols', String(req.cols));
      if (req.rows) qs.set('rows', String(req.rows));
      return `${wsBase}/ws/ssh?${qs.toString()}`;
    },

    buildDktxUri,

    async testConnection(
      host: string,
      port: number,
    ): Promise<{ reachable: boolean; latencyMs?: number; error?: string }> {
      assertPrivateTarget(host);
      return helperFetch<{ reachable: boolean; latencyMs?: number; error?: string }>(
        '/api/probe',
        {
          method: 'POST',
          body: JSON.stringify({ host, port }),
        },
        3000,
      );
    },

    async detectLocalHnmo(): Promise<LocalHnmoDetection> {
      return helperFetch<LocalHnmoDetection>(
        '/api/local-hnmo',
        { method: 'GET' },
        3000,
      );
    },

    async openAdminTunnel(req: HelperAdminTunnelRequest): Promise<HelperAdminTunnelResponse> {
      return helperFetch<HelperAdminTunnelResponse>(
        '/api/admin-tunnel',
        {
          method: 'POST',
          body: JSON.stringify(req),
        },
        25000,
      );
    },

    async setAdminPanelTarget(input: {
      adminUrl: string | null;
      bridgeUrl: string | null;
      serverName: string | null;
    }): Promise<{ ok: boolean }> {
      return helperFetch<{ ok: boolean }>(
        '/api/admin-panel-target',
        {
          method: 'POST',
          body: JSON.stringify(input),
        },
        3000,
      );
    },

    async checkUpdate(): Promise<HelperUpdateCheckResult> {
      return helperFetch<HelperUpdateCheckResult>('/api/update/check', { method: 'GET' }, 15000);
    },

    async applyUpdate(): Promise<HelperUpdateApplyResult> {
      return helperFetch<HelperUpdateApplyResult>('/api/update/apply', { method: 'POST', body: '{}' }, 120000);
    },

    async getFolderSecurity(): Promise<HelperFolderSecurityReport> {
      return helperFetch<HelperFolderSecurityReport>(
        '/api/security/folder-status',
        { method: 'GET' },
        5000,
      );
    },

    async fixFolderPermissions(): Promise<HelperFolderSecurityReport> {
      return helperFetch<HelperFolderSecurityReport>(
        '/api/security/folder-permissions',
        { method: 'POST', body: '{}' },
        5000,
      );
    },

    async eraseLocalData(): Promise<{ ok: boolean; message: string }> {
      return helperFetch<{ ok: boolean; message: string }>(
        '/api/security/erase-local-data',
        { method: 'POST', body: '{}' },
        30000,
      );
    },
  };
}
