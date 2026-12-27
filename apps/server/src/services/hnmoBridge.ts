import { createCipheriv, createHash, randomBytes } from 'node:crypto';
import { Readable } from 'node:stream';
import {
  extractHnmoPairingCode,
  validatePrivateBridgeUrl,
  type ControlV2BackupCreateResponse,
  type ControlV2BackupsResponse,
  type ControlV2EmergencyLockResponse,
  type ControlV2ErrorResponse,
  type ControlV2HostWindowResponse,
  type ControlV2LogsResponse,
  type ControlV2OperationResponse,
  type ControlV2PlayersResponse,
  type ControlV2RealmKey,
  type ControlV2RealmStatus,
  type ControlV2RestoreResponse,
  type ControlV2ScheduledRestartState,
  type ControlV2StatusResponse,
  type ControlV2UpdateResponse,
  type ControlV2UpdateTriggerResponse,
  type HnmoConnectionCheckResult,
  type HnmoControlStatus,
  type HnmoPairingRedeemResult,
  type HnmoRealmStatus,
} from '@dktx/shared';

export type HnmoRealmAction = 'start' | 'stop' | 'restart';

export interface HnmoBridgeTarget {
  bridgeBaseUrl: string;
  /** Paired per-device bearer token sent via `Authorization: Bearer`. */
  bearerToken?: string;
  /** Legacy internal property alias; always sent via `Authorization: Bearer`. */
  hostToken?: string;
  mockMode?: boolean;
}

export interface HnmoBridgeClientOptions {
  fetchFn?: typeof fetch;
  timeoutMs?: number;
  mockMode?: boolean;
  /** Optional configured tailnet suffix (`<tailnet>.ts.net`) required for `.ts.net` Bridge URLs. */
  allowedTailnetSuffix?: string | null;
  /** Maximum byte size permitted when streaming a backup archive from HNMO Bridge (default: 512 MiB). */
  maxBackupDownloadBytes?: number;
  /** Maximum idle duration in ms between chunks when streaming a backup archive body (default: 120s). */
  backupBodyTimeoutMs?: number;
  /** Maximum overall wall-clock duration in ms permitted for streaming a backup archive body (default: 30m). */
  backupTotalTimeoutMs?: number;
  /** Optional timeout override in ms for long-running backup/restore operations (default: max(timeoutMs, 180s)). */
  longOperationTimeoutMs?: number;
  backupErrorBodyTimeoutMs?: number;
}

export interface HnmoBackupDownloadStream {
  fileName: string;
  contentType: string;
  contentLength: number | null;
  stream: Readable;
  abort: () => void;
}

export type HnmoBridgeErrorCode =
  | 'INVALID_BRIDGE_URL'
  | 'INVALID_ARGUMENT'
  | 'BRIDGE_UNREACHABLE'
  | 'BRIDGE_HTTP_ERROR'
  | 'INVALID_RESPONSE';

export interface HnmoBridgeErrorMetadata {
  bridgeErrorCode?: string | null;
  messageVi?: string | null;
  errorDetails?: Record<string, unknown> | null;
}

/**
 * Structured error thrown by `HnmoBridgeClient` without exposing bearer tokens.
 */
export class HnmoBridgeError extends Error {
  public readonly code: HnmoBridgeErrorCode;
  public readonly statusCode: number | null;
  public readonly endpoint: string;
  public readonly bridgeErrorCode: string | null;
  public readonly messageVi: string | null;
  public readonly errorDetails: Record<string, unknown> | null;

  constructor(
    code: HnmoBridgeErrorCode,
    message: string,
    endpoint: string,
    statusCode: number | null = null,
    meta: HnmoBridgeErrorMetadata = {},
  ) {
    super(message);
    this.name = 'HnmoBridgeError';
    this.code = code;
    this.endpoint = endpoint;
    this.statusCode = statusCode;
    this.bridgeErrorCode = meta.bridgeErrorCode ?? null;
    this.messageVi = meta.messageVi ?? null;
    this.errorDetails = meta.errorDetails ?? null;
  }
}

const VALID_REALMS = new Set<ControlV2RealmKey>(['s6', 's9', 'arena', 'classic']);
const SAFE_BACKUP_FILENAME_RE = /^[a-zA-Z0-9._-]{1,128}\.zip$/;
const SAFE_OPERATION_ID_RE = /^[a-zA-Z0-9._-]{1,64}$/;
const DEFAULT_TIMEOUT_MS = 8_000;
const DEFAULT_LONG_OPERATION_TIMEOUT_MS = 180_000;
export const DEFAULT_MAX_BACKUP_DOWNLOAD_BYTES = 512 * 1024 * 1024;
export const DEFAULT_BACKUP_BODY_TIMEOUT_MS = 120_000;
export const DEFAULT_BACKUP_TOTAL_TIMEOUT_MS = 30 * 60 * 1_000;
export const DEFAULT_BACKUP_ERROR_BODY_TIMEOUT_MS = 5_000;
const MAX_ERROR_BODY_BYTES = 64 * 1024;

interface MockBridgeState {
  v2Status: ControlV2StatusResponse;
  backups: ControlV2BackupsResponse;
  operations: Map<string, ControlV2OperationResponse>;
  maintenance: boolean;
  weekendBoost: boolean;
  scheduledRestart: ControlV2ScheduledRestartState;
  updateState: ControlV2UpdateResponse;
}

function normalizeRealmKey(raw: string): ControlV2RealmKey | null {
  const clean = raw.trim().toLowerCase();
  return VALID_REALMS.has(clean as ControlV2RealmKey)
    ? (clean as ControlV2RealmKey)
    : null;
}

function resolveBearerToken(target: HnmoBridgeTarget, path: string): string {
  const token =
    typeof target.bearerToken === 'string' && target.bearerToken.trim().length > 0
      ? target.bearerToken.trim()
      : typeof target.hostToken === 'string' && target.hostToken.trim().length > 0
        ? target.hostToken.trim()
        : '';
  if (!token) {
    throw new HnmoBridgeError(
      'INVALID_ARGUMENT',
      'HNMO Bridge paired device bearer token is required.',
      path,
    );
  }
  return token;
}

function mapV2RealmState(rawState: string | undefined | null, running: boolean, enabled: boolean): HnmoRealmStatus['state'] {
  if (!enabled) return 'off';
  const lower = String(rawState ?? '').trim().toLowerCase();
  if (lower === 'ready' || lower === 'running') return 'ready';
  if (lower === 'starting') return 'starting';
  if (lower === 'restarting') return 'restarting';
  if (lower === 'off') return 'off';
  return running ? 'ready' : 'stopped';
}

/**
 * Normalizes canonical `/api/control/v2/status` (+ optional `v2/backups`) payloads into
 * `HnmoControlStatus` while retaining exact byte-level and 4-realm `v2` contract fields.
 */
export function normalizeV2ToHnmoControlStatus(
  v2: ControlV2StatusResponse,
  backupsResponse?: ControlV2BackupsResponse | null,
  extras?: {
    emergencyLocked?: boolean;
    scheduledRestart?: ControlV2HostWindowResponse['scheduledRestart'];
  },
): HnmoControlStatus {
  const realms = Array.isArray(v2.realms) ? v2.realms : [];
  const realmStatuses: HnmoRealmStatus[] = realms.map((r) => ({
    season: r.realm,
    name: r.displayName,
    enabled: r.enabled,
    running: r.running,
    webReady: r.webReady,
    desktopReady: r.desktopReady,
    state: mapV2RealmState(r.state, r.running, r.enabled),
    downReason: r.enabled && !r.running ? `state: ${r.state}` : null,
    onlinePlayers: r.onlineCount,
    connectServerPort: r.connectServerPort,
    adminPort: r.adminPort,
    visible: typeof r.visible === 'boolean' ? r.visible : undefined,
  }));

  const enabledRealms = realms.filter((r) => r.enabled);
  const totalBytes = Math.max(0, Number(v2.disk?.totalBytes ?? 0));
  const freeBytes = Math.max(0, Number(v2.disk?.freeBytes ?? 0));
  const saveBytes = Math.max(0, Number(v2.disk?.saveBytes ?? 0));
  const usedBytes = Math.max(0, totalBytes - freeBytes);
  const usedPercent =
    totalBytes > 0 ? Math.round((usedBytes / totalBytes) * 1000) / 10 : 0;

  const v2Backups = backupsResponse?.backups ?? [];
  const primaryRealm = realms.find((r) => r.enabled) ?? realms[0];
  const effectiveScheduledRestart = extras?.scheduledRestart ?? v2.hostWindow?.scheduledRestart;
  const effectiveMaintenance = extras?.emergencyLocked ?? v2.hostWindow?.maintenance ?? false;
  const effectiveWeekendBoost = v2.hostWindow?.weekendBoost ?? false;

  return {
    apiVersion: 'v2',
    healthy: v2.healthy,
    uptimeSeconds: v2.uptimeSeconds,
    lastBackupUtc: v2.lastBackupUtc,
    webGame:
      enabledRealms.length > 0
        ? enabledRealms.some((r) => r.webReady)
        : v2.healthy,
    webGameState: v2.healthy ? 'running' : 'degraded',
    webGameReason: v2.healthy ? null : 'one or more enabled services unhealthy',
    desktopReady:
      enabledRealms.length > 0
        ? enabledRealms.some((r) => r.desktopReady)
        : v2.healthy,
    database: v2.healthy,
    gameServer:
      enabledRealms.length > 0
        ? enabledRealms.some((r) => r.running)
        : v2.healthy,
    gameServerDownReason:
      enabledRealms.some((r) => !r.running)
        ? `Stopped: ${enabledRealms
            .filter((r) => !r.running)
            .map((r) => r.displayName)
            .join(', ')}`
        : null,
    adminPanel: true,
    realms,
    realmStatuses,
    backups: v2Backups.map((b) => ({
      fileName: b.fileName,
      sizeBytes: b.sizeBytes,
      createdAtUtc: b.createdUtc,
      hasDatabaseDump: b.hasDatabaseDump,
      databases: b.databases,
      realms: b.realms,
    })),
    backupTotalBytes: backupsResponse?.totalBytes ?? 0,
    disk: v2.disk
      ? {
          freeBytes,
          totalBytes,
          saveBytes,
          freeMb: Math.round(freeBytes / (1024 * 1024)),
          totalMb: Math.round(totalBytes / (1024 * 1024)),
          usedPercent,
          lowDiskWarning: v2.disk.lowDiskWarning,
        }
      : null,
    crashWatch: v2.crashWatch
      ? {
          autoRestartOnCrash: v2.crashWatch.autoRestartOnCrash,
          maxRestartsPerHour: 4,
          delaySeconds: 10,
          unacknowledgedCount: v2.crashWatch.unacknowledgedCount,
          totalIncidents: v2.crashWatch.totalIncidents,
          incidents: [],
        }
      : null,
    scheduledRestart: effectiveScheduledRestart
      ? {
          active: effectiveScheduledRestart.active,
          minutes: effectiveScheduledRestart.minutes ?? null,
          targetUtc: effectiveScheduledRestart.targetUtc ?? null,
          remainingSeconds: effectiveScheduledRestart.remainingSeconds ?? null,
        }
      : { active: false, targetUtc: null, remainingSeconds: null },
    version: v2.version,
    adminUrl: v2.adminUrl,
    websiteAdminPath: v2.websiteAdminPath,
    maintenance: effectiveMaintenance,
    weekendBoost: effectiveWeekendBoost,
    emergencyLocked: effectiveMaintenance,
    updateAvailableBool: v2.updateAvailable,
    updateAvailable: v2.updateAvailable ? { version: 'available' } : null,
    ports: primaryRealm
      ? {
          web: 8080,
          admin: primaryRealm.adminPort,
          connectServer: primaryRealm.connectServerPort,
          database: 5432,
        }
      : undefined,
    totalOnlinePlayers: realms.reduce(
      (sum, r) => sum + (Number.isFinite(r.onlineCount) ? r.onlineCount : 0),
      0,
    ),
    theme: v2.theme,
    brand: v2.brand ?? null,
    autostartEnabled: v2.autostartEnabled,
    crashState: v2.crashState ?? null,
    faults: Array.isArray(v2.faults) ? v2.faults : [],
  };
}

function createInitialMockState(): MockBridgeState {
  const nowIso = new Date().toISOString();
  const realms: ControlV2RealmStatus[] = [
    {
      realm: 's6',
      displayName: 'Season 6.3',
      enabled: true,
      running: true,
      webReady: true,
      desktopReady: true,
      state: 'ready',
      onlineCount: 12,
      connectServerPort: 44406,
      adminPort: 8095,
      uptimeSeconds: 3590,
      crashRestarts24h: 0,
    },
    {
      realm: 's9',
      displayName: 'Season 9',
      enabled: true,
      running: true,
      webReady: true,
      desktopReady: true,
      state: 'ready',
      onlineCount: 8,
      connectServerPort: 44506,
      adminPort: 8096,
      uptimeSeconds: 3590,
      crashRestarts24h: 0,
    },
    {
      realm: 'arena',
      displayName: 'Arena',
      enabled: true,
      running: true,
      webReady: true,
      desktopReady: true,
      state: 'ready',
      onlineCount: 4,
      connectServerPort: 44606,
      adminPort: 8097,
      uptimeSeconds: 3590,
      crashRestarts24h: 0,
    },
    {
      realm: 'classic',
      displayName: 'Classic 0.97d',
      enabled: true,
      running: true,
      webReady: true,
      desktopReady: true,
      state: 'ready',
      onlineCount: 5,
      connectServerPort: 44706,
      adminPort: 8098,
      uptimeSeconds: 3590,
      crashRestarts24h: 0,
    },
  ];

  return {
    v2Status: {
      apiVersion: 'v2',
      version: '1.0.9-mock',
      adminUrl: 'http://100.64.0.10:8080/adminpanel/',
      websiteAdminPath: 'adminpanel',
      healthy: true,
      uptimeSeconds: 3600,
      disk: {
        freeBytes: 50_000_000_000,
        totalBytes: 100_000_000_000,
        saveBytes: 250_000_000,
        lowDiskWarning: false,
      },
      lastBackupUtc: nowIso,
      crashWatch: {
        autoRestartOnCrash: true,
        unacknowledgedCount: 0,
        totalIncidents: 0,
      },
      updateAvailable: false,
      locked: false,
      mode: 'shared',
      sharedHost: {
        running: true,
        state: 'running',
        adminPanelUp: true,
        connectServerUp: true,
        adminPort: 8095,
        uptimeSeconds: 3600,
        crashRestarts24h: 0,
      },
      hostWindow: {
        maintenance: false,
        weekendBoost: false,
        scheduledRestart: {
          active: false,
          minutes: null,
          targetUtc: null,
          remainingSeconds: null,
        },
      },
      theme: 'green',
      brand: null,
      autostartEnabled: true,
      crashState: { crashed: false },
      faults: [],
      realms,
    },
    backups: {
      apiVersion: 'v2',
      totalBytes: 128_000_000,
      backups: [
        {
          fileName: 'hnmo-backup-latest.zip',
          sizeBytes: 128_000_000,
          createdUtc: nowIso,
          hasDatabaseDump: true,
          databases: ['hnmo', 'hnmo_s6'],
          realms: ['s6', 's9', 'arena', 'classic'],
        },
      ],
    },
    operations: new Map(),
    maintenance: false,
    weekendBoost: false,
    scheduledRestart: {
      active: false,
      minutes: null,
      targetUtc: null,
      remainingSeconds: null,
    },
    updateState: {
      apiVersion: 'v2',
      available: false,
      currentVersion: '1.0.9-mock',
      targetVersion: null,
      notesEn: null,
      notesVi: null,
      state: 'idle',
      percent: 0,
      message: 'Up to date.',
      offerSigned: true,
    },
  };
}

/**
 * Private-mesh HTTP adapter for HNMO Bridge `/api/control/v2/*` and `/api/control/pairing/redeem` endpoints.
 * Validates every target URL against Tailscale / RFC1918 / loopback rules before dialing,
 * authenticates via per-device `Authorization: Bearer` tokens, and sets `redirect: 'error'`.
 */
export class HnmoBridgeClient {
  private readonly customFetch: typeof fetch | undefined;
  private readonly timeoutMs: number;
  private readonly longOperationTimeoutMs: number;
  private readonly defaultMockMode: boolean;
  private readonly allowedTailnetSuffix: string | null;
  private readonly maxBackupDownloadBytes: number;
  private readonly backupBodyTimeoutMs: number;
  private readonly backupTotalTimeoutMs: number;
  private readonly backupErrorBodyTimeoutMs: number;
  private readonly mockStates = new Map<string, MockBridgeState>();

  constructor(options: HnmoBridgeClientOptions = {}) {
    this.customFetch = options.fetchFn;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.longOperationTimeoutMs =
      options.longOperationTimeoutMs ?? Math.max(this.timeoutMs, DEFAULT_LONG_OPERATION_TIMEOUT_MS);
    this.defaultMockMode = options.mockMode ?? false;
    this.allowedTailnetSuffix = options.allowedTailnetSuffix ?? null;
    this.maxBackupDownloadBytes = options.maxBackupDownloadBytes ?? DEFAULT_MAX_BACKUP_DOWNLOAD_BYTES;
    this.backupBodyTimeoutMs = options.backupBodyTimeoutMs ?? DEFAULT_BACKUP_BODY_TIMEOUT_MS;
    this.backupTotalTimeoutMs = options.backupTotalTimeoutMs ?? DEFAULT_BACKUP_TOTAL_TIMEOUT_MS;
    this.backupErrorBodyTimeoutMs =
      options.backupErrorBodyTimeoutMs ??
      Math.min(this.timeoutMs, DEFAULT_BACKUP_ERROR_BODY_TIMEOUT_MS);
  }

  private validateAndNormalizeBaseUrl(rawUrl: string, endpoint: string): string {
    const trimmed = rawUrl.trim();
    const validation = validatePrivateBridgeUrl(trimmed, {
      allowLoopback: true,
      allowedTailnetSuffix: this.allowedTailnetSuffix,
    });
    if (!validation.valid) {
      throw new HnmoBridgeError(
        'INVALID_BRIDGE_URL',
        validation.reason ?? 'Bridge URL failed private-mesh validation.',
        endpoint,
      );
    }
    return trimmed.replace(/\/+$/, '');
  }

  private getMockState(baseUrl: string): MockBridgeState {
    let state = this.mockStates.get(baseUrl);
    if (!state) {
      state = createInitialMockState();
      this.mockStates.set(baseUrl, state);
    }
    return state;
  }

  private buildHttpError(
    path: string,
    status: number,
    parsed: unknown,
    fallbackText?: string,
  ): HnmoBridgeError {
    if (parsed && typeof parsed === 'object') {
      const rec = parsed as Partial<ControlV2ErrorResponse> & {
        error?: unknown;
        message?: unknown;
        messageVi?: unknown;
        details?: unknown;
      };
      const errCode = typeof rec.error === 'string' && rec.error.trim() ? rec.error.trim() : null;
      const errMsg = typeof rec.message === 'string' && rec.message.trim() ? rec.message.trim() : null;
      const errMsgVi = typeof rec.messageVi === 'string' && rec.messageVi.trim() ? rec.messageVi.trim() : null;
      const details =
        rec.details && typeof rec.details === 'object' && !Array.isArray(rec.details)
          ? (rec.details as Record<string, unknown>)
          : null;
      const detailText = errMsg ?? errCode ?? '';
      return new HnmoBridgeError(
        'BRIDGE_HTTP_ERROR',
        `HNMO Bridge HTTP ${status} on ${path}${detailText ? `: ${detailText}` : ''}`,
        path,
        status,
        {
          bridgeErrorCode: errCode,
          messageVi: errMsgVi,
          errorDetails: details,
        },
      );
    }

    const snippet = fallbackText ? fallbackText.slice(0, 200) : '';
    return new HnmoBridgeError(
      'BRIDGE_HTTP_ERROR',
      `HNMO Bridge returned HTTP ${status} on ${path}${snippet ? `: ${snippet}` : ''}`,
      path,
      status,
    );
  }

  private async requestRaw(
    baseUrl: string,
    method: 'GET' | 'POST',
    path: string,
    bearerToken: string | null,
    body?: unknown,
    timeoutMsOverride?: number,
  ): Promise<Response> {
    const fetchFn = this.customFetch ?? globalThis.fetch;
    const url = `${baseUrl}${path}`;
    const effectiveTimeoutMs = timeoutMsOverride ?? this.timeoutMs;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), effectiveTimeoutMs);
    timer.unref?.();

    const headers: Record<string, string> = {
      Accept: 'application/json',
    };
    if (bearerToken) {
      headers.Authorization = `Bearer ${bearerToken}`;
    }

    let serializedBody: string | undefined;
    if (method === 'POST') {
      headers['Content-Type'] = 'application/json';
      serializedBody = JSON.stringify(body ?? {});
    }

    try {
      return await fetchFn(url, {
        method,
        headers,
        body: serializedBody,
        redirect: 'error',
        signal: controller.signal,
      });
    } catch (err) {
      const causeCode =
        err instanceof Error &&
        err.cause &&
        typeof err.cause === 'object' &&
        'code' in err.cause &&
        typeof (err.cause as { code?: unknown }).code === 'string'
          ? (err.cause as { code: string }).code
          : null;
      const reason =
        err instanceof Error && err.name === 'AbortError'
          ? `request timed out after ${effectiveTimeoutMs}ms`
          : err instanceof Error
            ? causeCode
              ? `${err.message} (${causeCode})`
              : err.message
            : String(err);
      throw new HnmoBridgeError(
        'BRIDGE_UNREACHABLE',
        `HNMO Bridge unreachable at ${baseUrl}${path}: ${reason}`,
        path,
      );
    } finally {
      clearTimeout(timer);
    }
  }

  private async requestJson<T>(
    target: HnmoBridgeTarget,
    method: 'GET' | 'POST',
    path: string,
    body?: unknown,
    timeoutMsOverride?: number,
  ): Promise<T> {
    const baseUrl = this.validateAndNormalizeBaseUrl(target.bridgeBaseUrl, path);
    const bearerToken = resolveBearerToken(target, path);

    const useMock = !this.customFetch && (target.mockMode ?? this.defaultMockMode);
    if (useMock) {
      return this.handleMockRequest<T>(baseUrl, method, path, body);
    }

    const response = await this.requestRaw(
      baseUrl,
      method,
      path,
      bearerToken,
      body,
      timeoutMsOverride,
    );
    const rawText = await response.text();
    let parsed: unknown = null;
    if (rawText.trim().length > 0) {
      try {
        parsed = JSON.parse(rawText) as unknown;
      } catch {
        if (!response.ok) {
          throw this.buildHttpError(path, response.status, null, rawText);
        }
        throw new HnmoBridgeError(
          'INVALID_RESPONSE',
          `HNMO Bridge returned non-JSON payload on ${path}.`,
          path,
          response.status,
        );
      }
    }

    if (!response.ok) {
      throw this.buildHttpError(path, response.status, parsed);
    }

    return (parsed ?? {}) as T;
  }

  private handleMockRequest<T>(
    baseUrl: string,
    method: 'GET' | 'POST',
    path: string,
    body?: unknown,
  ): T {
    const state = this.getMockState(baseUrl);
    const payload =
      body && typeof body === 'object' ? (body as Record<string, unknown>) : {};
    const nowIso = new Date().toISOString();

    if (method === 'GET' && path === '/api/control/v2/status') {
      return structuredClone(state.v2Status) as T;
    }

    if (method === 'GET' && path === '/api/control/v2/backups') {
      return structuredClone(state.backups) as T;
    }

    if (method === 'GET' && path.startsWith('/api/control/v2/players')) {
      const urlObj = new URL(`http://mock${path}`);
      const realmFilter = normalizeRealmKey(urlObj.searchParams.get('realm') ?? '');
      const matchingRealms = realmFilter
        ? state.v2Status.realms.filter((r) => r.realm === realmFilter)
        : state.v2Status.realms.filter((r) => r.enabled);
      const samplePlayers: ControlV2PlayersResponse['players'] = [
        { realm: 's6', name: 'DarkKnight', account: 'demo_s6', map: 'Lorencia', serverId: 0 },
        { realm: 's9', name: 'ElfArcher', account: 'demo_s9', map: 'Noria', serverId: 1 },
        { realm: 'arena', name: 'ArenaLead', account: 'demo_arena', map: 'Arena', serverId: 2 },
        { realm: 'classic', name: 'ClassicMG', account: 'demo_classic', map: 'Davias', serverId: 3 },
      ];
      return {
        apiVersion: 'v2',
        realms: matchingRealms.map((r) => r.realm),
        players: realmFilter
          ? samplePlayers.filter((p) => p.realm === realmFilter)
          : samplePlayers,
      } as T;
    }

    if (method === 'GET' && path.startsWith('/api/control/v2/logs')) {
      const urlObj = new URL(`http://mock${path}`);
      const rawRealm = (urlObj.searchParams.get('realm') ?? 'all').toLowerCase();
      const realm =
        rawRealm === 'all' ? 'all' : (normalizeRealmKey(rawRealm) ?? 'all');
      const activeRealms = state.v2Status.realms
        .filter((r) => r.running)
        .map((r) => r.realm);
      const res: ControlV2LogsResponse = {
        apiVersion: 'v2',
        realm,
        files: [
          {
            fileName: realm === 'all' ? 'host-all.log' : `${realm}-gameserver.log`,
            sizeBytes: 4096,
            modifiedSydney: nowIso,
            compressed: false,
          },
        ],
        lines: [
          `[${nowIso}] [INFO] HNMO v2 mock bridge heartbeat ok`,
          `[${nowIso}] [INFO] Active realms: ${activeRealms.join(', ') || 'none'}`,
        ],
      };
      return res as T;
    }

    const opGetMatch = /^\/api\/control\/v2\/operations\/([^/]+)$/.exec(path);
    if (method === 'GET' && opGetMatch) {
      const opId = decodeURIComponent(opGetMatch[1]);
      const found = state.operations.get(opId);
      if (found) {
        return structuredClone(found) as T;
      }
      return {
        apiVersion: 'v2',
        operationId: opId,
        action: 'restart',
        season: null,
        state: 'completed',
        status: 'completed',
        accepted: true,
        ok: true,
        error: null,
        message: 'Completed',
        startedUtc: nowIso,
        completedUtc: nowIso,
        messageKey: null,
        messageEn: null,
        messageVi: null,
      } as T;
    }

    const realmMatch = /^\/api\/control\/v2\/realms\/([^/]+)\/(start|stop|restart)$/.exec(
      path,
    );
    if (method === 'POST' && realmMatch) {
      const realmKey = normalizeRealmKey(decodeURIComponent(realmMatch[1])) ?? 's6';
      const action = realmMatch[2] as HnmoRealmAction;
      const realm = state.v2Status.realms.find((r) => r.realm === realmKey);
      if (realm) {
        if (action === 'stop') {
          realm.running = false;
          realm.webReady = false;
          realm.desktopReady = false;
          realm.state = 'stopped';
          realm.onlineCount = 0;
        } else {
          realm.running = true;
          realm.webReady = true;
          realm.desktopReady = true;
          realm.state = 'ready';
        }
      }
      state.v2Status.healthy = state.v2Status.realms.some((r) => r.running);
      const op: ControlV2OperationResponse = {
        apiVersion: 'v2',
        operationId: `op-mock-${Date.now()}`,
        action,
        season: realmKey,
        state: 'accepted',
        status: 'accepted',
        accepted: true,
        ok: true,
        error: null,
        message: null,
        startedUtc: nowIso,
        completedUtc: null,
        messageKey: null,
        messageEn: null,
        messageVi: null,
      };
      state.operations.set(op.operationId, op);
      return op as T;
    }

    if (method === 'POST' && path === '/api/control/v2/restart') {
      for (const r of state.v2Status.realms) {
        if (r.enabled) {
          r.running = true;
          r.webReady = true;
          r.desktopReady = true;
          r.state = 'ready';
        }
      }
      state.v2Status.healthy = true;
      const op: ControlV2OperationResponse = {
        apiVersion: 'v2',
        operationId: `op-host-restart-${Date.now()}`,
        action: 'restart',
        season: null,
        state: 'accepted',
        status: 'accepted',
        accepted: true,
        ok: true,
        error: null,
        message: null,
        startedUtc: nowIso,
        completedUtc: null,
        messageKey: null,
        messageEn: 'Whole HNMO host restart accepted.',
        messageVi: 'Đã tiếp nhận lệnh khởi động lại toàn bộ HNMO.',
      };
      state.operations.set(op.operationId, op);
      return op as T;
    }

    if (method === 'POST' && path === '/api/control/v2/backups') {
      const fileName = `hnmo-backup-${Date.now()}.zip`;
      const sizeBytes = 132_000_000;
      state.backups.backups.unshift({
        fileName,
        sizeBytes,
        createdUtc: nowIso,
        hasDatabaseDump: true,
        databases: ['hnmo', 'hnmo_s6'],
        realms: ['s6', 's9', 'arena', 'classic'],
      });
      state.backups.totalBytes += sizeBytes;
      state.v2Status.lastBackupUtc = nowIso;
      const res: ControlV2BackupCreateResponse = {
        apiVersion: 'v2',
        ok: true,
        backup: {
          fileName,
          sizeBytes,
          createdSydney: nowIso,
          hasDatabaseDump: true,
          databases: ['hnmo', 'hnmo_s6'],
        },
        summary: {
          totalKept: state.backups.backups.length,
          totalBytes: state.backups.totalBytes,
          removedCount: 0,
        },
        databaseDump: true,
      };
      return res as T;
    }

    if (method === 'POST' && path === '/api/control/v2/restore') {
      const fileName =
        typeof payload.fileName === 'string' && payload.fileName.trim()
          ? payload.fileName.trim()
          : (state.backups.backups[0]?.fileName ?? 'hnmo-backup-latest.zip');
      const res: ControlV2RestoreResponse = {
        apiVersion: 'v2',
        ok: true,
        fileName,
        dbRestored: Boolean(payload.restoreDatabase),
        restarted: true,
        message: 'Backup restored.',
        messageVi: 'Đã khôi phục bản sao lưu.',
      };
      return res as T;
    }

    if (method === 'POST' && path === '/api/control/v2/host-window/maintenance') {
      state.maintenance = Boolean(payload.enabled);
      state.v2Status.hostWindow.maintenance = state.maintenance;
      const res: ControlV2HostWindowResponse = {
        apiVersion: 'v2',
        ok: true,
        enabled: state.maintenance,
        realms: ['s6', 's9', 'arena', 'classic'],
        errors: [],
      };
      return res as T;
    }

    if (method === 'POST' && path === '/api/control/v2/host-window/weekend-boost') {
      state.weekendBoost = Boolean(payload.enabled);
      state.v2Status.hostWindow.weekendBoost = state.weekendBoost;
      const res: ControlV2HostWindowResponse = {
        apiVersion: 'v2',
        ok: true,
        enabled: state.weekendBoost,
        realms: ['s6', 's9', 'arena', 'classic'],
        errors: [],
      };
      return res as T;
    }

    if (method === 'POST' && path === '/api/control/v2/host-window/restart-countdown') {
      const minutes =
        payload.minutes === 5 || payload.minutes === 10 || payload.minutes === 30
          ? payload.minutes
          : 5;
      const targetUtc = new Date(Date.now() + minutes * 60 * 1000).toISOString();
      state.scheduledRestart = {
        active: true,
        minutes,
        targetUtc,
        remainingSeconds: minutes * 60,
      };
      state.v2Status.hostWindow.scheduledRestart = { ...state.scheduledRestart };
      const res: ControlV2HostWindowResponse = {
        apiVersion: 'v2',
        ok: true,
        minutes,
        scheduledRestart: { ...state.scheduledRestart },
      };
      return res as T;
    }

    if (method === 'POST' && path === '/api/control/v2/host-window/restart-countdown/cancel') {
      state.scheduledRestart = {
        active: false,
        minutes: null,
        targetUtc: null,
        remainingSeconds: null,
      };
      state.v2Status.hostWindow.scheduledRestart = { ...state.scheduledRestart };
      const res: ControlV2HostWindowResponse = {
        apiVersion: 'v2',
        ok: true,
        scheduledRestart: { ...state.scheduledRestart },
      };
      return res as T;
    }

    if (method === 'POST' && path === '/api/control/v2/emergency-lock') {
      state.maintenance = true;
      state.v2Status.hostWindow.maintenance = true;
      for (const r of state.v2Status.realms) {
        r.running = false;
        r.webReady = false;
        r.desktopReady = false;
        r.state = 'stopped';
        r.onlineCount = 0;
      }
      state.v2Status.healthy = false;
      const res: ControlV2EmergencyLockResponse = {
        apiVersion: 'v2',
        locked: true,
        databaseKeptUp: true,
        maintenanceRealms: ['s6', 's9', 'arena', 'classic'],
        stoppedRealms: ['s6', 's9', 'arena', 'classic'],
        errors: [],
      };
      return res as T;
    }

    if (method === 'GET' && path.startsWith('/api/control/v2/update')) {
      return structuredClone(state.updateState) as T;
    }

    if (method === 'POST' && path === '/api/control/v2/update') {
      const res: ControlV2UpdateTriggerResponse = {
        apiVersion: 'v2',
        ok: true,
        message: 'The update started.',
      };
      return res as T;
    }

    if (method === 'POST' && path === '/api/control/v2/restart') {
      state.v2Status.crashState = { crashed: false };
      state.v2Status.healthy = true;
      for (const r of state.v2Status.realms) {
        if (r.enabled) {
          r.running = true;
          r.state = 'ready';
        }
      }
      return { apiVersion: 'v2', ok: true } as T;
    }

    if (method === 'POST' && path.startsWith('/api/control/v2/realms/')) {
      const parts = path.split('/').filter(Boolean);
      // /api/control/v2/realms/:realm/:action
      const realmKey = parts[4];
      const realmAction = parts[5];
      const targetRealm = state.v2Status.realms.find((r) => r.realm === realmKey);
      if (targetRealm && realmAction === 'visibility') {
        const b = (body ?? {}) as { visible?: unknown };
        if (typeof b.visible === 'boolean') {
          targetRealm.visible = b.visible;
        }
        return { apiVersion: 'v2', ok: true, realm: realmKey, visible: targetRealm.visible ?? true } as T;
      }
      if (targetRealm && (realmAction === 'start' || realmAction === 'restart')) {
        targetRealm.running = true;
        targetRealm.state = 'ready';
        state.v2Status.crashState = { crashed: false };
        state.v2Status.healthy = true;
      } else if (targetRealm && realmAction === 'stop') {
        targetRealm.running = false;
        targetRealm.state = 'stopped';
        targetRealm.onlineCount = 0;
      }
      return { apiVersion: 'v2', ok: true, realm: realmKey } as T;
    }

    if (method === 'POST' && path === '/api/control/v2/theme') {
      const b = (body ?? {}) as { theme?: unknown };
      if (
        b.theme === 'green' ||
        b.theme === 'blue' ||
        b.theme === 'gold' ||
        b.theme === 'red' ||
        b.theme === 'violet'
      ) {
        state.v2Status.theme = b.theme;
      }
      return { apiVersion: 'v2', ok: true, theme: state.v2Status.theme ?? 'green' } as T;
    }

    if (method === 'POST' && path === '/api/control/v2/autostart') {
      const b = (body ?? {}) as { enabled?: unknown };
      if (typeof b.enabled === 'boolean') {
        state.v2Status.autostartEnabled = b.enabled;
      }
      return {
        apiVersion: 'v2',
        ok: true,
        autostartEnabled: Boolean(state.v2Status.autostartEnabled),
      } as T;
    }

    if (method === 'POST' && path === '/api/control/v2/kick-player') {
      const b = (body ?? {}) as { playerName?: unknown; realm?: unknown };
      return {
        apiVersion: 'v2',
        ok: true,
        kicked: true,
        playerName: typeof b.playerName === 'string' ? b.playerName : '',
        realm: typeof b.realm === 'string' ? b.realm : '',
      } as T;
    }

    if (method === 'POST' && path === '/api/control/v2/broadcast') {
      const b = (body ?? {}) as { message?: unknown };
      return {
        apiVersion: 'v2',
        ok: true,
        sent: true,
        message: typeof b.message === 'string' ? b.message : '',
      } as T;
    }

    if (method === 'POST' && path === '/api/control/v2/connection-check') {
      const b = (body ?? {}) as { scope?: unknown };
      const scope = b.scope === 'external' ? 'external' : 'local';
      const clientPorts = state.v2Status.realms
        .filter((r) => r.enabled)
        .map((r) => ({
          name: `${r.displayName} (ConnectServer)`,
          port: r.connectServerPort,
          ok: true,
          blockedAt: 'none' as const,
          detail: scope === 'external' ? 'Reachable from outside (mock)' : 'Listening locally (mock)',
        }));
      const res: HnmoConnectionCheckResult = {
        ok: true,
        checkedAtUtc: new Date().toISOString(),
        scope,
        website: {
          name: 'Website',
          port: 8080,
          ok: true,
          blockedAt: 'none',
          detail: scope === 'external' ? 'Reachable from outside (mock)' : 'Listening locally (mock)',
        },
        webGame: {
          name: 'Web Game',
          port: 8080,
          ok: true,
          blockedAt: 'none',
          detail: scope === 'external' ? 'Reachable from outside (mock)' : 'Listening locally (mock)',
        },
        clientPorts,
      };
      return res as T;
    }

    return { apiVersion: 'v2', ok: true } as T;
  }

  /**
   * Redeems a one-time pairing code (or `hnmo-pair://` QR payload) for a per-device
   * `Authorization: Bearer` token via `POST /api/control/pairing/redeem`.
   */
  async redeemPairing(
    bridgeBaseUrl: string,
    payload: { code: string; name: string },
    mockMode?: boolean,
  ): Promise<HnmoPairingRedeemResult> {
    const path = '/api/control/pairing/redeem';
    const baseUrl = this.validateAndNormalizeBaseUrl(bridgeBaseUrl, path);
    const code = extractHnmoPairingCode(payload.code);
    const name = typeof payload.name === 'string' ? payload.name.trim() : '';

    if (!code) {
      throw new HnmoBridgeError('INVALID_ARGUMENT', 'Pairing code is required.', path);
    }
    if (!name) {
      throw new HnmoBridgeError('INVALID_ARGUMENT', 'Device name is required.', path);
    }

    const useMock = !this.customFetch && (mockMode ?? this.defaultMockMode);
    if (useMock) {
      return {
        deviceId: `dev-mock-${Date.now()}`,
        name,
        role: 'Administrator',
        token: `mock-bearer-${code.toLowerCase()}`,
        createdUtc: new Date().toISOString(),
        backupKeyId: 'mock-key-1',
        backupKeySaved: true,
      };
    }

    const response = await this.requestRaw(baseUrl, 'POST', path, null, { code, name });
    const rawText = await response.text();
    let parsed: unknown = null;
    if (rawText.trim().length > 0) {
      try {
        parsed = JSON.parse(rawText) as unknown;
      } catch {
        if (!response.ok) {
          throw this.buildHttpError(path, response.status, null, rawText);
        }
        throw new HnmoBridgeError(
          'INVALID_RESPONSE',
          'HNMO pairing endpoint returned invalid JSON.',
          path,
          response.status,
        );
      }
    }

    if (!response.ok) {
      throw this.buildHttpError(path, response.status, parsed);
    }

    const rec = parsed as (Partial<HnmoPairingRedeemResult> & {
      hostName?: unknown;
      machineName?: unknown;
      server?: unknown;
    }) | null;
    if (
      !rec ||
      typeof rec.deviceId !== 'string' ||
      typeof rec.token !== 'string' ||
      !rec.token.trim() ||
      (rec.role !== 'Viewer' && rec.role !== 'Operator' && rec.role !== 'Administrator')
    ) {
      throw new HnmoBridgeError(
        'INVALID_RESPONSE',
        'HNMO pairing response is missing deviceId, role, or token.',
        path,
        response.status,
      );
    }

    const serverObj =
      rec.server && typeof rec.server === 'object' && !Array.isArray(rec.server)
        ? (rec.server as { name?: unknown })
        : null;
    const serverName = [rec.serverName, serverObj?.name, rec.hostName, rec.machineName]
      .find((v): v is string => typeof v === 'string' && v.trim().length > 0)
      ?.trim();

    return {
      deviceId: rec.deviceId,
      name: typeof rec.name === 'string' && rec.name.trim() ? rec.name.trim() : name,
      role: rec.role,
      token: rec.token.trim(),
      createdUtc:
        typeof rec.createdUtc === 'string' && rec.createdUtc.trim()
          ? rec.createdUtc
          : new Date().toISOString(),
      ...(typeof rec.backupKeyId === 'string' && rec.backupKeyId.trim()
        ? { backupKeyId: rec.backupKeyId.trim() }
        : {}),
      ...(typeof rec.backupKeySaved === 'boolean'
        ? { backupKeySaved: rec.backupKeySaved }
        : {}),
      ...(serverName ? { serverName } : {}),
    };
  }

  getV2Status(target: HnmoBridgeTarget): Promise<ControlV2StatusResponse> {
    return this.requestJson<ControlV2StatusResponse>(
      target,
      'GET',
      '/api/control/v2/status',
    );
  }

  getBackups(target: HnmoBridgeTarget): Promise<ControlV2BackupsResponse> {
    return this.requestJson<ControlV2BackupsResponse>(
      target,
      'GET',
      '/api/control/v2/backups',
    );
  }

  async getStatus(target: HnmoBridgeTarget): Promise<HnmoControlStatus> {
    const v2 = await this.getV2Status(target);
    const backups = await this.getBackups(target).catch(() => null);
    const state = this.mockStates.get(target.bridgeBaseUrl.trim().replace(/\/+$/, ''));
    return normalizeV2ToHnmoControlStatus(v2, backups, {
      emergencyLocked: state?.maintenance,
      scheduledRestart: state?.scheduledRestart,
    });
  }

  getPlayers(
    target: HnmoBridgeTarget,
    realm?: ControlV2RealmKey | string,
  ): Promise<ControlV2PlayersResponse> {
    if (realm !== undefined && realm.trim() !== '') {
      const normalized = normalizeRealmKey(realm);
      if (!normalized) {
        return Promise.reject(
          new HnmoBridgeError(
            'INVALID_ARGUMENT',
            `Invalid realm filter "${realm}". Expected s6, s9, arena, or classic.`,
            '/api/control/v2/players',
          ),
        );
      }
      return this.requestJson<ControlV2PlayersResponse>(
        target,
        'GET',
        `/api/control/v2/players?realm=${normalized}`,
      );
    }
    return this.requestJson<ControlV2PlayersResponse>(
      target,
      'GET',
      '/api/control/v2/players',
    );
  }

  getOperationStatus(
    target: HnmoBridgeTarget,
    operationId: string,
  ): Promise<ControlV2OperationResponse> {
    const clean = operationId.trim();
    if (!SAFE_OPERATION_ID_RE.test(clean)) {
      return Promise.reject(
        new HnmoBridgeError(
          'INVALID_ARGUMENT',
          'Invalid operationId format.',
          '/api/control/v2/operations/:operationId',
        ),
      );
    }
    return this.requestJson<ControlV2OperationResponse>(
      target,
      'GET',
      `/api/control/v2/operations/${encodeURIComponent(clean)}`,
    );
  }

  async openBackupDownloadStream(
    target: HnmoBridgeTarget,
    fileName: string,
    externalSignal?: AbortSignal,
  ): Promise<HnmoBackupDownloadStream> {
    const cleanFile = fileName.trim();
    const path = `/api/control/v2/backups/${encodeURIComponent(cleanFile)}`;
    const baseUrl = this.validateAndNormalizeBaseUrl(target.bridgeBaseUrl, path);
    const bearerToken = resolveBearerToken(target, path);

    if (!SAFE_BACKUP_FILENAME_RE.test(cleanFile) || cleanFile.includes('..')) {
      throw new HnmoBridgeError(
        'INVALID_ARGUMENT',
        'Invalid backup archive fileName.',
        path,
      );
    }

    const useMock = !this.customFetch && (target.mockMode ?? this.defaultMockMode);
    if (useMock) {
      const buf = Buffer.from(`PK\x05\x06mock-backup:${cleanFile}`, 'utf8');
      if (buf.byteLength > this.maxBackupDownloadBytes) {
        throw new HnmoBridgeError(
          'INVALID_RESPONSE',
          `Backup archive exceeds maximum allowed size (${this.maxBackupDownloadBytes} bytes).`,
          path,
          413,
        );
      }
      return {
        fileName: cleanFile,
        contentType: 'application/zip',
        contentLength: buf.byteLength,
        stream: Readable.from([buf]),
        abort: () => {},
      };
    }

    const fetchFn = this.customFetch ?? globalThis.fetch;
    const url = `${baseUrl}${path}`;
    const controller = new AbortController();
    let headerTimedOut = false;
    let bodyTimedOut = false;
    let clientAborted = false;

    const onExternalAbort = () => {
      clientAborted = true;
      controller.abort();
    };
    if (externalSignal) {
      if (externalSignal.aborted) {
        onExternalAbort();
      } else {
        externalSignal.addEventListener('abort', onExternalAbort, { once: true });
      }
    }

    const headerTimer = setTimeout(() => {
      headerTimedOut = true;
      controller.abort();
    }, this.timeoutMs);
    headerTimer.unref?.();

    let response: Response;
    try {
      response = await fetchFn(url, {
        method: 'GET',
        headers: {
          Accept: 'application/zip, application/octet-stream, application/json',
          Authorization: `Bearer ${bearerToken}`,
        },
        redirect: 'error',
        signal: controller.signal,
      });
    } catch (err) {
      clearTimeout(headerTimer);
      externalSignal?.removeEventListener('abort', onExternalAbort);
      const reason = headerTimedOut
        ? `request headers timed out after ${this.timeoutMs}ms`
        : clientAborted
          ? 'download aborted by client'
          : err instanceof Error
            ? err.message
            : String(err);
      throw new HnmoBridgeError(
        'BRIDGE_UNREACHABLE',
        `HNMO Bridge unreachable at ${baseUrl}${path}: ${reason}`,
        path,
        headerTimedOut ? 504 : null,
      );
    } finally {
      clearTimeout(headerTimer);
    }

    const cleanupSignals = () => {
      externalSignal?.removeEventListener('abort', onExternalAbort);
    };

    if (!response.ok) {
      let errTimedOut = false;
      const errTimeoutMs = this.backupErrorBodyTimeoutMs;
      const errTimer = setTimeout(() => {
        errTimedOut = true;
        controller.abort();
      }, errTimeoutMs);
      errTimer.unref?.();

      const raceErrBodyTimeout = <R>(promise: Promise<R>): Promise<R> =>
        new Promise<R>((resolve, reject) => {
          if (errTimedOut) {
            reject(new Error(`Backup error body read timed out after ${errTimeoutMs}ms.`));
            return;
          }
          const onAbort = () => {
            reject(
              new Error(
                errTimedOut
                  ? `Backup error body read timed out after ${errTimeoutMs}ms.`
                  : 'Backup error body read aborted.',
              ),
            );
          };
          controller.signal.addEventListener('abort', onAbort, { once: true });
          promise.then(
            (val) => {
              controller.signal.removeEventListener('abort', onAbort);
              resolve(val);
            },
            (err) => {
              controller.signal.removeEventListener('abort', onAbort);
              reject(err);
            },
          );
        });

      try {
        let rawText = '';
        if (response.body) {
          const reader = response.body.getReader();
          const chunks: Uint8Array[] = [];
          let total = 0;
          try {
            while (total < MAX_ERROR_BODY_BYTES) {
              const { value, done } = await raceErrBodyTimeout(reader.read());
              if (done || !value) break;
              const slice =
                total + value.byteLength > MAX_ERROR_BODY_BYTES
                  ? value.subarray(0, MAX_ERROR_BODY_BYTES - total)
                  : value;
              chunks.push(slice);
              total += slice.byteLength;
              if (total >= MAX_ERROR_BODY_BYTES) {
                await reader.cancel().catch(() => {});
                break;
              }
            }
          } catch (readErr) {
            await reader.cancel().catch(() => {});
            if (errTimedOut) {
              throw new HnmoBridgeError(
                'BRIDGE_UNREACHABLE',
                `HNMO Bridge error response body timed out after ${errTimeoutMs}ms on ${path} (HTTP ${response.status}).`,
                path,
                504,
              );
            }
            throw readErr;
          } finally {
            reader.releaseLock();
          }
          rawText = Buffer.concat(chunks).toString('utf8');
        } else {
          rawText = (await raceErrBodyTimeout(response.text()).catch((e) => {
            if (errTimedOut) {
              throw new HnmoBridgeError(
                'BRIDGE_UNREACHABLE',
                `HNMO Bridge error response body timed out after ${errTimeoutMs}ms on ${path} (HTTP ${response.status}).`,
                path,
                504,
              );
            }
            throw e;
          })).slice(0, MAX_ERROR_BODY_BYTES);
        }
        let parsed: unknown = null;
        if (rawText.trim()) {
          try {
            parsed = JSON.parse(rawText) as unknown;
          } catch {
            parsed = null;
          }
        }
        throw this.buildHttpError(path, response.status, parsed, rawText);
      } finally {
        clearTimeout(errTimer);
        cleanupSignals();
      }
    }

    const rawLength = response.headers.get('content-length');
    let parsedContentLength: number | null = null;
    if (rawLength !== null && rawLength.trim().length > 0) {
      const n = Number(rawLength.trim());
      if (Number.isInteger(n) && n >= 0) {
        parsedContentLength = n;
        if (n > this.maxBackupDownloadBytes) {
          controller.abort();
          void response.body?.cancel().catch(() => {});
          cleanupSignals();
          throw new HnmoBridgeError(
            'INVALID_RESPONSE',
            `Backup archive size (${n} bytes) exceeds maximum allowed limit (${this.maxBackupDownloadBytes} bytes).`,
            path,
            413,
          );
        }
      }
    }

    const contentType = response.headers.get('content-type') || 'application/zip';
    const maxBytes = this.maxBackupDownloadBytes;
    const bodyTimeoutMs = this.backupBodyTimeoutMs;
    const totalTimeoutMs = this.backupTotalTimeoutMs;

    if (!response.body) {
      cleanupSignals();
      return {
        fileName: cleanFile,
        contentType,
        contentLength: parsedContentLength ?? 0,
        stream: Readable.from([]),
        abort: () => {},
      };
    }

    const reader = response.body.getReader();
    let settled = false;
    let totalBytes = 0;
    let totalTimedOut = false;
    let reading = false;
    let readRequested = false;
    let idleTimer: ReturnType<typeof setTimeout> | null = null;
    let totalTimer: ReturnType<typeof setTimeout> | null = null;

    const releaseReader = () => {
      try {
        reader.releaseLock();
      } catch {
        // Reader already released.
      }
    };

    const clearIdleTimer = () => {
      if (idleTimer !== null) {
        clearTimeout(idleTimer);
        idleTimer = null;
      }
    };

    const clearTotalTimer = () => {
      if (totalTimer !== null) {
        clearTimeout(totalTimer);
        totalTimer = null;
      }
    };

    const finishTimers = () => {
      clearIdleTimer();
      clearTotalTimer();
      cleanupSignals();
    };

    const armIdleTimer = () => {
      clearIdleTimer();
      idleTimer = setTimeout(() => {
        bodyTimedOut = true;
        controller.abort();
        void reader.cancel(new Error(`Backup body idle-timed out after ${bodyTimeoutMs}ms`)).catch(() => {});
      }, bodyTimeoutMs);
      idleTimer.unref?.();
    };

    const raceWithBodyTimeout = async <R>(promise: Promise<R>): Promise<R> => {
      return await new Promise<R>((resolve, reject) => {
        if (totalTimedOut) {
          reject(new Error(`Backup download exceeded overall deadline of ${totalTimeoutMs}ms.`));
          return;
        }
        if (bodyTimedOut) {
          reject(new Error(`Backup download body idle-timed out after ${bodyTimeoutMs}ms.`));
          return;
        }
        const onAbort = () => {
          reject(
            new Error(
              totalTimedOut
                ? `Backup download exceeded overall deadline of ${totalTimeoutMs}ms.`
                : bodyTimedOut
                  ? `Backup download body idle-timed out after ${bodyTimeoutMs}ms.`
                  : 'Backup download aborted.',
            ),
          );
        };
        controller.signal.addEventListener('abort', onAbort, { once: true });
        promise.then(
          (val) => {
            controller.signal.removeEventListener('abort', onAbort);
            resolve(val);
          },
          (err) => {
            controller.signal.removeEventListener('abort', onAbort);
            reject(err);
          },
        );
      });
    };

    let nodeStream: Readable;

    const pump = async (): Promise<void> => {
      if (reading || !readRequested || settled) {
        return;
      }
      reading = true;
      try {
        while (readRequested && !settled) {
          readRequested = false;
          armIdleTimer();
          const { value, done } = await raceWithBodyTimeout(reader.read());
          clearIdleTimer();
          if (settled) {
            releaseReader();
            return;
          }
          if (done) {
            settled = true;
            finishTimers();
            releaseReader();
            nodeStream.push(null);
            return;
          }
          if (!value || value.byteLength === 0) {
            readRequested = true;
            continue;
          }
          totalBytes += value.byteLength;
          if (totalBytes > maxBytes) {
            settled = true;
            controller.abort();
            void reader.cancel().catch(() => {});
            finishTimers();
            releaseReader();
            nodeStream.destroy(
              new HnmoBridgeError(
                'INVALID_RESPONSE',
                `Backup archive stream exceeded maximum allowed size (${maxBytes} bytes).`,
                path,
                413,
              ),
            );
            return;
          }
          const wantMore = nodeStream.push(
            Buffer.from(value.buffer, value.byteOffset, value.byteLength),
          );
          if (wantMore) {
            readRequested = true;
          }
        }
      } catch (err) {
        if (settled) {
          releaseReader();
          return;
        }
        settled = true;
        finishTimers();
        releaseReader();
        const streamErr = totalTimedOut
          ? new HnmoBridgeError(
              'BRIDGE_UNREACHABLE',
              `Backup download exceeded overall deadline of ${totalTimeoutMs}ms.`,
              path,
              504,
            )
          : bodyTimedOut
            ? new HnmoBridgeError(
                'BRIDGE_UNREACHABLE',
                `Backup download body timed out after ${bodyTimeoutMs}ms.`,
                path,
                504,
              )
            : err instanceof HnmoBridgeError
              ? err
              : new HnmoBridgeError(
                  'BRIDGE_UNREACHABLE',
                  err instanceof Error ? err.message : 'Backup download stream failed.',
                  path,
                  502,
                );
        nodeStream.destroy(streamErr);
      } finally {
        reading = false;
        if (settled) {
          releaseReader();
        }
      }
    };

    nodeStream = new Readable({
      read() {
        readRequested = true;
        void pump();
      },
      destroy(err, cb) {
        if (!settled) {
          settled = true;
          controller.abort();
          finishTimers();
          void reader
            .cancel(err ?? undefined)
            .catch(() => {})
            .finally(() => {
              if (!reading) {
                releaseReader();
              }
            });
        }
        cb(err);
      },
    });

    totalTimer = setTimeout(() => {
      if (settled) return;
      totalTimedOut = true;
      settled = true;
      controller.abort();
      finishTimers();
      void reader
        .cancel(new Error(`Backup download exceeded overall deadline of ${totalTimeoutMs}ms`))
        .catch(() => {})
        .finally(() => {
          if (!reading) {
            releaseReader();
          }
        });
      nodeStream.destroy(
        new HnmoBridgeError(
          'BRIDGE_UNREACHABLE',
          `Backup download exceeded overall deadline of ${totalTimeoutMs}ms.`,
          path,
          504,
        ),
      );
    }, totalTimeoutMs);
    totalTimer.unref?.();

    return {
      fileName: cleanFile,
      contentType,
      contentLength: parsedContentLength,
      stream: nodeStream,
      abort: () => {
        if (!settled) {
          controller.abort();
          nodeStream.destroy();
        }
      },
    };
  }

  async downloadBackup(
    target: HnmoBridgeTarget,
    fileName: string,
  ): Promise<{ fileName: string; contentType: string; data: Buffer }> {
    const opened = await this.openBackupDownloadStream(target, fileName);
    const chunks: Buffer[] = [];
    for await (const chunk of opened.stream) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    return {
      fileName: opened.fileName,
      contentType: opened.contentType,
      data: Buffer.concat(chunks),
    };
  }

  async controlRealm(
    target: HnmoBridgeTarget,
    realm: string,
    action: HnmoRealmAction,
  ): Promise<ControlV2OperationResponse> {
    const cleanRealm = normalizeRealmKey(realm);
    if (!cleanRealm) {
      throw new HnmoBridgeError(
        'INVALID_ARGUMENT',
        'Invalid realm identifier. Expected s6, s9, arena, or classic.',
        '/api/control/v2/realms/:realm/:action',
      );
    }
    if (action !== 'start' && action !== 'stop' && action !== 'restart') {
      throw new HnmoBridgeError(
        'INVALID_ARGUMENT',
        `Unsupported realm action "${String(action)}".`,
        '/api/control/v2/realms/:realm/:action',
      );
    }
    return this.requestJson<ControlV2OperationResponse>(
      target,
      'POST',
      `/api/control/v2/realms/${cleanRealm}/${action}`,
      {},
    );
  }

  restartHost(
    target: HnmoBridgeTarget,
    payload: { confirmText?: string; confirm?: boolean } = {},
  ): Promise<ControlV2OperationResponse> {
    const confirmText =
      typeof payload.confirmText === 'string' && payload.confirmText.trim()
        ? payload.confirmText.trim()
        : undefined;
    const body = confirmText
      ? { confirmText }
      : { confirm: payload.confirm ?? true };
    return this.requestJson<ControlV2OperationResponse>(
      target,
      'POST',
      '/api/control/v2/restart',
      body,
    );
  }

  triggerBackup(
    target: HnmoBridgeTarget,
    payload: { includeDatabase?: boolean; note?: string } = {},
  ): Promise<ControlV2BackupCreateResponse> {
    return this.requestJson<ControlV2BackupCreateResponse>(
      target,
      'POST',
      '/api/control/v2/backups',
      payload,
      this.longOperationTimeoutMs,
    );
  }

  async triggerRestore(
    target: HnmoBridgeTarget,
    payload: { fileName: string; restoreDatabase?: boolean; confirmText?: string },
  ): Promise<ControlV2RestoreResponse> {
    const cleanFile = typeof payload.fileName === 'string' ? payload.fileName.trim() : '';
    if (!cleanFile || !SAFE_BACKUP_FILENAME_RE.test(cleanFile) || cleanFile.includes('..')) {
      throw new HnmoBridgeError(
        'INVALID_ARGUMENT',
        'Valid backup fileName is required for restore.',
        '/api/control/v2/restore',
      );
    }
    const confirmText =
      typeof payload.confirmText === 'string' && payload.confirmText.trim()
        ? payload.confirmText.trim()
        : '';
    if (!confirmText) {
      throw new HnmoBridgeError(
        'INVALID_ARGUMENT',
        'confirmText matching the HNMO host machine name is required for restore.',
        '/api/control/v2/restore',
      );
    }
    return this.requestJson<ControlV2RestoreResponse>(
      target,
      'POST',
      '/api/control/v2/restore',
      {
        fileName: cleanFile,
        restoreDatabase: Boolean(payload.restoreDatabase),
        confirmText,
      },
      this.longOperationTimeoutMs,
    );
  }

  setMaintenance(
    target: HnmoBridgeTarget,
    payload: { enabled: boolean },
  ): Promise<ControlV2HostWindowResponse> {
    return this.requestJson<ControlV2HostWindowResponse>(
      target,
      'POST',
      '/api/control/v2/host-window/maintenance',
      { enabled: Boolean(payload.enabled) },
    );
  }

  setWeekendBoost(
    target: HnmoBridgeTarget,
    payload: { enabled: boolean },
  ): Promise<ControlV2HostWindowResponse> {
    return this.requestJson<ControlV2HostWindowResponse>(
      target,
      'POST',
      '/api/control/v2/host-window/weekend-boost',
      { enabled: Boolean(payload.enabled) },
    );
  }

  startRestartCountdown(
    target: HnmoBridgeTarget,
    payload: { minutes?: number; delaySeconds?: number },
  ): Promise<ControlV2HostWindowResponse> {
    let resolvedMinutes: 5 | 10 | 30 | null = null;
    if (payload.minutes !== undefined) {
      if (payload.minutes === 5 || payload.minutes === 10 || payload.minutes === 30) {
        resolvedMinutes = payload.minutes;
      }
    } else if (typeof payload.delaySeconds === 'number' && Number.isFinite(payload.delaySeconds)) {
      const mins = Math.round(payload.delaySeconds / 60);
      resolvedMinutes = mins >= 20 ? 30 : mins >= 8 ? 10 : 5;
    }

    if (!resolvedMinutes) {
      return Promise.reject(
        new HnmoBridgeError(
          'INVALID_ARGUMENT',
          'Restart countdown minutes must be 5, 10, or 30.',
          '/api/control/v2/host-window/restart-countdown',
        ),
      );
    }

    return this.requestJson<ControlV2HostWindowResponse>(
      target,
      'POST',
      '/api/control/v2/host-window/restart-countdown',
      { minutes: resolvedMinutes },
    );
  }

  cancelRestartCountdown(
    target: HnmoBridgeTarget,
  ): Promise<ControlV2HostWindowResponse> {
    return this.requestJson<ControlV2HostWindowResponse>(
      target,
      'POST',
      '/api/control/v2/host-window/restart-countdown/cancel',
      {},
    );
  }

  getLogs(
    target: HnmoBridgeTarget,
    query: {
      realm?: string;
      file?: string;
      q?: string;
      lines?: number;
      season?: string;
      source?: string;
    } = {},
  ): Promise<ControlV2LogsResponse> {
    const params = new URLSearchParams();
    const rawRealm = (query.realm ?? query.season ?? 'all').trim().toLowerCase();
    if (rawRealm && rawRealm !== 'all') {
      const valid = normalizeRealmKey(rawRealm);
      if (!valid) {
        return Promise.reject(
          new HnmoBridgeError(
            'INVALID_ARGUMENT',
            `Invalid realm "${rawRealm}". Expected s6, s9, arena, classic, or all.`,
            '/api/control/v2/logs',
          ),
        );
      }
      params.set('realm', valid);
    } else {
      params.set('realm', 'all');
    }

    const file = (query.file ?? query.source ?? '').trim();
    if (file) {
      params.set('file', file);
    }
    if (query.q && query.q.trim()) {
      params.set('q', query.q.trim());
    }
    if (query.lines !== undefined && Number.isFinite(query.lines)) {
      params.set('lines', String(Math.max(1, Math.min(1000, Math.floor(query.lines)))));
    }

    const qs = params.toString();
    const path = qs ? `/api/control/v2/logs?${qs}` : '/api/control/v2/logs';
    return this.requestJson<ControlV2LogsResponse>(target, 'GET', path);
  }

  checkUpdate(target: HnmoBridgeTarget, check = false): Promise<ControlV2UpdateResponse> {
    return this.requestJson<ControlV2UpdateResponse>(
      target,
      'GET',
      check ? '/api/control/v2/update?check=1' : '/api/control/v2/update',
    );
  }

  triggerUpdate(target: HnmoBridgeTarget): Promise<ControlV2UpdateTriggerResponse> {
    return this.requestJson<ControlV2UpdateTriggerResponse>(
      target,
      'POST',
      '/api/control/v2/update',
      { confirm: true },
    );
  }

  async emergencyLock(
    target: HnmoBridgeTarget,
    payload: { confirmText?: string; confirm?: boolean } = {},
  ): Promise<ControlV2EmergencyLockResponse> {
    const confirmText =
      typeof payload.confirmText === 'string' && payload.confirmText.trim()
        ? payload.confirmText.trim()
        : '';
    if (!confirmText) {
      throw new HnmoBridgeError(
        'INVALID_ARGUMENT',
        'confirmText matching the HNMO host machine name is required for emergency lock.',
        '/api/control/v2/emergency-lock',
      );
    }
    return this.requestJson<ControlV2EmergencyLockResponse>(
      target,
      'POST',
      '/api/control/v2/emergency-lock',
      { confirmText },
    );
  }

  /**
   * Syncs only `{ theme }` to the HNMO Bridge (`POST /api/control/v2/theme`).
   * Never sends `brand` colors so host brand overrides remain authoritative.
   */
  async syncTheme(
    target: HnmoBridgeTarget,
    theme: 'green' | 'blue' | 'gold' | 'red' | 'violet',
  ): Promise<{ ok: boolean; theme: string }> {
    return this.requestJson<{ ok: boolean; theme: string }>(
      target,
      'POST',
      '/api/control/v2/theme',
      { theme },
    );
  }

  /**
   * Runs a local or external port check on the HNMO host (`POST /api/control/v2/connection-check`).
   */
  async checkConnection(
    target: HnmoBridgeTarget,
    scope: 'local' | 'external' = 'local',
  ): Promise<HnmoConnectionCheckResult> {
    return this.requestJson<HnmoConnectionCheckResult>(
      target,
      'POST',
      '/api/control/v2/connection-check',
      { scope },
    );
  }

  /**
   * Kicks an online player from a realm (`POST /api/control/v2/kick-player`).
   */
  async kickPlayer(
    target: HnmoBridgeTarget,
    payload: { realm: string; playerName: string; reason?: string },
  ): Promise<{ ok: boolean }> {
    const playerName = payload.playerName.trim();
    const realm = payload.realm.trim();
    if (!realm || !playerName) {
      throw new HnmoBridgeError(
        'INVALID_ARGUMENT',
        'realm and playerName are required to kick a player.',
        '/api/control/v2/kick-player',
      );
    }
    return this.requestJson<{ ok: boolean }>(
      target,
      'POST',
      '/api/control/v2/kick-player',
      {
        realm,
        playerName,
        ...(payload.reason ? { reason: payload.reason.trim() } : {}),
      },
    );
  }

  /**
   * Broadcasts an in-game notice (`POST /api/control/v2/broadcast`).
   */
  async broadcastMessage(
    target: HnmoBridgeTarget,
    payload: { message: string; realm?: string },
  ): Promise<{ ok: boolean }> {
    const message = payload.message.trim();
    if (!message) {
      throw new HnmoBridgeError(
        'INVALID_ARGUMENT',
        'message is required for in-game broadcast.',
        '/api/control/v2/broadcast',
      );
    }
    return this.requestJson<{ ok: boolean }>(
      target,
      'POST',
      '/api/control/v2/broadcast',
      {
        message,
        ...(payload.realm ? { realm: payload.realm.trim() } : {}),
      },
    );
  }

  /**
   * Shows or hides a season/realm in the HNMO launcher (`POST /api/control/v2/realms/:realm/visibility`).
   */
  async setSeasonVisibility(
    target: HnmoBridgeTarget,
    realm: string,
    visible: boolean,
  ): Promise<{ ok: boolean; visible: boolean }> {
    const key = realm.trim();
    if (!key) {
      throw new HnmoBridgeError(
        'INVALID_ARGUMENT',
        'realm is required to update season visibility.',
        '/api/control/v2/realms',
      );
    }
    return this.requestJson<{ ok: boolean; visible: boolean }>(
      target,
      'POST',
      `/api/control/v2/realms/${encodeURIComponent(key)}/visibility`,
      { visible: Boolean(visible) },
    );
  }

  /**
   * Enables or disables "Start with Windows" for HNMO (`POST /api/control/v2/autostart`).
   */
  async setAutostart(
    target: HnmoBridgeTarget,
    enabled: boolean,
  ): Promise<{ ok: boolean; autostartEnabled: boolean }> {
    return this.requestJson<{ ok: boolean; autostartEnabled: boolean }>(
      target,
      'POST',
      '/api/control/v2/autostart',
      { enabled: Boolean(enabled) },
    );
  }

  /**
   * Streams an archive already encrypted on HNMO (`POST /api/control/v2/backups/encrypted-export`).
   * The encryption key never leaves HNMO / the owner's recovery copy, and headers do not name the host.
   */
  async openEncryptedBackupStream(
    target: HnmoBridgeTarget,
    opts: { keyId?: string; headerTimeoutMs?: number; idleTimeoutMs?: number } = {},
    abortSignal?: AbortSignal,
  ): Promise<{
    stream: Readable;
    sha256: string;
    contentLength: number;
    createdUtc: string;
    keyId: string | null;
    abort: () => void;
  }> {
    const path = '/api/control/v2/backups/encrypted-export';
    const baseUrl = this.validateAndNormalizeBaseUrl(target.bridgeBaseUrl, path);
    const token = (target.bearerToken ?? target.hostToken ?? '').trim();
    if (!token) {
      throw new HnmoBridgeError('INVALID_ARGUMENT', 'HNMO Bridge bearer token is required.', path);
    }
    const useMock = !this.customFetch && (target.mockMode ?? this.defaultMockMode);
    const nowIso = new Date().toISOString();

    if (useMock) {
      const keyMaterial = createHash('sha256')
        .update(opts.keyId || 'mock-key-1', 'utf8')
        .digest();
      const iv = randomBytes(12);
      const cipher = createCipheriv('aes-256-gcm', keyMaterial, iv);
      const plaintext = Buffer.from(
        JSON.stringify({ kind: 'hnmo-mock-backup', createdUtc: nowIso }),
        'utf8',
      );
      const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
      const tag = cipher.getAuthTag();
      const encryptedBuf = Buffer.concat([
        Buffer.from('HNMO-ENC-V1\n', 'utf8'),
        iv,
        tag,
        ciphertext,
      ]);
      const sha256 = createHash('sha256').update(encryptedBuf).digest('hex');
      const stream = Readable.from([encryptedBuf]);
      return {
        stream,
        sha256,
        contentLength: encryptedBuf.byteLength,
        createdUtc: nowIso,
        keyId: opts.keyId ?? 'mock-key-1',
        abort: () => stream.destroy(),
      };
    }

    const controller = new AbortController();
    const onExternalAbort = () => controller.abort();
    if (abortSignal) {
      if (abortSignal.aborted) {
        controller.abort();
      } else {
        abortSignal.addEventListener('abort', onExternalAbort, { once: true });
      }
    }

    const headerTimeoutMs = Math.max(100, opts.headerTimeoutMs ?? 30 * 60_000);
    const headerTimer = setTimeout(() => controller.abort(), headerTimeoutMs);
    headerTimer.unref?.();

    try {
      const fetchImpl = this.customFetch ?? fetch;
      const response = await fetchImpl(`${baseUrl}${path}`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json',
          Accept: 'application/octet-stream, application/json',
        },
        body: JSON.stringify(opts.keyId ? { keyId: opts.keyId } : {}),
        redirect: 'error',
        signal: controller.signal,
      });

      if (!response.ok) {
        const rawText = await response.text().catch(() => '');
        let parsed: unknown = null;
        if (rawText.trim()) {
          try {
            parsed = JSON.parse(rawText) as unknown;
          } catch {
            parsed = null;
          }
        }
        throw this.buildHttpError(path, response.status, parsed, rawText);
      }

      if (!response.body) {
        throw new HnmoBridgeError(
          'INVALID_RESPONSE',
          'HNMO encrypted-export returned an empty body.',
          path,
          response.status,
        );
      }

      const sha256Header = response.headers.get('x-backup-sha256')?.trim().toLowerCase() ?? '';
      if (!/^[0-9a-f]{64}$/.test(sha256Header)) {
        await response.body.cancel().catch(() => {});
        throw new HnmoBridgeError(
          'INVALID_RESPONSE',
          'HNMO encrypted-export response is missing a valid x-backup-sha256 header.',
          path,
          response.status,
        );
      }

      const sizeHeader = response.headers.get('x-backup-size-bytes')?.trim() ?? '';
      if (!/^\d+$/.test(sizeHeader)) {
        await response.body.cancel().catch(() => {});
        throw new HnmoBridgeError(
          'INVALID_RESPONSE',
          'HNMO encrypted-export response is missing a valid x-backup-size-bytes header.',
          path,
          response.status,
        );
      }
      const contentLength = Number(sizeHeader);
      if (!Number.isInteger(contentLength) || contentLength <= 0) {
        await response.body.cancel().catch(() => {});
        throw new HnmoBridgeError(
          'INVALID_RESPONSE',
          'HNMO encrypted-export response reported size 0; refusing empty backup.',
          path,
          response.status,
        );
      }

      const createdHeader = response.headers.get('x-backup-created-utc')?.trim() ?? '';
      if (!createdHeader || !Number.isFinite(Date.parse(createdHeader))) {
        await response.body.cancel().catch(() => {});
        throw new HnmoBridgeError(
          'INVALID_RESPONSE',
          'HNMO encrypted-export response is missing a valid x-backup-created-utc header.',
          path,
          response.status,
        );
      }

      const idleTimeoutMs = Math.max(50, opts.idleTimeoutMs ?? 60_000);
      const reader = response.body.getReader();
      let reading = false;
      let closed = false;

      const stream = new Readable({
        read() {
          if (reading || closed) return;
          reading = true;
          let idleTimer: NodeJS.Timeout | null = setTimeout(() => {
            closed = true;
            controller.abort();
            void reader.cancel().catch(() => {});
            stream.destroy(new Error(`Encrypted backup stream stalled (no data for ${idleTimeoutMs}ms).`));
          }, idleTimeoutMs);
          idleTimer.unref?.();

          reader.read().then(
            ({ value, done }) => {
              if (idleTimer) {
                clearTimeout(idleTimer);
                idleTimer = null;
              }
              reading = false;
              if (closed) return;
              if (done) {
                closed = true;
                stream.push(null);
              } else {
                stream.push(Buffer.from(value));
              }
            },
            (err) => {
              if (idleTimer) {
                clearTimeout(idleTimer);
                idleTimer = null;
              }
              reading = false;
              if (!closed) {
                closed = true;
                stream.destroy(err instanceof Error ? err : new Error(String(err)));
              }
            },
          );
        },
        destroy(err, cb) {
          closed = true;
          controller.abort();
          void reader.cancel().catch(() => {});
          cb(err);
        },
      });

      const responseKeyId = response.headers.get('x-backup-key-id')?.trim() || null;

      return {
        stream,
        sha256: sha256Header,
        contentLength,
        createdUtc: createdHeader,
        keyId: responseKeyId,
        abort: () => {
          closed = true;
          controller.abort();
          stream.destroy();
        },
      };
    } finally {
      clearTimeout(headerTimer);
      if (abortSignal) {
        abortSignal.removeEventListener('abort', onExternalAbort);
      }
    }
  }
}
