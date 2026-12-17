import {
  validatePrivateBridgeUrl,
  type HnmoControlStatus,
} from '@dktx/shared';

export type HnmoRealmAction = 'start' | 'stop' | 'restart';

export interface HnmoBridgeTarget {
  bridgeBaseUrl: string;
  hostToken: string;
  mockMode?: boolean;
}

export interface HnmoBridgeClientOptions {
  fetchFn?: typeof fetch;
  timeoutMs?: number;
  mockMode?: boolean;
  /** Optional configured tailnet suffix (`<tailnet>.ts.net`) required for `.ts.net` Bridge URLs. */
  allowedTailnetSuffix?: string | null;
}

export type HnmoBridgeErrorCode =
  | 'INVALID_BRIDGE_URL'
  | 'INVALID_ARGUMENT'
  | 'BRIDGE_UNREACHABLE'
  | 'BRIDGE_HTTP_ERROR'
  | 'INVALID_RESPONSE';

/**
 * Structured error thrown by `HnmoBridgeClient` without exposing host tokens.
 */
export class HnmoBridgeError extends Error {
  public readonly code: HnmoBridgeErrorCode;
  public readonly statusCode: number | null;
  public readonly endpoint: string;

  constructor(
    code: HnmoBridgeErrorCode,
    message: string,
    endpoint: string,
    statusCode: number | null = null,
  ) {
    super(message);
    this.name = 'HnmoBridgeError';
    this.code = code;
    this.endpoint = endpoint;
    this.statusCode = statusCode;
  }
}

const SEASON_SLUG_RE = /^[a-zA-Z0-9_-]{1,32}$/;
const DEFAULT_TIMEOUT_MS = 8_000;

interface MockBridgeState {
  status: HnmoControlStatus;
  maintenance: { enabled: boolean; message: string | null };
  weekendBoost: { enabled: boolean; multiplier: number };
}

function createInitialMockState(): MockBridgeState {
  const nowIso = new Date().toISOString();
  return {
    status: {
      webGame: true,
      webGameState: 'running',
      webGameReason: null,
      desktopReady: true,
      database: true,
      gameServer: true,
      gameServerDownReason: null,
      adminPanel: true,
      realmStatuses: [
        {
          season: 's6',
          name: 'Season 6 Classic',
          enabled: true,
          running: true,
          webReady: true,
          state: 'ready',
          downReason: null,
          onlinePlayers: 42,
        },
        {
          season: 's19',
          name: 'Season 19 Renewal',
          enabled: true,
          running: true,
          webReady: true,
          state: 'ready',
          downReason: null,
          onlinePlayers: 18,
        },
      ],
      backups: [
        {
          fileName: 'hnmo-backup-latest.zip',
          sizeBytes: 128_000_000,
          createdAtUtc: nowIso,
          hasDatabaseDump: true,
        },
      ],
      backupTotalBytes: 128_000_000,
      disk: {
        freeMb: 38_400,
        totalMb: 61_440,
        usedPercent: 37.5,
        lowDiskWarning: false,
      },
      crashWatch: {
        autoRestartOnCrash: true,
        maxRestartsPerHour: 4,
        delaySeconds: 10,
        unacknowledgedCount: 0,
        incidents: [],
      },
      scheduledRestart: {
        active: false,
        targetUtc: null,
        remainingSeconds: null,
      },
      version: 'sandbox-mock',
      os: 'Windows Server 2022',
      adminUrl: 'http://100.64.0.10:8095/',
      emergencyLocked: false,
      updateAvailable: null,
      ports: {
        web: 8080,
        admin: 8095,
        connectServer: 44406,
        database: 55432,
      },
      totalOnlinePlayers: 60,
    },
    maintenance: { enabled: false, message: null },
    weekendBoost: { enabled: false, multiplier: 1.5 },
  };
}

/**
 * Private-mesh HTTP adapter for HNMO Bridge `/api/control/*` endpoints.
 * Validates every target URL against Tailscale / RFC1918 / loopback rules before dialing.
 */
export class HnmoBridgeClient {
  private readonly customFetch: typeof fetch | undefined;
  private readonly timeoutMs: number;
  private readonly defaultMockMode: boolean;
  private readonly allowedTailnetSuffix: string | null;
  private readonly mockStates = new Map<string, MockBridgeState>();

  constructor(options: HnmoBridgeClientOptions = {}) {
    this.customFetch = options.fetchFn;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.defaultMockMode = options.mockMode ?? false;
    this.allowedTailnetSuffix = options.allowedTailnetSuffix ?? null;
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

  private async requestJson<T>(
    target: HnmoBridgeTarget,
    method: 'GET' | 'POST',
    path: string,
    body?: unknown,
  ): Promise<T> {
    const baseUrl = this.validateAndNormalizeBaseUrl(target.bridgeBaseUrl, path);
    if (!target.hostToken || !target.hostToken.trim()) {
      throw new HnmoBridgeError(
        'INVALID_ARGUMENT',
        'HNMO Bridge host token is required.',
        path,
      );
    }

    const useMock = !this.customFetch && (target.mockMode ?? this.defaultMockMode);
    if (useMock) {
      return this.handleMockRequest<T>(baseUrl, method, path, body);
    }

    const fetchFn = this.customFetch ?? globalThis.fetch;
    const url = `${baseUrl}${path}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    timer.unref?.();

    const headers: Record<string, string> = {
      Accept: 'application/json',
      'X-HNMO-Host-Token': target.hostToken,
    };
    let serializedBody: string | undefined;
    if (method === 'POST') {
      headers['Content-Type'] = 'application/json';
      serializedBody = JSON.stringify(body ?? {});
    }

    let response: Response;
    try {
      response = await fetchFn(url, {
        method,
        headers,
        body: serializedBody,
        redirect: 'error',
        signal: controller.signal,
      });
    } catch (err) {
      const reason =
        err instanceof Error && err.name === 'AbortError'
          ? `request timed out after ${this.timeoutMs}ms`
          : err instanceof Error
            ? err.message
            : String(err);
      throw new HnmoBridgeError(
        'BRIDGE_UNREACHABLE',
        `HNMO Bridge unreachable at ${baseUrl}${path}: ${reason}`,
        path,
      );
    } finally {
      clearTimeout(timer);
    }

    const rawText = await response.text();
    let parsed: unknown = null;
    if (rawText.trim().length > 0) {
      try {
        parsed = JSON.parse(rawText) as unknown;
      } catch {
        if (!response.ok) {
          throw new HnmoBridgeError(
            'BRIDGE_HTTP_ERROR',
            `HNMO Bridge returned HTTP ${response.status} on ${path}: ${rawText.slice(0, 200)}`,
            path,
            response.status,
          );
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
      const detail =
        parsed && typeof parsed === 'object'
          ? ((parsed as { error?: unknown; message?: unknown }).error ??
              (parsed as { message?: unknown }).message)
          : null;
      throw new HnmoBridgeError(
        'BRIDGE_HTTP_ERROR',
        `HNMO Bridge HTTP ${response.status} on ${path}${typeof detail === 'string' && detail ? `: ${detail}` : ''}`,
        path,
        response.status,
      );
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

    if (method === 'GET' && path === '/api/control/status') {
      return structuredClone(state.status) as T;
    }

    if (method === 'GET' && path === '/api/control/host-window/summary') {
      return {
        ok: true,
        status: structuredClone(state.status),
        maintenance: { ...state.maintenance },
        weekendBoost: { ...state.weekendBoost },
      } as T;
    }

    if (method === 'GET' && path.startsWith('/api/control/logs')) {
      return {
        ok: true,
        lines: [
          `[${new Date().toISOString()}] [INFO] HNMO mock bridge heartbeat ok`,
          `[${new Date().toISOString()}] [INFO] Active realms: ${state.status.realmStatuses.filter((r) => r.running).map((r) => r.season).join(', ') || 'none'}`,
        ],
      } as T;
    }

    const realmMatch = /^\/api\/control\/realms\/([^/]+)\/(start|stop|restart)$/.exec(
      path,
    );
    if (method === 'POST' && realmMatch) {
      const season = decodeURIComponent(realmMatch[1]);
      const action = realmMatch[2] as HnmoRealmAction;
      const realm = state.status.realmStatuses.find((r) => r.season === season);
      if (realm) {
        if (action === 'stop') {
          realm.running = false;
          realm.webReady = false;
          realm.state = 'stopped';
        } else {
          realm.running = true;
          realm.webReady = true;
          realm.state = 'ready';
          realm.downReason = null;
        }
      }
      state.status.gameServer = state.status.realmStatuses.some((r) => r.running);
      return { ok: true, season, action, state: realm?.state ?? 'ready' } as T;
    }

    if (method === 'POST' && path === '/api/control/backup') {
      const entry = {
        fileName: `hnmo-backup-${Date.now()}.zip`,
        sizeBytes: 132_000_000,
        createdAtUtc: new Date().toISOString(),
        hasDatabaseDump: true,
      };
      state.status.backups.unshift(entry);
      state.status.backupTotalBytes += entry.sizeBytes;
      return { ok: true, backup: entry } as T;
    }

    if (method === 'POST' && path === '/api/control/restore') {
      return {
        ok: true,
        restoredFile: payload.fileName ?? state.status.backups[0]?.fileName ?? null,
      } as T;
    }

    if (method === 'POST' && path === '/api/control/host-window/maintenance') {
      state.maintenance = {
        enabled: Boolean(payload.enabled),
        message: typeof payload.message === 'string' ? payload.message : null,
      };
      return { ok: true, ...state.maintenance } as T;
    }

    if (method === 'POST' && path === '/api/control/host-window/weekend-boost') {
      state.weekendBoost = {
        enabled: Boolean(payload.enabled),
        multiplier:
          typeof payload.multiplier === 'number' ? payload.multiplier : 1.5,
      };
      return { ok: true, ...state.weekendBoost } as T;
    }

    if (
      method === 'POST' &&
      path === '/api/control/host-window/restart-countdown'
    ) {
      const delay =
        typeof payload.delaySeconds === 'number' && payload.delaySeconds > 0
          ? payload.delaySeconds
          : 60;
      const targetUtc = new Date(Date.now() + delay * 1000).toISOString();
      state.status.scheduledRestart = {
        active: true,
        targetUtc,
        remainingSeconds: delay,
      };
      return { ok: true, scheduledRestart: state.status.scheduledRestart } as T;
    }

    if (
      method === 'POST' &&
      path === '/api/control/host-window/restart-countdown/cancel'
    ) {
      state.status.scheduledRestart = {
        active: false,
        targetUtc: null,
        remainingSeconds: null,
      };
      return { ok: true, scheduledRestart: state.status.scheduledRestart } as T;
    }

    if (method === 'POST' && path === '/api/control/stop') {
      for (const r of state.status.realmStatuses) {
        r.running = false;
        r.webReady = false;
        r.state = 'stopped';
        r.onlinePlayers = 0;
      }
      state.status.gameServer = false;
      state.status.totalOnlinePlayers = 0;
      state.status.emergencyLocked = state.maintenance.enabled;
      return { ok: true } as T;
    }

    if (method === 'GET' && path.startsWith('/api/control/update')) {
      return {
        ok: true,
        currentVersion: state.status.version ?? 'sandbox-mock',
        updateAvailable: state.status.updateAvailable ?? null,
      } as T;
    }

    if (method === 'POST' && path === '/api/control/update') {
      return {
        ok: true,
        message: 'Update check/install triggered cleanly on mock bridge.',
      } as T;
    }

    return { ok: true } as T;
  }

  getStatus(target: HnmoBridgeTarget): Promise<HnmoControlStatus> {
    return this.requestJson<HnmoControlStatus>(
      target,
      'GET',
      '/api/control/status',
    );
  }

  getHostWindowSummary(
    target: HnmoBridgeTarget,
  ): Promise<Record<string, unknown>> {
    return this.requestJson<Record<string, unknown>>(
      target,
      'GET',
      '/api/control/host-window/summary',
    );
  }

  async controlRealm(
    target: HnmoBridgeTarget,
    season: string,
    action: HnmoRealmAction,
  ): Promise<Record<string, unknown>> {
    const cleanSeason = season.trim();
    if (!SEASON_SLUG_RE.test(cleanSeason)) {
      throw new HnmoBridgeError(
        'INVALID_ARGUMENT',
        'Invalid realm season identifier.',
        '/api/control/realms/:season/:action',
      );
    }
    if (action !== 'start' && action !== 'stop' && action !== 'restart') {
      throw new HnmoBridgeError(
        'INVALID_ARGUMENT',
        `Unsupported realm action "${String(action)}".`,
        '/api/control/realms/:season/:action',
      );
    }
    return this.requestJson<Record<string, unknown>>(
      target,
      'POST',
      `/api/control/realms/${encodeURIComponent(cleanSeason)}/${action}`,
      {},
    );
  }

  triggerBackup(
    target: HnmoBridgeTarget,
    payload: { includeDatabase?: boolean; note?: string } = {},
  ): Promise<Record<string, unknown>> {
    return this.requestJson<Record<string, unknown>>(
      target,
      'POST',
      '/api/control/backup',
      payload,
    );
  }

  async triggerRestore(
    target: HnmoBridgeTarget,
    payload: { fileName: string; restoreDatabase?: boolean },
  ): Promise<Record<string, unknown>> {
    if (!payload.fileName || !payload.fileName.trim()) {
      throw new HnmoBridgeError(
        'INVALID_ARGUMENT',
        'Backup fileName is required for restore.',
        '/api/control/restore',
      );
    }
    return this.requestJson<Record<string, unknown>>(
      target,
      'POST',
      '/api/control/restore',
      payload,
    );
  }

  setMaintenance(
    target: HnmoBridgeTarget,
    payload: { enabled: boolean; message?: string },
  ): Promise<Record<string, unknown>> {
    return this.requestJson<Record<string, unknown>>(
      target,
      'POST',
      '/api/control/host-window/maintenance',
      payload,
    );
  }

  setWeekendBoost(
    target: HnmoBridgeTarget,
    payload: { enabled: boolean; multiplier?: number },
  ): Promise<Record<string, unknown>> {
    return this.requestJson<Record<string, unknown>>(
      target,
      'POST',
      '/api/control/host-window/weekend-boost',
      payload,
    );
  }

  startRestartCountdown(
    target: HnmoBridgeTarget,
    payload: { delaySeconds: number; reason?: string },
  ): Promise<Record<string, unknown>> {
    return this.requestJson<Record<string, unknown>>(
      target,
      'POST',
      '/api/control/host-window/restart-countdown',
      payload,
    );
  }

  cancelRestartCountdown(
    target: HnmoBridgeTarget,
  ): Promise<Record<string, unknown>> {
    return this.requestJson<Record<string, unknown>>(
      target,
      'POST',
      '/api/control/host-window/restart-countdown/cancel',
      {},
    );
  }

  getLogs(
    target: HnmoBridgeTarget,
    query: { lines?: number; source?: string; season?: string } = {},
  ): Promise<{ lines: string[]; [key: string]: unknown }> {
    const params = new URLSearchParams();
    if (query.lines !== undefined && Number.isFinite(query.lines)) {
      params.set('lines', String(Math.max(1, Math.min(2000, Math.floor(query.lines)))));
    }
    if (query.source) {
      params.set('source', query.source);
    }
    if (query.season) {
      params.set('season', query.season);
    }
    const qs = params.toString();
    const path = qs ? `/api/control/logs?${qs}` : '/api/control/logs';
    return this.requestJson<{ lines: string[]; [key: string]: unknown }>(
      target,
      'GET',
      path,
    );
  }

  checkUpdate(target: HnmoBridgeTarget, check = false): Promise<Record<string, unknown>> {
    return this.requestJson<Record<string, unknown>>(
      target,
      'GET',
      check ? '/api/control/update?check=1' : '/api/control/update',
    );
  }

  triggerUpdate(target: HnmoBridgeTarget): Promise<Record<string, unknown>> {
    return this.requestJson<Record<string, unknown>>(
      target,
      'POST',
      '/api/control/update',
      {},
    );
  }

  async emergencyLock(target: HnmoBridgeTarget): Promise<Record<string, unknown>> {
    const maint = await this.setMaintenance(target, {
      enabled: true,
      message: 'Emergency maintenance lock enabled via dktx.',
    });
    const stopped = await this.requestJson<Record<string, unknown>>(
      target,
      'POST',
      '/api/control/stop',
      {},
    );
    return {
      ok: true,
      emergencyLocked: true,
      maintenance: maint,
      stopped,
      message: 'Emergency lock engaged: new logins blocked and game servers stopped.',
    };
  }
}
