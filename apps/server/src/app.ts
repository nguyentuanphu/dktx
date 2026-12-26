import { existsSync } from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express, {
  type Express,
  type NextFunction,
  type Request,
  type Response,
} from 'express';
import { WebSocketServer } from 'ws';
import { loadConfig, type ServerConfig } from './config.js';
import { openDatabase } from './db/database.js';
import { DktxRepositories } from './db/repositories.js';
import { CryptoVault } from './security/cryptoVault.js';
import { ensureBootstrapSetupToken } from './security/setupToken.js';
import { SlidingRateLimiter } from './security/rateLimit.js';
import { AlertEngine } from './services/alertEngine.js';
import { HnmoBridgeClient } from './services/hnmoBridge.js';
import { SafetyLockManager } from './services/safetyLock.js';
import { HelperSshTicketService } from './services/helperTicket.js';
import {
  attachSshTunnelWebSocket,
  SshTicketService,
} from './services/sshTunnel.js';
import { SyncWorker } from './services/syncWorker.js';
import { createAccountRouter } from './routes/accountRoutes.js';
import { createAlertPushRouter } from './routes/alertRoutes.js';
import {
  createAuthRouter,
  createUsersDevicesRouter,
} from './routes/authRoutes.js';
import { createHnmoRouter } from './routes/hnmoRoutes.js';
import { createInstanceRouter } from './routes/instanceRoutes.js';
import {
  csrfProtection,
  getAllowedOrigins,
  hostValidationMiddleware,
  isHostHeaderAllowed,
  securityHeadersMiddleware,
  type AppServices,
} from './routes/middleware.js';
import { createSafetyAuditRouter } from './routes/safetyRoutes.js';
import { createSetupRouter } from './routes/setupRoutes.js';

export interface DktxAppContext {
  app: Express;
  server: http.Server;
  config: ServerConfig;
  repos: DktxRepositories;
  vault: CryptoVault;
  alertEngine: AlertEngine;
  syncWorker: SyncWorker;
  safetyLocks: SafetyLockManager;
  hnmoBridge: HnmoBridgeClient;
  sshTickets: SshTicketService;
  helperSshTickets: HelperSshTicketService;
  wss: WebSocketServer;
  close(): Promise<void>;
}

function findWebDistDir(): string | null {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(here, '../../web/dist'),
    path.resolve(here, '../../../web/dist'),
  ];
  for (const dir of candidates) {
    if (existsSync(path.join(dir, 'index.html'))) {
      return dir;
    }
  }
  return null;
}

export interface CreateAppOptions {
  onLocalDataErased?: () => void;
  desktopGoogleTxTtlMs?: number;
  hnmoBridgeTimeoutMs?: number;
}

/**
 * Creates and wires the Express HTTP server, security middleware, REST API routes,
 * SQLite repositories, AlertEngine, SyncWorker, SafetyLockManager, and SSH WebSocket tunnel.
 */
export function createApp(
  configOverrides: Partial<ServerConfig> = {},
  appOptions: CreateAppOptions = {},
): DktxAppContext {
  const config = loadConfig(configOverrides);
  const db = openDatabase(config.dbPath);
  const vault = CryptoVault.loadOrCreate({ masterKeyPath: config.masterKeyPath });
  const repos = new DktxRepositories(db, vault);
  ensureBootstrapSetupToken(config.setupTokenPath, repos.users.countUsers());
  const alertEngine = new AlertEngine(repos, config);
  const hnmoBridge = new HnmoBridgeClient({
    allowedTailnetSuffix: config.tailnetSuffix,
    maxBackupDownloadBytes: config.hnmoBackupMaxBytes,
    backupBodyTimeoutMs: config.hnmoBackupBodyTimeoutMs,
    backupTotalTimeoutMs: config.hnmoBackupTotalTimeoutMs,
    ...(typeof appOptions.hnmoBridgeTimeoutMs === 'number'
      ? { timeoutMs: appOptions.hnmoBridgeTimeoutMs }
      : {}),
  });
  const syncWorker = new SyncWorker(
    repos,
    alertEngine,
    hnmoBridge,
    repos.audit,
    config.syncIntervalMs,
    {
      backupsRootDir:
        config.dataDir && config.dataDir !== 'memory'
          ? path.join(config.dataDir, 'hnmo-backups')
          : undefined,
    },
  );

  const safetyLocks = new SafetyLockManager(
    repos,
    repos.audit,
    async (lock, payload) => {
      if (payload.simulateError === true) {
        throw new Error('Simulated safety lock rollback failure.');
      }
      if (lock.kind === 'tailscale' && lock.instanceId) {
        const patch: {
          tailscaleIp?: string | null;
          tailscaleHostname?: string | null;
        } = {};
        if (
          payload.previousTailscaleIp === null ||
          typeof payload.previousTailscaleIp === 'string'
        ) {
          patch.tailscaleIp = payload.previousTailscaleIp;
        }
        if (
          payload.previousTailscaleHostname === null ||
          typeof payload.previousTailscaleHostname === 'string'
        ) {
          patch.tailscaleHostname = payload.previousTailscaleHostname;
        }
        if (Object.keys(patch).length > 0) {
          repos.instances.updateConnectionInfo(lock.instanceId, patch);
        }
      }
    },
  );

  const sshTickets = new SshTicketService();
  const helperSshTickets = new HelperSshTicketService({
    kvConfig: repos.kvConfig,
    publicKeySnapshotPath: path.join(config.dataDir, 'helper-ticket-public.json'),
  });
  const loginLimiter = new SlidingRateLimiter();
  const stepUpLimiter = new SlidingRateLimiter();

  const services: AppServices = {
    config,
    repos,
    vault,
    alertEngine,
    syncWorker,
    safetyLocks,
    hnmoBridge,
    sshTickets,
    helperSshTickets,
    loginLimiter,
    stepUpLimiter,
  };

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', false);

  let serverRef: http.Server | null = null;
  const getBoundPort = (): number | undefined => {
    const addr = serverRef?.address();
    if (addr && typeof addr === 'object' && addr.port > 0) {
      return addr.port;
    }
    return config.port > 0 ? config.port : undefined;
  };

  app.use(securityHeadersMiddleware());
  app.use(hostValidationMiddleware(config, getBoundPort));
  app.use(express.json({ limit: '512kb' }));

  app.use((err: unknown, _req: Request, res: Response, next: NextFunction) => {
    if (
      err instanceof SyntaxError &&
      'status' in err &&
      (err as { status?: number }).status === 400
    ) {
      res.status(400).json({ error: 'Malformed JSON request body.' });
      return;
    }
    next(err);
  });

  app.get(['/api/health', '/health'], (_req, res) => {
    res.json({
      ok: true,
      service: 'dktx-control-plane',
      timeUtc: new Date().toISOString(),
    });
  });

  app.get('/api/helper-ticket-public-key', (_req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      ok: true,
      ...helperSshTickets.getPublicKeyInfo(),
    });
  });

  app.use('/api', csrfProtection(config, getBoundPort));

  app.use(
    '/api/auth',
    createAuthRouter(services, {
      desktopGoogleTxTtlMs: appOptions.desktopGoogleTxTtlMs,
    }),
  );
  app.use('/api', createUsersDevicesRouter(services));
  app.use('/api', createAccountRouter(services));
  app.use('/api/instances', createInstanceRouter(services));
  app.use(
    '/api',
    createSafetyAuditRouter(services, {
      onLocalDataErased: appOptions.onLocalDataErased,
    }),
  );
  app.use('/api', createAlertPushRouter(services));
  app.use('/api/hnmo', createHnmoRouter(services));
  app.use('/api/setup', createSetupRouter(services));

  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  const webDistDir = findWebDistDir();
  if (webDistDir) {
    app.use(express.static(webDistDir, { index: false }));
    app.get('*', (req, res, next) => {
      if (req.path.startsWith('/api') || req.path.startsWith('/ws')) {
        next();
        return;
      }
      res.sendFile(path.join(webDistDir, 'index.html'));
    });
  }

  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    const safeErr = CryptoVault.redactObject(err);
    const message =
      safeErr &&
      typeof safeErr === 'object' &&
      'message' in safeErr &&
      typeof (safeErr as { message?: unknown }).message === 'string'
        ? (safeErr as { message: string }).message
        : 'Internal server error.';
    if (!res.headersSent) {
      res.status(500).json({ error: message || 'Internal server error.' });
    }
  });

  const server = http.createServer(app);
  serverRef = server;
  const wss = new WebSocketServer({ noServer: true });
  attachSshTunnelWebSocket(wss, sshTickets, repos.audit);

  server.on('upgrade', (req, socket, head) => {
    if (!isHostHeaderAllowed(req.headers.host, config, getBoundPort())) {
      socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }

    let pathname = '';
    try {
      const parsed = new URL(req.url ?? '/', 'http://localhost');
      pathname = parsed.pathname;
    } catch {
      pathname = '';
    }

    if (pathname !== '/ws/ssh-tunnel' && pathname !== '/ws/ssh') {
      socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }

    const originHeader =
      typeof req.headers.origin === 'string' ? req.headers.origin.trim() : '';
    if (originHeader) {
      let origin = '';
      try {
        origin = new URL(originHeader).origin;
      } catch {
        origin = '';
      }
      const allowed = getAllowedOrigins(config, getBoundPort());
      if (!origin || !allowed.includes(origin)) {
        socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
        socket.destroy();
        return;
      }
    }

    wss.handleUpgrade(req, socket, head, (ws) => {
      wss.emit('connection', ws, req);
    });
  });

  let closed = false;
  const close = async (): Promise<void> => {
    if (closed) return;
    closed = true;

    syncWorker.stop();
    safetyLocks.dispose();

    for (const client of wss.clients) {
      try {
        client.terminate();
      } catch {
        // Ignore teardown errors on already-closed sockets.
      }
    }

    await new Promise<void>((resolve) => {
      wss.close(() => resolve());
    });

    server.closeAllConnections?.();
    await new Promise<void>((resolve) => {
      if (!server.listening) {
        resolve();
        return;
      }
      server.close(() => resolve());
    });

    try {
      db.close();
    } catch {
      // Ignore double-close.
    }
  };

  return {
    app,
    server,
    config,
    repos,
    vault,
    alertEngine,
    syncWorker,
    safetyLocks,
    hnmoBridge,
    sshTickets,
    helperSshTickets,
    wss,
    close,
  };
}
