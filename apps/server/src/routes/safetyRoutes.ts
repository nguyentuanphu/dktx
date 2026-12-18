import path from 'node:path';
import { Router } from 'express';
import {
  normalizeTargetMatch,
  type AuditLogEntry,
  type SafetyLockKind,
  type SafetyLockStatus,
  type StepUpProof,
} from '@dktx/shared';
import {
  auditLocalStorageSecurity,
  deleteSqliteDatabaseFiles,
  wipeLocalFileIfPresent,
} from '../security/cryptoVault.js';
import {
  asyncRoute,
  getParam,
  requireAuth,
  requireRole,
  SESSION_COOKIE_NAME,
  verifyStepUp,
  type AppServices,
  type RequestWithAuth,
} from './middleware.js';

const VALID_LOCK_KINDS = new Set<SafetyLockKind>([
  'firewall',
  'tailscale',
  'ssh_config',
  'auth_policy',
]);

const VALID_LOCK_STATUSES = new Set<SafetyLockStatus>([
  'pending',
  'confirmed',
  'reverted',
  'revert_failed',
]);

function resolveSafetyLockTargetName(
  services: AppServices,
  instanceId: string | null | undefined,
  kind: SafetyLockKind,
): string {
  if (instanceId) {
    const instance = services.repos.instances.getInstanceById(instanceId);
    if (instance) {
      return instance.displayName;
    }
  }
  return kind;
}

export interface SafetyRouterOptions {
  onLocalDataErased?: () => void;
}

/**
 * Safety Locks (`/api/safety-locks`) and Tamper-Evident Audit Log (`/api/audit`) routes.
 */
export function createSafetyAuditRouter(
  services: AppServices,
  options: SafetyRouterOptions = {},
): Router {
  const router = Router();

  router.get(
    '/safety-locks',
    requireAuth(services),
    requireRole(services, 'fleet:read'),
    asyncRoute((req, res) => {
      const rawStatus =
        typeof req.query.status === 'string' ? req.query.status.trim() : '';
      const status =
        rawStatus && VALID_LOCK_STATUSES.has(rawStatus as SafetyLockStatus)
          ? (rawStatus as SafetyLockStatus)
          : undefined;
      const locks = services.repos.safetyLocks.list({ status, limit: 200 });
      res.json({ locks });
    }),
  );

  router.post(
    '/safety-locks',
    requireAuth(services),
    requireRole(services, 'safety_lock:manage'),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const body = (req.body ?? {}) as {
        instanceId?: unknown;
        kind?: unknown;
        description?: unknown;
        rollbackSummary?: unknown;
        rollbackPayload?: unknown;
        ttlSeconds?: unknown;
      };

      const kind =
        typeof body.kind === 'string' ? (body.kind.trim() as SafetyLockKind) : null;
      if (!kind || !VALID_LOCK_KINDS.has(kind)) {
        res.status(400).json({
          error: 'kind must be one of firewall, tailscale, ssh_config, auth_policy.',
        });
        return;
      }

      const description =
        typeof body.description === 'string' ? body.description.trim() : '';
      const rollbackSummary =
        typeof body.rollbackSummary === 'string' ? body.rollbackSummary.trim() : '';
      if (!description || !rollbackSummary) {
        res.status(400).json({
          error: 'description and rollbackSummary are required.',
        });
        return;
      }

      const instanceId =
        typeof body.instanceId === 'string' && body.instanceId.trim()
          ? body.instanceId.trim()
          : null;
      if (instanceId && !services.repos.instances.getInstanceById(instanceId)) {
        res.status(404).json({ error: 'Target instance not found.' });
        return;
      }

      const ttlSeconds =
        body.ttlSeconds !== undefined
          ? Number(body.ttlSeconds)
          : services.config.safetyLockDefaultSeconds;
      if (!Number.isFinite(ttlSeconds) || ttlSeconds <= 0 || ttlSeconds > 3600) {
        res.status(400).json({
          error: 'ttlSeconds must be a positive number up to 3600 seconds.',
        });
        return;
      }

      const targetName = resolveSafetyLockTargetName(services, instanceId, kind);
      const ok = await verifyStepUp(services, req, res, {
        action: 'safety_lock:manage',
        targetType: 'safety_lock',
        targetId: instanceId ?? kind,
        targetName,
      });
      if (!ok) return;

      const rollbackPayload =
        body.rollbackPayload &&
        typeof body.rollbackPayload === 'object' &&
        !Array.isArray(body.rollbackPayload)
          ? (body.rollbackPayload as Record<string, unknown>)
          : undefined;

      const lock = await services.safetyLocks.propose({
        instanceId,
        kind,
        description,
        proposedBy: auth.user.loginName,
        rollbackSummary,
        rollbackPayload,
        ttlSeconds,
      });

      res.status(201).json({ lock });
    }),
  );

  router.post(
    '/safety-locks/:id/confirm',
    requireAuth(services),
    requireRole(services, 'safety_lock:manage'),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const id = getParam(req, 'id');
      const existing = services.repos.safetyLocks.getById(id);
      if (!existing) {
        res.status(404).json({ error: 'Safety lock not found.' });
        return;
      }
      if (existing.status !== 'pending') {
        res.status(409).json({
          error: `Safety lock cannot be confirmed from status "${existing.status}".`,
        });
        return;
      }

      const targetName = resolveSafetyLockTargetName(
        services,
        existing.instanceId,
        existing.kind,
      );
      const ok = await verifyStepUp(services, req, res, {
        action: 'safety_lock:manage',
        targetType: 'safety_lock',
        targetId: existing.id,
        targetName,
      });
      if (!ok) return;

      const lock = await services.safetyLocks.confirm(existing.id, {
        userId: auth.user.id,
        loginName: auth.user.loginName,
        role: auth.user.role,
        sourceIp: auth.sourceIp,
      });

      res.json({ lock });
    }),
  );

  router.post(
    '/safety-locks/:id/revert',
    requireAuth(services),
    requireRole(services, 'safety_lock:manage'),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const id = getParam(req, 'id');
      const existing = services.repos.safetyLocks.getById(id);
      if (!existing) {
        res.status(404).json({ error: 'Safety lock not found.' });
        return;
      }
      if (existing.status === 'confirmed') {
        res.status(409).json({
          error: 'Safety lock is already confirmed and cannot be reverted.',
        });
        return;
      }

      const targetName = resolveSafetyLockTargetName(
        services,
        existing.instanceId,
        existing.kind,
      );
      const ok = await verifyStepUp(services, req, res, {
        action: 'safety_lock:manage',
        targetType: 'safety_lock',
        targetId: existing.id,
        targetName,
      });
      if (!ok) return;

      const lock = await services.safetyLocks.revert(
        existing.id,
        {
          userId: auth.user.id,
          loginName: auth.user.loginName,
          role: auth.user.role,
          sourceIp: auth.sourceIp,
        },
        'manual_revert',
      );

      res.json({ lock });
    }),
  );

  router.get(
    '/audit',
    requireAuth(services),
    requireRole(services, 'audit:read'),
    asyncRoute((req, res) => {
      const rawLimit = Number(req.query.limit ?? 50);
      const rawOffset = Number(req.query.offset ?? 0);
      const limit = Number.isFinite(rawLimit)
        ? Math.max(1, Math.min(200, Math.floor(rawLimit)))
        : 50;
      const offset = Number.isFinite(rawOffset)
        ? Math.max(0, Math.floor(rawOffset))
        : 0;

      const operationFilter =
        typeof req.query.operation === 'string'
          ? req.query.operation.trim().toLowerCase()
          : '';
      const actorFilter =
        typeof req.query.actor === 'string'
          ? req.query.actor.trim().toLowerCase()
          : '';
      const outcomeFilter =
        typeof req.query.outcome === 'string' ? req.query.outcome.trim() : '';

      if (!operationFilter && !actorFilter && !outcomeFilter) {
        const result = services.repos.audit.list(limit, offset);
        res.json(result);
        return;
      }

      const allSlice = services.repos.audit.list(500, 0);
      const filtered: AuditLogEntry[] = allSlice.entries.filter((entry) => {
        if (
          operationFilter &&
          !entry.operation.toLowerCase().includes(operationFilter)
        ) {
          return false;
        }
        if (
          actorFilter &&
          !entry.actorLoginName.toLowerCase().includes(actorFilter)
        ) {
          return false;
        }
        if (outcomeFilter && entry.outcome !== outcomeFilter) {
          return false;
        }
        return true;
      });

      res.json({
        entries: filtered.slice(offset, offset + limit),
        total: filtered.length,
      });
    }),
  );

  router.get(
    '/audit/verify',
    requireAuth(services),
    requireRole(services, 'audit:read'),
    asyncRoute((_req, res) => {
      const verified = services.repos.audit.verifyChain();
      res.json({
        valid: verified.valid,
        totalEntries: verified.checkedCount,
        checkedEntries: verified.checkedCount,
        brokenAtSeq: verified.brokenAtSeq ?? null,
        reason: verified.reason,
      });
    }),
  );

  router.get(
    '/security/folder-status',
    requireAuth(services),
    requireRole(services, 'audit:read'),
    asyncRoute((_req, res) => {
      res.json(
        auditLocalStorageSecurity({
          dataDir: services.config.dataDir,
          masterKeyPath: services.config.masterKeyPath,
          setupTokenPath: services.config.setupTokenPath,
        }),
      );
    }),
  );

  router.post(
    '/security/erase-local-data',
    requireAuth(services),
    requireRole(services, 'users:manage'),
    asyncRoute(async (req, res) => {
      const body = (req.body ?? {}) as { stepUp?: StepUpProof };
      if (
        !normalizeTargetMatch(body.stepUp?.typedConfirmation, 'erase-local-data')
      ) {
        res.status(400).json({
          error: 'Type exact confirmation "erase-local-data" to confirm.',
          requiresTypedConfirmation: true,
        });
        return;
      }

      const ok = await verifyStepUp(services, req, res, {
        action: 'users:manage',
        targetType: 'local_data',
        targetId: 'erase-local-data',
        targetName: 'erase-local-data',
      });
      if (!ok) return;

      services.syncWorker.stop();
      services.safetyLocks.dispose();
      services.repos.eraseAllLocalData();
      services.vault.destroy();

      try {
        services.repos.db.close();
      } catch {
        // Ignore if already closed.
      }

      const wipedFiles: string[] = [
        ...deleteSqliteDatabaseFiles(services.config.dbPath),
      ];
      for (const candidate of [
        services.config.setupTokenPath,
        path.join(services.config.dataDir, 'bootstrap.log'),
        services.config.masterKeyPath,
      ]) {
        if (wipeLocalFileIfPresent(candidate)) {
          wipedFiles.push(path.basename(candidate));
        }
      }

      const masterKeyFromEnv = Boolean(process.env.DKTX_MASTER_KEY?.trim());
      const warnings: string[] = [];
      if (masterKeyFromEnv) {
        warnings.push(
          'DKTX_MASTER_KEY environment variable is set externally; unset or rotate it in your service environment.',
        );
      }

      res.clearCookie(SESSION_COOKIE_NAME, {
        httpOnly: true,
        sameSite: 'strict',
        secure: services.config.cookieSecure,
        path: '/',
      });

      if (options.onLocalDataErased) {
        res.once('finish', () => {
          options.onLocalDataErased?.();
        });
      }

      res.json({
        ok: true,
        erasedAt: new Date().toISOString(),
        wipedFiles,
        masterKeyFromEnv,
        processRestartPending: Boolean(options.onLocalDataErased),
        warnings,
      });
    }),
  );

  return router;
}
