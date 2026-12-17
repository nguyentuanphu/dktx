import { Router, type Request, type Response } from 'express';
import {
  canPerform,
  validatePrivateBridgeUrl,
} from '@dktx/shared';
import {
  HnmoBridgeError,
  type HnmoRealmAction,
} from '../services/hnmoBridge.js';
import {
  asyncRoute,
  getParam,
  requireAuth,
  requireRole,
  verifyStepUp,
  type AppServices,
  type RequestWithAuth,
} from './middleware.js';

const DESTRUCTIVE_HNMO_ACTIONS = new Set([
  'restore',
  'realm:stop',
  'stop',
  'restart-countdown',
  'maintenance',
  'update',
  'emergency-lock',
]);

function isMockBridgeAccount(
  services: AppServices,
  oracleAccountId: string,
): boolean {
  const account = services.repos.oracleAccounts.getAccountById(oracleAccountId);
  return account?.providerMode === 'sandbox_mock';
}

function handleBridgeError(res: Response, err: unknown): void {
  if (err instanceof HnmoBridgeError) {
    const status =
      err.code === 'INVALID_BRIDGE_URL' || err.code === 'INVALID_ARGUMENT'
        ? 400
        : err.statusCode && err.statusCode >= 400
          ? 502
          : 502;
    res.status(status).json({ error: err.message, code: err.code });
    return;
  }
  const msg = err instanceof Error ? err.message : 'HNMO Bridge request failed.';
  res.status(502).json({ error: msg });
}

/**
 * Private-mesh HNMO Bridge links, polling, and game-host control routes mounted at `/api/hnmo`.
 * Supports both `/api/hnmo` / `/api/hnmo/links` and `/api/hnmo/:instanceId/*`.
 */
export function createHnmoRouter(services: AppServices): Router {
  const router = Router();

  const listLinksHandler = asyncRoute((_req, res) => {
    const links = services.repos.hnmoLinks.listLinks();
    res.json({ links });
  });

  router.get(
    '/',
    requireAuth(services),
    requireRole(services, 'fleet:read'),
    listLinksHandler,
  );

  router.get(
    '/links',
    requireAuth(services),
    requireRole(services, 'fleet:read'),
    listLinksHandler,
  );

  const upsertLinkHandler = asyncRoute(async (req: Request, res: Response) => {
    const auth = (req as RequestWithAuth).auth!;
    const body = (req.body ?? {}) as {
      instanceId?: unknown;
      bridgeBaseUrl?: unknown;
      hostToken?: unknown;
      enabled?: unknown;
    };

    const instanceId =
      getParam(req, 'instanceId') ||
      (typeof body.instanceId === 'string' ? body.instanceId.trim() : '');
    if (!instanceId) {
      res.status(400).json({ error: 'instanceId is required.' });
      return;
    }

    const instance = services.repos.instances.getInstanceById(instanceId);
    if (!instance) {
      res.status(404).json({ error: 'Target VPS instance not found.' });
      return;
    }

    const bridgeBaseUrl =
      typeof body.bridgeBaseUrl === 'string' ? body.bridgeBaseUrl.trim() : '';
    const validation = validatePrivateBridgeUrl(bridgeBaseUrl, {
      allowLoopback: true,
      allowedTailnetSuffix: services.config.tailnetSuffix,
    });
    if (!validation.valid) {
      res.status(400).json({
        error: validation.reason ?? 'Invalid private HNMO Bridge URL.',
      });
      return;
    }

    const ok = await verifyStepUp(services, req, res, {
      action: 'oci:account_write',
      targetType: 'hnmo_link',
      targetId: instance.id,
      targetName: instance.displayName,
    });
    if (!ok) return;

    const hostToken =
      typeof body.hostToken === 'string' ? body.hostToken.trim() : undefined;
    const enabled =
      typeof body.enabled === 'boolean' ? body.enabled : undefined;

    try {
      const link = services.repos.hnmoLinks.upsertLink({
        instanceId: instance.id,
        bridgeBaseUrl,
        hostToken,
        enabled,
        allowedTailnetSuffix: services.config.tailnetSuffix,
      });

      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'hnmo.link_upsert',
        targetType: 'hnmo_link',
        targetId: instance.id,
        outcome: 'success',
        details: {
          bridgeBaseUrl: link.bridgeBaseUrl,
          enabled: link.enabled,
          rotatedToken: Boolean(hostToken),
        },
      });

      res.json({ link });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed to save HNMO link.',
      });
    }
  });

  router.post(
    '/links',
    requireAuth(services),
    requireRole(services, 'oci:account_write'),
    upsertLinkHandler,
  );

  router.post(
    '/:instanceId/link',
    requireAuth(services),
    requireRole(services, 'oci:account_write'),
    upsertLinkHandler,
  );

  const deleteLinkHandler = asyncRoute(async (req: Request, res: Response) => {
    const auth = (req as RequestWithAuth).auth!;
    const instanceId = getParam(req, 'instanceId');
    const instance = services.repos.instances.getInstanceById(instanceId);
    const existing = services.repos.hnmoLinks.getLinkByInstanceId(instanceId);
    if (!existing) {
      res.status(404).json({ error: 'HNMO link not found.' });
      return;
    }

    const ok = await verifyStepUp(services, req, res, {
      action: 'oci:account_write',
      targetType: 'hnmo_link',
      targetId: instanceId,
      targetName: instance?.displayName ?? instanceId,
    });
    if (!ok) return;

    services.repos.hnmoLinks.deleteLink(instanceId);
    services.repos.audit.log({
      actorUserId: auth.user.id,
      actorLoginName: auth.user.loginName,
      actorRole: auth.user.role,
      sourceIp: auth.sourceIp,
      operation: 'hnmo.link_delete',
      targetType: 'hnmo_link',
      targetId: instanceId,
      outcome: 'success',
    });

    res.json({ ok: true });
  });

  router.delete(
    '/links/:instanceId',
    requireAuth(services),
    requireRole(services, 'oci:account_write'),
    deleteLinkHandler,
  );

  router.delete(
    '/:instanceId/link',
    requireAuth(services),
    requireRole(services, 'oci:account_write'),
    deleteLinkHandler,
  );

  router.post(
    '/:instanceId/poll',
    requireAuth(services),
    requireRole(services, 'hnmo:control_safe'),
    asyncRoute(async (req, res) => {
      const instanceId = getParam(req, 'instanceId');
      const instance = services.repos.instances.getInstanceById(instanceId);
      if (!instance) {
        res.status(404).json({ error: 'Instance not found.' });
        return;
      }

      const creds = services.repos.hnmoLinks.getDecryptedHostToken(instanceId);
      if (!creds) {
        res.status(404).json({ error: 'No HNMO Bridge link configured for this instance.' });
        return;
      }

      const mockMode = isMockBridgeAccount(services, instance.oracleAccountId);
      try {
        const status = await services.hnmoBridge.getStatus({
          bridgeBaseUrl: creds.bridgeBaseUrl,
          hostToken: creds.hostToken,
          mockMode,
        });
        services.repos.hnmoLinks.updatePollResult(instanceId, status, null);
        await services.alertEngine.evaluateHnmoAlerts(instance, status);
        res.json({
          link: services.repos.hnmoLinks.getLinkByInstanceId(instanceId),
        });
      } catch (err) {
        const errMsg = err instanceof Error ? err.message : String(err);
        services.repos.hnmoLinks.updatePollResult(instanceId, null, errMsg);
        handleBridgeError(res, err);
      }
    }),
  );

  router.post(
    '/:instanceId/action',
    requireAuth(services),
    requireRole(services, 'hnmo:control_safe'),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const instanceId = getParam(req, 'instanceId');
      const instance = services.repos.instances.getInstanceById(instanceId);
      if (!instance) {
        res.status(404).json({ error: 'Instance not found.' });
        return;
      }

      const creds = services.repos.hnmoLinks.getDecryptedHostToken(instanceId);
      if (!creds || !creds.enabled) {
        res.status(404).json({ error: 'Enabled HNMO Bridge link not found for instance.' });
        return;
      }

      const body = (req.body ?? {}) as {
        action?: unknown;
        season?: unknown;
        payload?: Record<string, unknown>;
      };
      const action = typeof body.action === 'string' ? body.action.trim().toLowerCase() : '';
      const season = typeof body.season === 'string' ? body.season.trim() : '';
      const payload =
        body.payload && typeof body.payload === 'object' ? body.payload : {};

      if (!action) {
        res.status(400).json({ error: 'action is required.' });
        return;
      }

      const isDestructive = DESTRUCTIVE_HNMO_ACTIONS.has(action);
      if (isDestructive) {
        if (!canPerform(auth.user.role, 'hnmo:control_destructive')) {
          services.repos.audit.log({
            actorUserId: auth.user.id,
            actorLoginName: auth.user.loginName,
            actorRole: auth.user.role,
            sourceIp: auth.sourceIp,
            operation: 'hnmo:control_destructive',
            targetType: 'hnmo_link',
            targetId: instanceId,
            outcome: 'denied',
            details: { action, reason: 'insufficient_role' },
          });
          res.status(403).json({
            error: 'Administrator role required for destructive HNMO operations.',
          });
          return;
        }
        const ok = await verifyStepUp(services, req, res, {
          action: 'hnmo:control_destructive',
          targetType: 'hnmo_link',
          targetId: instanceId,
          targetName: instance.displayName,
        });
        if (!ok) return;
      }

      const target = {
        bridgeBaseUrl: creds.bridgeBaseUrl,
        hostToken: creds.hostToken,
        mockMode: isMockBridgeAccount(services, instance.oracleAccountId),
      };

      try {
        let result: Record<string, unknown> = {};
        if (
          action === 'realm:start' ||
          action === 'realm:stop' ||
          action === 'realm:restart' ||
          action === 'start' ||
          action === 'stop' ||
          action === 'restart'
        ) {
          const realmAction = (
            action.includes(':') ? action.split(':')[1] : action
          ) as HnmoRealmAction;
          if (!season) {
            res.status(400).json({ error: 'season is required for realm control.' });
            return;
          }
          result = await services.hnmoBridge.controlRealm(target, season, realmAction);
        } else if (action === 'backup') {
          result = await services.hnmoBridge.triggerBackup(target, {
            includeDatabase: payload.includeDatabase !== false,
            note: typeof payload.note === 'string' ? payload.note : undefined,
          });
        } else if (action === 'restore') {
          const fileName =
            typeof payload.fileName === 'string' ? payload.fileName.trim() : '';
          result = await services.hnmoBridge.triggerRestore(target, {
            fileName,
            restoreDatabase: Boolean(payload.restoreDatabase),
          });
        } else if (action === 'maintenance') {
          result = await services.hnmoBridge.setMaintenance(target, {
            enabled: Boolean(payload.enabled),
            message:
              typeof payload.message === 'string' ? payload.message : undefined,
          });
        } else if (action === 'weekend-boost') {
          result = await services.hnmoBridge.setWeekendBoost(target, {
            enabled: Boolean(payload.enabled),
            multiplier:
              typeof payload.multiplier === 'number'
                ? payload.multiplier
                : undefined,
          });
        } else if (action === 'restart-countdown') {
          const delaySeconds = Number(payload.delaySeconds ?? 60);
          result = await services.hnmoBridge.startRestartCountdown(target, {
            delaySeconds,
            reason: typeof payload.reason === 'string' ? payload.reason : undefined,
          });
        } else if (action === 'restart-countdown:cancel') {
          result = await services.hnmoBridge.cancelRestartCountdown(target);
        } else if (action === 'logs') {
          result = await services.hnmoBridge.getLogs(target, {
            lines: typeof payload.lines === 'number' ? payload.lines : 100,
            source: typeof payload.source === 'string' ? payload.source : undefined,
            season: season || undefined,
          });
        } else if (action === 'summary') {
          result = await services.hnmoBridge.getHostWindowSummary(target);
        } else if (action === 'update-check') {
          result = await services.hnmoBridge.checkUpdate(target, true);
        } else if (action === 'update') {
          result = await services.hnmoBridge.triggerUpdate(target);
        } else if (action === 'emergency-lock') {
          result = await services.hnmoBridge.emergencyLock(target);
        } else {
          res.status(400).json({ error: `Unsupported HNMO action "${action}".` });
          return;
        }

        const refreshedStatus = await services.hnmoBridge
          .getStatus(target)
          .catch(() => null);
        if (refreshedStatus) {
          services.repos.hnmoLinks.updatePollResult(
            instanceId,
            refreshedStatus,
            null,
          );
        }

        services.repos.audit.log({
          actorUserId: auth.user.id,
          actorLoginName: auth.user.loginName,
          actorRole: auth.user.role,
          sourceIp: auth.sourceIp,
          operation: isDestructive ? 'hnmo:control_destructive' : 'hnmo:control_safe',
          targetType: 'hnmo_link',
          targetId: instanceId,
          outcome: 'success',
          details: { action, season: season || undefined },
        });

        res.json({
          ok: true,
          ...result,
          ...(refreshedStatus ? { status: refreshedStatus } : {}),
        });
      } catch (err) {
        services.repos.audit.log({
          actorUserId: auth.user.id,
          actorLoginName: auth.user.loginName,
          actorRole: auth.user.role,
          sourceIp: auth.sourceIp,
          operation: isDestructive ? 'hnmo:control_destructive' : 'hnmo:control_safe',
          targetType: 'hnmo_link',
          targetId: instanceId,
          outcome: 'failed',
          details: {
            action,
            error: err instanceof Error ? err.message : String(err),
          },
        });
        handleBridgeError(res, err);
      }
    }),
  );

  router.post(
    '/:instanceId/backup',
    requireAuth(services),
    requireRole(services, 'hnmo:control_safe'),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const instanceId = getParam(req, 'instanceId');
      const instance = services.repos.instances.getInstanceById(instanceId);
      if (!instance) {
        res.status(404).json({ error: 'Instance not found.' });
        return;
      }

      const creds = services.repos.hnmoLinks.getDecryptedHostToken(instanceId);
      if (!creds || !creds.enabled) {
        res.status(404).json({ error: 'Enabled HNMO Bridge link not found.' });
        return;
      }

      try {
        const result = await services.hnmoBridge.triggerBackup(
          {
            bridgeBaseUrl: creds.bridgeBaseUrl,
            hostToken: creds.hostToken,
            mockMode: isMockBridgeAccount(services, instance.oracleAccountId),
          },
          { includeDatabase: true },
        );

        const backupObj = result.backup as { fileName?: unknown } | undefined;
        const fileName =
          typeof result.fileName === 'string'
            ? result.fileName
            : typeof backupObj?.fileName === 'string'
              ? backupObj.fileName
              : undefined;

        services.repos.audit.log({
          actorUserId: auth.user.id,
          actorLoginName: auth.user.loginName,
          actorRole: auth.user.role,
          sourceIp: auth.sourceIp,
          operation: 'hnmo:control_safe',
          targetType: 'hnmo_link',
          targetId: instanceId,
          outcome: 'success',
          details: { action: 'backup', fileName },
        });

        res.json({ ok: true, fileName, ...result });
      } catch (err) {
        handleBridgeError(res, err);
      }
    }),
  );

  router.post(
    '/:instanceId/ack-crash',
    requireAuth(services),
    requireRole(services, 'hnmo:control_safe'),
    asyncRoute((req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const instanceId = getParam(req, 'instanceId');
      const instance = services.repos.instances.getInstanceById(instanceId);
      if (!instance) {
        res.status(404).json({ error: 'Instance not found.' });
        return;
      }

      const unacked = services.repos.alerts.listAlerts({
        unacknowledgedOnly: true,
        instanceId,
        limit: 100,
      });
      for (const alert of unacked) {
        if (alert.category === 'hnmo_crash_loop') {
          services.repos.alerts.acknowledgeAlert(alert.id, auth.user.loginName);
        }
      }

      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'hnmo:control_safe',
        targetType: 'hnmo_link',
        targetId: instanceId,
        outcome: 'success',
        details: { action: 'ack-crash' },
      });

      res.json({ ok: true });
    }),
  );

  return router;
}
