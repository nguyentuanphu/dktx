import { Router, type Request, type Response } from 'express';
import {
  canPerform,
  extractHnmoPairingCode,
  validatePrivateBridgeUrl,
  type StepUpProof,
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
  'host:restart',
  'restart-countdown',
  'maintenance',
  'update',
  'emergency-lock',
]);

function isDestructiveHnmoAction(action: string, season: string): boolean {
  if (action === 'restart' && !season) {
    return true;
  }
  return DESTRUCTIVE_HNMO_ACTIONS.has(action);
}

function isMockBridgeAccount(
  services: AppServices,
  oracleAccountId: string,
): boolean {
  const account = services.repos.oracleAccounts.getAccountById(oracleAccountId);
  return account?.providerMode === 'sandbox_mock';
}

function resolveConfirmText(
  payload: Record<string, unknown>,
  rawBody: unknown,
): string | undefined {
  if (typeof payload.confirmText === 'string' && payload.confirmText.trim()) {
    return payload.confirmText.trim();
  }
  const bodyObj =
    rawBody && typeof rawBody === 'object'
      ? (rawBody as { stepUp?: StepUpProof })
      : undefined;
  const typed = bodyObj?.stepUp?.typedConfirmation;
  return typeof typed === 'string' && typed.trim() ? typed.trim() : undefined;
}

function handleBridgeError(res: Response, err: unknown): void {
  if (err instanceof HnmoBridgeError) {
    let status = 502;
    if (err.code === 'INVALID_BRIDGE_URL' || err.code === 'INVALID_ARGUMENT') {
      status = 400;
    } else if (err.statusCode === 400 || err.statusCode === 404 || err.statusCode === 409 || err.statusCode === 413 || err.statusCode === 429) {
      status = err.statusCode;
    } else if (err.statusCode === 401 || err.statusCode === 403) {
      status = 403;
    }
    res.status(status).json({
      error: err.message,
      code: err.code,
      ...(err.bridgeErrorCode ? { bridgeErrorCode: err.bridgeErrorCode } : {}),
      ...(err.messageVi ? { messageVi: err.messageVi } : {}),
      ...(err.errorDetails ? { details: err.errorDetails } : {}),
    });
    return;
  }
  const msg = err instanceof Error ? err.message : 'HNMO Bridge request failed.';
  res.status(502).json({ error: msg });
}

/**
 * Private-mesh HNMO Bridge v2 pairing, polling, and game-host control routes mounted at `/api/hnmo`.
 * All Bridge traffic uses `Authorization: Bearer <pairedDeviceToken>` over private mesh endpoints.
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

  /**
   * Pairs this HVR control plane with a remote HNMO Bridge host using a one-time pairing
   * code or `hnmo-pair://<code>` QR payload (`POST /api/control/pairing/redeem`).
   */
  const pairLinkHandler = asyncRoute(async (req: Request, res: Response) => {
    const auth = (req as RequestWithAuth).auth!;
    const body = (req.body ?? {}) as {
      instanceId?: unknown;
      bridgeBaseUrl?: unknown;
      pairingCode?: unknown;
      code?: unknown;
      deviceName?: unknown;
      name?: unknown;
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

    const rawCode =
      typeof body.pairingCode === 'string'
        ? body.pairingCode
        : typeof body.code === 'string'
          ? body.code
          : '';
    const pairingCode = extractHnmoPairingCode(rawCode);
    if (!pairingCode) {
      res.status(400).json({ error: 'pairingCode (or QR payload) is required.' });
      return;
    }

    const deviceNameRaw =
      typeof body.deviceName === 'string'
        ? body.deviceName.trim()
        : typeof body.name === 'string'
          ? body.name.trim()
          : '';
    const deviceName = deviceNameRaw || `HVR Control Plane (${instance.displayName})`;

    const ok = await verifyStepUp(services, req, res, {
      action: 'oci:account_write',
      targetType: 'hnmo_link',
      targetId: instance.id,
      targetName: instance.displayName,
    });
    if (!ok) return;

    const mockMode = isMockBridgeAccount(services, instance.oracleAccountId);
    try {
      const redeemed = await services.hnmoBridge.redeemPairing(
        bridgeBaseUrl,
        { code: pairingCode, name: deviceName },
        mockMode,
      );

      const link = services.repos.hnmoLinks.upsertPairedLink({
        instanceId: instance.id,
        bridgeBaseUrl,
        bearerToken: redeemed.token,
        pairedDeviceId: redeemed.deviceId,
        pairedDeviceName: redeemed.name,
        pairedRole: redeemed.role,
        enabled: typeof body.enabled === 'boolean' ? body.enabled : true,
        allowedTailnetSuffix: services.config.tailnetSuffix,
      });

      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'hnmo.device_paired',
        targetType: 'hnmo_link',
        targetId: instance.id,
        outcome: 'success',
        details: {
          bridgeBaseUrl: link.bridgeBaseUrl,
          deviceId: redeemed.deviceId,
          deviceName: redeemed.name,
          role: redeemed.role,
        },
      });

      res.json({
        link,
        device: {
          deviceId: redeemed.deviceId,
          name: redeemed.name,
          role: redeemed.role,
          createdUtc: redeemed.createdUtc,
        },
      });
    } catch (err) {
      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'hnmo.device_paired',
        targetType: 'hnmo_link',
        targetId: instance.id,
        outcome: 'failed',
        details: {
          bridgeBaseUrl,
          error: err instanceof Error ? err.message : String(err),
        },
      });
      handleBridgeError(res, err);
    }
  });

  router.post(
    '/pair',
    requireAuth(services),
    requireRole(services, 'oci:account_write'),
    pairLinkHandler,
  );

  router.post(
    '/:instanceId/pair',
    requireAuth(services),
    requireRole(services, 'oci:account_write'),
    pairLinkHandler,
  );

  const upsertLinkHandler = asyncRoute(async (req: Request, res: Response) => {
    const auth = (req as RequestWithAuth).auth!;
    const body = (req.body ?? {}) as {
      instanceId?: unknown;
      bridgeBaseUrl?: unknown;
      pairingCode?: unknown;
      deviceName?: unknown;
      hostToken?: unknown;
      enabled?: unknown;
    };

    if (typeof body.hostToken === 'string' && body.hostToken.trim().length > 0) {
      res.status(400).json({
        error:
          'Legacy Host Token authentication was removed in Control API v2. Pair with a one-time pairingCode via POST /api/hnmo/pair.',
      });
      return;
    }

    if (typeof body.pairingCode === 'string' && body.pairingCode.trim().length > 0) {
      await pairLinkHandler(req, res, () => {});
      return;
    }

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

    const existing = services.repos.hnmoLinks.getLinkByInstanceId(instanceId);
    if (!existing) {
      res.status(400).json({
        error:
          'This instance is not paired with HNMO yet. Call POST /api/hnmo/:instanceId/pair with a pairing code.',
      });
      return;
    }

    const bridgeBaseUrl =
      typeof body.bridgeBaseUrl === 'string' ? body.bridgeBaseUrl.trim() : existing.bridgeBaseUrl;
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

    const enabled =
      typeof body.enabled === 'boolean' ? body.enabled : undefined;

    try {
      const link = services.repos.hnmoLinks.upsertLink({
        instanceId: instance.id,
        bridgeBaseUrl,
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
        },
      });

      res.json({ link });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed to update HNMO link.',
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

      const creds = services.repos.hnmoLinks.getDecryptedCredentials(instanceId);
      if (!creds) {
        res.status(404).json({ error: 'No HNMO Bridge link configured for this instance.' });
        return;
      }

      const mockMode = isMockBridgeAccount(services, instance.oracleAccountId);
      try {
        const status = await services.hnmoBridge.getStatus({
          bridgeBaseUrl: creds.bridgeBaseUrl,
          bearerToken: creds.bearerToken,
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

  router.get(
    '/:instanceId/players',
    requireAuth(services),
    requireRole(services, 'fleet:read'),
    asyncRoute(async (req, res) => {
      const instanceId = getParam(req, 'instanceId');
      const instance = services.repos.instances.getInstanceById(instanceId);
      if (!instance) {
        res.status(404).json({ error: 'Instance not found.' });
        return;
      }

      const creds = services.repos.hnmoLinks.getDecryptedCredentials(instanceId);
      if (!creds || !creds.enabled) {
        res.status(404).json({ error: 'Enabled HNMO Bridge link not found for instance.' });
        return;
      }

      const realm = typeof req.query.realm === 'string' ? req.query.realm.trim() : undefined;
      try {
        const result = await services.hnmoBridge.getPlayers(
          {
            bridgeBaseUrl: creds.bridgeBaseUrl,
            bearerToken: creds.bearerToken,
            mockMode: isMockBridgeAccount(services, instance.oracleAccountId),
          },
          realm,
        );
        res.json(result);
      } catch (err) {
        handleBridgeError(res, err);
      }
    }),
  );

  router.get(
    '/:instanceId/backups',
    requireAuth(services),
    requireRole(services, 'fleet:read'),
    asyncRoute(async (req, res) => {
      const instanceId = getParam(req, 'instanceId');
      const instance = services.repos.instances.getInstanceById(instanceId);
      if (!instance) {
        res.status(404).json({ error: 'Instance not found.' });
        return;
      }

      const creds = services.repos.hnmoLinks.getDecryptedCredentials(instanceId);
      if (!creds || !creds.enabled) {
        res.status(404).json({ error: 'Enabled HNMO Bridge link not found for instance.' });
        return;
      }

      try {
        const result = await services.hnmoBridge.getBackups({
          bridgeBaseUrl: creds.bridgeBaseUrl,
          bearerToken: creds.bearerToken,
          mockMode: isMockBridgeAccount(services, instance.oracleAccountId),
        });
        res.json(result);
      } catch (err) {
        handleBridgeError(res, err);
      }
    }),
  );

  router.post(
    '/:instanceId/backups/:fileName/download',
    requireAuth(services),
    requireRole(services, 'hnmo:control_destructive'),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const instanceId = getParam(req, 'instanceId');
      const fileName = getParam(req, 'fileName');
      const instance = services.repos.instances.getInstanceById(instanceId);
      if (!instance) {
        res.status(404).json({ error: 'Instance not found.' });
        return;
      }

      const creds = services.repos.hnmoLinks.getDecryptedCredentials(instanceId);
      if (!creds || !creds.enabled) {
        res.status(404).json({ error: 'Enabled HNMO Bridge link not found for instance.' });
        return;
      }

      const ok = await verifyStepUp(services, req, res, {
        action: 'hnmo:control_destructive',
        targetType: 'hnmo_link',
        targetId: instanceId,
        targetName: instance.displayName,
      });
      if (!ok) return;

      try {
        const archive = await services.hnmoBridge.downloadBackup(
          {
            bridgeBaseUrl: creds.bridgeBaseUrl,
            bearerToken: creds.bearerToken,
            mockMode: isMockBridgeAccount(services, instance.oracleAccountId),
          },
          fileName,
        );

        services.repos.audit.log({
          actorUserId: auth.user.id,
          actorLoginName: auth.user.loginName,
          actorRole: auth.user.role,
          sourceIp: auth.sourceIp,
          operation: 'hnmo:backup_download',
          targetType: 'hnmo_link',
          targetId: instanceId,
          outcome: 'success',
          details: { fileName: archive.fileName, bytes: archive.data.byteLength },
        });

        res.setHeader('Content-Type', archive.contentType);
        res.setHeader(
          'Content-Disposition',
          `attachment; filename="${archive.fileName.replace(/["\\r\\n]/g, '')}"`,
        );
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.send(archive.data);
      } catch (err) {
        handleBridgeError(res, err);
      }
    }),
  );

  router.get(
    '/:instanceId/operations/:operationId',
    requireAuth(services),
    requireRole(services, 'fleet:read'),
    asyncRoute(async (req, res) => {
      const instanceId = getParam(req, 'instanceId');
      const operationId = getParam(req, 'operationId');
      const instance = services.repos.instances.getInstanceById(instanceId);
      if (!instance) {
        res.status(404).json({ error: 'Instance not found.' });
        return;
      }

      const creds = services.repos.hnmoLinks.getDecryptedCredentials(instanceId);
      if (!creds || !creds.enabled) {
        res.status(404).json({ error: 'Enabled HNMO Bridge link not found for instance.' });
        return;
      }

      try {
        const result = await services.hnmoBridge.getOperationStatus(
          {
            bridgeBaseUrl: creds.bridgeBaseUrl,
            bearerToken: creds.bearerToken,
            mockMode: isMockBridgeAccount(services, instance.oracleAccountId),
          },
          operationId,
        );
        res.json(result);
      } catch (err) {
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

      const creds = services.repos.hnmoLinks.getDecryptedCredentials(instanceId);
      if (!creds || !creds.enabled) {
        res.status(404).json({ error: 'Enabled HNMO Bridge link not found for instance.' });
        return;
      }

      const body = (req.body ?? {}) as {
        action?: unknown;
        season?: unknown;
        realm?: unknown;
        payload?: Record<string, unknown>;
      };
      const action = typeof body.action === 'string' ? body.action.trim().toLowerCase() : '';
      const season =
        typeof body.realm === 'string' && body.realm.trim()
          ? body.realm.trim()
          : typeof body.season === 'string'
            ? body.season.trim()
            : '';
      const payload =
        body.payload && typeof body.payload === 'object' ? body.payload : {};

      if (!action) {
        res.status(400).json({ error: 'action is required.' });
        return;
      }

      const isDestructive = isDestructiveHnmoAction(action, season);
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
        bearerToken: creds.bearerToken,
        mockMode: isMockBridgeAccount(services, instance.oracleAccountId),
      };

      const confirmText = resolveConfirmText(payload, req.body);

      try {
        let result: unknown = {};
        if (
          action === 'host:restart' ||
          (action === 'restart' && !season)
        ) {
          result = await services.hnmoBridge.restartHost(target, {
            confirmText,
            confirm: payload.confirm === false ? false : true,
          });
        } else if (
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
            res.status(400).json({ error: 'realm is required for realm control.' });
            return;
          }
          result = await services.hnmoBridge.controlRealm(target, season, realmAction);
        } else if (action === 'backup') {
          result = await services.hnmoBridge.triggerBackup(target, {
            includeDatabase: payload.includeDatabase !== false,
            note: typeof payload.note === 'string' ? payload.note : undefined,
          });
        } else if (action === 'backups') {
          result = await services.hnmoBridge.getBackups(target);
        } else if (action === 'players') {
          result = await services.hnmoBridge.getPlayers(target, season || undefined);
        } else if (action === 'restore') {
          const fileName =
            typeof payload.fileName === 'string' ? payload.fileName.trim() : '';
          result = await services.hnmoBridge.triggerRestore(target, {
            fileName,
            restoreDatabase: Boolean(payload.restoreDatabase),
            confirmText,
          });
        } else if (action === 'maintenance') {
          result = await services.hnmoBridge.setMaintenance(target, {
            enabled: Boolean(payload.enabled),
          });
        } else if (action === 'weekend-boost') {
          result = await services.hnmoBridge.setWeekendBoost(target, {
            enabled: Boolean(payload.enabled),
          });
        } else if (action === 'restart-countdown') {
          result = await services.hnmoBridge.startRestartCountdown(target, {
            minutes: typeof payload.minutes === 'number' ? payload.minutes : undefined,
            delaySeconds:
              typeof payload.delaySeconds === 'number' ? payload.delaySeconds : undefined,
          });
        } else if (action === 'restart-countdown:cancel') {
          result = await services.hnmoBridge.cancelRestartCountdown(target);
        } else if (action === 'logs') {
          result = await services.hnmoBridge.getLogs(target, {
            lines: typeof payload.lines === 'number' ? payload.lines : 100,
            realm: typeof payload.realm === 'string' ? payload.realm : season || 'all',
            file:
              typeof payload.file === 'string'
                ? payload.file
                : typeof payload.source === 'string'
                  ? payload.source
                  : undefined,
            q: typeof payload.q === 'string' ? payload.q : undefined,
          });
        } else if (action === 'summary') {
          const st = await services.hnmoBridge.getStatus(target);
          result = { apiVersion: 'v2', status: st };
        } else if (action === 'update-check') {
          result = await services.hnmoBridge.checkUpdate(target, true);
        } else if (action === 'update') {
          result = await services.hnmoBridge.triggerUpdate(target);
        } else if (action === 'emergency-lock') {
          result = await services.hnmoBridge.emergencyLock(target, {
            confirmText,
          });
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
          details: { action, realm: season || undefined },
        });

        res.json({
          ok: true,
          ...(result && typeof result === 'object' ? (result as Record<string, unknown>) : {}),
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

      const creds = services.repos.hnmoLinks.getDecryptedCredentials(instanceId);
      if (!creds || !creds.enabled) {
        res.status(404).json({ error: 'Enabled HNMO Bridge link not found.' });
        return;
      }

      try {
        const result = await services.hnmoBridge.triggerBackup(
          {
            bridgeBaseUrl: creds.bridgeBaseUrl,
            bearerToken: creds.bearerToken,
            mockMode: isMockBridgeAccount(services, instance.oracleAccountId),
          },
          { includeDatabase: true },
        );

        const fileName = result.backup?.fileName;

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

        res.json({ fileName, ...result });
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
