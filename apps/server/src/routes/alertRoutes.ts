import { randomUUID } from 'node:crypto';
import { Router } from 'express';
import {
  canPerform,
  type AlertItem,
  type AlertRuleConfig,
  type AlertSeverity,
} from '@dktx/shared';
import {
  asyncRoute,
  getParam,
  requireAuth,
  requireRole,
  verifyStepUp,
  type AppServices,
  type RequestWithAuth,
} from './middleware.js';

const VALID_SEVERITIES = new Set<AlertSeverity>(['info', 'warning', 'critical']);

function parsePositiveNumber(val: unknown): number | undefined {
  if (typeof val !== 'number' || !Number.isFinite(val) || val < 0) {
    return undefined;
  }
  return val;
}

/**
 * Alerts, Alert Rules, and Web Push VAPID Subscription routes (`/api/alerts`, `/api/push`).
 */
export function createAlertPushRouter(services: AppServices): Router {
  const router = Router();

  router.get(
    '/alerts',
    requireAuth(services),
    requireRole(services, 'fleet:read'),
    asyncRoute((req, res) => {
      const includeAcknowledged = req.query.includeAcknowledged !== 'false';
      const rawSeverity =
        typeof req.query.severity === 'string' ? req.query.severity.trim() : '';
      const severity =
        rawSeverity && VALID_SEVERITIES.has(rawSeverity as AlertSeverity)
          ? (rawSeverity as AlertSeverity)
          : undefined;
      const instanceId =
        typeof req.query.instanceId === 'string' && req.query.instanceId.trim()
          ? req.query.instanceId.trim()
          : undefined;
      const rawLimit = Number(req.query.limit ?? 100);
      const limit = Number.isFinite(rawLimit) ? rawLimit : 100;

      const alerts = services.repos.alerts.listAlerts({
        unacknowledgedOnly: !includeAcknowledged,
        severity,
        instanceId,
        limit,
      });
      res.json({ alerts });
    }),
  );

  router.get(
    '/alerts/rules',
    requireAuth(services),
    requireRole(services, 'fleet:read'),
    asyncRoute((_req, res) => {
      res.json(services.repos.alerts.getAlertRules());
    }),
  );

  router.put(
    '/alerts/rules',
    requireAuth(services),
    requireRole(services, 'oci:account_write'),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const body = (req.body ?? {}) as Record<string, unknown>;

      if (body.stepUp !== undefined) {
        const ok = await verifyStepUp(services, req, res, {
          action: 'users:manage',
          targetType: 'alert_rules',
          targetId: 'default',
        });
        if (!ok) return;
      }

      const patch: Partial<AlertRuleConfig> = {};
      const cpu = parsePositiveNumber(body.cpuHighPercent);
      if (cpu !== undefined) patch.cpuHighPercent = Math.min(100, cpu);
      const mem = parsePositiveNumber(body.memoryHighPercent);
      if (mem !== undefined) patch.memoryHighPercent = Math.min(100, mem);
      const disk = parsePositiveNumber(body.diskAlmostFullPercent);
      if (disk !== undefined) patch.diskAlmostFullPercent = Math.min(100, disk);
      const cost = parsePositiveNumber(body.unusualDailyCostUsd);
      if (cost !== undefined) patch.unusualDailyCostUsd = cost;
      const freeTier = parsePositiveNumber(body.freeTierWarningPercent);
      if (freeTier !== undefined) patch.freeTierWarningPercent = Math.min(100, freeTier);
      const certDays = parsePositiveNumber(body.certExpiryWarningDays);
      if (certDays !== undefined) patch.certExpiryWarningDays = Math.floor(certDays);
      const stale = parsePositiveNumber(body.heartbeatStaleSeconds);
      if (stale !== undefined) patch.heartbeatStaleSeconds = Math.floor(stale);

      const updated = services.repos.alerts.updateAlertRules(
        patch,
        auth.user.loginName,
      );

      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'alerts.rules_update',
        targetType: 'alert_rules',
        targetId: 'default',
        outcome: 'success',
        details: updated,
      });

      res.json(updated);
    }),
  );

  router.post(
    '/alerts/:id/ack',
    requireAuth(services),
    requireRole(services, 'alerts:ack'),
    asyncRoute((req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const id = getParam(req, 'id');
      const existing = services.repos.alerts.getAlertById(id);
      if (!existing) {
        res.status(404).json({ error: 'Alert not found.' });
        return;
      }

      const alert = services.repos.alerts.acknowledgeAlert(
        id,
        auth.user.loginName,
      )!;
      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'alerts:ack',
        targetType: 'alert',
        targetId: id,
        outcome: 'success',
        details: { category: alert.category, title: alert.title },
      });

      res.json({ alert });
    }),
  );

  router.get(
    '/push/vapid-public-key',
    requireAuth(services),
    requireRole(services, 'fleet:read'),
    asyncRoute((_req, res) => {
      res.json({
        publicKey: services.alertEngine.getVapidPublicKey(),
        enabled: true,
      });
    }),
  );

  router.post(
    '/push/subscribe',
    requireAuth(services),
    requireRole(services, 'fleet:read'),
    asyncRoute((req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const body = (req.body ?? {}) as {
        subscription?: {
          endpoint?: unknown;
          keys?: { p256dh?: unknown; auth?: unknown };
        };
        deviceLabel?: unknown;
      };

      const sub = body.subscription;
      const endpoint = typeof sub?.endpoint === 'string' ? sub.endpoint.trim() : '';
      const p256dh = typeof sub?.keys?.p256dh === 'string' ? sub.keys.p256dh.trim() : '';
      const authKey = typeof sub?.keys?.auth === 'string' ? sub.keys.auth.trim() : '';

      if (!endpoint || !p256dh || !authKey) {
        res.status(400).json({
          error: 'Valid Web Push subscription with endpoint, keys.p256dh, and keys.auth is required.',
        });
        return;
      }

      let parsedEndpoint: URL;
      try {
        parsedEndpoint = new URL(endpoint);
      } catch {
        res.status(400).json({ error: 'Invalid Web Push endpoint URL.' });
        return;
      }
      if (parsedEndpoint.protocol !== 'https:') {
        res.status(400).json({ error: 'Web Push endpoint must use https://.' });
        return;
      }

      const ua =
        typeof body.deviceLabel === 'string' && body.deviceLabel.trim()
          ? body.deviceLabel.trim().slice(0, 120)
          : typeof req.headers['user-agent'] === 'string'
            ? req.headers['user-agent'].slice(0, 200)
            : '';

      services.repos.pushSubscriptions.upsert({
        userId: auth.user.id,
        endpoint: parsedEndpoint.toString(),
        p256dh,
        auth: authKey,
        userAgent: ua,
      });

      res.json({ ok: true });
    }),
  );

  router.post(
    '/push/unsubscribe',
    requireAuth(services),
    requireRole(services, 'fleet:read'),
    asyncRoute((req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const body = (req.body ?? {}) as { endpoint?: unknown };
      const endpoint = typeof body.endpoint === 'string' ? body.endpoint.trim() : '';
      if (!endpoint) {
        res.status(400).json({ error: 'endpoint is required.' });
        return;
      }

      const isAdmin = canPerform(auth.user.role, 'users:manage');
      services.repos.pushSubscriptions.deleteByEndpoint(
        endpoint,
        isAdmin ? undefined : auth.user.id,
      );
      res.json({ ok: true });
    }),
  );

  router.post(
    '/push/test',
    requireAuth(services),
    requireRole(services, 'alerts:ack'),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const testAlert: AlertItem = {
        id: randomUUID(),
        category: 'high_cpu',
        severity: 'info',
        oracleAccountId: null,
        instanceId: null,
        instanceName: null,
        title: 'dktx Web Push Test',
        message: `Push notification test triggered by ${auth.user.loginName}.`,
        metricValue: null,
        thresholdValue: null,
        createdAt: new Date().toISOString(),
        acknowledgedAt: null,
        acknowledgedBy: null,
      };
      const result = await services.alertEngine.sendPushToSubscribers(testAlert);
      res.json({ ok: true, sentCount: result.sent });
    }),
  );

  return router;
}
