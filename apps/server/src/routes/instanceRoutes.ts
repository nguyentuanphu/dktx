import { Router } from 'express';
import {
  hasRole,
  isPrivateMeshHost,
  type HelperRdpLaunchRequest,
  type InstancePowerAction,
  type VolumeBackupSummary,
} from '@dktx/shared';
import { createOciProvider } from '../oci/provider.js';
import { checkTlsCertExpiry } from '../services/alertEngine.js';
import {
  asyncRoute,
  getParam,
  requireAuth,
  requireRole,
  sanitizeInstance,
  verifyStepUp,
  type AppServices,
  type RequestWithAuth,
} from './middleware.js';

const VALID_POWER_ACTIONS = new Set<InstancePowerAction>([
  'START',
  'STOP',
  'SOFTSTOP',
  'RESET',
  'SOFTRESET',
]);

const SAFE_USERNAME_RE = /^[a-zA-Z0-9._\\-]{1,64}$/;
const DISALLOWED_RDP_CHARS_RE = /[\r\n\0:;"<>|]/;

function parseRangeSinceIso(rangeRaw: unknown): string | undefined {
  if (typeof rangeRaw !== 'string' || !rangeRaw.trim()) return undefined;
  const r = rangeRaw.trim().toLowerCase();
  const hoursMap: Record<string, number> = {
    '1h': 1,
    '6h': 6,
    '12h': 12,
    '24h': 24,
    '7d': 24 * 7,
    '30d': 24 * 30,
  };
  const hours = hoursMap[r];
  if (!hours) return undefined;
  return new Date(Date.now() - hours * 3_600_000).toISOString();
}

function selectPrivateMeshHost(instance: {
  tailscaleIp: string | null;
  tailscaleHostname: string | null;
  privateIp: string | null;
}): string | null {
  for (const candidate of [
    instance.tailscaleIp,
    instance.tailscaleHostname,
    instance.privateIp,
  ]) {
    if (candidate && isPrivateMeshHost(candidate, false)) {
      return candidate.trim();
    }
  }
  return null;
}

function sanitizeRdpText(
  value: string,
  fieldName: string,
  allowBackslash: boolean,
): string | null {
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > 128) return null;
  if (DISALLOWED_RDP_CHARS_RE.test(trimmed)) return null;
  for (const ch of trimmed) {
    if (ch.charCodeAt(0) < 32) return null;
    if (!allowBackslash && (ch === '\\' || ch === '/')) return null;
  }
  void fieldName;
  return trimmed;
}

/**
 * Instance inventory, metrics, private-mesh network validation, power actions,
 * boot-volume backups/snapshots, SSH tickets, and sanitized RDP launch intents (`/api/instances`).
 */
export function createInstanceRouter(services: AppServices): Router {
  const router = Router();

  router.get(
    '/',
    requireAuth(services),
    requireRole(services, 'fleet:read'),
    asyncRoute((req, res) => {
      const accountId =
        typeof req.query.accountId === 'string' && req.query.accountId.trim()
          ? req.query.accountId.trim()
          : undefined;
      const instances = services.repos.instances
        .listInstances(accountId ? { oracleAccountId: accountId } : undefined)
        .map(sanitizeInstance);
      res.json({ instances });
    }),
  );

  router.get(
    '/:id',
    requireAuth(services),
    requireRole(services, 'fleet:read'),
    asyncRoute(async (req, res) => {
      const id = getParam(req, 'id');
      const instance = services.repos.instances.getInstanceById(id);
      if (!instance) {
        res.status(404).json({ error: 'Instance not found.' });
        return;
      }

      const metrics = services.repos.instances.getMetrics(id, undefined, 200);
      let backups: VolumeBackupSummary[] = [];
      const bootVol = instance.volumes.find((v) => v.isBootVolume);
      if (bootVol) {
        const creds = services.repos.oracleAccounts.getDecryptedAccountCredentials(
          instance.oracleAccountId,
        );
        if (creds && (creds.providerMode === 'sandbox_mock' || creds.privateKeyPem)) {
          try {
            const provider = createOciProvider(creds.providerMode);
            backups = await provider.listBackups(
              {
                tenancyOcid: creds.tenancyOcid,
                userOcid: creds.userOcid,
                keyFingerprint: creds.keyFingerprint,
                privateKeyPem: creds.privateKeyPem ?? '',
              },
              instance.region,
              instance.compartmentId,
              bootVol.id,
            );
          } catch {
            backups = [];
          }
        }
      }

      res.json({ instance: sanitizeInstance(instance), metrics, backups });
    }),
  );

  router.get(
    '/:id/metrics',
    requireAuth(services),
    requireRole(services, 'fleet:read'),
    asyncRoute((req, res) => {
      const id = getParam(req, 'id');
      const instance = services.repos.instances.getInstanceById(id);
      if (!instance) {
        res.status(404).json({ error: 'Instance not found.' });
        return;
      }

      const sinceIso =
        typeof req.query.since === 'string' && req.query.since.trim()
          ? req.query.since.trim()
          : parseRangeSinceIso(req.query.range);
      const rawLimit = Number(req.query.limit ?? 200);
      const limit = Number.isFinite(rawLimit) ? rawLimit : 200;

      const metrics = services.repos.instances.getMetrics(id, sinceIso, limit);
      res.json({ metrics });
    }),
  );

  router.patch(
    '/:id/network',
    requireAuth(services),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      if (!hasRole(auth.user.role, 'Operator')) {
        res.status(403).json({
          error: 'Operator role or higher required to update instance network settings.',
        });
        return;
      }

      const id = getParam(req, 'id');
      const existing = services.repos.instances.getInstanceById(id);
      if (!existing) {
        res.status(404).json({ error: 'Instance not found.' });
        return;
      }

      const body = (req.body ?? {}) as Record<string, unknown>;
      const patch: Parameters<typeof services.repos.instances.updateConnectionInfo>[1] = {};

      if (body.tailscaleIp !== undefined) {
        if (body.tailscaleIp === null || body.tailscaleIp === '') {
          patch.tailscaleIp = null;
        } else if (typeof body.tailscaleIp === 'string') {
          const trimmed = body.tailscaleIp.trim();
          if (!isPrivateMeshHost(trimmed, false)) {
            res.status(400).json({
              error:
                'tailscaleIp must be a valid private mesh address (Tailscale 100.64.0.0/10, *.ts.net, or WireGuard RFC1918).',
            });
            return;
          }
          patch.tailscaleIp = trimmed;
        } else {
          res.status(400).json({ error: 'tailscaleIp must be a string or null.' });
          return;
        }
      }

      if (body.tailscaleHostname !== undefined) {
        if (body.tailscaleHostname === null || body.tailscaleHostname === '') {
          patch.tailscaleHostname = null;
        } else if (typeof body.tailscaleHostname === 'string') {
          const trimmed = body.tailscaleHostname.trim();
          if (!isPrivateMeshHost(trimmed, false)) {
            res.status(400).json({
              error:
                'tailscaleHostname must be a valid Tailscale MagicDNS (*.ts.net) or private mesh host.',
            });
            return;
          }
          patch.tailscaleHostname = trimmed;
        } else {
          res.status(400).json({ error: 'tailscaleHostname must be a string or null.' });
          return;
        }
      }

      if (body.sshPort !== undefined) {
        const port = Number(body.sshPort);
        if (!Number.isInteger(port) || port < 1 || port > 65535) {
          res.status(400).json({ error: 'sshPort must be an integer between 1 and 65535.' });
          return;
        }
        patch.sshPort = port;
      }

      if (body.sshUsername !== undefined) {
        if (typeof body.sshUsername !== 'string' || !SAFE_USERNAME_RE.test(body.sshUsername.trim())) {
          res.status(400).json({ error: 'Invalid sshUsername.' });
          return;
        }
        patch.sshUsername = body.sshUsername.trim();
      }

      if (body.rdpPort !== undefined) {
        const port = Number(body.rdpPort);
        if (!Number.isInteger(port) || port < 1 || port > 65535) {
          res.status(400).json({ error: 'rdpPort must be an integer between 1 and 65535.' });
          return;
        }
        patch.rdpPort = port;
      }

      if (body.rdpUsername !== undefined) {
        if (typeof body.rdpUsername !== 'string' || !SAFE_USERNAME_RE.test(body.rdpUsername.trim())) {
          res.status(400).json({ error: 'Invalid rdpUsername.' });
          return;
        }
        patch.rdpUsername = body.rdpUsername.trim();
      }

      if (body.tlsCheckUrl !== undefined) {
        if (body.tlsCheckUrl === null || body.tlsCheckUrl === '') {
          patch.tlsCheckUrl = null;
          patch.tlsCertExpiresAt = null;
        } else if (typeof body.tlsCheckUrl === 'string') {
          let parsed: URL;
          try {
            parsed = new URL(body.tlsCheckUrl.trim());
          } catch {
            res.status(400).json({ error: 'tlsCheckUrl must be a valid https:// URL.' });
            return;
          }
          if (parsed.protocol !== 'https:' || parsed.username || parsed.password) {
            res.status(400).json({
              error: 'tlsCheckUrl must use https:// without embedded credentials.',
            });
            return;
          }
          patch.tlsCheckUrl = parsed.toString();
        } else {
          res.status(400).json({ error: 'tlsCheckUrl must be a string or null.' });
          return;
        }
      }

      const updated = services.repos.instances.updateConnectionInfo(id, patch)!;
      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'instance.network_update',
        targetType: 'instance',
        targetId: id,
        outcome: 'success',
        details: {
          tailscaleIp: updated.tailscaleIp,
          tailscaleHostname: updated.tailscaleHostname,
          sshPort: updated.sshPort,
          rdpPort: updated.rdpPort,
        },
      });

      res.json({ instance: sanitizeInstance(updated) });
    }),
  );

  router.post(
    '/:id/power',
    requireAuth(services),
    requireRole(services, 'instance:power'),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const id = getParam(req, 'id');
      const instance = services.repos.instances.getInstanceById(id);
      if (!instance) {
        res.status(404).json({ error: 'Instance not found.' });
        return;
      }

      const creds = services.repos.oracleAccounts.getDecryptedAccountCredentials(
        instance.oracleAccountId,
      );
      if (!creds) {
        res.status(404).json({ error: 'Parent Oracle account not found.' });
        return;
      }

      if (creds.privilegeMode === 'read_only') {
        services.repos.audit.log({
          actorUserId: auth.user.id,
          actorLoginName: auth.user.loginName,
          actorRole: auth.user.role,
          sourceIp: auth.sourceIp,
          operation: 'instance:power',
          targetType: 'instance',
          targetId: instance.id,
          outcome: 'denied',
          details: { reason: 'account_read_only', accountId: creds.id },
        });
        res.status(403).json({
          error:
            'Parent Oracle account is in read_only privilege mode. Power actions are blocked.',
        });
        return;
      }

      const body = (req.body ?? {}) as { action?: unknown };
      const action =
        typeof body.action === 'string'
          ? (body.action.trim().toUpperCase() as InstancePowerAction)
          : null;
      if (!action || !VALID_POWER_ACTIONS.has(action)) {
        res.status(400).json({
          error: 'action must be one of START, STOP, SOFTSTOP, RESET, SOFTRESET.',
        });
        return;
      }

      const reqBody = (req.body ?? {}) as Record<string, unknown>;
      if (
        reqBody.host !== undefined ||
        reqBody.port !== undefined ||
        reqBody.targetHost !== undefined ||
        reqBody.targetPort !== undefined
      ) {
        res.status(400).json({
          error: 'SSH tunnel refuses free-form host or port targets.',
        });
        return;
      }

      const ok = await verifyStepUp(services, req, res, {
        action: 'instance:power',
        targetType: 'instance',
        targetId: instance.id,
        targetName: instance.displayName,
      });
      if (!ok) return;

      if (creds.providerMode === 'oci' && !creds.privateKeyPem) {
        res.status(400).json({ error: 'Oracle account is missing API private key.' });
        return;
      }

      const provider = createOciProvider(creds.providerMode);
      const result = await provider.performPowerAction(
        {
          tenancyOcid: creds.tenancyOcid,
          userOcid: creds.userOcid,
          keyFingerprint: creds.keyFingerprint,
          privateKeyPem: creds.privateKeyPem ?? '',
        },
        instance.region,
        instance.ociInstanceId,
        action,
      );

      services.repos.instances.updateLifecycleState(
        instance.id,
        result.lifecycleState,
      );

      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'instance:power',
        targetType: 'instance',
        targetId: instance.id,
        outcome: 'success',
        details: {
          displayName: instance.displayName,
          action,
          lifecycleState: result.lifecycleState,
        },
      });

      res.json({
        ok: true,
        lifecycleState: result.lifecycleState,
        message: `Power action ${action} executed on ${instance.displayName}.`,
      });
    }),
  );

  router.get(
    '/:id/backups',
    requireAuth(services),
    requireRole(services, 'fleet:read'),
    asyncRoute(async (req, res) => {
      const id = getParam(req, 'id');
      const instance = services.repos.instances.getInstanceById(id);
      if (!instance) {
        res.status(404).json({ error: 'Instance not found.' });
        return;
      }

      const bootVol = instance.volumes.find((v) => v.isBootVolume);
      if (!bootVol) {
        res.json({ backups: [] });
        return;
      }

      const creds = services.repos.oracleAccounts.getDecryptedAccountCredentials(
        instance.oracleAccountId,
      );
      if (!creds) {
        res.status(404).json({ error: 'Parent Oracle account not found.' });
        return;
      }
      if (creds.providerMode === 'oci' && !creds.privateKeyPem) {
        res.status(400).json({ error: 'Oracle account is missing API private key.' });
        return;
      }

      const provider = createOciProvider(creds.providerMode);
      const backups = await provider.listBackups(
        {
          tenancyOcid: creds.tenancyOcid,
          userOcid: creds.userOcid,
          keyFingerprint: creds.keyFingerprint,
          privateKeyPem: creds.privateKeyPem ?? '',
        },
        instance.region,
        instance.compartmentId,
        bootVol.id,
      );

      res.json({ backups });
    }),
  );

  const handleCreateBackup = asyncRoute(async (req, res) => {
    const auth = (req as RequestWithAuth).auth!;
    const id = getParam(req, 'id');
    const instance = services.repos.instances.getInstanceById(id);
    if (!instance) {
      res.status(404).json({ error: 'Instance not found.' });
      return;
    }

    const creds = services.repos.oracleAccounts.getDecryptedAccountCredentials(
      instance.oracleAccountId,
    );
    if (!creds) {
      res.status(404).json({ error: 'Parent Oracle account not found.' });
      return;
    }

    if (creds.privilegeMode === 'read_only') {
      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'instance:snapshot',
        targetType: 'instance',
        targetId: instance.id,
        outcome: 'denied',
        details: { reason: 'account_read_only', accountId: creds.id },
      });
      res.status(403).json({
        error:
          'Parent Oracle account is in read_only privilege mode. Snapshot creation is blocked.',
      });
      return;
    }

    const ok = await verifyStepUp(services, req, res, {
      action: 'instance:snapshot',
      targetType: 'instance',
      targetId: instance.id,
      targetName: instance.displayName,
    });
    if (!ok) return;

    const body = (req.body ?? {}) as {
      volumeId?: unknown;
      displayName?: unknown;
    };
    const requestedVolId =
      typeof body.volumeId === 'string' && body.volumeId.trim()
        ? body.volumeId.trim()
        : undefined;
    const bootVol = requestedVolId
      ? instance.volumes.find((v) => v.id === requestedVolId && v.isBootVolume)
      : instance.volumes.find((v) => v.isBootVolume);

    if (!bootVol) {
      res.status(400).json({ error: 'No matching boot volume attached to this instance.' });
      return;
    }

    if (creds.providerMode === 'oci' && !creds.privateKeyPem) {
      res.status(400).json({ error: 'Oracle account is missing API private key.' });
      return;
    }

    const displayName =
      typeof body.displayName === 'string' && body.displayName.trim()
        ? body.displayName.trim().slice(0, 80)
        : `dktx-${instance.displayName}-${new Date().toISOString().slice(0, 16).replace(/[:T]/g, '-')}`;

    const provider = createOciProvider(creds.providerMode);
    const backup = await provider.createBackup(
      {
        tenancyOcid: creds.tenancyOcid,
        userOcid: creds.userOcid,
        keyFingerprint: creds.keyFingerprint,
        privateKeyPem: creds.privateKeyPem ?? '',
      },
      instance.region,
      bootVol.id,
      displayName,
    );

    const updatedVolumes = instance.volumes.map((v) =>
      v.id === bootVol.id
        ? {
            ...v,
            backupsCount: v.backupsCount + 1,
            lastBackupAt: backup.timeCreated,
          }
        : v,
    );
    services.repos.instances.replaceVolumes(
      instance.id,
      instance.oracleAccountId,
      updatedVolumes,
    );

    services.repos.audit.log({
      actorUserId: auth.user.id,
      actorLoginName: auth.user.loginName,
      actorRole: auth.user.role,
      sourceIp: auth.sourceIp,
      operation: 'instance:snapshot',
      targetType: 'instance',
      targetId: instance.id,
      outcome: 'success',
      details: {
        bootVolumeId: bootVol.id,
        backupId: backup.id,
        displayName: backup.displayName,
      },
    });

    res.status(201).json({ backup });
  });

  router.post(
    '/:id/backups',
    requireAuth(services),
    requireRole(services, 'instance:snapshot'),
    handleCreateBackup,
  );

  router.post(
    '/:id/snapshots',
    requireAuth(services),
    requireRole(services, 'instance:snapshot'),
    handleCreateBackup,
  );

  router.post(
    '/:id/tls-check',
    requireAuth(services),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      if (!hasRole(auth.user.role, 'Operator')) {
        res.status(403).json({
          error: 'Operator role or higher required to run TLS certificate checks.',
        });
        return;
      }

      const id = getParam(req, 'id');
      const instance = services.repos.instances.getInstanceById(id);
      if (!instance) {
        res.status(404).json({ error: 'Instance not found.' });
        return;
      }

      const body = (req.body ?? {}) as { url?: unknown };
      const targetUrl =
        typeof body.url === 'string' && body.url.trim()
          ? body.url.trim()
          : instance.tlsCheckUrl;

      if (!targetUrl) {
        res.status(400).json({ error: 'No tlsCheckUrl configured for this instance.' });
        return;
      }

      let parsed: URL;
      try {
        parsed = new URL(targetUrl);
      } catch {
        res.status(400).json({ error: 'Invalid TLS check URL.' });
        return;
      }
      if (parsed.protocol !== 'https:' || parsed.username || parsed.password) {
        res.status(400).json({ error: 'TLS check URL must use https://.' });
        return;
      }

      const probe = await checkTlsCertExpiry(parsed.toString());
      if (!probe) {
        res.json({
          url: parsed.toString(),
          valid: false,
          expiresAt: null,
          daysRemaining: null,
          error: 'Could not establish TLS connection or read peer certificate.',
        });
        return;
      }

      services.repos.instances.updateConnectionInfo(instance.id, {
        tlsCertExpiresAt: probe.expiresAt,
      });

      res.json({
        url: parsed.toString(),
        valid: probe.daysRemaining > 0,
        expiresAt: probe.expiresAt,
        daysRemaining: probe.daysRemaining,
        issuer: probe.issuer,
      });
    }),
  );

  router.post(
    '/:id/ssh-ticket',
    requireAuth(services),
    requireRole(services, 'instance:ssh'),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const id = getParam(req, 'id');
      const instance = services.repos.instances.getInstanceById(id);
      if (!instance) {
        res.status(404).json({ error: 'Instance not found.' });
        return;
      }

      const account = services.repos.oracleAccounts.getAccountById(
        instance.oracleAccountId,
      );
      if (!account) {
        res.status(404).json({ error: 'Parent Oracle account not found.' });
        return;
      }

      const reqBody = (req.body ?? {}) as Record<string, unknown>;
      if (
        reqBody.host !== undefined ||
        reqBody.port !== undefined ||
        reqBody.targetHost !== undefined ||
        reqBody.targetPort !== undefined
      ) {
        res.status(400).json({
          error: 'SSH tunnel refuses free-form host or port targets.',
        });
        return;
      }

      const ok = await verifyStepUp(services, req, res, {
        action: 'instance:ssh',
        targetType: 'instance',
        targetId: instance.id,
      });
      if (!ok) return;

      const host = selectPrivateMeshHost(instance);
      if (!host) {
        res.status(422).json({
          error:
            'Instance has no private-mesh (Tailscale or RFC1918) host configured for SSH.',
        });
        return;
      }

      const issued = services.sshTickets.issue({
        userId: auth.user.id,
        loginName: auth.user.loginName,
        role: auth.user.role,
        instanceId: instance.id,
        host,
        port: instance.sshPort,
        username: instance.sshUsername,
        sandboxMode: account.providerMode === 'sandbox_mock',
      });

      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'instance:ssh',
        targetType: 'instance',
        targetId: instance.id,
        outcome: 'success',
        details: {
          host,
          port: instance.sshPort,
          username: instance.sshUsername,
          sandboxMode: account.providerMode === 'sandbox_mock',
        },
      });

      res.json({
        ticket: issued.ticket,
        expiresAt: issued.expiresAt,
        wsPath: `/ws/ssh-tunnel?ticket=${encodeURIComponent(issued.ticket)}`,
        connectInfo: {
          instanceId: instance.id,
          displayName: instance.displayName,
          host,
          port: instance.sshPort,
          username: instance.sshUsername,
          sandboxMode: account.providerMode === 'sandbox_mock',
        },
      });
    }),
  );

  router.post(
    '/:id/rdp-launch-intent',
    requireAuth(services),
    requireRole(services, 'instance:rdp'),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const id = getParam(req, 'id');
      const instance = services.repos.instances.getInstanceById(id);
      if (!instance) {
        res.status(404).json({ error: 'Instance not found.' });
        return;
      }

      const stepUpOk = await verifyStepUp(services, req, res, {
        action: 'instance:rdp',
        targetType: 'instance',
        targetId: instance.id,
        targetName: instance.displayName,
      });
      if (!stepUpOk) return;

      const host = selectPrivateMeshHost(instance);
      if (!host) {
        res.status(422).json({
          error:
            'Refusing RDP launch: instance has no private-mesh Tailscale or WireGuard host configured.',
        });
        return;
      }

      const body = (req.body ?? {}) as { fullScreen?: unknown };
      const cleanUsername = sanitizeRdpText(instance.rdpUsername, 'username', true);
      const cleanDisplayName =
        sanitizeRdpText(instance.displayName, 'displayName', false) ?? instance.id;

      if (
        !cleanUsername ||
        !Number.isInteger(instance.rdpPort) ||
        instance.rdpPort < 1 ||
        instance.rdpPort > 65535 ||
        host.includes(':')
      ) {
        res.status(400).json({ error: 'Instance RDP configuration failed sanitization checks.' });
        return;
      }

      const intent: HelperRdpLaunchRequest = {
        instanceId: instance.id,
        displayName: cleanDisplayName,
        host,
        port: instance.rdpPort,
        username: cleanUsername,
        fullScreen: Boolean(body.fullScreen),
      };

      const qs = new URLSearchParams({
        instanceId: intent.instanceId,
        displayName: intent.displayName,
        host: intent.host,
        port: String(intent.port),
        username: intent.username,
        fullScreen: String(Boolean(intent.fullScreen)),
      });
      const dktxUri = `dktx://rdp?${qs.toString()}`;
      const rdpAddress = intent.port === 3389 ? intent.host : `${intent.host}:${intent.port}`;
      const rdpUri =
        `rdp://full%20address=s:${encodeURIComponent(rdpAddress)}` +
        `&username=s:${encodeURIComponent(intent.username)}` +
        `&prompt%20for%20credentials=i:1` +
        `&screen%20mode%20id=i:${intent.fullScreen ? 2 : 1}`;
      // Credential-less .rdp file for Microsoft Windows App over Tailscale (zero password/secrets).
      const rdpFileContent = [
        `full address:s:${rdpAddress}`,
        `username:s:${intent.username}`,
        `screen mode id:i:${intent.fullScreen ? 2 : 1}`,
        'prompt for credentials:i:1',
        'authentication level:i:2',
        'enablecredsspsupport:i:1',
        'audiomode:i:0',
        '',
      ].join('\r\n');

      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'instance:rdp',
        targetType: 'instance',
        targetId: instance.id,
        outcome: 'success',
        details: { host: intent.host, port: intent.port },
      });

      res.json({ intent, dktxUri, rdpUri, rdpFileContent });
    }),
  );

  router.post(
    '/:id/helper-ssh-ticket',
    requireAuth(services),
    requireRole(services, 'instance:ssh'),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const id = getParam(req, 'id');
      const instance = services.repos.instances.getInstanceById(id);
      if (!instance) {
        res.status(404).json({ error: 'Instance not found.' });
        return;
      }

      if (!services.helperSshTickets) {
        res.status(503).json({ error: 'Helper SSH ticket signer is not configured.' });
        return;
      }

      const stepUpOk = await verifyStepUp(services, req, res, {
        action: 'instance:ssh',
        targetType: 'instance',
        targetId: instance.id,
        targetName: instance.displayName,
      });
      if (!stepUpOk) return;

      const host = selectPrivateMeshHost(instance);
      if (!host) {
        res.status(422).json({
          error:
            'Refusing Helper SSH ticket: instance has no private-mesh Tailscale or WireGuard host configured.',
        });
        return;
      }

      const issued = services.helperSshTickets.issue({
        purpose: 'ssh',
        userId: auth.user.id,
        loginName: auth.user.loginName,
        role: auth.user.role,
        instanceId: instance.id,
        displayName: instance.displayName,
        host,
        port: instance.sshPort,
        username: instance.sshUsername,
      });

      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'instance:helper_ssh_ticket',
        targetType: 'instance',
        targetId: instance.id,
        outcome: 'success',
        details: {
          host,
          port: instance.sshPort,
          username: instance.sshUsername,
          keyId: issued.keyId,
          jti: issued.jti,
        },
      });

      res.json({
        ticket: issued.ticket,
        keyId: issued.keyId,
        expiresAt: issued.expiresAt,
        connectInfo: issued.connectInfo,
      });
    }),
  );

  router.post(
    '/:id/helper-admin-tunnel-ticket',
    requireAuth(services),
    requireRole(services, 'instance:ssh'),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const id = getParam(req, 'id');
      const instance = services.repos.instances.getInstanceById(id);
      if (!instance) {
        res.status(404).json({ error: 'Instance not found.' });
        return;
      }

      if (!services.helperSshTickets) {
        res.status(503).json({ error: 'Helper ticket signer is not configured.' });
        return;
      }

      const stepUpOk = await verifyStepUp(services, req, res, {
        action: 'instance:ssh',
        targetType: 'instance',
        targetId: instance.id,
        targetName: instance.displayName,
      });
      if (!stepUpOk) return;

      const host = selectPrivateMeshHost(instance);
      if (!host) {
        res.status(422).json({
          error:
            'Refusing Helper admin tunnel ticket: instance has no private-mesh Tailscale or WireGuard host configured.',
        });
        return;
      }

      const body = (req.body ?? {}) as { remoteAdminPort?: unknown };
      const linkedStatus = services.repos.hnmoLinks.getLinkByInstanceId(instance.id)?.lastStatus;
      const allowedPorts = new Set<number>([8095, 8096, 8097, 8098]);
      for (const r of linkedStatus?.realms ?? []) {
        if (typeof r.adminPort === 'number' && Number.isInteger(r.adminPort) && r.adminPort >= 1024 && r.adminPort <= 65535) {
          allowedPorts.add(r.adminPort);
        }
      }

      const requestedPort =
        body.remoteAdminPort === undefined || body.remoteAdminPort === null
          ? 8095
          : Number(body.remoteAdminPort);
      if (!Number.isInteger(requestedPort) || !allowedPorts.has(requestedPort)) {
        res.status(400).json({
          error: `Requested remoteAdminPort is not an allowed HNMO AdminPanel loopback port for this instance.`,
        });
        return;
      }

      const issued = services.helperSshTickets.issue({
        purpose: 'admin_tunnel',
        userId: auth.user.id,
        loginName: auth.user.loginName,
        role: auth.user.role,
        instanceId: instance.id,
        displayName: instance.displayName,
        host,
        port: instance.sshPort,
        username: instance.sshUsername,
        remoteAdminPort: requestedPort,
      });

      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'instance:helper_admin_tunnel_ticket',
        targetType: 'instance',
        targetId: instance.id,
        outcome: 'success',
        details: {
          host,
          port: instance.sshPort,
          username: instance.sshUsername,
          remoteAdminPort: requestedPort,
          keyId: issued.keyId,
          jti: issued.jti,
        },
      });

      res.json({
        ticket: issued.ticket,
        keyId: issued.keyId,
        expiresAt: issued.expiresAt,
        connectInfo: issued.connectInfo,
      });
    }),
  );

  return router;
}
