import { createReadStream } from 'node:fs';
import { rm } from 'node:fs/promises';
import net from 'node:net';
import path from 'node:path';
import { pipeline } from 'node:stream/promises';
import { Router, type Request, type Response } from 'express';
import {
  canPerform,
  extractHnmoPairingCode,
  isLoopbackHost,
  isPrivateMeshHost,
  resolveHnmoServerName,
  validatePrivateBridgeUrl,
  type HnmoConnectionCheckPortResult,
  type HnmoConnectionCheckResult,
  type StepUpProof,
} from '@dktx/shared';
import {
  HnmoBridgeError,
  type HnmoRealmAction,
} from '../services/hnmoBridge.js';
import { exportAndStoreEncryptedBackup } from '../services/hnmoEncryptedBackup.js';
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
  'host:start',
  'restart-countdown',
  'maintenance',
  'update',
  'emergency-lock',
]);

function isPublicIpAddress(rawIp: string | null | undefined): string | null {
  const trimmed = typeof rawIp === 'string' ? rawIp.trim() : '';
  if (!trimmed || net.isIP(trimmed) === 0) return null;
  if (isLoopbackHost(trimmed) || isPrivateMeshHost(trimmed)) return null;
  return trimmed;
}

async function probeExternalTcpPort(host: string, port: number, timeoutMs = 2500): Promise<boolean> {
  if (!host || !Number.isInteger(port) || port <= 0 || port > 65535) {
    return false;
  }
  return new Promise((resolve) => {
    const socket = net.createConnection({ host, port });
    let settled = false;
    const finish = (ok: boolean) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(ok);
    };
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish(true));
    socket.once('timeout', () => finish(false));
    socket.once('error', () => finish(false));
  });
}

function isDestructiveHnmoAction(action: string, season: string): boolean {
  if ((action === 'restart' || action === 'start') && !season) {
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
    let code: string = err.code;
    let errorMessage = err.message;
    let rePairRequired = false;
    let messageVi = err.messageVi;
    if (err.bridgeErrorCode === 'needs_google') {
      status = 409;
      code = 'NEEDS_GOOGLE';
      messageVi = 'Đăng nhập Google trên máy chủ để dùng điều khiển từ xa';
    } else if (err.code === 'INVALID_BRIDGE_URL' || err.code === 'INVALID_ARGUMENT') {
      status = 400;
    } else if (err.statusCode === 404 || err.statusCode === 405 || err.statusCode === 501) {
      if (
        err.statusCode === 404 &&
        err.bridgeErrorCode &&
        err.bridgeErrorCode !== 'not_found'
      ) {
        status = 404;
        errorMessage = errorMessage.replace(/^HNMO Bridge HTTP \d+ on [^:]+:\s*/i, '');
      } else {
        status = err.statusCode;
        code = 'NEEDS_HNMO_109';
        errorMessage = 'This button needs HNMO 1.0.9 or later on the server.';
        messageVi = 'Nút này cần HNMO bản 1.0.9 trở lên trên máy chủ.';
      }
    } else if (err.statusCode === 409) {
      status = 409;
      if (/failed with http 409/i.test(errorMessage)) {
        errorMessage = 'HNMO is busy right now. Wait a moment and try again.';
      }
      messageVi =
        messageVi ??
        'HNMO đang bận xử lý việc khác. Vui lòng đợi một chút rồi thử lại.';
    } else if (
      err.statusCode === 400 ||
      err.statusCode === 413 ||
      err.statusCode === 429 ||
      err.statusCode === 504
    ) {
      status = err.statusCode;
    } else if (
      err.statusCode === 403 &&
      (err.bridgeErrorCode === 'insufficient_role' || err.bridgeErrorCode === 'forbidden_peer')
    ) {
      status = 403;
      errorMessage = errorMessage.replace(/^HNMO Bridge HTTP \d+ on [^:]+:\s*/i, '');
    } else if (err.statusCode === 401 || err.statusCode === 403) {
      status = 403;
      code = 'REPAIR_REQUIRED';
      rePairRequired = true;
      messageVi =
        messageVi ??
        'Máy chủ HNMO từ chối mã ghép nối này. Hãy ghép nối lại bằng mã 1 lần mới.';
    } else if (err.code === 'BRIDGE_UNREACHABLE' && /timed out/i.test(err.message)) {
      status = 504;
      code = 'HNMO_TIMEOUT';
      errorMessage = 'The HNMO server took too long to answer. Check the private network and try again.';
      messageVi = 'Máy chủ HNMO trả lời quá chậm. Hãy kiểm tra mạng riêng rồi thử lại.';
    } else if (err.code === 'INVALID_RESPONSE') {
      status = 502;
      code = 'INVALID_RESPONSE';
      errorMessage = 'The HNMO server sent unreadable data (needs HNMO 1.0.9 or later).';
      messageVi = 'Máy chủ HNMO gửi về dữ liệu không đọc được (cần HNMO bản 1.0.9 trở lên).';
    }
    res.status(status).json({
      error: errorMessage,
      code,
      ...(rePairRequired ? { rePairRequired: true } : {}),
      ...(err.bridgeErrorCode ? { bridgeErrorCode: err.bridgeErrorCode } : {}),
      ...(messageVi ? { messageVi } : {}),
      ...(err.errorDetails ? { details: err.errorDetails } : {}),
    });
    return;
  }
  const msg = err instanceof Error ? err.message : 'HNMO is not responding right now.';
  res.status(502).json({
    error: msg,
    messageVi: 'Máy chủ HNMO hiện không phản hồi.',
  });
}

/**
 * Plain bilingual reason for a failed "pair with a new HNMO server" attempt.
 */
function describePairNewFailure(err: unknown): {
  status: number;
  code: string;
  en: string;
  vi: string;
} {
  if (err instanceof HnmoBridgeError) {
    if (err.code === 'BRIDGE_UNREACHABLE') {
      return {
        status: 504,
        code: 'HNMO_UNREACHABLE',
        en: 'No answer from an HNMO server at this address. Check the address and that HNMO is running, then try again.',
        vi: 'Không có máy chủ HNMO nào trả lời ở địa chỉ này. Hãy kiểm tra lại địa chỉ và chắc rằng HNMO đang chạy, rồi thử lại.',
      };
    }
    if (err.code === 'INVALID_BRIDGE_URL') {
      return {
        status: 400,
        code: 'INVALID_BRIDGE_URL',
        en: 'This address is not on your private network. Use the Tailscale or home-network address of the HNMO server.',
        vi: 'Địa chỉ này không thuộc mạng riêng. Hãy dùng địa chỉ Tailscale hoặc mạng nội bộ của máy chủ HNMO.',
      };
    }
    if (err.bridgeErrorCode === 'needs_google') {
      return {
        status: 409,
        code: 'NEEDS_GOOGLE',
        en: 'Sign in with Google on the HNMO server first, then try again.',
        vi: 'Hãy đăng nhập Google trên máy chủ HNMO trước, rồi thử lại.',
      };
    }
    if (err.statusCode === 429) {
      return {
        status: 429,
        code: 'TOO_MANY_ATTEMPTS',
        en: 'Too many tries. Wait a minute, get a new code in the HNMO admin page and try again.',
        vi: 'Thử quá nhiều lần. Hãy đợi một phút, lấy mã mới trong trang quản trị HNMO rồi thử lại.',
      };
    }
    if (typeof err.statusCode === 'number' && err.statusCode >= 400 && err.statusCode < 500) {
      return {
        status: 400,
        code: 'PAIRING_CODE_REJECTED',
        en: 'HNMO did not accept this code. It may be wrong, already used or expired. Get a new code in the HNMO admin page.',
        vi: 'HNMO không nhận mã này. Mã có thể sai, đã dùng rồi hoặc đã hết hạn. Hãy lấy mã mới trong trang quản trị HNMO.',
      };
    }
  }
  return {
    status: 502,
    code: 'HNMO_PAIRING_FAILED',
    en: 'The HNMO server at this address answered in a way HVR does not understand. Check that it is HNMO and up to date.',
    vi: 'Máy ở địa chỉ này trả lời không giống máy chủ HNMO. Hãy kiểm tra đúng là HNMO và đã cập nhật bản mới.',
  };
}

function resolveReadyBridgeTarget(
  services: AppServices,
  instanceId: string,
  res: Response,
  opts: { allowDisabled?: boolean } = {},
) {
  const instance = services.repos.instances.getInstanceById(instanceId);
  if (!instance) {
    res.status(404).json({ error: 'Instance not found.' });
    return null;
  }

  const link = services.repos.hnmoLinks.getLinkByInstanceId(instanceId);
  if (!link) {
    res.status(404).json({ error: 'No HNMO Bridge link configured for this instance.' });
    return null;
  }

  if (link.rePairRequired || !link.hasPairedDevice) {
    const reason =
      link.rePairReason ??
      'HNMO link requires re-pairing before polling or control can continue.';
    res.status(409).json({
      error: reason,
      code: 'REPAIR_REQUIRED',
      rePairRequired: true,
      rePairReason: reason,
      messageVi:
        'Liên kết HNMO cũ hoặc vừa đổi URL Bridge — cần ghép nối lại bằng mã 1 lần mới.',
    });
    return null;
  }

  if (!opts.allowDisabled && !link.enabled) {
    res.status(404).json({ error: 'Enabled HNMO Bridge link not found for instance.' });
    return null;
  }

  const creds = services.repos.hnmoLinks.getDecryptedCredentials(instanceId);
  if (!creds) {
    res.status(409).json({
      error: 'Stored device token is missing or invalid — re-pair with a one-time pairing code.',
      code: 'REPAIR_REQUIRED',
      rePairRequired: true,
      messageVi: 'Thiếu token thiết bị hợp lệ — vui lòng ghép nối lại bằng mã 1 lần mới.',
    });
    return null;
  }

  return {
    instance,
    link,
    target: {
      bridgeBaseUrl: creds.bridgeBaseUrl,
      bearerToken: creds.bearerToken,
      mockMode: isMockBridgeAccount(services, instance.oracleAccountId),
    },
  };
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

  router.get(
    '/encrypted-backups/orphans',
    requireAuth(services),
    requireRole(services, 'fleet:read'),
    asyncRoute((_req, res) => {
      const backups = services.repos.hnmoLinks
        .listOrphanEncryptedBackups()
        .map(({ storedPath: _stored, ...entry }) => entry);
      res.json({ backups });
    }),
  );

  router.delete(
    '/encrypted-backups/orphans/:backupId',
    requireAuth(services),
    requireRole(services, 'oci:account_write'),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const backupId = getParam(req, 'backupId');
      const record = services.repos.hnmoLinks.getEncryptedBackupById(backupId);
      if (!record) {
        res.status(404).json({ error: 'Orphan encrypted backup not found.' });
        return;
      }

      const stillExists = services.repos.instances.getInstanceById(record.instanceId);
      if (stillExists) {
        res.status(409).json({
          error: 'Server still exists; cannot delete backup via orphan endpoint.',
        });
        return;
      }

      const ok = await verifyStepUp(services, req, res, {
        action: 'oci:account_write',
        targetType: 'hnmo_link',
        targetId: record.instanceId,
        targetName: record.fileName,
      });
      if (!ok) return;

      services.repos.hnmoLinks.deleteEncryptedBackupRecord(backupId);
      await rm(record.storedPath, { force: true }).catch(() => {});

      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'hnmo:encrypted_backup_orphan_delete',
        targetType: 'hnmo_link',
        targetId: record.instanceId,
        outcome: 'success',
        details: {
          backupId,
          fileName: record.fileName,
          sha256: record.sha256,
        },
      });

      res.json({ ok: true });
    }),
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

      const updatedLink =
        services.repos.hnmoLinks.updateEncryptedBackupConfig(instance.id, {
          nightlyEnabled: true,
          ...(redeemed.backupKeyId ? { keyId: redeemed.backupKeyId } : {}),
          recoveryKeyConfirmed: Boolean(redeemed.backupKeySaved),
        }) ?? link;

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
        link: updatedLink,
        device: {
          deviceId: redeemed.deviceId,
          name: redeemed.name,
          role: redeemed.role,
          createdUtc: redeemed.createdUtc,
        },
        ...(redeemed.backupKeyId ? { backupKeyId: redeemed.backupKeyId } : {}),
        ...(typeof redeemed.backupKeySaved === 'boolean'
          ? { backupKeySaved: redeemed.backupKeySaved }
          : {}),
      });

      // Trigger the first encrypted backup directly after pairing (non-blocking).
      const dataDir = services.config.dataDir;
      if (dataDir && dataDir !== 'memory' && updatedLink.enabled && updatedLink.encryptedBackup?.nightlyEnabled) {
        void exportAndStoreEncryptedBackup({
          instanceId: instance.id,
          instanceLabel: instance.displayName,
          target: {
            bridgeBaseUrl: link.bridgeBaseUrl,
            bearerToken: redeemed.token,
            mockMode,
          },
          hnmoBridge: services.hnmoBridge,
          hnmoLinks: services.repos.hnmoLinks,
          backupsRootDir: path.join(dataDir, 'hnmo-backups'),
        }).catch(() => {});
      }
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

  /**
   * Pairs with an HNMO server when HVR has no machine for it yet (no Oracle account needed).
   * The machine is created from the pairing result, named after the HNMO server, and is
   * stored only after HNMO accepted the code: a wrong code or a silent address stores nothing.
   */
  router.post(
    '/pair-new',
    requireAuth(services),
    requireRole(services, 'oci:account_write'),
    asyncRoute(async (req: Request, res: Response) => {
      const auth = (req as RequestWithAuth).auth!;
      const body = (req.body ?? {}) as {
        bridgeBaseUrl?: unknown;
        pairingCode?: unknown;
        code?: unknown;
        deviceName?: unknown;
        serverNameHint?: unknown;
      };

      const bridgeBaseUrl =
        typeof body.bridgeBaseUrl === 'string' ? body.bridgeBaseUrl.trim() : '';
      const validation = validatePrivateBridgeUrl(bridgeBaseUrl, {
        allowLoopback: true,
        allowedTailnetSuffix: services.config.tailnetSuffix,
      });
      if (!validation.valid) {
        res.status(400).json({
          error:
            'This address is not on your private network. Use the Tailscale or home-network address of the HNMO server.',
          code: 'INVALID_BRIDGE_URL',
          messageVi:
            'Địa chỉ này không thuộc mạng riêng. Hãy dùng địa chỉ Tailscale hoặc mạng nội bộ của máy chủ HNMO.',
          reason: validation.reason ?? null,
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
        res.status(400).json({
          error: 'Enter the pairing code shown in the HNMO admin page.',
          code: 'PAIRING_CODE_REQUIRED',
          messageVi: 'Hãy nhập mã ghép nối hiện trong trang quản trị HNMO.',
        });
        return;
      }

      const deviceNameRaw = typeof body.deviceName === 'string' ? body.deviceName.trim() : '';
      const deviceName = (deviceNameRaw || 'HVR').slice(0, 80);

      const ok = await verifyStepUp(services, req, res, {
        action: 'oci:account_write',
        targetType: 'hnmo_link',
        targetId: bridgeBaseUrl,
      });
      if (!ok) return;

      const auditFailure = (error: string) => {
        services.repos.audit.log({
          actorUserId: auth.user.id,
          actorLoginName: auth.user.loginName,
          actorRole: auth.user.role,
          sourceIp: auth.sourceIp,
          operation: 'hnmo.device_paired',
          targetType: 'hnmo_link',
          targetId: bridgeBaseUrl,
          outcome: 'failed',
          details: { bridgeBaseUrl, newMachine: true, error },
        });
      };

      let redeemed: Awaited<ReturnType<typeof services.hnmoBridge.redeemPairing>>;
      try {
        redeemed = await services.hnmoBridge.redeemPairing(
          bridgeBaseUrl,
          { code: pairingCode, name: deviceName },
          false,
        );
      } catch (err) {
        auditFailure(err instanceof Error ? err.message : String(err));
        const plain = describePairNewFailure(err);
        res.status(plain.status).json({
          error: plain.en,
          code: plain.code,
          messageVi: plain.vi,
          ...(err instanceof HnmoBridgeError && err.bridgeErrorCode
            ? { bridgeErrorCode: err.bridgeErrorCode }
            : {}),
        });
        return;
      }

      const serverName = resolveHnmoServerName({
        serverName: redeemed.serverName ?? null,
        hint: typeof body.serverNameHint === 'string' ? body.serverNameHint : null,
        bridgeBaseUrl,
      });

      let created: ReturnType<typeof services.repos.createHnmoPairedMachine>;
      try {
        created = services.repos.createHnmoPairedMachine({
          serverName,
          bridgeBaseUrl,
          bearerToken: redeemed.token,
          pairedDeviceId: redeemed.deviceId,
          pairedDeviceName: redeemed.name,
          pairedRole: redeemed.role,
          backupKeyId: redeemed.backupKeyId ?? null,
          backupKeySaved: redeemed.backupKeySaved,
          allowedTailnetSuffix: services.config.tailnetSuffix,
        });
      } catch (err) {
        auditFailure(err instanceof Error ? err.message : String(err));
        res.status(500).json({
          error: 'HNMO accepted the code but HVR could not save the machine. Please try again with a new code.',
          code: 'SAVE_FAILED',
          messageVi:
            'HNMO đã nhận mã nhưng HVR chưa lưu được máy. Hãy thử lại với mã mới.',
        });
        return;
      }

      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'hnmo.device_paired',
        targetType: 'hnmo_link',
        targetId: created.instance.id,
        outcome: 'success',
        details: {
          bridgeBaseUrl: created.link.bridgeBaseUrl,
          deviceId: redeemed.deviceId,
          deviceName: redeemed.name,
          role: redeemed.role,
          newMachine: true,
          serverName,
        },
      });

      res.status(201).json({
        instance: created.instance,
        link: created.link,
        serverName,
        device: {
          deviceId: redeemed.deviceId,
          name: redeemed.name,
          role: redeemed.role,
          createdUtc: redeemed.createdUtc,
        },
      });

      const dataDir = services.config.dataDir;
      if (dataDir && dataDir !== 'memory' && created.link.enabled && created.link.encryptedBackup?.nightlyEnabled) {
        void exportAndStoreEncryptedBackup({
          instanceId: created.instance.id,
          instanceLabel: created.instance.displayName,
          target: {
            bridgeBaseUrl: created.link.bridgeBaseUrl,
            bearerToken: redeemed.token,
            mockMode: false,
          },
          hnmoBridge: services.hnmoBridge,
          hnmoLinks: services.repos.hnmoLinks,
          backupsRootDir: path.join(dataDir, 'hnmo-backups'),
        }).catch(() => {});
      }
    }),
  );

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
      const urlChanged = Boolean(link.rePairRequired) && !link.hasHostToken;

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
          urlChanged,
          rePairRequired: Boolean(link.rePairRequired),
        },
      });

      res.json({
        link,
        rePairRequired: Boolean(link.rePairRequired),
      });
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
      const resolved = resolveReadyBridgeTarget(services, instanceId, res, {
        allowDisabled: true,
      });
      if (!resolved) return;

      try {
        const status = await services.hnmoBridge.getStatus(resolved.target);
        services.repos.hnmoLinks.updatePollResult(instanceId, status, null);
        await services.alertEngine.evaluateHnmoAlerts(resolved.instance, status);
        res.json({
          link: services.repos.hnmoLinks.getLinkByInstanceId(instanceId),
        });
      } catch (err) {
        const isAuthRevoked =
          err instanceof HnmoBridgeError &&
          (err.statusCode === 401 || err.statusCode === 403);
        const errMsg = isAuthRevoked
          ? 'Re-pair required: paired device token was rejected by HNMO Bridge.'
          : err instanceof Error
            ? err.message
            : String(err);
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
      const resolved = resolveReadyBridgeTarget(services, instanceId, res);
      if (!resolved) return;

      const realm = typeof req.query.realm === 'string' ? req.query.realm.trim() : undefined;
      try {
        const result = await services.hnmoBridge.getPlayers(resolved.target, realm);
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
      const resolved = resolveReadyBridgeTarget(services, instanceId, res);
      if (!resolved) return;

      try {
        const result = await services.hnmoBridge.getBackups(resolved.target);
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
      const resolved = resolveReadyBridgeTarget(services, instanceId, res);
      if (!resolved) return;

      const ok = await verifyStepUp(services, req, res, {
        action: 'hnmo:control_destructive',
        targetType: 'hnmo_link',
        targetId: instanceId,
        targetName: resolved.instance.displayName,
      });
      if (!ok) return;

      const abortController = new AbortController();
      const onResClose = () => {
        if (!res.writableEnded) {
          abortController.abort();
        }
      };
      res.on('close', onResClose);

      try {
        const archive = await services.hnmoBridge.openBackupDownloadStream(
          resolved.target,
          fileName,
          abortController.signal,
        );

        let streamedBytes = 0;
        archive.stream.on('data', (chunk: Buffer | Uint8Array) => {
          streamedBytes += chunk.byteLength;
        });

        const safeAttachmentName =
          archive.fileName.replace(/["\\\r\n\x00-\x1f\x7f]/g, '') || 'hnmo-backup.zip';

        res.setHeader('Content-Type', archive.contentType);
        res.setHeader(
          'Content-Disposition',
          `attachment; filename="${safeAttachmentName}"`,
        );
        if (archive.contentLength !== null) {
          res.setHeader('Content-Length', String(archive.contentLength));
        }
        res.setHeader('X-Content-Type-Options', 'nosniff');

        await pipeline(archive.stream, res);

        services.repos.audit.log({
          actorUserId: auth.user.id,
          actorLoginName: auth.user.loginName,
          actorRole: auth.user.role,
          sourceIp: auth.sourceIp,
          operation: 'hnmo:backup_download',
          targetType: 'hnmo_link',
          targetId: instanceId,
          outcome: 'success',
          details: { fileName: safeAttachmentName, bytes: streamedBytes },
        });
      } catch (err) {
        services.repos.audit.log({
          actorUserId: auth.user.id,
          actorLoginName: auth.user.loginName,
          actorRole: auth.user.role,
          sourceIp: auth.sourceIp,
          operation: 'hnmo:backup_download',
          targetType: 'hnmo_link',
          targetId: instanceId,
          outcome: 'failed',
          details: {
            fileName,
            error: err instanceof Error ? err.message : String(err),
          },
        });
        if (!res.headersSent) {
          handleBridgeError(res, err);
        } else if (!res.destroyed) {
          res.destroy(err instanceof Error ? err : undefined);
        }
      } finally {
        res.off('close', onResClose);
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
      const resolved = resolveReadyBridgeTarget(services, instanceId, res);
      if (!resolved) return;

      try {
        const result = await services.hnmoBridge.getOperationStatus(
          resolved.target,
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
      const resolved = resolveReadyBridgeTarget(services, instanceId, res);
      if (!resolved) return;
      const instance = resolved.instance;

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

      if (action === 'kick-player' || action === 'broadcast') {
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
            error: 'Administrator role required for kick and broadcast operations.',
          });
          return;
        }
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

      const target = resolved.target;

      const confirmText = resolveConfirmText(payload, req.body);

      try {
        let result: unknown = {};
        if (
          action === 'host:restart' ||
          action === 'host:start' ||
          (action === 'restart' && !season) ||
          (action === 'start' && !season)
        ) {
          const isHostStart = action === 'host:start' || (action === 'start' && !season);
          if (isHostStart) {
            const liveStatus = await services.hnmoBridge.getStatus(target).catch(() => null);
            if (liveStatus && liveStatus.healthy && !liveStatus.crashState?.crashed) {
              res.status(409).json({
                error: 'HNMO is already running on this host; use host:restart to restart it.',
              });
              return;
            }
          }
          try {
            result = await services.hnmoBridge.restartHost(target, {
              confirmText,
              confirm: payload.confirm === false ? false : true,
            });
          } catch (startErr) {
            const isUnreachableOrTimeout =
              !(startErr instanceof HnmoBridgeError) ||
              startErr.code === 'BRIDGE_UNREACHABLE';
            if (isHostStart && isUnreachableOrTimeout) {
              throw new HnmoBridgeError(
                'BRIDGE_UNREACHABLE',
                "HNMO doesn't answer on that computer and must be started there.",
                '/api/control/v2/restart',
                502,
                {
                  messageVi:
                    'HNMO không phản hồi trên máy chủ đó — hãy mở HNMO trực tiếp trên máy chủ.',
                },
              );
            }
            throw startErr;
          }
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
          const checkRemote = payload.check !== false;
          try {
            result = await services.hnmoBridge.checkUpdate(target, checkRemote);
          } catch (updErr) {
            if (
              updErr instanceof HnmoBridgeError &&
              (updErr.statusCode === 404 || updErr.statusCode === 405 || updErr.statusCode === 501)
            ) {
              result = {
                apiVersion: 'v2',
                unsupported: true,
                available: false,
                currentVersion: resolved.link.lastStatus?.version ?? '1.0.8',
                targetVersion: null,
                notesEn: null,
                notesVi: null,
                state: 'unsupported',
                percent: 0,
                offerSigned: false,
                message:
                  'HNMO 1.0.8 cannot be updated from HVR yet; remote updates start with HNMO 1.0.9.',
                messageVi:
                  'HNMO 1.0.8 chưa hỗ trợ cập nhật từ HVR; tính năng này bắt đầu từ HNMO 1.0.9.',
              };
            } else {
              throw updErr;
            }
          }
        } else if (action === 'update') {
          result = await services.hnmoBridge.triggerUpdate(target);
        } else if (action === 'emergency-lock') {
          result = await services.hnmoBridge.emergencyLock(target, {
            confirmText,
          });
        } else if (action === 'kick-player') {
          const playerName =
            typeof payload.playerName === 'string' ? payload.playerName.trim() : '';
          const targetRealm =
            typeof payload.realm === 'string' && payload.realm.trim()
              ? payload.realm.trim()
              : season;
          result = await services.hnmoBridge.kickPlayer(target, {
            realm: targetRealm,
            playerName,
            reason: typeof payload.reason === 'string' ? payload.reason : undefined,
          });
        } else if (action === 'broadcast') {
          const message =
            typeof payload.message === 'string' ? payload.message.trim() : '';
          result = await services.hnmoBridge.broadcastMessage(target, {
            message,
            realm: season || undefined,
          });
        } else if (action === 'set-season-visibility') {
          if (!season) {
            res.status(400).json({ error: 'realm or season is required for set-season-visibility.' });
            return;
          }
          if (typeof payload.visible !== 'boolean') {
            res.status(400).json({ error: 'payload.visible must be a boolean.' });
            return;
          }
          result = await services.hnmoBridge.setSeasonVisibility(
            target,
            season,
            payload.visible,
          );
        } else if (action === 'set-autostart') {
          if (typeof payload.enabled !== 'boolean') {
            res.status(400).json({ error: 'payload.enabled must be a boolean.' });
            return;
          }
          result = await services.hnmoBridge.setAutostart(
            target,
            payload.enabled,
          );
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
      const resolved = resolveReadyBridgeTarget(services, instanceId, res);
      if (!resolved) return;

      try {
        const result = await services.hnmoBridge.triggerBackup(resolved.target, {
          includeDatabase: true,
        });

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

  router.post(
    '/:instanceId/theme',
    requireAuth(services),
    requireRole(services, 'hnmo:control_safe'),
    asyncRoute(async (req, res) => {
      const instanceId = getParam(req, 'instanceId');
      const resolved = resolveReadyBridgeTarget(services, instanceId, res);
      if (!resolved) return;

      const body = (req.body ?? {}) as { theme?: unknown };
      const theme = body.theme;
      if (
        theme !== 'green' &&
        theme !== 'blue' &&
        theme !== 'gold' &&
        theme !== 'red' &&
        theme !== 'violet'
      ) {
        res.status(400).json({ error: 'Invalid theme preset.' });
        return;
      }

      try {
        const result = await services.hnmoBridge.syncTheme(resolved.target, theme);
        res.json(result);
      } catch (err) {
        handleBridgeError(res, err);
      }
    }),
  );

  router.post(
    '/:instanceId/connection-check',
    requireAuth(services),
    requireRole(services, 'hnmo:control_safe'),
    asyncRoute(async (req, res) => {
      const instanceId = getParam(req, 'instanceId');
      const resolved = resolveReadyBridgeTarget(services, instanceId, res);
      if (!resolved) return;

      const body = (req.body ?? {}) as { scope?: unknown };
      const scope: 'local' | 'external' = body.scope === 'external' ? 'external' : 'local';

      try {
        const localOrMock: HnmoConnectionCheckResult = await services.hnmoBridge.checkConnection(
          resolved.target,
          scope,
        );

        if (scope === 'external') {
          const publicHost = isPublicIpAddress(resolved.instance.publicIp);
          if (!publicHost) {
            res.json({
              ...localOrMock,
              scope: 'external',
              ok: false,
              tested: false,
              testedFrom: null,
              targetHost: null,
              notTestedReason: 'Not tested from outside: no public IP address is configured for this instance.',
              notTestedReasonVi: 'Chưa kiểm tra từ bên ngoài: máy chủ chưa có địa chỉ IP công khai.',
              checkedAtUtc: new Date().toISOString(),
            });
            return;
          }

          if (resolved.target.mockMode) {
            res.json({
              ...localOrMock,
              scope: 'external',
              tested: true,
              testedFrom: 'HVR Control Plane',
              targetHost: publicHost,
              notTestedReason: null,
              notTestedReasonVi: null,
            });
            return;
          }

          const probeOne = async (
            entry: HnmoConnectionCheckPortResult,
          ): Promise<HnmoConnectionCheckPortResult> => {
            if (!entry.ok) return entry;
            const reachable = await probeExternalTcpPort(publicHost, entry.port);
            return reachable
              ? { ...entry, ok: true, blockedAt: 'none', detail: 'Reachable from HVR Control Plane' }
              : {
                  ...entry,
                  ok: false,
                  blockedAt: 'unknown',
                  detail: 'Not reachable',
                };
          };

          const [website, webGame, clientPorts] = await Promise.all([
            probeOne(localOrMock.website),
            probeOne(localOrMock.webGame),
            Promise.all((localOrMock.clientPorts ?? []).map(probeOne)),
          ]);
          const allOk = website.ok && webGame.ok && clientPorts.every((p) => p.ok);
          res.json({
            ...localOrMock,
            scope: 'external',
            ok: allOk,
            tested: true,
            testedFrom: 'HVR Control Plane',
            targetHost: publicHost,
            notTestedReason: null,
            notTestedReasonVi: null,
            checkedAtUtc: new Date().toISOString(),
            website,
            webGame,
            clientPorts,
          });
          return;
        }

        res.json({
          ...localOrMock,
          tested: true,
          testedFrom: 'HNMO Host (Local)',
          targetHost: '127.0.0.1',
          notTestedReason: null,
          notTestedReasonVi: null,
        });
      } catch (err) {
        handleBridgeError(res, err);
      }
    }),
  );

  router.get(
    '/:instanceId/encrypted-backups',
    requireAuth(services),
    requireRole(services, 'fleet:read'),
    asyncRoute((req, res) => {
      const instanceId = getParam(req, 'instanceId');
      const link = services.repos.hnmoLinks.getLinkByInstanceId(instanceId);
      if (!link) {
        res.status(404).json({ error: 'No HNMO Bridge link configured for this instance.' });
        return;
      }
      const backups = services.repos.hnmoLinks
        .listEncryptedBackups(instanceId)
        .map(({ storedPath: _stored, ...entry }) => entry);
      res.json({
        status: link.encryptedBackup ?? null,
        backups,
      });
    }),
  );

  router.post(
    '/:instanceId/encrypted-backup',
    requireAuth(services),
    requireRole(services, 'hnmo:control_safe'),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const instanceId = getParam(req, 'instanceId');
      const resolved = resolveReadyBridgeTarget(services, instanceId, res);
      if (!resolved) return;

      const dataDir = services.config.dataDir;
      if (!dataDir || dataDir === 'memory') {
        res.status(400).json({ error: 'Persistent dataDir is required to store encrypted backups.' });
        return;
      }

      try {
        const result = await exportAndStoreEncryptedBackup({
          instanceId,
          instanceLabel: resolved.instance.displayName,
          target: resolved.target,
          hnmoBridge: services.hnmoBridge,
          hnmoLinks: services.repos.hnmoLinks,
          backupsRootDir: path.join(dataDir, 'hnmo-backups'),
          source: 'manual',
        });
        const updatedLink = services.repos.hnmoLinks.getLinkByInstanceId(instanceId);

        services.repos.audit.log({
          actorUserId: auth.user.id,
          actorLoginName: auth.user.loginName,
          actorRole: auth.user.role,
          sourceIp: auth.sourceIp,
          operation: 'hnmo:encrypted_backup_export',
          targetType: 'hnmo_link',
          targetId: instanceId,
          outcome: 'success',
          details: {
            fileName: result.entry.fileName,
            sha256: result.entry.sha256,
            prunedCount: result.prunedCount,
          },
        });

        res.json({
          ok: true,
          entry: result.entry,
          prunedCount: result.prunedCount,
          link: updatedLink,
        });
      } catch (err) {
        handleBridgeError(res, err);
      }
    }),
  );

  router.post(
    '/:instanceId/encrypted-backup-config',
    requireAuth(services),
    requireRole(services, 'oci:account_write'),
    asyncRoute((req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const instanceId = getParam(req, 'instanceId');
      const link = services.repos.hnmoLinks.getLinkByInstanceId(instanceId);
      if (!link) {
        res.status(404).json({ error: 'No HNMO Bridge link configured for this instance.' });
        return;
      }

      const body = (req.body ?? {}) as {
        nightlyEnabled?: unknown;
        recoveryKeyConfirmed?: unknown;
      };
      if (body.nightlyEnabled !== undefined && typeof body.nightlyEnabled !== 'boolean') {
        res.status(400).json({ error: 'nightlyEnabled must be a boolean.' });
        return;
      }
      if (
        body.recoveryKeyConfirmed !== undefined &&
        typeof body.recoveryKeyConfirmed !== 'boolean'
      ) {
        res.status(400).json({ error: 'recoveryKeyConfirmed must be a boolean.' });
        return;
      }

      const updated = services.repos.hnmoLinks.updateEncryptedBackupConfig(instanceId, {
        ...(typeof body.nightlyEnabled === 'boolean'
          ? { nightlyEnabled: body.nightlyEnabled }
          : {}),
        ...(body.recoveryKeyConfirmed === true ? { recoveryKeyConfirmed: true } : {}),
      });

      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'hnmo:encrypted_backup_config',
        targetType: 'hnmo_link',
        targetId: instanceId,
        outcome: 'success',
        details: {
          nightlyEnabled: updated?.encryptedBackup?.nightlyEnabled,
          recoveryKeyConfirmed: Boolean(updated?.encryptedBackup?.recoveryKeyConfirmedAt),
        },
      });

      res.json({ ok: true, link: updated });
    }),
  );

  router.get(
    '/:instanceId/encrypted-backups/:backupId/download',
    requireAuth(services),
    requireRole(services, 'hnmo:control_destructive'),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const instanceId = getParam(req, 'instanceId');
      const backupId = getParam(req, 'backupId');
      const record = services.repos.hnmoLinks.getEncryptedBackupRecord(instanceId, backupId);
      if (!record) {
        res.status(404).json({ error: 'Encrypted backup not found.' });
        return;
      }

      const safeAttachmentName =
        record.fileName.replace(/["\\\r\n\x00-\x1f\x7f]/g, '') || 'hnmo-backup.enc';
      res.setHeader('Content-Type', 'application/octet-stream');
      res.setHeader('Content-Disposition', `attachment; filename="${safeAttachmentName}"`);
      res.setHeader('X-Content-Type-Options', 'nosniff');
      await pipeline(createReadStream(record.storedPath), res);

      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'hnmo:encrypted_backup_download',
        targetType: 'hnmo_link',
        targetId: instanceId,
        outcome: 'success',
        details: {
          backupId,
          fileName: safeAttachmentName,
          sha256: record.sha256,
          bytes: record.sizeBytes,
        },
      });
    }),
  );

  return router;
}
