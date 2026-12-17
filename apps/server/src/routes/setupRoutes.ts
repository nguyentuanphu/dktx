import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { Router } from 'express';
import type { SetupChecklistStatus } from '@dktx/shared';
import { resolveGoogleRuntimeConfig } from '../security/googleAuth.js';
import {
  asyncRoute,
  requireAuth,
  type AppServices,
  type RequestWithAuth,
} from './middleware.js';

const execFileAsync = promisify(execFile);

export interface DetectedTailscaleStatus {
  installed: boolean;
  running: boolean;
  dnsName: string | null;
  tailscaleIp: string | null;
}

/**
 * Queries the local Tailscale daemon (`tailscale status --json`) best-effort with a
 * tight timeout so setup diagnostics can show the exact MagicDNS URL automatically.
 */
export async function detectLocalTailscaleStatus(): Promise<DetectedTailscaleStatus> {
  try {
    const { stdout } = await execFileAsync('tailscale', ['status', '--json'], {
      timeout: 1500,
      windowsHide: true,
      maxBuffer: 512 * 1024,
    });
    const parsed = JSON.parse(stdout) as {
      BackendState?: unknown;
      Self?: {
        DNSName?: unknown;
        TailscaleIPs?: unknown;
        Online?: unknown;
      };
    };

    const dnsRaw =
      typeof parsed.Self?.DNSName === 'string' ? parsed.Self.DNSName.trim() : '';
    const dnsName = dnsRaw ? dnsRaw.replace(/\.$/, '') : null;
    const ips = Array.isArray(parsed.Self?.TailscaleIPs)
      ? parsed.Self.TailscaleIPs.filter((ip): ip is string => typeof ip === 'string')
      : [];
    const tailscaleIp = ips.find((ip) => /^\d+\.\d+\.\d+\.\d+$/.test(ip)) ?? null;
    const running =
      parsed.BackendState === 'Running' || parsed.Self?.Online === true || Boolean(tailscaleIp);

    return {
      installed: true,
      running,
      dnsName,
      tailscaleIp,
    };
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    return {
      installed: code !== 'ENOENT',
      running: false,
      dnsName: null,
      tailscaleIp: null,
    };
  }
}

/**
 * Built-in setup & environment readiness diagnostics routes mounted at `/api/setup`.
 */
export function createSetupRouter(
  services: AppServices,
  options: {
    detectTailscale?: () => Promise<DetectedTailscaleStatus>;
  } = {},
): Router {
  const router = Router();
  const detectTailscale = options.detectTailscale ?? detectLocalTailscaleStatus;

  router.get(
    '/status',
    requireAuth(services),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const tailscale = await detectTailscale();

      const accounts = services.repos.oracleAccounts.listAccounts();
      const realOracleAccountsCount = accounts.filter(
        (a) => a.providerMode === 'oci',
      ).length;
      const sandboxAccountsCount = accounts.filter(
        (a) => a.providerMode === 'sandbox_mock',
      ).length;
      const pairedDevicesCount = services.repos.pairedDevices
        .list()
        .filter((d) => !d.revokedAt).length;
      const googleRuntime = resolveGoogleRuntimeConfig(
        services.config,
        services.repos.kvConfig,
      );
      const hnmoLinksCount = services.repos.hnmoLinks.listLinks().length;

      const payload: SetupChecklistStatus = {
        platform: process.platform,
        nodeVersion: process.version,
        origin: services.config.rpOrigin,
        isHttps: services.config.rpOrigin.startsWith('https://'),
        isLocalhost:
          services.config.rpId === 'localhost' || services.config.rpId === '127.0.0.1',
        googleCallbackUri: googleRuntime.redirectUri,
        tailscale,
        readiness: {
          twoFactorEnabled: Boolean(
            auth.profile.totpEnabled || auth.profile.passkeyCount > 0,
          ),
          oracleAccountsCount: accounts.length,
          realOracleAccountsCount,
          sandboxAccountsCount,
          pairedDevicesCount,
          googleAuthEnabled: googleRuntime.enabled,
          hnmoLinksCount,
        },
      };

      res.json(payload);
    }),
  );

  return router;
}
