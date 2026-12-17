import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { Router } from 'express';
import {
  isPrivateMeshHost,
  type AutoDiscoveryReport,
  type DiscoveredHnmoEndpoint,
  type DiscoveredTailscalePeer,
  type HvrUpdateStatus,
  type SetupChecklistStatus,
  type SuggestedInstanceMatch,
  type VpsInstance,
} from '@dktx/shared';
import { resolveGoogleRuntimeConfig } from '../security/googleAuth.js';
import {
  applyLinuxServerUpdate,
  verifyHvrRemoteRelease,
  type HvrUpdaterOptions,
} from '../services/hvrUpdater.js';
import {
  asyncRoute,
  requireAuth,
  requireRole,
  verifyStepUp,
  type AppServices,
  type RequestWithAuth,
} from './middleware.js';

const execFileAsync = promisify(execFile);

const HNMO_ADMIN_PORTS = [8095, 8096, 8097] as const;
const HNMO_BRIDGE_PORT = 8080;

export interface DetectedTailscaleStatus {
  installed: boolean;
  running: boolean;
  dnsName: string | null;
  tailscaleIp: string | null;
  peers: DiscoveredTailscalePeer[];
}

export interface HttpProbeResult {
  reachable: boolean;
  statusCode: number | null;
}

function normalizeTailscaleOs(raw: unknown): DiscoveredTailscalePeer['os'] {
  if (typeof raw !== 'string') return 'other';
  const lower = raw.toLowerCase();
  if (lower.includes('win')) return 'windows';
  if (lower.includes('linux')) return 'linux';
  if (lower.includes('mac') || lower.includes('darwin')) return 'macos';
  return 'other';
}

function normalizeNameToken(raw: string): string {
  return raw.toLowerCase().replace(/[^a-z0-9]/g, '');
}

/**
 * Queries the local Tailscale daemon (`tailscale status --json`) best-effort with a
 * tight timeout to discover both this node and online peers in the private mesh.
 */
export async function detectLocalTailscaleStatus(): Promise<DetectedTailscaleStatus> {
  try {
    const { stdout } = await execFileAsync('tailscale', ['status', '--json'], {
      timeout: 1500,
      windowsHide: true,
      maxBuffer: 1024 * 1024,
    });
    const parsed = JSON.parse(stdout) as {
      BackendState?: unknown;
      Self?: {
        DNSName?: unknown;
        TailscaleIPs?: unknown;
        Online?: unknown;
      };
      Peer?: Record<
        string,
        {
          HostName?: unknown;
          DNSName?: unknown;
          TailscaleIPs?: unknown;
          OS?: unknown;
          Online?: unknown;
        }
      >;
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

    const peers: DiscoveredTailscalePeer[] = [];
    if (parsed.Peer && typeof parsed.Peer === 'object') {
      for (const peer of Object.values(parsed.Peer)) {
        if (!peer || typeof peer !== 'object') continue;
        const peerDns =
          typeof peer.DNSName === 'string' && peer.DNSName.trim()
            ? peer.DNSName.trim().replace(/\.$/, '')
            : null;
        const peerHost =
          typeof peer.HostName === 'string' && peer.HostName.trim()
            ? peer.HostName.trim()
            : peerDns?.split('.')[0] ?? 'tailscale-node';
        const peerIps = Array.isArray(peer.TailscaleIPs)
          ? peer.TailscaleIPs.filter((ip): ip is string => typeof ip === 'string')
          : [];
        const peerIp = peerIps.find((ip) => /^\d+\.\d+\.\d+\.\d+$/.test(ip)) ?? null;
        peers.push({
          hostName: peerHost,
          dnsName: peerDns,
          tailscaleIp: peerIp,
          os: normalizeTailscaleOs(peer.OS),
          online: Boolean(peer.Online),
        });
      }
    }

    peers.sort((a, b) => Number(b.online) - Number(a.online) || a.hostName.localeCompare(b.hostName));

    return {
      installed: true,
      running,
      dnsName,
      tailscaleIp,
      peers,
    };
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    return {
      installed: code !== 'ENOENT',
      running: false,
      dnsName: null,
      tailscaleIp: null,
      peers: [],
    };
  }
}

async function defaultHttpProbe(url: string, timeoutMs = 800): Promise<HttpProbeResult> {
  try {
    const res = await fetch(url, {
      method: 'GET',
      redirect: 'manual',
      signal: AbortSignal.timeout(timeoutMs),
    });
    return {
      reachable: res.status >= 200 && res.status < 500,
      statusCode: res.status,
    };
  } catch {
    return {
      reachable: false,
      statusCode: null,
    };
  }
}

function matchTailscalePeersToInstances(
  instances: VpsInstance[],
  peers: DiscoveredTailscalePeer[],
): SuggestedInstanceMatch[] {
  const candidates = peers.filter((p) => Boolean(p.tailscaleIp));
  if (instances.length === 0 || candidates.length === 0) {
    return [];
  }

  const onlinePeers = candidates.filter((p) => p.online);
  const pool = onlinePeers.length > 0 ? onlinePeers : candidates;
  const matches: SuggestedInstanceMatch[] = [];

  for (const inst of instances) {
    const instToken = normalizeNameToken(inst.displayName);
    let chosen: DiscoveredTailscalePeer | undefined = pool.find((p) => {
      if (inst.tailscaleIp && p.tailscaleIp === inst.tailscaleIp) return true;
      if (inst.tailscaleHostname && p.dnsName === inst.tailscaleHostname) return true;
      const pTok = normalizeNameToken(p.hostName);
      return Boolean(instToken && pTok && (instToken.includes(pTok) || pTok.includes(instToken)));
    });

    if (!chosen && (inst.osType === 'linux' || inst.osType === 'windows')) {
      const sameOsPeers = pool.filter((p) => p.os === inst.osType);
      const sameOsInstances = instances.filter((i) => i.osType === inst.osType);
      if (sameOsPeers.length === 1 && sameOsInstances.length === 1) {
        chosen = sameOsPeers[0];
      }
    }

    if (chosen && chosen.tailscaleIp) {
      matches.push({
        instanceId: inst.id,
        displayName: inst.displayName,
        peerHostName: chosen.hostName,
        tailscaleIp: chosen.tailscaleIp,
        tailscaleHostname: chosen.dnsName,
      });
    }
  }

  return matches;
}

/**
 * Built-in setup diagnostics, Tailscale & HNMO auto-discovery routes mounted at `/api/setup`.
 */
export function createSetupRouter(
  services: AppServices,
  options: {
    detectTailscale?: () => Promise<DetectedTailscaleStatus>;
    probeHttp?: (url: string) => Promise<HttpProbeResult>;
    updaterOptions?: HvrUpdaterOptions;
    onRestartRequested?: () => void;
  } = {},
): Router {
  const router = Router();
  const detectTailscale = options.detectTailscale ?? detectLocalTailscaleStatus;
  const probeHttp = options.probeHttp ?? ((url: string) => defaultHttpProbe(url, 800));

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
        tailscale: {
          installed: tailscale.installed,
          running: tailscale.running,
          dnsName: tailscale.dnsName,
          tailscaleIp: tailscale.tailscaleIp,
        },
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

  router.post(
    '/auto-discover',
    requireAuth(services),
    asyncRoute(async (_req, res) => {
      const tailscale = await detectTailscale();
      const instances = services.repos.instances.listInstances();
      const hnmoEndpoints: DiscoveredHnmoEndpoint[] = [];

      // 1. Probe local loopback ports (same PC / same VPS as HVR backend)
      await Promise.all([
        ...HNMO_ADMIN_PORTS.map(async (port) => {
          const url = `http://127.0.0.1:${port}`;
          const probe = await probeHttp(url);
          if (probe.reachable) {
            hnmoEndpoints.push({
              kind: 'admin_panel',
              host: '127.0.0.1',
              port,
              url,
              source: 'localhost',
              peerName: 'This Machine (localhost)',
              reachable: true,
              requiresTunnel: false,
              statusCode: probe.statusCode,
              note: `HNMO Admin Panel reachable directly on port ${port}.`,
            });
          }
        }),
        (async () => {
          const baseUrl = `http://127.0.0.1:${HNMO_BRIDGE_PORT}`;
          const probe = await probeHttp(`${baseUrl}/api/control/status`);
          if (probe.reachable) {
            hnmoEndpoints.push({
              kind: 'bridge',
              host: '127.0.0.1',
              port: HNMO_BRIDGE_PORT,
              url: baseUrl,
              source: 'localhost',
              peerName: 'This Machine (localhost)',
              reachable: true,
              requiresTunnel: false,
              statusCode: probe.statusCode,
              note: `HNMO Bridge detected on port ${HNMO_BRIDGE_PORT}.`,
            });
          }
        })(),
      ]);

      // 2. Probe up to 8 online Tailscale peers for Bridge & AdminPanel endpoints
      const onlinePeers = tailscale.peers
        .filter((p) => p.online && Boolean(p.tailscaleIp))
        .slice(0, 8);

      await Promise.all(
        onlinePeers.map(async (peer) => {
          const ip = peer.tailscaleIp!;
          const bridgeBase = `http://${ip}:${HNMO_BRIDGE_PORT}`;
          const bridgeProbe = await probeHttp(`${bridgeBase}/api/control/status`);
          if (bridgeProbe.reachable) {
            hnmoEndpoints.push({
              kind: 'bridge',
              host: ip,
              port: HNMO_BRIDGE_PORT,
              url: bridgeBase,
              source: 'tailscale_peer',
              peerName: peer.hostName,
              reachable: true,
              requiresTunnel: false,
              statusCode: bridgeProbe.statusCode,
              note: `HNMO Bridge reachable on ${peer.hostName} (${ip}).`,
            });
          }

          const adminProbe = await probeHttp(`http://${ip}:${HNMO_ADMIN_PORTS[0]}`);
          if (adminProbe.reachable) {
            hnmoEndpoints.push({
              kind: 'admin_panel',
              host: ip,
              port: HNMO_ADMIN_PORTS[0],
              url: `http://${ip}:${HNMO_ADMIN_PORTS[0]}`,
              source: 'tailscale_peer',
              peerName: peer.hostName,
              reachable: true,
              requiresTunnel: false,
              statusCode: adminProbe.statusCode,
              note: `HNMO Admin Panel reachable over Tailscale on ${peer.hostName}.`,
            });
          } else if (bridgeProbe.reachable) {
            hnmoEndpoints.push({
              kind: 'admin_panel',
              host: ip,
              port: HNMO_ADMIN_PORTS[0],
              url: `http://${ip}:${HNMO_ADMIN_PORTS[0]}`,
              source: 'tailscale_peer',
              peerName: peer.hostName,
              reachable: false,
              requiresTunnel: true,
              statusCode: null,
              note: `Admin Panel on ${peer.hostName} listens only on 127.0.0.1:${HNMO_ADMIN_PORTS[0]}. Use 1-click HVR SSH Tunnel to connect securely.`,
            });
          }
        }),
      );

      const suggestedInstanceMatches = matchTailscalePeersToInstances(
        instances,
        tailscale.peers,
      );

      const report: AutoDiscoveryReport = {
        scannedAt: new Date().toISOString(),
        tailscaleAvailable: tailscale.running || tailscale.installed,
        self: {
          dnsName: tailscale.dnsName,
          tailscaleIp: tailscale.tailscaleIp,
        },
        peers: tailscale.peers,
        hnmoEndpoints,
        suggestedInstanceMatches,
      };

      res.json(report);
    }),
  );

  router.post(
    '/apply-discovery',
    requireAuth(services),
    requireRole(services, 'instance:power'),
    asyncRoute((req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const body = (req.body ?? {}) as {
        matches?: Array<{
          instanceId?: unknown;
          tailscaleIp?: unknown;
          tailscaleHostname?: unknown;
        }>;
      };

      if (!Array.isArray(body.matches) || body.matches.length === 0) {
        res.status(400).json({ error: 'matches array is required.' });
        return;
      }

      const updated: VpsInstance[] = [];
      for (const item of body.matches.slice(0, 50)) {
        const instanceId =
          typeof item.instanceId === 'string' ? item.instanceId.trim() : '';
        const tailscaleIp =
          typeof item.tailscaleIp === 'string' && item.tailscaleIp.trim()
            ? item.tailscaleIp.trim()
            : null;
        const tailscaleHostname =
          typeof item.tailscaleHostname === 'string' && item.tailscaleHostname.trim()
            ? item.tailscaleHostname.trim()
            : null;

        if (!instanceId) continue;
        if (tailscaleIp && !isPrivateMeshHost(tailscaleIp, false)) {
          res.status(400).json({
            error: `Invalid private mesh IP "${tailscaleIp}".`,
          });
          return;
        }
        if (tailscaleHostname && !isPrivateMeshHost(tailscaleHostname, false)) {
          res.status(400).json({
            error: `Invalid private mesh hostname "${tailscaleHostname}".`,
          });
          return;
        }

        const next = services.repos.instances.updateConnectionInfo(instanceId, {
          ...(tailscaleIp !== null ? { tailscaleIp } : {}),
          ...(tailscaleHostname !== null ? { tailscaleHostname } : {}),
        });
        if (next) {
          updated.push(next);
        }
      }

      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'setup.apply_discovery',
        targetType: 'instances',
        targetId: updated.map((u) => u.id).join(',') || 'none',
        outcome: 'success',
        details: { updatedCount: updated.length },
      });

      res.json({ updatedCount: updated.length, instances: updated });
    }),
  );

  router.get(
    '/update-check',
    requireAuth(services),
    asyncRoute(async (_req, res) => {
      const checked = await verifyHvrRemoteRelease(options.updaterOptions);
      const payload: HvrUpdateStatus = checked.status;
      res.json(payload);
    }),
  );

  router.post(
    '/update-apply',
    requireAuth(services),
    requireRole(services, 'oci:account_write'),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const ok = await verifyStepUp(services, req, res, {
        action: 'oci:account_write',
        targetType: 'system',
        targetId: 'hvr-control-plane',
        targetName: 'update',
      });
      if (!ok) return;

      const applied = await applyLinuxServerUpdate(options.updaterOptions);
      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'setup.update_apply',
        targetType: 'system',
        targetId: applied.updatedTo ?? 'hvr',
        outcome: applied.ok ? 'success' : 'failed',
        details: { message: applied.message, restarted: Boolean(applied.restarted) },
      });

      if (!applied.ok) {
        res.status(409).json(applied);
        return;
      }

      res.json(applied);
      if (applied.restarted) {
        if (options.onRestartRequested) {
          options.onRestartRequested();
        } else {
          setTimeout(() => process.exit(0), 600);
        }
      }
    }),
  );

  return router;
}
