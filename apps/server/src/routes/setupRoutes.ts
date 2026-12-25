import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { Router } from 'express';
import {
  extractTailnetSuffix,
  isLoopbackHost,
  isPrivateMeshHost,
  normalizeTailnetSuffix,
  type AutoDiscoveryReport,
  type DiscoveredHnmoEndpoint,
  type DiscoveredTailscalePeer,
  type HvrUpdateStatus,
  type SetupChecklistStatus,
  type SuggestedInstanceMatch,
  type TailscaleAclAuditResult,
  type TailscaleAclConfigSummary,
  type VpsInstance,
} from '@dktx/shared';
import { auditLocalStorageSecurity } from '../security/cryptoVault.js';
import { resolveGoogleRuntimeConfig } from '../security/googleAuth.js';
import {
  applyLinuxServerUpdate,
  verifyHvrRemoteRelease,
  type HvrUpdaterOptions,
} from '../services/hvrUpdater.js';
import {
  buildRecommendedTailscaleAcl,
  fetchAndAuditTailscaleAcl,
  normalizeGamePortAllowlist,
  normalizeTailscaleOwnerIdentity,
} from '../services/tailscaleAcl.js';
import {
  asyncRoute,
  isOwnPcRequest,
  requireAuth,
  requireRole,
  verifyStepUp,
  type AppServices,
  type RequestWithAuth,
} from './middleware.js';

const execFileAsync = promisify(execFile);

const HNMO_ADMIN_PORTS = [8095, 8096, 8097, 8098] as const;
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

const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TAILSCALE_NODE_ID_RE = /^[a-zA-Z0-9._:-]{1,128}$/;

function normalizeTailscaleDns(raw: string | null | undefined): string | null {
  if (!raw || typeof raw !== 'string') return null;
  const cleaned = raw.trim().replace(/\.$/, '').toLowerCase();
  return cleaned || null;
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
          ID?: unknown;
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
        const peerNodeId =
          typeof peer.ID === 'string' && peer.ID.trim() ? peer.ID.trim() : null;
        peers.push({
          nodeId: peerNodeId,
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

/**
 * Matches Tailscale peers to tracked OCI instances strictly by exact identity:
 * stored Tailscale node ID, exact MagicDNS FQDN (within the configured tailnet),
 * exact hostname + tailnet suffix, or exact previously verified Tailscale IP.
 * Never matches on substrings or OS heuristics so look-alike names are refused.
 */
function matchTailscalePeersToInstances(
  instances: VpsInstance[],
  peers: DiscoveredTailscalePeer[],
  tailnetSuffix: string | null = null,
): SuggestedInstanceMatch[] {
  const candidates = peers
    .filter((p) => Boolean(p.tailscaleIp))
    .sort((a, b) => Number(b.online) - Number(a.online));
  if (instances.length === 0 || candidates.length === 0) {
    return [];
  }

  const normalizedSuffix = normalizeTailnetSuffix(tailnetSuffix);
  const matches: SuggestedInstanceMatch[] = [];

  for (const inst of instances) {
    const instNodeId = inst.tailscaleNodeId?.trim() || null;
    const instHost = normalizeTailscaleDns(inst.tailscaleHostname);
    const displayLabel = inst.displayName.trim().replace(/\.$/, '').toLowerCase();

    let chosen: DiscoveredTailscalePeer | undefined;
    let matchBasis: SuggestedInstanceMatch['matchBasis'] | undefined;

    if (instNodeId) {
      chosen = candidates.find((p) => p.nodeId?.trim() === instNodeId);
      if (chosen) matchBasis = 'tailscale_node_id';
    }

    if (!chosen && instHost && instHost.endsWith('.ts.net')) {
      chosen = candidates.find((p) => {
        const peerDns = normalizeTailscaleDns(p.dnsName);
        if (!peerDns || peerDns !== instHost) return false;
        if (normalizedSuffix && extractTailnetSuffix(peerDns) !== normalizedSuffix) {
          return false;
        }
        return true;
      });
      if (chosen) matchBasis = 'tailscale_fqdn';
    }

    if (!chosen && normalizedSuffix) {
      const candidateFqdns = new Set<string>();
      if (instHost && DNS_LABEL_RE.test(instHost)) {
        candidateFqdns.add(`${instHost}.${normalizedSuffix}`);
      }
      if (DNS_LABEL_RE.test(displayLabel)) {
        candidateFqdns.add(`${displayLabel}.${normalizedSuffix}`);
      } else if (
        displayLabel.endsWith(`.${normalizedSuffix}`) &&
        displayLabel.length > normalizedSuffix.length + 1
      ) {
        candidateFqdns.add(displayLabel);
      }

      if (candidateFqdns.size > 0) {
        chosen = candidates.find((p) => {
          const peerDns = normalizeTailscaleDns(p.dnsName);
          return Boolean(peerDns && candidateFqdns.has(peerDns));
        });
        if (chosen) matchBasis = 'hostname_with_tailnet';
      }
    }

    if (!chosen && inst.tailscaleIp) {
      chosen = candidates.find((p) => p.tailscaleIp === inst.tailscaleIp);
      if (chosen) matchBasis = 'tailscale_ip';
    }

    if (chosen && chosen.tailscaleIp && matchBasis) {
      matches.push({
        instanceId: inst.id,
        displayName: inst.displayName,
        peerNodeId: chosen.nodeId ?? null,
        peerHostName: chosen.hostName,
        tailscaleIp: chosen.tailscaleIp,
        tailscaleHostname: chosen.dnsName,
        matchBasis,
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
    tailscaleFetch?: typeof fetch;
    tailscaleApiBaseUrl?: string;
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

      const effectiveTailnetSuffix =
        services.config.tailnetSuffix ?? extractTailnetSuffix(tailscale.dnsName);

      let lastAclAudit: TailscaleAclAuditResult | null = null;
      const rawLastAudit = services.repos.kvConfig.get('tailscale_acl_last_audit_json');
      if (rawLastAudit) {
        try {
          lastAclAudit = JSON.parse(rawLastAudit) as TailscaleAclAuditResult;
        } catch {
          lastAclAudit = null;
        }
      }
      const aclTokenConfigured = Boolean(
        services.repos.kvConfig.get('tailscale_acl_api_token_enc'),
      );
      const localSecurity = auditLocalStorageSecurity({
        dataDir: services.config.dataDir,
        masterKeyPath: services.config.masterKeyPath,
        setupTokenPath: services.config.setupTokenPath,
      });

      const payload: SetupChecklistStatus = {
        platform: process.platform,
        nodeVersion: process.version,
        origin: services.config.rpOrigin,
        isHttps: services.config.rpOrigin.startsWith('https://'),
        isLocalhost:
          services.config.rpId === 'localhost' || services.config.rpId === '127.0.0.1',
        tailnetSuffix: effectiveTailnetSuffix,
        googleCallbackUri: googleRuntime.redirectUri,
        tailscale: {
          installed: tailscale.installed,
          running: tailscale.running,
          dnsName: tailscale.dnsName,
          tailscaleIp: tailscale.tailscaleIp,
          aclTokenConfigured,
          aclAuditSafe: lastAclAudit ? lastAclAudit.safe : null,
          aclLastCheckedAt: lastAclAudit?.checkedAt ?? null,
        },
        readiness: {
          twoFactorEnabled: Boolean(
            auth.profile.totpEnabled || auth.profile.passkeyCount > 0,
          ),
          oracleAccountsCount: accounts.length,
          realOracleAccountsCount,
          sandboxAccountsCount,
          pairedDevicesCount,
          googleAuthEnabled: Boolean(googleRuntime.enabled && googleRuntime.keyPinned),
          hnmoLinksCount,
        },
        localSecurity,
      };

      res.json(payload);
    }),
  );

  const getSavedGamePorts = (): string[] => {
    const raw = services.repos.kvConfig.get('tailscale_acl_game_ports_json');
    if (raw) {
      try {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) {
          return normalizeGamePortAllowlist(
            parsed.filter((p): p is string => typeof p === 'string'),
          );
        }
      } catch {
        // Fallback to default port allow-list.
      }
    }
    return normalizeGamePortAllowlist();
  };

  const buildAclConfigSummary = (gamePorts?: string[]): TailscaleAclConfigSummary => {
    const ownerIdentity =
      services.repos.kvConfig.get('tailscale_acl_owner_identity') || null;
    const tailnet = services.repos.kvConfig.get('tailscale_acl_tailnet') || null;
    const hasApiToken = Boolean(
      services.repos.kvConfig.get('tailscale_acl_api_token_enc'),
    );
    const effectivePorts = normalizeGamePortAllowlist(
      gamePorts && gamePorts.length > 0 ? gamePorts : getSavedGamePorts(),
    );
    let lastAudit: TailscaleAclAuditResult | null = null;
    const rawAudit = services.repos.kvConfig.get('tailscale_acl_last_audit_json');
    if (rawAudit) {
      try {
        lastAudit = JSON.parse(rawAudit) as TailscaleAclAuditResult;
      } catch {
        lastAudit = null;
      }
    }
    return {
      ownerIdentity,
      tailnet,
      hasApiToken,
      generatedAclJson: buildRecommendedTailscaleAcl({
        ownerIdentity,
        gamePorts: effectivePorts,
      }),
      lastAudit,
    };
  };

  router.get(
    '/tailscale/acl-config',
    requireAuth(services),
    requireRole(services, 'oci:account_write'),
    asyncRoute((req, res) => {
      const rawPorts =
        typeof req.query.gamePorts === 'string'
          ? req.query.gamePorts
              .split(',')
              .map((p) => p.trim())
              .filter(Boolean)
          : undefined;
      res.json(buildAclConfigSummary(rawPorts));
    }),
  );

  router.put(
    '/tailscale/acl-config',
    requireAuth(services),
    requireRole(services, 'oci:account_write'),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const body = (req.body ?? {}) as {
        ownerIdentity?: unknown;
        tailnet?: unknown;
        apiToken?: unknown;
        clearApiToken?: unknown;
        gamePorts?: unknown;
      };

      let normalizedOwner: string | null = null;
      try {
        normalizedOwner =
          typeof body.ownerIdentity === 'string'
            ? normalizeTailscaleOwnerIdentity(body.ownerIdentity)
            : null;
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Invalid Tailscale owner identity.',
        });
        return;
      }

      const tailnet =
        typeof body.tailnet === 'string' && body.tailnet.trim()
          ? body.tailnet.trim()
          : null;
      if (tailnet && !/^[a-zA-Z0-9._-]{1,128}$/.test(tailnet)) {
        res.status(400).json({ error: 'Invalid Tailscale tailnet name.' });
        return;
      }

      const stepUpOk = await verifyStepUp(services, req, res, {
        action: 'oci:account_write',
        targetType: 'tailscale_acl',
        targetId: 'tailscale-acl',
        targetName: 'tailscale-acl',
      });
      if (!stepUpOk) return;

      if (normalizedOwner) {
        services.repos.kvConfig.set('tailscale_acl_owner_identity', normalizedOwner);
      } else {
        services.repos.kvConfig.delete('tailscale_acl_owner_identity');
      }

      if (tailnet) {
        services.repos.kvConfig.set('tailscale_acl_tailnet', tailnet);
      } else {
        services.repos.kvConfig.delete('tailscale_acl_tailnet');
      }

      if (Array.isArray(body.gamePorts)) {
        const cleanPorts = normalizeGamePortAllowlist(
          body.gamePorts.filter((p): p is string => typeof p === 'string'),
        );
        services.repos.kvConfig.set(
          'tailscale_acl_game_ports_json',
          JSON.stringify(cleanPorts),
        );
      }

      if (body.clearApiToken === true) {
        services.repos.kvConfig.delete('tailscale_acl_api_token_enc');
      } else if (typeof body.apiToken === 'string' && body.apiToken.trim()) {
        services.repos.kvConfig.set(
          'tailscale_acl_api_token_enc',
          body.apiToken.trim(),
          true,
        );
      }

      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'setup.tailscale_acl_config',
        targetType: 'tailscale_acl',
        targetId: tailnet ?? '-',
        outcome: 'success',
        details: {
          hasOwnerIdentity: Boolean(normalizedOwner),
          hasApiToken: Boolean(
            services.repos.kvConfig.get('tailscale_acl_api_token_enc'),
          ),
        },
      });

      res.json(buildAclConfigSummary());
    }),
  );

  router.post(
    '/tailscale/acl-audit',
    requireAuth(services),
    requireRole(services, 'oci:account_write'),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const body = (req.body ?? {}) as {
        tailnet?: unknown;
        apiToken?: unknown;
        ownerIdentity?: unknown;
      };

      const savedToken =
        services.repos.kvConfig.get('tailscale_acl_api_token_enc') ?? '';
      const rawToken =
        typeof body.apiToken === 'string' && body.apiToken.trim()
          ? body.apiToken.trim()
          : savedToken.trim();

      if (!rawToken) {
        res.status(400).json({
          error:
            'No read-only Tailscale API token configured. Save one via SafeSecretInput first.',
        });
        return;
      }

      const detectedTailnet =
        services.config.tailnetSuffix ??
        extractTailnetSuffix((await detectTailscale()).dnsName);
      const tailnet =
        (typeof body.tailnet === 'string' && body.tailnet.trim()) ||
        services.repos.kvConfig.get('tailscale_acl_tailnet') ||
        detectedTailnet ||
        '-';

      const rawOwner =
        typeof body.ownerIdentity === 'string' && body.ownerIdentity.trim()
          ? body.ownerIdentity
          : services.repos.kvConfig.get('tailscale_acl_owner_identity') || null;

      let ownerIdentity: string | null = null;
      try {
        ownerIdentity = normalizeTailscaleOwnerIdentity(rawOwner);
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Invalid Tailscale owner identity.',
        });
        return;
      }

      const gamePorts = Array.isArray((body as { gamePorts?: unknown }).gamePorts)
        ? normalizeGamePortAllowlist(
            ((body as { gamePorts?: unknown[] }).gamePorts ?? []).filter(
              (p): p is string => typeof p === 'string',
            ),
          )
        : getSavedGamePorts();

      try {
        const result = await fetchAndAuditTailscaleAcl({
          tailnet,
          apiToken: rawToken,
          ownerIdentity,
          gamePorts,
          apiBaseUrl: options.tailscaleApiBaseUrl,
          fetchImpl: options.tailscaleFetch,
        });

        services.repos.kvConfig.set(
          'tailscale_acl_last_audit_json',
          JSON.stringify(result),
        );

        services.repos.audit.log({
          actorUserId: auth.user.id,
          actorLoginName: auth.user.loginName,
          actorRole: auth.user.role,
          sourceIp: auth.sourceIp,
          operation: 'setup.tailscale_acl_audit',
          targetType: 'tailscale_acl',
          targetId: tailnet,
          outcome: result.safe ? 'success' : 'denied',
          details: {
            safe: result.safe,
            findingsCount: result.findings.length,
            summary: result.summary,
          },
        });

        res.json(result);
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Tailscale ACL check failed.';
        services.repos.audit.log({
          actorUserId: auth.user.id,
          actorLoginName: auth.user.loginName,
          actorRole: auth.user.role,
          sourceIp: auth.sourceIp,
          operation: 'setup.tailscale_acl_audit',
          targetType: 'tailscale_acl',
          targetId: tailnet,
          outcome: 'failed',
          details: { error: msg },
        });
        res.status(502).json({ error: msg });
      }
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
          const v2Probe = await probeHttp(`${baseUrl}/api/control/v2/status`);
          const probe = v2Probe.reachable
            ? v2Probe
            : await probeHttp(`${baseUrl}/api/control/status`);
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
          const v2BridgeProbe = await probeHttp(`${bridgeBase}/api/control/v2/status`);
          const bridgeProbe = v2BridgeProbe.reachable
            ? v2BridgeProbe
            : await probeHttp(`${bridgeBase}/api/control/status`);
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

      const effectiveTailnetSuffix =
        services.config.tailnetSuffix ?? extractTailnetSuffix(tailscale.dnsName);

      const suggestedInstanceMatches = matchTailscalePeersToInstances(
        instances,
        tailscale.peers,
        effectiveTailnetSuffix,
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
    requireRole(services, 'oci:account_write'),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const body = (req.body ?? {}) as {
        matches?: Array<{
          instanceId?: unknown;
          tailscaleIp?: unknown;
          tailscaleHostname?: unknown;
          tailscaleNodeId?: unknown;
        }>;
      };

      if (!Array.isArray(body.matches) || body.matches.length === 0) {
        res.status(400).json({ error: 'matches array is required.' });
        return;
      }

      const stepUpOk = await verifyStepUp(services, req, res, {
        action: 'oci:account_write',
        targetType: 'setup_discovery',
        targetId: 'apply-discovery',
        targetName: 'apply-discovery',
      });
      if (!stepUpOk) return;

      const allowedTailnetSuffix =
        services.config.tailnetSuffix ??
        extractTailnetSuffix((await detectTailscale()).dnsName);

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
        const tailscaleNodeId =
          typeof item.tailscaleNodeId === 'string' && item.tailscaleNodeId.trim()
            ? item.tailscaleNodeId.trim()
            : null;

        if (!instanceId) continue;
        if (tailscaleIp && !isPrivateMeshHost(tailscaleIp, false, allowedTailnetSuffix)) {
          res.status(400).json({
            error: `Invalid private mesh IP "${tailscaleIp}".`,
          });
          return;
        }
        if (
          tailscaleHostname &&
          !isPrivateMeshHost(tailscaleHostname, false, allowedTailnetSuffix)
        ) {
          res.status(400).json({
            error: `Invalid private mesh hostname "${tailscaleHostname}".`,
          });
          return;
        }
        if (tailscaleNodeId && !TAILSCALE_NODE_ID_RE.test(tailscaleNodeId)) {
          res.status(400).json({
            error: 'Invalid Tailscale node ID format.',
          });
          return;
        }

        const next = services.repos.instances.updateConnectionInfo(instanceId, {
          ...(tailscaleIp !== null ? { tailscaleIp } : {}),
          ...(tailscaleHostname !== null ? { tailscaleHostname } : {}),
          ...(tailscaleNodeId !== null ? { tailscaleNodeId } : {}),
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
    '/local-helper-bridge',
    requireAuth(services),
    requireRole(services, 'oci:account_write'),
    asyncRoute((req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      res.setHeader('Cache-Control', 'no-store');
      const token = services.config.localHelperToken?.trim() ?? '';
      const port = services.config.localHelperPort ?? 47390;
      const boundPort =
        typeof req.socket?.localPort === 'number' && req.socket.localPort > 0
          ? req.socket.localPort
          : undefined;
      if (!isOwnPcRequest(req, services.config, boundPort) || token.length < 16) {
        res.json({ available: false });
        return;
      }
      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'setup.local_helper_bridge.read',
        targetType: 'local_helper',
        targetId: String(port),
        outcome: 'success',
        details: { port },
      });
      res.json({
        available: true,
        port,
        pairingToken: token,
      });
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
