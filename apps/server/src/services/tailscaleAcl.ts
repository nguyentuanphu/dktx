import type {
  TailscaleAclAuditResult,
  TailscaleAclFinding,
} from '@dktx/shared';

const DEFAULT_GAME_PORT_SPEC = ['80', '443', '44405', '55901'];
const OWNER_IDENTITY_RE = /^[a-zA-Z0-9._%+@-]{3,128}$/;
const TAILNET_RE = /^[a-zA-Z0-9._-]{1,128}$/;

export interface RecommendedTailscaleAclOptions {
  ownerIdentity?: string | null;
  gamePorts?: string[];
}

export interface TailscaleAclAuditOptions {
  ownerIdentities?: string[];
  tailnet?: string;
  source?: 'tailscale_api' | 'preview';
  gamePorts?: string[];
}

export interface FetchAndAuditTailscaleAclOptions {
  tailnet: string;
  apiToken: string;
  ownerIdentity?: string | null;
  apiBaseUrl?: string;
  fetchImpl?: typeof fetch;
  gamePorts?: string[];
}

const SINGLE_PORT_RE = /^\d{1,5}$/;

/**
 * Validates and normalizes configured `tag:game` allowed ports (strictly single numeric TCP/UDP ports,
 * rejecting `*`, wide ranges, or invalid values).
 */
export function normalizeGamePortAllowlist(ports?: string[]): string[] {
  const source =
    Array.isArray(ports) && ports.length > 0 ? ports : DEFAULT_GAME_PORT_SPEC;
  const normalized: string[] = [];
  for (const raw of source) {
    const trimmed = raw.trim();
    if (!SINGLE_PORT_RE.test(trimmed)) continue;
    const num = Number(trimmed);
    if (Number.isInteger(num) && num >= 1 && num <= 65535) {
      normalized.push(String(num));
    }
  }
  return Array.from(new Set(normalized.length > 0 ? normalized : DEFAULT_GAME_PORT_SPEC));
}

/**
 * Normalizes and validates an optional owner Tailscale user identity (email/handle or group),
 * refusing wildcard or multi-user principals so `tag:mgmt` stays owner-only.
 */
export function normalizeTailscaleOwnerIdentity(raw: string | null | undefined): string | null {
  if (!raw || typeof raw !== 'string') return null;
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) return null;
  if (
    trimmed === '*' ||
    trimmed.startsWith('autogroup:') ||
    trimmed.startsWith('tag:')
  ) {
    throw new Error('Owner identity must be a specific Tailscale user email/handle, not a wildcard or group.');
  }
  if (!OWNER_IDENTITY_RE.test(trimmed)) {
    throw new Error('Invalid Tailscale owner identity format.');
  }
  return trimmed;
}

/**
 * Builds the recommended strict Tailscale ACL JSON policy for Mode T:
 * - `tag:mgmt`: `dktx` control plane, VPS SSH/RDP, and HNMO admin panels — owner-only.
 * - `tag:game`: shared home-hosted game machine exposing only game/web ports to `autogroup:shared`.
 * - Default deny for everything else; friends are never invited to the tailnet.
 */
export function buildRecommendedTailscaleAcl(
  options: RecommendedTailscaleAclOptions = {},
): string {
  const ownerIdentity = normalizeTailscaleOwnerIdentity(options.ownerIdentity);
  const ownerPrincipals = ownerIdentity
    ? ['autogroup:owner', ownerIdentity]
    : ['autogroup:owner'];

  const gamePorts = normalizeGamePortAllowlist(options.gamePorts);

  const gameDst = gamePorts.map((port) => `tag:game:${port}`);

  const policy = {
    tagOwners: {
      'tag:mgmt': ownerPrincipals,
      'tag:game': ownerPrincipals,
    },
    acls: [
      {
        action: 'accept',
        src: ownerPrincipals,
        dst: ['tag:mgmt:*'],
      },
      {
        action: 'accept',
        src: ['tag:mgmt'],
        dst: ['tag:mgmt:*'],
      },
      {
        action: 'accept',
        src: ownerPrincipals,
        dst: ['tag:game:*'],
      },
      {
        action: 'accept',
        src: ['autogroup:shared'],
        dst: gameDst,
      },
    ],
  };

  return JSON.stringify(policy, null, 2);
}

/**
 * Parses Tailscale ACL JSON or HuJSON (supporting `//` line comments, `/* ... *\/` block comments,
 * and trailing commas outside quoted strings) cleanly into a plain JS object.
 */
export function parseTailscaleHuJson(raw: string): Record<string, unknown> {
  let stripped = '';
  let inString = false;
  let escapeNext = false;

  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    const next = raw[i + 1];

    if (inString) {
      stripped += ch;
      if (escapeNext) {
        escapeNext = false;
      } else if (ch === '\\') {
        escapeNext = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
      stripped += ch;
      continue;
    }

    if (ch === '/' && next === '/') {
      while (i < raw.length && raw[i] !== '\n') {
        i += 1;
      }
      stripped += '\n';
      continue;
    }

    if (ch === '/' && next === '*') {
      i += 2;
      while (i < raw.length && !(raw[i] === '*' && raw[i + 1] === '/')) {
        i += 1;
      }
      i += 1;
      continue;
    }

    stripped += ch;
  }

  // Strip trailing commas before `}` or `]` outside string literals cleanly.
  let normalized = '';
  inString = false;
  escapeNext = false;
  for (let i = 0; i < stripped.length; i += 1) {
    const ch = stripped[i];
    if (inString) {
      normalized += ch;
      if (escapeNext) {
        escapeNext = false;
      } else if (ch === '\\') {
        escapeNext = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      normalized += ch;
      continue;
    }
    if (ch === ',') {
      let j = i + 1;
      while (j < stripped.length && /\s/.test(stripped[j]!)) {
        j += 1;
      }
      if (stripped[j] === '}' || stripped[j] === ']') {
        continue;
      }
    }
    normalized += ch;
  }

  const parsed = JSON.parse(normalized);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Tailscale ACL policy must be a JSON object.');
  }
  return parsed as Record<string, unknown>;
}

function asStringList(val: unknown): string[] {
  if (!Array.isArray(val)) return [];
  return val
    .filter((item): item is string => typeof item === 'string')
    .map((item) => item.trim())
    .filter(Boolean);
}

function splitTargetHostAndPort(target: string): { host: string; port: string } {
  const lower = target.trim().toLowerCase();
  if (!lower || lower === '*' || lower === '*:*') {
    return { host: '*', port: '*' };
  }

  // Bracketed IPv6 host:port like `[fd7a:115c:a1e0::1]:22`
  if (lower.startsWith('[')) {
    const closeIdx = lower.indexOf(']');
    if (closeIdx > 0) {
      const host = lower.slice(1, closeIdx);
      const rest = lower.slice(closeIdx + 1);
      const port = rest.startsWith(':') ? rest.slice(1) || '*' : '*';
      return { host, port };
    }
  }

  // Tag target like `tag:mgmt:22` or `tag:game:80,443` or `tag:mgmt`
  if (lower.startsWith('tag:')) {
    const firstColon = lower.indexOf(':');
    const secondColon = lower.indexOf(':', firstColon + 1);
    if (secondColon === -1) {
      return { host: lower, port: '*' };
    }
    return {
      host: lower.slice(0, secondColon),
      port: lower.slice(secondColon + 1) || '*',
    };
  }

  // Autogroup or group target like `autogroup:internet:*` or `autogroup:tagged:22`
  if (lower.startsWith('autogroup:') || lower.startsWith('group:')) {
    const firstColon = lower.indexOf(':');
    const secondColon = lower.indexOf(':', firstColon + 1);
    if (secondColon === -1) {
      return { host: lower, port: '*' };
    }
    return {
      host: lower.slice(0, secondColon),
      port: lower.slice(secondColon + 1) || '*',
    };
  }

  // Unbracketed CIDR/IP/hostname alias like `100.64.0.0/10:*`, `100.64.0.5:22`, `vps-alias:3389`, or bare IPv6
  const lastColon = lower.lastIndexOf(':');
  const slashIdx = lower.indexOf('/');
  if (lastColon > 0 && lastColon > slashIdx) {
    const maybePort = lower.slice(lastColon + 1);
    const prefix = lower.slice(0, lastColon);
    const colonCount = (lower.match(/:/g) ?? []).length;
    if (
      colonCount === 1 ||
      maybePort === '*' ||
      /^[\d,-]+$/.test(maybePort)
    ) {
      return { host: prefix, port: maybePort || '*' };
    }
  }

  return { host: lower, port: '*' };
}

/**
 * Fail-closed check: only `tag:game` explicitly excludes `tag:mgmt` nodes (plus `autogroup:internet`
 * exit traffic). Wildcards (`*`), CIDRs (`100.64.0.0/10`), raw IPs, `hosts` aliases, `autogroup:tagged`,
 * `autogroup:member`, users, groups, and `tag:mgmt` can all resolve to a management node.
 */
function targetCanResolveToMgmtNode(
  target: string,
  hostsAliasKeys: Set<string>,
): boolean {
  const { host } = splitTargetHostAndPort(target);
  if (!host) return true;
  if (host === 'tag:game' || host === 'autogroup:internet') {
    return false;
  }
  if (host === '*' || host === 'tag:mgmt' || hostsAliasKeys.has(host)) {
    return true;
  }
  return true;
}

function isTagGameTarget(target: string): boolean {
  return splitTargetHostAndPort(target).host === 'tag:game';
}

function normalizePortListFromGrantIp(ipSpec: string): string {
  const trimmed = ipSpec.trim().toLowerCase();
  if (!trimmed || trimmed === '*') return '*';
  const colonIdx = trimmed.indexOf(':');
  if (colonIdx >= 0) {
    return trimmed.slice(colonIdx + 1) || '*';
  }
  return trimmed;
}

function isPortSpecAllowedForGame(
  portSpec: string,
  allowedPorts: Set<string>,
): boolean {
  const clean = portSpec.trim().toLowerCase();
  if (!clean || clean === '*' || clean.includes('-')) {
    return false;
  }
  const tokens = clean.split(',').map((t) => t.trim()).filter(Boolean);
  if (tokens.length === 0) {
    return false;
  }
  return tokens.every((token) => SINGLE_PORT_RE.test(token) && allowedPorts.has(token));
}

function extractGrantEffectivePorts(
  dstPort: string,
  grantIpSpecs: string[],
): string[] {
  if (grantIpSpecs.length > 0) {
    return grantIpSpecs.map(normalizePortListFromGrantIp);
  }
  return [dstPort];
}

function isDisallowedOwnerPrincipal(
  principal: string,
  allowedOwners: Set<string>,
): boolean {
  return !allowedOwners.has(principal.trim().toLowerCase());
}

/**
 * Audits a parsed or raw Tailscale ACL/HuJSON policy cleanly in Mode T:
 * - `tag:mgmt` (and any wildcard, CIDR, raw IP, or `hosts` alias resolving to management nodes) must
 *   be reachable strictly by owner principals and `tag:mgmt` automation.
 * - `tag:game` acts as a strict port allow-list across `acls`, `grants`, and `ssh` (flagging `*`,
 *   port ranges like `1-65535`, unapproved ports, and non-owner Tailscale SSH).
 * - Public Funnel exposure in `nodeAttrs` is flagged as critical on `tag:mgmt` / wildcard / `tag:game`.
 */
export function auditTailscaleAclPolicy(
  aclInput: string | Record<string, unknown>,
  options: TailscaleAclAuditOptions = {},
): TailscaleAclAuditResult {
  const parsed =
    typeof aclInput === 'string' ? parseTailscaleHuJson(aclInput) : aclInput;
  const checkedAt = new Date().toISOString();
  const tailnet = options.tailnet?.trim() || '-';
  const source = options.source ?? 'preview';
  const allowedGamePorts = normalizeGamePortAllowlist(options.gamePorts);
  const allowedGamePortSet = new Set<string>(allowedGamePorts);

  const ownerSet = new Set<string>(['autogroup:owner']);
  for (const rawOwner of options.ownerIdentities ?? []) {
    const clean = normalizeTailscaleOwnerIdentity(rawOwner);
    if (clean) ownerSet.add(clean);
  }
  const mgmtSrcAllow = new Set<string>([...ownerSet, 'tag:mgmt']);

  const hostsObj =
    parsed.hosts &&
    typeof parsed.hosts === 'object' &&
    !Array.isArray(parsed.hosts)
      ? (parsed.hosts as Record<string, unknown>)
      : {};
  const hostsAliasKeys = new Set(
    Object.keys(hostsObj).map((k) => k.trim().toLowerCase()).filter(Boolean),
  );

  const findings: TailscaleAclFinding[] = [];

  // 1. Audit tagOwners
  const tagOwners =
    parsed.tagOwners &&
    typeof parsed.tagOwners === 'object' &&
    !Array.isArray(parsed.tagOwners)
      ? (parsed.tagOwners as Record<string, unknown>)
      : {};

  const mgmtOwners = asStringList(tagOwners['tag:mgmt']);
  if (mgmtOwners.length === 0) {
    findings.push({
      severity: 'warning',
      ruleSummary: 'tagOwners["tag:mgmt"]',
      message: 'tag:mgmt has no declared tagOwners in the tailnet ACL policy.',
    });
  } else {
    const unsafeOwners = mgmtOwners.filter((o) =>
      isDisallowedOwnerPrincipal(o, ownerSet),
    );
    if (unsafeOwners.length > 0) {
      findings.push({
        severity: 'critical',
        ruleSummary: `tagOwners["tag:mgmt"] = [${mgmtOwners.join(', ')}]`,
        message: `Non-owner principal(s) can claim tag:mgmt: ${unsafeOwners.join(', ')}.`,
      });
    }
  }

  // 2. Audit classic `acls`
  const acls = Array.isArray(parsed.acls) ? parsed.acls : [];
  let sawOwnerMgmtRule = false;
  for (const rawRule of acls) {
    if (!rawRule || typeof rawRule !== 'object') continue;
    const rule = rawRule as Record<string, unknown>;
    const action = typeof rule.action === 'string' ? rule.action.toLowerCase() : 'accept';
    if (action !== 'accept') continue;

    const srcs = asStringList(rule.src);
    const dsts = asStringList(rule.dst);

    const mgmtDsts = dsts.filter((d) => targetCanResolveToMgmtNode(d, hostsAliasKeys));
    if (mgmtDsts.length > 0) {
      const unsafeSrcs = srcs.filter((s) =>
        isDisallowedOwnerPrincipal(s, mgmtSrcAllow),
      );
      if (unsafeSrcs.length > 0) {
        findings.push({
          severity: 'critical',
          ruleSummary: `acls: [${srcs.join(', ')}] -> [${mgmtDsts.join(', ')}]`,
          message: `Management node / tag:mgmt target may be reachable by non-owner source(s): ${unsafeSrcs.join(', ')}.`,
        });
      } else if (srcs.some((s) => ownerSet.has(s.toLowerCase()))) {
        sawOwnerMgmtRule = true;
      }
    }

    // Strict allow-list for `tag:game`: every non-owner src must only open configured game ports
    const gameDsts = dsts.filter((d) => isTagGameTarget(d));
    if (gameDsts.length > 0) {
      const nonOwnerSrcs = srcs.filter((s) => isDisallowedOwnerPrincipal(s, ownerSet));
      if (nonOwnerSrcs.length > 0) {
        if (nonOwnerSrcs.some((s) => s.toLowerCase() === '*')) {
          findings.push({
            severity: 'critical',
            ruleSummary: `acls: [*] -> [${gameDsts.join(', ')}]`,
            message: 'Wildcard source "*" on tag:game grants unrestricted tailnet peers access.',
          });
        }
        const disallowedGameDsts = gameDsts.filter((d) => {
          const { port } = splitTargetHostAndPort(d);
          return !isPortSpecAllowedForGame(port, allowedGamePortSet);
        });
        if (disallowedGameDsts.length > 0) {
          findings.push({
            severity: 'critical',
            ruleSummary: `acls: [${nonOwnerSrcs.join(', ')}] -> [${disallowedGameDsts.join(', ')}]`,
            message: `Non-owner source(s) on tag:game open disallowed ports or ranges (allowed game ports: ${allowedGamePorts.join(', ')}).`,
          });
        }
      }
    }
  }

  // 3. Audit modern Tailscale `grants`
  const grants = Array.isArray(parsed.grants) ? parsed.grants : [];
  for (const rawGrant of grants) {
    if (!rawGrant || typeof rawGrant !== 'object') continue;
    const grant = rawGrant as Record<string, unknown>;
    const srcs = asStringList(grant.src);
    const dsts = asStringList(grant.dst);
    const grantIpSpecs = asStringList(grant.ip);

    const mgmtDsts = dsts.filter((d) => targetCanResolveToMgmtNode(d, hostsAliasKeys));
    if (mgmtDsts.length > 0) {
      const unsafeSrcs = srcs.filter((s) =>
        isDisallowedOwnerPrincipal(s, mgmtSrcAllow),
      );
      if (unsafeSrcs.length > 0) {
        findings.push({
          severity: 'critical',
          ruleSummary: `grants: [${srcs.join(', ')}] -> [${mgmtDsts.join(', ')}]`,
          message: `Grant exposes management node / tag:mgmt to non-owner source(s): ${unsafeSrcs.join(', ')}.`,
        });
      } else if (srcs.some((s) => ownerSet.has(s.toLowerCase()))) {
        sawOwnerMgmtRule = true;
      }
    }

    const gameDsts = dsts.filter((d) => isTagGameTarget(d));
    if (gameDsts.length > 0) {
      const nonOwnerSrcs = srcs.filter((s) => isDisallowedOwnerPrincipal(s, ownerSet));
      if (nonOwnerSrcs.length > 0) {
        if (nonOwnerSrcs.some((s) => s.toLowerCase() === '*')) {
          findings.push({
            severity: 'critical',
            ruleSummary: `grants: [*] -> [${gameDsts.join(', ')}]`,
            message: 'Wildcard source "*" in grants exposes tag:game to all tailnet peers.',
          });
        }
        const disallowedPortSpecs = gameDsts.flatMap((d) =>
          extractGrantEffectivePorts(splitTargetHostAndPort(d).port, grantIpSpecs).filter(
            (portSpec) => !isPortSpecAllowedForGame(portSpec, allowedGamePortSet),
          ),
        );
        if (disallowedPortSpecs.length > 0) {
          findings.push({
            severity: 'critical',
            ruleSummary: `grants: [${nonOwnerSrcs.join(', ')}] -> [${gameDsts.join(', ')}] (${disallowedPortSpecs.join(', ')})`,
            message: `Grant on tag:game opens non-allowlisted ports or ranges (${disallowedPortSpecs.join(', ')}; allowed: ${allowedGamePorts.join(', ')}).`,
          });
        }
      }
    }
  }

  // 4. Audit Tailscale `ssh` rules targeting management nodes OR `tag:game`
  const sshRules = Array.isArray(parsed.ssh) ? parsed.ssh : [];
  for (const rawSsh of sshRules) {
    if (!rawSsh || typeof rawSsh !== 'object') continue;
    const ssh = rawSsh as Record<string, unknown>;
    const action = typeof ssh.action === 'string' ? ssh.action.toLowerCase() : 'accept';
    if (action !== 'accept' && action !== 'check') continue;
    const srcs = asStringList(ssh.src);
    const dsts = asStringList(ssh.dst);

    const mgmtDsts = dsts.filter((d) => targetCanResolveToMgmtNode(d, hostsAliasKeys));
    if (mgmtDsts.length > 0) {
      const unsafeSrcs = srcs.filter((s) =>
        isDisallowedOwnerPrincipal(s, mgmtSrcAllow),
      );
      if (unsafeSrcs.length > 0) {
        findings.push({
          severity: 'critical',
          ruleSummary: `ssh: [${srcs.join(', ')}] -> [${mgmtDsts.join(', ')}]`,
          message: `Tailscale SSH rule exposes management node / tag:mgmt to non-owner source(s): ${unsafeSrcs.join(', ')}.`,
        });
      }
    }

    const gameDsts = dsts.filter((d) => isTagGameTarget(d));
    if (gameDsts.length > 0) {
      const nonOwnerSrcs = srcs.filter((s) => isDisallowedOwnerPrincipal(s, ownerSet));
      if (nonOwnerSrcs.length > 0) {
        findings.push({
          severity: 'critical',
          ruleSummary: `ssh: [${srcs.join(', ')}] -> [${gameDsts.join(', ')}]`,
          message: `Tailscale SSH rule exposes tag:game to non-owner source(s): ${nonOwnerSrcs.join(', ')}.`,
        });
      }
    }
  }

  // 5. Audit Tailscale Funnel in `nodeAttrs`
  const nodeAttrs = Array.isArray(parsed.nodeAttrs) ? parsed.nodeAttrs : [];
  for (const rawAttr of nodeAttrs) {
    if (!rawAttr || typeof rawAttr !== 'object') continue;
    const entry = rawAttr as Record<string, unknown>;
    const targets = asStringList(entry.target);
    const attrs = asStringList(entry.attr);
    const appObj =
      entry.app && typeof entry.app === 'object' && !Array.isArray(entry.app)
        ? (entry.app as Record<string, unknown>)
        : {};
    const funnelAttrs = [
      ...attrs.filter((a) => /(?:^|[:/])funnel(?:$|:|-)/i.test(a)),
      ...Object.keys(appObj).filter((k) => k.toLowerCase().includes('funnel')),
    ];
    if (funnelAttrs.length === 0) continue;

    const mgmtTargets = targets.filter((t) => targetCanResolveToMgmtNode(t, hostsAliasKeys));
    if (mgmtTargets.length > 0) {
      findings.push({
        severity: 'critical',
        ruleSummary: `nodeAttrs Funnel: [${mgmtTargets.join(', ')}] (${funnelAttrs.join(', ')})`,
        message: 'Tailscale Funnel in nodeAttrs can expose management nodes (tag:mgmt) directly to the public internet.',
      });
    }

    const gameTargets = targets.filter((t) => isTagGameTarget(t));
    if (gameTargets.length > 0) {
      findings.push({
        severity: 'critical',
        ruleSummary: `nodeAttrs Funnel: [${gameTargets.join(', ')}] (${funnelAttrs.join(', ')})`,
        message: 'Tailscale Funnel in nodeAttrs enables public internet Funnel access on tag:game instead of strictly scoped Mode T sharing.',
      });
    }
  }

  if (!sawOwnerMgmtRule && findings.every((f) => f.severity !== 'critical')) {
    findings.push({
      severity: 'info',
      ruleSummary: 'acls: owner -> tag:mgmt',
      message: 'No explicit accept rule allowing owner -> tag:mgmt:* was found (verify ACL manually).',
    });
  }

  const criticalCount = findings.filter((f) => f.severity === 'critical').length;
  const warningCount = findings.filter((f) => f.severity === 'warning').length;
  const safe = criticalCount === 0;
  const summary = safe
    ? warningCount > 0
      ? `tag:mgmt is restricted to owner only (${warningCount} advisory note).`
      : 'Verified: tag:mgmt is reachable strictly by the owner; default-deny posture intact.'
    : `WARNING: ${criticalCount} rule(s) allow non-owner access to tag:mgmt or admin ports.`;

  return {
    safe,
    checkedAt,
    tailnet,
    source,
    findings,
    summary,
  };
}

function redactSecretText(raw: string, secrets: Array<string | undefined>): string {
  let out = raw;
  for (const s of secrets) {
    if (s && s.length >= 4) {
      out = out.split(s).join('[REDACTED]');
    }
  }
  return out;
}

/**
 * Queries the live Tailscale API (`GET /api/v2/tailnet/{tailnet}/acl`) using a read-only
 * Tailscale API token and audits whether `tag:mgmt` is exposed to anyone other than the owner.
 */
export async function fetchAndAuditTailscaleAcl(
  options: FetchAndAuditTailscaleAclOptions,
): Promise<TailscaleAclAuditResult> {
  const tailnet = options.tailnet.trim();
  const apiToken = options.apiToken.trim();
  if (!TAILNET_RE.test(tailnet)) {
    throw new Error('Invalid Tailscale tailnet name.');
  }
  if (apiToken.length < 10 || /[\r\n]/.test(apiToken)) {
    throw new Error('Tailscale read-only API token is missing or invalid.');
  }

  const fetchImpl = options.fetchImpl ?? fetch;
  const rawBase = (options.apiBaseUrl ?? 'https://api.tailscale.com').trim().replace(/\/+$/, '');
  if (
    rawBase !== 'https://api.tailscale.com' &&
    !/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/i.test(rawBase)
  ) {
    throw new Error('Tailscale API base URL must be https://api.tailscale.com.');
  }
  const url = `${rawBase}/api/v2/tailnet/${encodeURIComponent(tailnet)}/acl`;

  let res: Response;
  try {
    res = await fetchImpl(url, {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${apiToken}`,
        Accept: 'application/json',
      },
      redirect: 'error',
      signal: AbortSignal.timeout(10_000),
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Tailscale API request failed: ${redactSecretText(msg, [apiToken])}`);
  }

  const bodyText = await res.text();
  if (!res.ok) {
    const detail = redactSecretText(bodyText.slice(0, 250), [apiToken]);
    throw new Error(`Tailscale ACL API returned HTTP ${res.status}: ${detail || res.statusText}`);
  }

  const normalizedOwner = normalizeTailscaleOwnerIdentity(options.ownerIdentity);
  return auditTailscaleAclPolicy(bodyText, {
    ownerIdentities: normalizedOwner ? [normalizedOwner] : [],
    tailnet,
    source: 'tailscale_api',
    gamePorts: options.gamePorts,
  });
}
