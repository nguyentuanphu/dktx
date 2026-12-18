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
}

export interface FetchAndAuditTailscaleAclOptions {
  tailnet: string;
  apiToken: string;
  ownerIdentity?: string | null;
  apiBaseUrl?: string;
  fetchImpl?: typeof fetch;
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

  const gamePorts =
    Array.isArray(options.gamePorts) && options.gamePorts.length > 0
      ? options.gamePorts.map((p) => p.trim()).filter(Boolean)
      : DEFAULT_GAME_PORT_SPEC;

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

function targetCoversTagMgmt(target: string): boolean {
  const lower = target.toLowerCase();
  const colonIdx = lower.lastIndexOf(':');
  const hostPart =
    lower === '*' || lower === '*:*'
      ? '*'
      : lower.startsWith('tag:')
        ? lower.split(':').slice(0, 2).join(':')
        : colonIdx > 0 && !lower.startsWith('autogroup:')
          ? lower.slice(0, colonIdx)
          : lower;

  return (
    hostPart === '*' ||
    hostPart === 'tag:mgmt' ||
    hostPart === 'autogroup:tagged' ||
    hostPart === 'autogroup:members'
  );
}

function extractPortSpec(dst: string): string {
  const lower = dst.toLowerCase();
  if (lower.startsWith('tag:')) {
    const parts = lower.split(':');
    return parts.slice(2).join(':') || '*';
  }
  const idx = lower.lastIndexOf(':');
  return idx >= 0 ? lower.slice(idx + 1) : '*';
}

function isMgmtTargetInDst(dst: string): boolean {
  const lower = dst.toLowerCase();
  return (
    lower === '*' ||
    lower === '*:*' ||
    lower === 'tag:mgmt' ||
    lower.startsWith('tag:mgmt:') ||
    lower.startsWith('autogroup:tagged')
  );
}

function isDisallowedOwnerPrincipal(
  principal: string,
  allowedOwners: Set<string>,
): boolean {
  return !allowedOwners.has(principal.trim().toLowerCase());
}

/**
 * Audits a parsed or raw Tailscale ACL/HuJSON policy to verify `tag:mgmt` is strictly restricted
 * to owner principals (`autogroup:owner` + configured owner identity) and `tag:mgmt` automation.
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

  const ownerSet = new Set<string>(['autogroup:owner']);
  for (const rawOwner of options.ownerIdentities ?? []) {
    const clean = normalizeTailscaleOwnerIdentity(rawOwner);
    if (clean) ownerSet.add(clean);
  }
  const mgmtSrcAllow = new Set<string>([...ownerSet, 'tag:mgmt']);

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

    const mgmtDsts = dsts.filter((d) => isMgmtTargetInDst(d));
    if (mgmtDsts.length > 0) {
      const unsafeSrcs = srcs.filter((s) =>
        isDisallowedOwnerPrincipal(s, mgmtSrcAllow),
      );
      if (unsafeSrcs.length > 0) {
        findings.push({
          severity: 'critical',
          ruleSummary: `acls: [${srcs.join(', ')}] -> [${mgmtDsts.join(', ')}]`,
          message: `tag:mgmt is reachable by non-owner source(s): ${unsafeSrcs.join(', ')}.`,
        });
      } else if (srcs.some((s) => ownerSet.has(s.toLowerCase()))) {
        sawOwnerMgmtRule = true;
      }
    }

    // Warn if shared users can reach admin/SSH/RDP ports on tag:game
    const sharedGameDsts = dsts.filter((d) =>
      d.toLowerCase().startsWith('tag:game:'),
    );
    if (
      sharedGameDsts.length > 0 &&
      srcs.some((s) => s.toLowerCase() === 'autogroup:shared' || s === '*')
    ) {
      const riskyPorts = sharedGameDsts
        .map(extractPortSpec)
        .filter((p) => p === '*' || p === '22' || p === '3389');
      if (riskyPorts.length > 0) {
        findings.push({
          severity: 'critical',
          ruleSummary: `acls: [${srcs.join(', ')}] -> [${sharedGameDsts.join(', ')}]`,
          message: `Shared peers must not reach management port(s) (${riskyPorts.join(', ')}) on tag:game.`,
        });
      }
    }
  }

  // 3. Audit modern Tailscale `grants` if present
  const grants = Array.isArray(parsed.grants) ? parsed.grants : [];
  for (const rawGrant of grants) {
    if (!rawGrant || typeof rawGrant !== 'object') continue;
    const grant = rawGrant as Record<string, unknown>;
    const srcs = asStringList(grant.src);
    const dsts = asStringList(grant.dst);
    const mgmtDsts = dsts.filter((d) => isMgmtTargetInDst(d));
    if (mgmtDsts.length > 0) {
      const unsafeSrcs = srcs.filter((s) =>
        isDisallowedOwnerPrincipal(s, mgmtSrcAllow),
      );
      if (unsafeSrcs.length > 0) {
        findings.push({
          severity: 'critical',
          ruleSummary: `grants: [${srcs.join(', ')}] -> [${mgmtDsts.join(', ')}]`,
          message: `Grant exposes tag:mgmt to non-owner source(s): ${unsafeSrcs.join(', ')}.`,
        });
      } else if (srcs.some((s) => ownerSet.has(s.toLowerCase()))) {
        sawOwnerMgmtRule = true;
      }
    }
  }

  // 4. Audit Tailscale `ssh` rules targeting tag:mgmt
  const sshRules = Array.isArray(parsed.ssh) ? parsed.ssh : [];
  for (const rawSsh of sshRules) {
    if (!rawSsh || typeof rawSsh !== 'object') continue;
    const ssh = rawSsh as Record<string, unknown>;
    const action = typeof ssh.action === 'string' ? ssh.action.toLowerCase() : 'accept';
    if (action !== 'accept' && action !== 'check') continue;
    const srcs = asStringList(ssh.src);
    const dsts = asStringList(ssh.dst);
    const mgmtDsts = dsts.filter((d) => targetCoversTagMgmt(d));
    if (mgmtDsts.length > 0) {
      const unsafeSrcs = srcs.filter((s) =>
        isDisallowedOwnerPrincipal(s, mgmtSrcAllow),
      );
      if (unsafeSrcs.length > 0) {
        findings.push({
          severity: 'critical',
          ruleSummary: `ssh: [${srcs.join(', ')}] -> [${mgmtDsts.join(', ')}]`,
          message: `Tailscale SSH rule exposes tag:mgmt to non-owner source(s): ${unsafeSrcs.join(', ')}.`,
        });
      }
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

  return auditTailscaleAclPolicy(bodyText, {
    ownerIdentities: options.ownerIdentity ? [options.ownerIdentity] : [],
    tailnet,
    source: 'tailscale_api',
  });
}
