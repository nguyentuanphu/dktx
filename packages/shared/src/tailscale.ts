// Private mesh / Tailscale helpers mirrored from HNMO TailscaleHelper.cs semantics.
// Pure TS (zero Node built-ins) so both server (Node 24) and PWA browser share exact validation.

function parseIpv4Octets(address: string): number[] | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(address);
  if (!m) return null;
  const octets = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (octets.some((o) => Number.isNaN(o) || o < 0 || o > 255)) return null;
  return octets;
}

function isIpLiteral(value: string): boolean {
  if (parseIpv4Octets(value)) return true;
  // Simplified IPv6 literal check (colons + hex digits)
  return value.includes(':') && /^[0-9a-fA-F:]+$/.test(value);
}

/**
 * Checks whether an IPv4 address belongs to the Tailscale CGNAT range 100.64.0.0/10
 * (100.64.0.0 - 100.127.255.255). Mirrors HNMO TailscaleHelper.IsTailscaleIpv4.
 */
export function isTailscaleIpv4(address: string | null | undefined): boolean {
  if (!address) return false;
  let trimmed = address.trim();
  if (trimmed.startsWith('::ffff:')) {
    trimmed = trimmed.slice(7);
  }
  const parts = parseIpv4Octets(trimmed);
  if (!parts) return false;
  return parts[0] === 100 && (parts[1] & 0xc0) === 64;
}

/**
 * Checks whether an IPv4 address is RFC1918 private (common for WireGuard tunnels).
 */
export function isRfc1918Ipv4(address: string | null | undefined): boolean {
  if (!address) return false;
  const parts = parseIpv4Octets(address.trim());
  if (!parts) return false;
  const [a, b] = parts;
  if (a === 10) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  return false;
}

export function isLoopbackHost(host: string | null | undefined): boolean {
  if (!host) return false;
  const trimmed = host.trim().replace(/^\[|\]$/g, '').toLowerCase();
  return trimmed === 'localhost' || trimmed === '127.0.0.1' || trimmed === '::1';
}

/**
 * Extracts `<tailnet>.ts.net` from a MagicDNS FQDN (`<host>.<tailnet>.ts.net`).
 * Returns null if the hostname does not have at least 3 DNS labels ending in `.ts.net`.
 */
export function extractTailnetSuffix(dnsName: string | null | undefined): string | null {
  if (!dnsName || typeof dnsName !== 'string') return null;
  const cleaned = dnsName.trim().replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();
  if (!cleaned || cleaned.length > 253 || /[\s/\\]/.test(cleaned)) return null;
  const parts = cleaned.split('.').filter(Boolean);
  if (parts.length < 3) return null;
  if (parts[parts.length - 2] !== 'ts' || parts[parts.length - 1] !== 'net') return null;
  const suffix = parts.slice(-3).join('.');
  return /^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.ts\.net$/.test(suffix) ? suffix : null;
}

/**
 * Normalizes an explicit tailnet suffix setting (either `<tailnet>.ts.net` or a full node URL/FQDN).
 */
export function normalizeTailnetSuffix(raw: string | null | undefined): string | null {
  if (!raw || typeof raw !== 'string') return null;
  let value = raw.trim().replace(/^\*\./, '').replace(/^\./, '').replace(/\.$/, '').toLowerCase();
  if (!value) return null;
  if (/^https?:\/\//i.test(value)) {
    try {
      value = new URL(value).hostname.toLowerCase();
    } catch {
      return null;
    }
  }
  return extractTailnetSuffix(value);
}

/**
 * Checks whether a hostname or IP is a valid Tailscale host (100.64.0.0/10 or *.ts.net).
 * When `allowedTailnetSuffix` is supplied, `.ts.net` hosts must match that exact tailnet suffix.
 */
export function isTailscaleHost(
  host: string | null | undefined,
  allowedTailnetSuffix?: string | null,
): boolean {
  if (!host) return false;
  const trimmed = host.trim().replace(/^\[|\]$/g, '');
  if (!trimmed || trimmed.length > 253) return false;
  if (isIpLiteral(trimmed)) {
    return isTailscaleIpv4(trimmed);
  }
  const lower = trimmed.toLowerCase().replace(/\.$/, '');
  if (
    !lower.endsWith('.ts.net') ||
    lower.length <= '.ts.net'.length ||
    lower.includes('/') ||
    lower.includes('\\') ||
    /\s/.test(lower)
  ) {
    return false;
  }

  if (allowedTailnetSuffix !== undefined) {
    const suffix = normalizeTailnetSuffix(allowedTailnetSuffix);
    if (!suffix) return false;
    return lower.endsWith(`.${suffix}`) && lower.length > suffix.length + 1;
  }
  return true;
}

/**
 * Checks whether a host is safe for private-network management traffic
 * (Tailscale CGNAT/MagicDNS or WireGuard RFC1918 private tunnel).
 */
export function isPrivateMeshHost(
  host: string | null | undefined,
  allowLoopback = false,
  allowedTailnetSuffix?: string | null,
): boolean {
  if (!host) return false;
  if (allowLoopback && isLoopbackHost(host)) return true;
  return isTailscaleHost(host, allowedTailnetSuffix) || isRfc1918Ipv4(host);
}

export interface EndpointValidationResult {
  valid: boolean;
  reason?: string;
}

export interface ValidatePrivateBridgeUrlOptions {
  allowLoopback?: boolean;
  allowedTailnetSuffix?: string | null;
}

/**
 * Validates an HNMO Bridge base URL so it strictly points to private mesh IPs (100.64.0.0/10, RFC1918,
 * optional loopback) or a `.ts.net` hostname belonging strictly to the configured `allowedTailnetSuffix`.
 * Rejects arbitrary foreign `*.ts.net` domains.
 */
export function validatePrivateBridgeUrl(
  rawUrl: string,
  allowLoopbackOrOptions: boolean | ValidatePrivateBridgeUrlOptions = true,
  maybeOptions?: ValidatePrivateBridgeUrlOptions,
): EndpointValidationResult {
  const opts: ValidatePrivateBridgeUrlOptions =
    typeof allowLoopbackOrOptions === 'boolean'
      ? { allowLoopback: allowLoopbackOrOptions, ...maybeOptions }
      : allowLoopbackOrOptions;
  const allowLoopback = opts.allowLoopback ?? true;
  const normalizedSuffix = normalizeTailnetSuffix(opts.allowedTailnetSuffix);

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { valid: false, reason: 'Invalid URL syntax.' };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { valid: false, reason: 'Only http:// or https:// is allowed.' };
  }
  if (parsed.username || parsed.password) {
    return { valid: false, reason: 'Embedded URL credentials are forbidden.' };
  }

  const hostname = parsed.hostname.trim().replace(/^\[|\]$/g, '').toLowerCase();
  if (allowLoopback && isLoopbackHost(hostname)) {
    return { valid: true };
  }
  if (isTailscaleIpv4(hostname) || isRfc1918Ipv4(hostname)) {
    return { valid: true };
  }

  if (hostname.endsWith('.ts.net')) {
    if (!normalizedSuffix) {
      return {
        valid: false,
        reason:
          'Tailscale .ts.net Bridge URL requires a configured tailnet suffix; otherwise use a private mesh IP (100.64.0.0/10 or RFC1918).',
      };
    }
    if (!isTailscaleHost(hostname, normalizedSuffix)) {
      return {
        valid: false,
        reason: `Bridge hostname must belong to configured tailnet suffix (${normalizedSuffix}).`,
      };
    }
    return { valid: true };
  }

  return {
    valid: false,
    reason:
      'Bridge URL host must be a private mesh IP (Tailscale 100.64.0.0/10 or WireGuard RFC1918), allowed loopback, or configured tailnet MagicDNS host.',
  };
}

/**
 * Extracts a normalized HNMO pairing code from either a manual code entry
 * or an `hnmo-pair://<code>` QR code URI payload.
 */
export function extractHnmoPairingCode(rawInput: string | null | undefined): string {
  if (!rawInput || typeof rawInput !== 'string') return '';
  let trimmed = rawInput.trim();
  if (!trimmed) return '';
  if (/^hnmo-pair:\/\//i.test(trimmed)) {
    trimmed = trimmed.slice('hnmo-pair://'.length).trim();
    const slashIdx = trimmed.indexOf('/');
    if (slashIdx >= 0) {
      trimmed = trimmed.slice(0, slashIdx).trim();
    }
    const queryIdx = trimmed.indexOf('?');
    if (queryIdx >= 0) {
      trimmed = trimmed.slice(0, queryIdx).trim();
    }
  }
  return trimmed;
}

const MAX_HNMO_SERVER_NAME_LENGTH = 64;

function cleanHnmoServerName(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  const cleaned = raw
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  return cleaned.length > MAX_HNMO_SERVER_NAME_LENGTH
    ? cleaned.slice(0, MAX_HNMO_SERVER_NAME_LENGTH).trim()
    : cleaned;
}

/**
 * Picks the name for a machine created by pairing straight with HNMO:
 * the HNMO server's own name first, then a name the user's screen already knew
 * (e.g. the private-network peer name), and finally "HNMO <address>" — never a bare id.
 */
export function resolveHnmoServerName(input: {
  serverName?: string | null;
  hint?: string | null;
  bridgeBaseUrl: string;
}): string {
  const fromServer = cleanHnmoServerName(input.serverName);
  if (fromServer) return fromServer;
  const fromHint = cleanHnmoServerName(input.hint);
  if (fromHint) return fromHint;
  let host = '';
  try {
    host = new URL(input.bridgeBaseUrl.trim()).hostname.replace(/^\[|\]$/g, '');
  } catch {
    host = '';
  }
  return host ? `HNMO ${host}` : 'HNMO';
}
