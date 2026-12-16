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
 * Checks whether a hostname or IP is a valid Tailscale host (100.64.0.0/10 or *.ts.net).
 * Mirrors HNMO TailscaleHelper.IsTailscaleHost.
 */
export function isTailscaleHost(host: string | null | undefined): boolean {
  if (!host) return false;
  const trimmed = host.trim().replace(/^\[|\]$/g, '');
  if (!trimmed || trimmed.length > 253) return false;
  if (isIpLiteral(trimmed)) {
    return isTailscaleIpv4(trimmed);
  }
  const lower = trimmed.toLowerCase();
  return (
    lower.endsWith('.ts.net') &&
    lower.length > '.ts.net'.length &&
    !lower.includes('/') &&
    !lower.includes('\\') &&
    !/\s/.test(lower)
  );
}

/**
 * Checks whether a host is safe for private-network management traffic
 * (Tailscale CGNAT/MagicDNS or WireGuard RFC1918 private tunnel).
 */
export function isPrivateMeshHost(host: string | null | undefined, allowLoopback = false): boolean {
  if (!host) return false;
  if (allowLoopback && isLoopbackHost(host)) return true;
  return isTailscaleHost(host) || isRfc1918Ipv4(host);
}

export interface EndpointValidationResult {
  valid: boolean;
  reason?: string;
}

/**
 * Validates an HNMO Bridge base URL so it strictly points to Tailscale / private mesh / loopback
 * and never exposes management traffic over unencrypted public internet endpoints.
 */
export function validatePrivateBridgeUrl(rawUrl: string, allowLoopback = true): EndpointValidationResult {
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
  if (!isPrivateMeshHost(parsed.hostname, allowLoopback)) {
    return {
      valid: false,
      reason: 'Bridge URL host must be a Tailscale (100.64.0.0/10 or *.ts.net), WireGuard RFC1918 private IP, or loopback address.',
    };
  }
  if (parsed.protocol === 'http:' && !isLoopbackHost(parsed.hostname) && !isPrivateMeshHost(parsed.hostname, false)) {
    return { valid: false, reason: 'Plain HTTP is disallowed outside loopback or encrypted private mesh.' };
  }
  return { valid: true };
}
