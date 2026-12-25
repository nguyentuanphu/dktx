export interface ParsedOciConfigPaste {
  rejectedPrivateKey: boolean;
  sanitizedText: string;
  tenancyOcid?: string;
  userOcid?: string;
  homeRegion?: string;
}

const PRIVATE_KEY_MARKER_RE = /-----BEGIN\s+[A-Z0-9\s-]*PRIVATE KEY|BEGIN\s+[A-Z0-9\s-]*PRIVATE KEY/i;

/**
 * Parses an Oracle `[DEFAULT]` config block while rejecting and clearing any pasted private key material.
 */
export function parseOciDefaultConfigPaste(raw: string): ParsedOciConfigPaste {
  if (PRIVATE_KEY_MARKER_RE.test(raw)) {
    return {
      rejectedPrivateKey: true,
      sanitizedText: '',
    };
  }

  let tenancyOcid: string | undefined;
  let userOcid: string | undefined;
  let homeRegion: string | undefined;

  for (const line of raw.split(/\r?\n/)) {
    const m = line.match(/^\s*([a-zA-Z0-9_]+)\s*=\s*(.+?)\s*$/);
    if (!m) continue;
    const key = m[1]!.toLowerCase();
    const val = m[2]!.trim();
    if (key === 'tenancy' && val.startsWith('ocid1.')) tenancyOcid = val;
    else if (key === 'user' && val.startsWith('ocid1.')) userOcid = val;
    else if (key === 'region' && val) homeRegion = val;
  }

  return {
    rejectedPrivateKey: false,
    sanitizedText: raw,
    tenancyOcid,
    userOcid,
    homeRegion,
  };
}
