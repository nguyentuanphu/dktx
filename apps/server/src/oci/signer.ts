import crypto from 'node:crypto';

/** Credentials required to sign OCI REST requests with HTTP Signature v1 (rsa-sha256). */
export interface OciSigningCredentials {
  tenancyOcid: string;
  userOcid: string;
  keyFingerprint: string;
  privateKeyPem: string;
}

export interface SignOciRequestOptions {
  method: string;
  url: string;
  body?: string;
  date?: Date;
  contentType?: string;
}

const BODY_METHODS = new Set(['POST', 'PUT', 'PATCH']);

function normalizePem(pem: string): string {
  return pem.includes('\\n') ? pem.replace(/\\n/g, '\n').trim() : pem.trim();
}

/**
 * Signs an OCI REST API request according to Oracle Cloud Infrastructure Signature Version 1.
 *
 * - GET / HEAD / DELETE sign: `(request-target) host date`
 * - POST / PUT / PATCH sign: `(request-target) host date x-content-sha256 content-type content-length`
 *   (even when body is empty `""`, SHA-256 of empty bytes and `content-length: 0` are included).
 */
export function signOciRequest(
  creds: OciSigningCredentials,
  opts: SignOciRequestOptions,
): Record<string, string> {
  if (!creds.tenancyOcid || !creds.userOcid || !creds.keyFingerprint || !creds.privateKeyPem) {
    throw new Error('Incomplete OCI signing credentials.');
  }

  const methodUpper = opts.method.trim().toUpperCase();
  const methodLower = methodUpper.toLowerCase();
  const parsed = new URL(opts.url);
  const requestTarget = `${methodLower} ${parsed.pathname}${parsed.search}`;
  const host = parsed.host;
  const dateStr = (opts.date ?? new Date()).toUTCString();

  const headersToSign: string[] = ['(request-target)', 'host', 'date'];
  const signingValues: Record<string, string> = {
    '(request-target)': requestTarget,
    host,
    date: dateStr,
  };

  const outHeaders: Record<string, string> = {
    host,
    date: dateStr,
  };

  if (BODY_METHODS.has(methodUpper)) {
    const bodyText = opts.body ?? '';
    const bodyBytes = Buffer.from(bodyText, 'utf8');
    const contentSha256 = crypto.createHash('sha256').update(bodyBytes).digest('base64');
    const contentType = opts.contentType ?? 'application/json';
    const contentLength = String(bodyBytes.byteLength);

    headersToSign.push('x-content-sha256', 'content-type', 'content-length');
    signingValues['x-content-sha256'] = contentSha256;
    signingValues['content-type'] = contentType;
    signingValues['content-length'] = contentLength;

    outHeaders['x-content-sha256'] = contentSha256;
    outHeaders['content-type'] = contentType;
    outHeaders['content-length'] = contentLength;
  }

  const signingString = headersToSign.map((name) => `${name}: ${signingValues[name]}`).join('\n');

  const signer = crypto.createSign('RSA-SHA256');
  signer.update(signingString, 'utf8');
  signer.end();
  const signature = signer.sign(normalizePem(creds.privateKeyPem), 'base64');

  const keyId = `${creds.tenancyOcid}/${creds.userOcid}/${creds.keyFingerprint}`;
  outHeaders.authorization = [
    'Signature version="1"',
    `keyId="${keyId}"`,
    'algorithm="rsa-sha256"',
    `headers="${headersToSign.join(' ')}"`,
    `signature="${signature}"`,
  ].join(',');

  return outHeaders;
}
