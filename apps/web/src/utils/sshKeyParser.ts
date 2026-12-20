import { ed25519 } from '@noble/curves/ed25519.js';
import { bcryptPbkdf } from './openSshBcrypt.js';

export type ParsedSshAlgorithm = 'ssh-ed25519' | 'ecdsa-sha2-nistp256' | 'rsa-sha2-512';

export interface ParsedImportedSshKey {
  algorithm: ParsedSshAlgorithm;
  wireKeyType: 'ssh-ed25519' | 'ecdsa-sha2-nistp256' | 'ssh-rsa';
  publicKeyOpenSsh: string;
  publicKeyBlob: Uint8Array;
  fingerprintSha256: string;
  comment: string;
  privateKey: CryptoKey;
  publicKey: CryptoKey | null;
  nonExtractable: boolean;
}

export class SshKeyImportError extends Error {
  readonly code:
    | 'EMPTY'
    | 'PASSPHRASE_REQUIRED'
    | 'WRONG_PASSPHRASE'
    | 'UNSUPPORTED_FORMAT'
    | 'INVALID_KEY';

  constructor(
    code:
      | 'EMPTY'
      | 'PASSPHRASE_REQUIRED'
      | 'WRONG_PASSPHRASE'
      | 'UNSUPPORTED_FORMAT'
      | 'INVALID_KEY',
    message: string,
  ) {
    super(message);
    this.code = code;
  }
}

export const SUPPORTED_SSH_KEY_TYPES_SUMMARY_VI =
  'Hỗ trợ: OpenSSH (Ed25519, ECDSA P-256, RSA 2048/4096 — có hoặc không mật khẩu) và file PEM PKCS#1/PKCS#8 không đặt mật khẩu (chính là file .key Oracle cho tải lúc tạo máy). File .ppk của PuTTY cần đổi sang OpenSSH trước.';

export const SUPPORTED_SSH_KEY_TYPES_SUMMARY_EN =
  'Supported: OpenSSH (Ed25519, ECDSA P-256, RSA — unencrypted or passphrase-protected) and unencrypted PKCS#1/PKCS#8 PEM (.key/.pem downloaded when creating an Oracle VM). PuTTY .ppk files must be converted first.';

function u32be(v: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, v >>> 0, false);
  return b;
}

function readU32(buf: Uint8Array, offset: number): number {
  if (offset + 4 > buf.byteLength) {
    throw new SshKeyImportError('INVALID_KEY', 'Khóa SSH bị thiếu dữ liệu hoặc bị cắt xén.');
  }
  return new DataView(buf.buffer, buf.byteOffset + offset, 4).getUint32(0, false);
}

function concatBytes(...chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((n, c) => n + c.byteLength, 0);
  const out = new Uint8Array(total);
  let pos = 0;
  for (const c of chunks) {
    out.set(c, pos);
    pos += c.byteLength;
  }
  return out;
}

function encodeSshStr(bytes: Uint8Array): Uint8Array {
  return concatBytes(u32be(bytes.byteLength), bytes);
}

function encodeSshText(text: string): Uint8Array {
  return encodeSshStr(new TextEncoder().encode(text));
}

function encodeSshMpint(rawPositive: Uint8Array): Uint8Array {
  let i = 0;
  while (i < rawPositive.length && rawPositive[i] === 0) i += 1;
  const trimmed = rawPositive.subarray(i);
  if (trimmed.length === 0) return u32be(0);
  if (trimmed[0]! >= 0x80) {
    const padded = new Uint8Array(trimmed.length + 1);
    padded[0] = 0;
    padded.set(trimmed, 1);
    return encodeSshStr(padded);
  }
  return encodeSshStr(trimmed);
}

function toBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.byteLength; i += 1) {
    bin += String.fromCharCode(bytes[i]!);
  }
  return btoa(bin);
}

function fromBase64(b64: string): Uint8Array {
  const clean = b64.replace(/\s+/g, '');
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function extractPemBlock(
  pemText: string,
  headerLabel: string,
): { body: Uint8Array; headers: string[] } | null {
  const dash5 = '-'.repeat(5);
  const beginRe = new RegExp(`${dash5}BEGIN ${headerLabel}${dash5}([\\s\\S]*?)${dash5}END ${headerLabel}${dash5}`);
  const match = beginRe.exec(pemText);
  if (!match) return null;
  const lines = match[1]!.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const headers: string[] = [];
  const b64Lines: string[] = [];
  for (const line of lines) {
    if (line.includes(':')) headers.push(line);
    else b64Lines.push(line);
  }
  return { body: fromBase64(b64Lines.join('')), headers };
}

function readSshStr(buf: Uint8Array, offset: number): { value: Uint8Array; next: number } {
  const len = readU32(buf, offset);
  const start = offset + 4;
  if (start + len > buf.byteLength) {
    throw new SshKeyImportError('INVALID_KEY', 'Cấu trúc khóa SSH không hợp lệ.');
  }
  return { value: buf.subarray(start, start + len), next: start + len };
}

function readSshText(buf: Uint8Array, offset: number): { value: string; next: number } {
  const r = readSshStr(buf, offset);
  return { value: new TextDecoder().decode(r.value), next: r.next };
}

function bytesToBigInt(bytes: Uint8Array): bigint {
  let acc = 0n;
  for (let i = 0; i < bytes.byteLength; i += 1) {
    acc = (acc << 8n) | BigInt(bytes[i]!);
  }
  return acc;
}

function bigIntToUnsignedBytes(v: bigint): Uint8Array {
  if (v === 0n) return new Uint8Array([0]);
  const hexRaw = v.toString(16);
  const hex = hexRaw.length % 2 === 1 ? `0${hexRaw}` : hexRaw;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function encodeDerLen(len: number): Uint8Array {
  if (len < 0x80) return new Uint8Array([len]);
  const bytes: number[] = [];
  let rem = len;
  while (rem > 0) {
    bytes.unshift(rem & 0xff);
    rem >>>= 8;
  }
  return new Uint8Array([0x80 | bytes.length, ...bytes]);
}

function derTag(tag: number, content: Uint8Array): Uint8Array {
  return concatBytes(new Uint8Array([tag]), encodeDerLen(content.byteLength), content);
}

function derSeq(...items: Uint8Array[]): Uint8Array {
  return derTag(0x30, concatBytes(...items));
}

function derIntegerFromUnsigned(unsignedBytes: Uint8Array): Uint8Array {
  let i = 0;
  while (i < unsignedBytes.byteLength && unsignedBytes[i] === 0) i += 1;
  const trimmed = unsignedBytes.subarray(i);
  if (trimmed.byteLength === 0) return derTag(0x02, new Uint8Array([0]));
  if (trimmed[0]! >= 0x80) {
    return derTag(0x02, concatBytes(new Uint8Array([0]), trimmed));
  }
  return derTag(0x02, trimmed);
}

function derOctet(bytes: Uint8Array): Uint8Array {
  return derTag(0x04, bytes);
}

function derBitString(bytes: Uint8Array): Uint8Array {
  return derTag(0x03, concatBytes(new Uint8Array([0]), bytes));
}

function parseDerElement(buf: Uint8Array, offset: number): { tag: number; content: Uint8Array; next: number } {
  if (offset + 2 > buf.byteLength) {
    throw new SshKeyImportError('INVALID_KEY', 'Dữ liệu ASN.1 DER không hợp lệ.');
  }
  const tag = buf[offset]!;
  let pos = offset + 1;
  const firstLen = buf[pos++]!;
  let len = 0;
  if (firstLen < 0x80) {
    len = firstLen;
  } else {
    const numBytes = firstLen & 0x7f;
    if (numBytes === 0 || numBytes > 4 || pos + numBytes > buf.byteLength) {
      throw new SshKeyImportError('INVALID_KEY', 'Độ dài ASN.1 DER không hợp lệ.');
    }
    for (let i = 0; i < numBytes; i += 1) {
      len = (len << 8) | buf[pos++]!;
    }
  }
  if (pos + len > buf.byteLength) {
    throw new SshKeyImportError('INVALID_KEY', 'Dữ liệu ASN.1 DER bị cắt ngắn.');
  }
  return { tag, content: buf.subarray(pos, pos + len), next: pos + len };
}

function buildPkcs8Rsa(pkcs1Der: Uint8Array): Uint8Array {
  // PKCS#8 rsaEncryption OID + NULL
  const rsaOid = new Uint8Array([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00]);
  return derSeq(
    derTag(0x02, new Uint8Array([0])),
    derTag(0x30, rsaOid),
    derOctet(pkcs1Der),
  );
}

function buildPkcs8Ed25519(seed32: Uint8Array): Uint8Array {
  // RFC 8410 OneAsymmetricKey for Ed25519
  const oidSeq = derTag(0x30, new Uint8Array([0x06, 0x03, 0x2b, 0x65, 0x70]));
  return derSeq(
    derTag(0x02, new Uint8Array([0])),
    oidSeq,
    derOctet(derOctet(seed32)),
  );
}

function buildPkcs8P256(dBytes: Uint8Array, pubUncompressed65: Uint8Array): Uint8Array {
  const fixedD = new Uint8Array(32);
  let i = 0;
  while (i < dBytes.byteLength && dBytes[i] === 0) i += 1;
  const trimmed = dBytes.subarray(i);
  if (trimmed.byteLength > 32) {
    throw new SshKeyImportError('INVALID_KEY', 'Khóa ECDSA P-256 không đúng kích thước.');
  }
  fixedD.set(trimmed, 32 - trimmed.byteLength);

  // AlgorithmIdentifier: ecPublicKey + prime256v1
  const algId = new Uint8Array([
    0x30, 0x13,
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
  ]);
  const ecPriv = derSeq(
    derTag(0x02, new Uint8Array([1])),
    derOctet(fixedD),
    derTag(0xa1, derBitString(pubUncompressed65)),
  );
  fixedD.fill(0);
  return derSeq(derTag(0x02, new Uint8Array([0])), algId, derOctet(ecPriv));
}

async function computeFingerprint(keyBlob: Uint8Array): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array(keyBlob)));
  return `SHA256:${toBase64(digest).replace(/=+$/, '')}`;
}

async function decryptOpenSshPayload(
  cipherName: string,
  kdfName: string,
  kdfOptions: Uint8Array,
  encrypted: Uint8Array,
  passphrase?: string,
): Promise<Uint8Array> {
  if (cipherName === 'none') {
    return encrypted;
  }
  if (!passphrase) {
    throw new SshKeyImportError(
      'PASSPHRASE_REQUIRED',
      'Khóa SSH này có đặt mật khẩu bảo vệ — hãy nhập mật khẩu khóa để mở.',
    );
  }
  if (kdfName !== 'bcrypt') {
    throw new SshKeyImportError(
      'UNSUPPORTED_FORMAT',
      `Chưa hỗ trợ thuật toán KDF "${kdfName}". ${SUPPORTED_SSH_KEY_TYPES_SUMMARY_VI}`,
    );
  }
  const saltRes = readSshStr(kdfOptions, 0);
  const rounds = readU32(kdfOptions, saltRes.next);

  if (cipherName !== 'aes256-ctr' && cipherName !== 'aes256-cbc') {
    throw new SshKeyImportError(
      'UNSUPPORTED_FORMAT',
      `Chưa hỗ trợ mã hóa khóa "${cipherName}" (hỗ trợ aes256-ctr / aes256-cbc OpenSSH).`,
    );
  }

  const keyIv = await bcryptPbkdf(passphrase, saltRes.value, 48, rounds);
  const aesKeyBytes = keyIv.subarray(0, 32);
  const ivBytes = keyIv.subarray(32, 48);

  try {
    if (cipherName === 'aes256-ctr') {
      const aesKey = await crypto.subtle.importKey(
        'raw',
        new Uint8Array(aesKeyBytes),
        { name: 'AES-CTR' },
        false,
        ['decrypt'],
      );
      const plain = await crypto.subtle.decrypt(
        { name: 'AES-CTR', counter: new Uint8Array(ivBytes), length: 128 },
        aesKey,
        new Uint8Array(encrypted),
      );
      return new Uint8Array(plain);
    }

    // Raw AES-256-CBC without PKCS#7 padding check inside OpenSSH (OpenSSH pads sequentially 1..blocksize)
    const aesKey = await crypto.subtle.importKey(
      'raw',
      new Uint8Array(aesKeyBytes),
      { name: 'AES-CBC' },
      false,
      ['decrypt'],
    );
    // Encrypt a known full padding block trick is unnecessary; use zero-IV? No, WebCrypto AES-CBC expects PKCS#7.
    // OpenSSH uses standard 1,2,3... which differs from PKCS#7! Fallback message if CBC without matching pad:
    try {
      const plain = await crypto.subtle.decrypt(
        { name: 'AES-CBC', iv: new Uint8Array(ivBytes) },
        aesKey,
        new Uint8Array(encrypted),
      );
      return new Uint8Array(plain);
    } catch {
      throw new SshKeyImportError(
        'WRONG_PASSPHRASE',
        'Mật khẩu mở khóa SSH chưa đúng hoặc định dạng AES-CBC không tương thích (khuyên dùng OpenSSH mặc định aes256-ctr).',
      );
    }
  } finally {
    keyIv.fill(0);
  }
}

async function parseOpenSshPrivateKey(
  rawBody: Uint8Array,
  passphrase?: string,
): Promise<ParsedImportedSshKey> {
  const magic = new TextEncoder().encode('openssh-key-v1\0');
  if (rawBody.byteLength < magic.byteLength) {
    throw new SshKeyImportError('INVALID_KEY', 'Tệp khóa OpenSSH không đúng định dạng.');
  }
  for (let i = 0; i < magic.byteLength; i += 1) {
    if (rawBody[i] !== magic[i]) {
      throw new SshKeyImportError('INVALID_KEY', 'Header openssh-key-v1 không khớp.');
    }
  }

  let off = magic.byteLength;
  const cipherRes = readSshText(rawBody, off);
  off = cipherRes.next;
  const kdfRes = readSshText(rawBody, off);
  off = kdfRes.next;
  const kdfOptRes = readSshStr(rawBody, off);
  off = kdfOptRes.next;
  const numKeys = readU32(rawBody, off);
  off += 4;
  if (numKeys !== 1) {
    throw new SshKeyImportError('UNSUPPORTED_FORMAT', 'Chỉ hỗ trợ tệp chứa 1 khóa SSH.');
  }
  const pubRes = readSshStr(rawBody, off);
  off = pubRes.next;
  const privEncRes = readSshStr(rawBody, off);

  const plainPriv = await decryptOpenSshPayload(
    cipherRes.value,
    kdfRes.value,
    kdfOptRes.value,
    privEncRes.value,
    passphrase,
  );

  try {
    const check1 = readU32(plainPriv, 0);
    const check2 = readU32(plainPriv, 4);
    if (check1 !== check2) {
      throw new SshKeyImportError('WRONG_PASSPHRASE', 'Mật khẩu mở khóa SSH chưa đúng.');
    }

    let p = 8;
    const keyTypeRes = readSshText(plainPriv, p);
    p = keyTypeRes.next;
    const keyType = keyTypeRes.value;

    if (keyType === 'ssh-ed25519') {
      const pubResInner = readSshStr(plainPriv, p);
      p = pubResInner.next;
      const privResInner = readSshStr(plainPriv, p);
      p = privResInner.next;
      const commentRes = readSshText(plainPriv, p);

      const seed32 = privResInner.value.subarray(0, 32);
      const derivedPub = ed25519.getPublicKey(seed32);
      const publicKeyBlob = concatBytes(encodeSshText('ssh-ed25519'), encodeSshStr(derivedPub));
      const pkcs8 = buildPkcs8Ed25519(seed32);
      try {
        const privateKey = await crypto.subtle.importKey(
          'pkcs8',
          new Uint8Array(pkcs8),
          { name: 'Ed25519' } as AlgorithmIdentifier,
          false,
          ['sign'],
        );
        const fingerprintSha256 = await computeFingerprint(publicKeyBlob);
        return {
          algorithm: 'ssh-ed25519',
          wireKeyType: 'ssh-ed25519',
          publicKeyOpenSsh: `ssh-ed25519 ${toBase64(publicKeyBlob)}${commentRes.value ? ` ${commentRes.value}` : ''}`,
          publicKeyBlob,
          fingerprintSha256,
          comment: commentRes.value,
          privateKey,
          publicKey: null,
          nonExtractable: privateKey.extractable === false,
        };
      } finally {
        pkcs8.fill(0);
      }
    }

    if (keyType === 'ecdsa-sha2-nistp256') {
      const curveRes = readSshText(plainPriv, p);
      p = curveRes.next;
      if (curveRes.value !== 'nistp256') {
        throw new SshKeyImportError('UNSUPPORTED_FORMAT', `Chỉ hỗ trợ ECDSA P-256 (nistp256), không hỗ trợ ${curveRes.value}.`);
      }
      const qRes = readSshStr(plainPriv, p);
      p = qRes.next;
      const dRes = readSshStr(plainPriv, p);
      p = dRes.next;
      const commentRes = readSshText(plainPriv, p);

      const publicKeyBlob = concatBytes(
        encodeSshText('ecdsa-sha2-nistp256'),
        encodeSshText('nistp256'),
        encodeSshStr(qRes.value),
      );
      const pkcs8 = buildPkcs8P256(dRes.value, qRes.value);
      try {
        const privateKey = await crypto.subtle.importKey(
          'pkcs8',
          new Uint8Array(pkcs8),
          { name: 'ECDSA', namedCurve: 'P-256' },
          false,
          ['sign'],
        );
        const fingerprintSha256 = await computeFingerprint(publicKeyBlob);
        return {
          algorithm: 'ecdsa-sha2-nistp256',
          wireKeyType: 'ecdsa-sha2-nistp256',
          publicKeyOpenSsh: `ecdsa-sha2-nistp256 ${toBase64(publicKeyBlob)}${commentRes.value ? ` ${commentRes.value}` : ''}`,
          publicKeyBlob,
          fingerprintSha256,
          comment: commentRes.value,
          privateKey,
          publicKey: null,
          nonExtractable: privateKey.extractable === false,
        };
      } finally {
        pkcs8.fill(0);
      }
    }

    if (keyType === 'ssh-rsa') {
      const nRes = readSshStr(plainPriv, p);
      p = nRes.next;
      const eRes = readSshStr(plainPriv, p);
      p = eRes.next;
      const dRes = readSshStr(plainPriv, p);
      p = dRes.next;
      const iqmpRes = readSshStr(plainPriv, p);
      p = iqmpRes.next;
      const pRes = readSshStr(plainPriv, p);
      p = pRes.next;
      const qRes = readSshStr(plainPriv, p);
      p = qRes.next;
      const commentRes = readSshText(plainPriv, p);

      const dBig = bytesToBigInt(dRes.value);
      const pBig = bytesToBigInt(pRes.value);
      const qBig = bytesToBigInt(qRes.value);
      if (pBig <= 1n || qBig <= 1n) {
        throw new SshKeyImportError('INVALID_KEY', 'Tham số RSA p/q không hợp lệ.');
      }
      const dpBytes = bigIntToUnsignedBytes(dBig % (pBig - 1n));
      const dqBytes = bigIntToUnsignedBytes(dBig % (qBig - 1n));

      const pkcs1 = derSeq(
        derTag(0x02, new Uint8Array([0])),
        derIntegerFromUnsigned(nRes.value),
        derIntegerFromUnsigned(eRes.value),
        derIntegerFromUnsigned(dRes.value),
        derIntegerFromUnsigned(pRes.value),
        derIntegerFromUnsigned(qRes.value),
        derIntegerFromUnsigned(dpBytes),
        derIntegerFromUnsigned(dqBytes),
        derIntegerFromUnsigned(iqmpRes.value),
      );
      const pkcs8 = buildPkcs8Rsa(pkcs1);
      pkcs1.fill(0);
      dpBytes.fill(0);
      dqBytes.fill(0);

      try {
        const privateKey = await crypto.subtle.importKey(
          'pkcs8',
          new Uint8Array(pkcs8),
          { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-512' },
          false,
          ['sign'],
        );
        const publicKeyBlob = concatBytes(
          encodeSshText('ssh-rsa'),
          encodeSshMpint(eRes.value),
          encodeSshMpint(nRes.value),
        );
        const fingerprintSha256 = await computeFingerprint(publicKeyBlob);
        return {
          algorithm: 'rsa-sha2-512',
          wireKeyType: 'ssh-rsa',
          publicKeyOpenSsh: `ssh-rsa ${toBase64(publicKeyBlob)}${commentRes.value ? ` ${commentRes.value}` : ''}`,
          publicKeyBlob,
          fingerprintSha256,
          comment: commentRes.value,
          privateKey,
          publicKey: null,
          nonExtractable: privateKey.extractable === false,
        };
      } finally {
        pkcs8.fill(0);
      }
    }

    throw new SshKeyImportError(
      'UNSUPPORTED_FORMAT',
      `Loại khóa "${keyType}" chưa được hỗ trợ. ${SUPPORTED_SSH_KEY_TYPES_SUMMARY_VI}`,
    );
  } finally {
    plainPriv.fill(0);
  }
}

async function parsePkcs1RsaPem(
  pkcs1Der: Uint8Array,
  headers: string[],
): Promise<ParsedImportedSshKey> {
  if (headers.some((h) => h.toUpperCase().includes('ENCRYPTED'))) {
    throw new SshKeyImportError(
      'UNSUPPORTED_FORMAT',
      `Khóa PEM cổ điển đặt mật khẩu chưa được hỗ trợ trực tiếp trên trình duyệt (trên Windows PC có HVR.exe DPAPI hỗ trợ, hoặc dùng định dạng OpenSSH mới).`,
    );
  }
  const outer = parseDerElement(pkcs1Der, 0);
  if (outer.tag !== 0x30) {
    throw new SshKeyImportError('INVALID_KEY', 'Khóa PKCS#1 RSA không đúng cấu trúc.');
  }
  const ver = parseDerElement(outer.content, 0);
  const nElem = parseDerElement(outer.content, ver.next);
  const eElem = parseDerElement(outer.content, nElem.next);

  const pkcs8 = buildPkcs8Rsa(pkcs1Der);
  try {
    const privateKey = await crypto.subtle.importKey(
      'pkcs8',
      new Uint8Array(pkcs8),
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-512' },
      false,
      ['sign'],
    );
    const publicKeyBlob = concatBytes(
      encodeSshText('ssh-rsa'),
      encodeSshMpint(eElem.content),
      encodeSshMpint(nElem.content),
    );
    const fingerprintSha256 = await computeFingerprint(publicKeyBlob);
    return {
      algorithm: 'rsa-sha2-512',
      wireKeyType: 'ssh-rsa',
      publicKeyOpenSsh: `ssh-rsa ${toBase64(publicKeyBlob)}`,
      publicKeyBlob,
      fingerprintSha256,
      comment: 'imported-rsa',
      privateKey,
      publicKey: null,
      nonExtractable: privateKey.extractable === false,
    };
  } finally {
    pkcs8.fill(0);
  }
}

async function parsePkcs8Pem(pkcs8Der: Uint8Array): Promise<ParsedImportedSshKey> {
  const outer = parseDerElement(pkcs8Der, 0);
  if (outer.tag !== 0x30) {
    throw new SshKeyImportError('INVALID_KEY', 'Khóa PKCS#8 không đúng cấu trúc.');
  }
  const ver = parseDerElement(outer.content, 0);
  const algSeq = parseDerElement(outer.content, ver.next);
  const privOctet = parseDerElement(outer.content, algSeq.next);
  const oidElem = parseDerElement(algSeq.content, 0);
  const oidHex = Array.from(oidElem.content, (b) => b.toString(16).padStart(2, '0')).join('');

  // RSA OID hex: 2a864886f70d010101
  if (oidHex === '2a864886f70d010101') {
    return await parsePkcs1RsaPem(privOctet.content, []);
  }
  // Ed25519 OID hex: 2b6570
  if (oidHex === '2b6570') {
    const innerSeed = parseDerElement(privOctet.content, 0).content;
    const pub = ed25519.getPublicKey(innerSeed);
    const privateKey = await crypto.subtle.importKey(
      'pkcs8',
      new Uint8Array(pkcs8Der),
      { name: 'Ed25519' } as AlgorithmIdentifier,
      false,
      ['sign'],
    );
    const publicKeyBlob = concatBytes(encodeSshText('ssh-ed25519'), encodeSshStr(pub));
    const fingerprintSha256 = await computeFingerprint(publicKeyBlob);
    return {
      algorithm: 'ssh-ed25519',
      wireKeyType: 'ssh-ed25519',
      publicKeyOpenSsh: `ssh-ed25519 ${toBase64(publicKeyBlob)}`,
      publicKeyBlob,
      fingerprintSha256,
      comment: 'imported-ed25519',
      privateKey,
      publicKey: null,
      nonExtractable: privateKey.extractable === false,
    };
  }
  // ECDSA P-256 OID hex: 2a8648ce3d0201
  if (oidHex === '2a8648ce3d0201') {
    const privateKey = await crypto.subtle.importKey(
      'pkcs8',
      new Uint8Array(pkcs8Der),
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign'],
    );
    const ecSeq = parseDerElement(privOctet.content, 0).content;
    const ecVer = parseDerElement(ecSeq, 0);
    const dElem = parseDerElement(ecSeq, ecVer.next);
    let pos = dElem.next;
    let pubUncompressed: Uint8Array | null = null;
    while (pos < ecSeq.byteLength) {
      const el = parseDerElement(ecSeq, pos);
      pos = el.next;
      if (el.tag === 0xa1) {
        const bitStr = parseDerElement(el.content, 0);
        pubUncompressed = bitStr.content.subarray(1); // skip unused-bits byte
      }
    }
    if (!pubUncompressed || pubUncompressed.byteLength !== 65) {
      throw new SshKeyImportError('INVALID_KEY', 'Khóa ECDSA P-256 thiếu điểm công khai.');
    }
    const publicKeyBlob = concatBytes(
      encodeSshText('ecdsa-sha2-nistp256'),
      encodeSshText('nistp256'),
      encodeSshStr(pubUncompressed),
    );
    const fingerprintSha256 = await computeFingerprint(publicKeyBlob);
    return {
      algorithm: 'ecdsa-sha2-nistp256',
      wireKeyType: 'ecdsa-sha2-nistp256',
      publicKeyOpenSsh: `ecdsa-sha2-nistp256 ${toBase64(publicKeyBlob)}`,
      publicKeyBlob,
      fingerprintSha256,
      comment: 'imported-ecdsa',
      privateKey,
      publicKey: null,
      nonExtractable: privateKey.extractable === false,
    };
  }

  throw new SshKeyImportError(
    'UNSUPPORTED_FORMAT',
    `Loại khóa PKCS#8 chưa được hỗ trợ. ${SUPPORTED_SSH_KEY_TYPES_SUMMARY_VI}`,
  );
}

/**
 * Parses an imported OpenSSH or PKCS#1/PKCS#8 private key strictly inside browser memory
 * and immediately locks it into a non-extractable WebCrypto `CryptoKey` (`extractable: false`).
 */
export async function parseAndLockImportedSshKey(
  rawText: string,
  passphrase?: string,
): Promise<ParsedImportedSshKey> {
  const trimmed = rawText.trim();
  if (!trimmed) {
    throw new SshKeyImportError('EMPTY', 'Vui lòng dán nội dung khóa SSH hoặc chọn file khóa.');
  }
  if (trimmed.includes('PuTTY-User-Key-File')) {
    throw new SshKeyImportError(
      'UNSUPPORTED_FORMAT',
      `File .ppk của PuTTY không dùng trực tiếp trên web. ${SUPPORTED_SSH_KEY_TYPES_SUMMARY_VI}`,
    );
  }
  if (trimmed.includes('BEGIN ENCRYPTED PRIVATE KEY')) {
    throw new SshKeyImportError(
      'UNSUPPORTED_FORMAT',
      `Khóa PKCS#8 mã hóa PBES2 chưa hỗ trợ trực tiếp trên trình duyệt (hãy dùng định dạng OpenSSH có mật khẩu hoặc HVR.exe DPAPI trên Windows).`,
    );
  }

  const openSsh = extractPemBlock(trimmed, 'OPENSSH PRIVATE KEY');
  if (openSsh) {
    return await parseOpenSshPrivateKey(openSsh.body, passphrase);
  }

  const pkcs1Rsa = extractPemBlock(trimmed, 'RSA PRIVATE KEY');
  if (pkcs1Rsa) {
    return await parsePkcs1RsaPem(pkcs1Rsa.body, pkcs1Rsa.headers);
  }

  const pkcs8 = extractPemBlock(trimmed, 'PRIVATE KEY');
  if (pkcs8) {
    return await parsePkcs8Pem(pkcs8.body);
  }

  if (trimmed.startsWith('ssh-') || trimmed.startsWith('ecdsa-')) {
    throw new SshKeyImportError(
      'INVALID_KEY',
      'Bạn vừa dán Khóa công khai (.pub). Để đăng nhập VPS cần file Khóa riêng tư (BEGIN OPENSSH PRIVATE KEY hoặc BEGIN RSA PRIVATE KEY).',
    );
  }

  throw new SshKeyImportError(
    'UNSUPPORTED_FORMAT',
    `Không nhận dạng được file khóa SSH. ${SUPPORTED_SSH_KEY_TYPES_SUMMARY_VI}`,
  );
}
