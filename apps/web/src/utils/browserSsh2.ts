import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import {
  computeSshKeyFingerprint,
  signWithDeviceSshIdentity,
  type DeviceSshIdentity,
} from './deviceSshKey.js';

export interface SshHostKeyInfo {
  algorithm: string;
  keyBlob: Uint8Array;
  fingerprintSha256: string;
}

export interface BrowserSsh2ConnectOptions {
  wsUrl: string;
  username: string;
  cols?: number;
  rows?: number;
  /** Must come strictly from server `connectInfo.sandboxMode` (never sniffed from wire data). */
  sandboxMode?: boolean;
  deviceIdentity: DeviceSshIdentity;
  /** Called during KEX after host signature is cryptographically verified; return false to abort. */
  onVerifyHostKey: (info: SshHostKeyInfo) => Promise<boolean>;
  /** Called if publickey auth is rejected by the VPS (for optional one-time password fallback). */
  onPublicKeyRejected?: (allowedMethods: string[]) => Promise<string | null>;
  onBannerDetected?: (banner: string) => void;
  onConnected?: () => void;
  onData: (chunk: string) => void;
  onStatus?: (msg: string) => void;
  onError?: (err: Error) => void;
  onClose?: (reason: string) => void;
  WebSocketCtor?: typeof WebSocket;
}

export interface BrowserSsh2Session {
  sendInput: (text: string) => void;
  resize: (cols: number, rows: number) => void;
  close: () => void;
}

const SSH_MSG_DISCONNECT = 1;
const SSH_MSG_IGNORE = 2;
const SSH_MSG_UNIMPLEMENTED = 3;
const SSH_MSG_DEBUG = 4;
const SSH_MSG_SERVICE_REQUEST = 5;
const SSH_MSG_SERVICE_ACCEPT = 6;
const SSH_MSG_KEXINIT = 20;
const SSH_MSG_NEWKEYS = 21;
const SSH_MSG_KEX_ECDH_INIT = 30;
const SSH_MSG_KEX_ECDH_REPLY = 31;
const SSH_MSG_USERAUTH_REQUEST = 50;
const SSH_MSG_USERAUTH_FAILURE = 51;
const SSH_MSG_USERAUTH_SUCCESS = 52;
const SSH_MSG_USERAUTH_BANNER = 53;
const SSH_MSG_USERAUTH_PK_OK = 60;
const SSH_MSG_GLOBAL_REQUEST = 80;
const SSH_MSG_REQUEST_FAILURE = 82;
const SSH_MSG_CHANNEL_OPEN = 90;
const SSH_MSG_CHANNEL_OPEN_CONFIRMATION = 91;
const SSH_MSG_CHANNEL_OPEN_FAILURE = 92;
const SSH_MSG_CHANNEL_WINDOW_ADJUST = 93;
const SSH_MSG_CHANNEL_DATA = 94;
const SSH_MSG_CHANNEL_EXTENDED_DATA = 95;
const SSH_MSG_CHANNEL_EOF = 96;
const SSH_MSG_CHANNEL_CLOSE = 97;
const SSH_MSG_CHANNEL_REQUEST = 98;
const SSH_MSG_CHANNEL_SUCCESS = 99;
const SSH_MSG_CHANNEL_FAILURE = 100;

const CLIENT_BANNER = 'SSH-2.0-HVR_Browser_2.0';
const SUPPORTED_KEX = ['curve25519-sha256', 'curve25519-sha256@libssh.org', 'ecdh-sha2-nistp256'];
const SUPPORTED_HOST_KEY = ['ssh-ed25519', 'ecdsa-sha2-nistp256', 'rsa-sha2-512', 'rsa-sha2-256'];
const SUPPORTED_CIPHER = [
  'aes256-gcm@openssh.com',
  'aes128-gcm@openssh.com',
  'aes256-ctr',
  'aes128-ctr',
];
const SUPPORTED_MAC = ['hmac-sha2-256', 'hmac-sha2-512'];

function u32be(v: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, v >>> 0, false);
  return b;
}

function readU32(buf: Uint8Array, offset: number): number {
  return new DataView(buf.buffer, buf.byteOffset + offset, 4).getUint32(0, false);
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.byteLength, 0);
  const out = new Uint8Array(total);
  let pos = 0;
  for (const p of parts) {
    out.set(p, pos);
    pos += p.byteLength;
  }
  return out;
}

function sshStr(bytes: Uint8Array): Uint8Array {
  return concat(u32be(bytes.byteLength), bytes);
}

function sshText(str: string): Uint8Array {
  return sshStr(new TextEncoder().encode(str));
}

function sshMpint(rawBytes: Uint8Array): Uint8Array {
  let start = 0;
  while (start < rawBytes.length && rawBytes[start] === 0) start += 1;
  const trimmed = rawBytes.subarray(start);
  if (trimmed.length === 0) return u32be(0);
  if (trimmed[0]! >= 0x80) {
    return sshStr(concat(new Uint8Array([0]), trimmed));
  }
  return sshStr(trimmed);
}

function parseSshStr(buf: Uint8Array, offset: number): { value: Uint8Array; next: number } {
  if (offset + 4 > buf.byteLength) throw new Error('Truncated SSH string length');
  const len = readU32(buf, offset);
  const start = offset + 4;
  if (start + len > buf.byteLength) throw new Error('Truncated SSH string payload');
  return { value: buf.subarray(start, start + len), next: start + len };
}

function parseSshText(buf: Uint8Array, offset: number): { value: string; next: number } {
  const { value, next } = parseSshStr(buf, offset);
  return { value: new TextDecoder().decode(value), next };
}

function toBase64Url(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.byteLength; i += 1) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function trimMpintMagnitude(mpintBytes: Uint8Array, size: number): Uint8Array {
  let i = 0;
  while (i < mpintBytes.length && mpintBytes[i] === 0) i += 1;
  const trimmed = mpintBytes.subarray(i);
  if (trimmed.length === size) return trimmed;
  if (trimmed.length < size) {
    const out = new Uint8Array(size);
    out.set(trimmed, size - trimmed.length);
    return out;
  }
  return trimmed.subarray(trimmed.length - size);
}

function firstMatch(clientList: readonly string[], serverListCsv: string, label: string): string {
  const serverItems = serverListCsv.split(',').map((s) => s.trim()).filter(Boolean);
  for (const c of clientList) {
    if (serverItems.includes(c)) return c;
  }
  throw new Error(`No compatible SSH ${label} algorithm (server offered: ${serverListCsv})`);
}

async function sha256(bytes: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array(bytes)));
}

async function deriveSshKeyBytes(
  kMpint: Uint8Array,
  h: Uint8Array,
  letter: string,
  sessionId: Uint8Array,
  neededLen: number,
): Promise<Uint8Array> {
  const lByte = new Uint8Array([letter.charCodeAt(0)]);
  let acc = await sha256(concat(kMpint, h, lByte, sessionId));
  while (acc.byteLength < neededLen) {
    const more = await sha256(concat(kMpint, h, acc));
    acc = concat(acc, more);
  }
  return acc.subarray(0, neededLen);
}

function incrementGcmIv(fixed4: Uint8Array, initialCounter: bigint, seq: bigint): Uint8Array<ArrayBuffer> {
  const iv = new Uint8Array(12);
  iv.set(fixed4, 0);
  const val = (initialCounter + seq) & 0xffff_ffff_ffff_ffffn;
  new DataView(iv.buffer).setBigUint64(4, val, false);
  return iv;
}

function addBlocksToCtrIv(iv16: Uint8Array, blocks: bigint): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(iv16);
  const view = new DataView(out.buffer);
  const lo = view.getBigUint64(8, false);
  const nextLo = lo + blocks;
  const carry = nextLo >> 64n;
  view.setBigUint64(8, nextLo & 0xffff_ffff_ffff_ffffn, false);
  if (carry > 0n) {
    const hi = view.getBigUint64(0, false);
    view.setBigUint64(0, (hi + carry) & 0xffff_ffff_ffff_ffffn, false);
  }
  return out;
}

async function verifyServerHostSignature(
  hostAlg: string,
  keyBlob: Uint8Array,
  sigBlob: Uint8Array,
  exchangeHash: Uint8Array,
): Promise<void> {
  const algParsed = parseSshText(sigBlob, 0);
  const sigData = parseSshStr(sigBlob, algParsed.next).value;
  const sigAlg = algParsed.value;

  if (hostAlg === 'ssh-ed25519') {
    const kAlg = parseSshText(keyBlob, 0);
    const pubRaw = parseSshStr(keyBlob, kAlg.next).value;
    if (kAlg.value !== 'ssh-ed25519' || sigAlg !== 'ssh-ed25519') {
      throw new Error(`SSH host key algorithm mismatch: ${kAlg.value} / ${sigAlg}`);
    }
    const ok = ed25519.verify(sigData, exchangeHash, pubRaw);
    if (!ok) {
      throw new Error('Server SSH Ed25519 host key signature verification failed.');
    }
    return;
  }

  if (hostAlg === 'ecdsa-sha2-nistp256') {
    const kAlg = parseSshText(keyBlob, 0);
    const curve = parseSshText(keyBlob, kAlg.next);
    const qBytes = parseSshStr(keyBlob, curve.next).value;
    const key = await crypto.subtle.importKey(
      'raw',
      new Uint8Array(qBytes),
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify'],
    );
    const rParsed = parseSshStr(sigData, 0);
    const sParsed = parseSshStr(sigData, rParsed.next);
    const p1363 = concat(trimMpintMagnitude(rParsed.value, 32), trimMpintMagnitude(sParsed.value, 32));
    const ok = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      key,
      new Uint8Array(p1363),
      new Uint8Array(exchangeHash),
    );
    if (!ok) {
      throw new Error('Server SSH ECDSA P-256 host key signature verification failed.');
    }
    return;
  }

  if (hostAlg === 'rsa-sha2-256' || hostAlg === 'rsa-sha2-512') {
    const hashName = hostAlg === 'rsa-sha2-512' ? 'SHA-512' : 'SHA-256';
    const kAlg = parseSshText(keyBlob, 0);
    const eParsed = parseSshStr(keyBlob, kAlg.next);
    const nParsed = parseSshStr(keyBlob, eParsed.next);
    let nTrim = nParsed.value;
    while (nTrim.length > 0 && nTrim[0] === 0) nTrim = nTrim.subarray(1);
    let eTrim = eParsed.value;
    while (eTrim.length > 0 && eTrim[0] === 0) eTrim = eTrim.subarray(1);
    const rsaKey = await crypto.subtle.importKey(
      'jwk',
      { kty: 'RSA', n: toBase64Url(nTrim), e: toBase64Url(eTrim) },
      { name: 'RSASSA-PKCS1-v1_5', hash: hashName },
      false,
      ['verify'],
    );
    const ok = await crypto.subtle.verify(
      'RSASSA-PKCS1-v1_5',
      rsaKey,
      new Uint8Array(sigData),
      new Uint8Array(exchangeHash),
    );
    if (!ok) {
      throw new Error(`Server SSH ${hostAlg} host key signature verification failed.`);
    }
    return;
  }

  throw new Error(`Unsupported SSH host key algorithm: ${hostAlg}`);
}

interface CipherState {
  mode: 'none' | 'gcm' | 'ctr';
  key?: CryptoKey;
  macKey?: CryptoKey;
  macAlg?: 'SHA-256' | 'SHA-512';
  macLen?: number;
  gcmFixed4?: Uint8Array;
  gcmInitialCounter?: bigint;
  gcmInvocationSeq: bigint;
  ctrIv?: Uint8Array;
  ctrBlocks: bigint;
  seqNum: number;
}

/**
 * Pure-browser RFC 4251/4252/4253/4254 SSH2 client running over `/ws/ssh-tunnel`:
 * - Enforces TOFU host-key fingerprint pinning BEFORE userauth.
 * - Uses non-extractable WebCrypto private keys (`extractable: false`) strictly on device.
 * - Gracefully falls back to sandbox plain interactive output when connected to sandbox_mock.
 */
export function connectBrowserSsh2(opts: BrowserSsh2ConnectOptions): BrowserSsh2Session {
  const WS = opts.WebSocketCtor ?? WebSocket;
  const ws = new WS(opts.wsUrl);
  ws.binaryType = 'arraybuffer';

  let closed = false;
  let stage:
    | 'banner'
    | 'sandbox_plain'
    | 'kexinit'
    | 'kex_reply'
    | 'newkeys'
    | 'service'
    | 'userauth_pk'
    | 'userauth_pw'
    | 'channel_open'
    | 'pty_req'
    | 'shell_req'
    | 'active' = opts.sandboxMode === true ? 'sandbox_plain' : 'banner';

  let rxBuf: Uint8Array<ArrayBuffer> = new Uint8Array(0);
  let serverBanner = '';
  let clientKexInitPayload: Uint8Array = new Uint8Array(0);
  let serverKexInitPayload: Uint8Array = new Uint8Array(0);
  let kexAlg = '';
  let hostKeyAlg = '';
  let cipherC2S = '';
  let cipherS2C = '';
  let macC2S = '';
  let macS2C = '';
  let sessionId: Uint8Array = new Uint8Array(0);

  let ephX25519Secret: Uint8Array | null = null;
  let ephClientPub: Uint8Array = new Uint8Array(0);
  let ephP256Pair: CryptoKeyPair | null = null;
  let pendingNewKeysDerived: { send: CipherState; recv: CipherState } | null = null;

  let sendState: CipherState = { mode: 'none', gcmInvocationSeq: 0n, ctrBlocks: 0n, seqNum: 0 };
  let recvState: CipherState = { mode: 'none', gcmInvocationSeq: 0n, ctrBlocks: 0n, seqNum: 0 };

  const localChannel = 0;
  let remoteChannel = 0;
  let remoteWindow = 0;
  const cols = opts.cols ?? 80;
  const rows = opts.rows ?? 24;

  // Serialize packet encryption + decryption cleanly
  let sendQueue: Promise<void> = Promise.resolve();
  let recvQueue: Promise<void> = Promise.resolve();

  const fail = (err: unknown) => {
    if (closed) return;
    closed = true;
    const error = err instanceof Error ? err : new Error(String(err));
    try {
      if (ws.readyState === WS.OPEN || ws.readyState === WS.CONNECTING) {
        ws.close(1000, 'SSH aborted');
      }
    } catch {
      // Ignore close errors.
    }
    opts.onError?.(error);
    opts.onClose?.(error.message);
  };

  const buildKexInit = (): Uint8Array => {
    const cookie = crypto.getRandomValues(new Uint8Array(16));
    return concat(
      new Uint8Array([SSH_MSG_KEXINIT]),
      cookie,
      sshText(SUPPORTED_KEX.join(',')),
      sshText(SUPPORTED_HOST_KEY.join(',')),
      sshText(SUPPORTED_CIPHER.join(',')),
      sshText(SUPPORTED_CIPHER.join(',')),
      sshText(SUPPORTED_MAC.join(',')),
      sshText(SUPPORTED_MAC.join(',')),
      sshText('none'),
      sshText('none'),
      sshText(''),
      sshText(''),
      new Uint8Array([0]),
      u32be(0),
    );
  };

  const enqueuePacket = (payload: Uint8Array): Promise<void> => {
    sendQueue = sendQueue
      .then(async () => {
        if (closed || ws.readyState !== WS.OPEN) return;
        const st = sendState;
        const blockAlign = st.mode === 'none' ? 8 : 16;

        if (st.mode === 'gcm' && st.key && st.gcmFixed4 && st.gcmInitialCounter !== undefined) {
          const minBody = 1 + payload.byteLength;
          let padLen = blockAlign - (minBody % blockAlign);
          if (padLen < 4) padLen += blockAlign;
          const totalLen = minBody + padLen;
          const pad = crypto.getRandomValues(new Uint8Array(padLen));
          const plaintext = concat(new Uint8Array([padLen]), payload, pad);
          const aad = u32be(totalLen);
          const iv = incrementGcmIv(st.gcmFixed4, st.gcmInitialCounter, st.gcmInvocationSeq);
          st.gcmInvocationSeq += 1n;
          st.seqNum = (st.seqNum + 1) >>> 0;
          const encrypted = new Uint8Array(
            await crypto.subtle.encrypt(
              { name: 'AES-GCM', iv, additionalData: new Uint8Array(aad), tagLength: 128 },
              st.key,
              new Uint8Array(plaintext),
            ),
          );
          ws.send(concat(aad, encrypted));
          return;
        }

        const headerAndPayload = 5 + payload.byteLength;
        let padLen = blockAlign - (headerAndPayload % blockAlign);
        if (padLen < 4) padLen += blockAlign;
        const packetLen = 1 + payload.byteLength + padLen;
        const pad = crypto.getRandomValues(new Uint8Array(padLen));
        const rawPacket = concat(u32be(packetLen), new Uint8Array([padLen]), payload, pad);

        if (st.mode === 'ctr' && st.key && st.macKey && st.ctrIv) {
          const seqBytes = u32be(st.seqNum);
          st.seqNum = (st.seqNum + 1) >>> 0;
          const mac = new Uint8Array(
            await crypto.subtle.sign('HMAC', st.macKey, new Uint8Array(concat(seqBytes, rawPacket))),
          );
          const counter = addBlocksToCtrIv(st.ctrIv, st.ctrBlocks);
          st.ctrBlocks += BigInt(rawPacket.byteLength / 16);
          const enc = new Uint8Array(
            await crypto.subtle.encrypt(
              { name: 'AES-CTR', counter, length: 64 },
              st.key,
              new Uint8Array(rawPacket),
            ),
          );
          ws.send(concat(enc, mac));
          return;
        }

        st.seqNum = (st.seqNum + 1) >>> 0;
        ws.send(rawPacket);
      })
      .catch(fail);
    return sendQueue;
  };

  const makeCipherState = async (
    alg: string,
    macAlgName: string,
    keyBytes: Uint8Array,
    ivBytes: Uint8Array,
    macKeyBytes: Uint8Array,
  ): Promise<CipherState> => {
    if (alg.endsWith('-gcm@openssh.com')) {
      const kLen = alg.startsWith('aes128') ? 16 : 32;
      const key = await crypto.subtle.importKey(
        'raw',
        new Uint8Array(keyBytes.subarray(0, kLen)),
        'AES-GCM',
        false,
        ['encrypt', 'decrypt'],
      );
      const fixed4 = new Uint8Array(ivBytes.subarray(0, 4));
      const initialCounter = new DataView(ivBytes.buffer, ivBytes.byteOffset + 4, 8).getBigUint64(0, false);
      return {
        mode: 'gcm',
        key,
        gcmFixed4: fixed4,
        gcmInitialCounter: initialCounter,
        gcmInvocationSeq: 0n,
        ctrBlocks: 0n,
        seqNum: 0,
      };
    }

    const kLen = alg.startsWith('aes128') ? 16 : 32;
    const key = await crypto.subtle.importKey(
      'raw',
      new Uint8Array(keyBytes.subarray(0, kLen)),
      'AES-CTR',
      false,
      ['encrypt', 'decrypt'],
    );
    const macAlg = macAlgName === 'hmac-sha2-512' ? 'SHA-512' : 'SHA-256';
    const macLen = macAlg === 'SHA-512' ? 64 : 32;
    const macKey = await crypto.subtle.importKey(
      'raw',
      new Uint8Array(macKeyBytes.subarray(0, macLen)),
      { name: 'HMAC', hash: macAlg },
      false,
      ['sign', 'verify'],
    );
    return {
      mode: 'ctr',
      key,
      macKey,
      macAlg,
      macLen,
      ctrIv: new Uint8Array(ivBytes.subarray(0, 16)),
      ctrBlocks: 0n,
      gcmInvocationSeq: 0n,
      seqNum: 0,
    };
  };

  const openSessionChannel = () => {
    stage = 'channel_open';
    enqueuePacket(
      concat(
        new Uint8Array([SSH_MSG_CHANNEL_OPEN]),
        sshText('session'),
        u32be(localChannel),
        u32be(2 * 1024 * 1024),
        u32be(32768),
      ),
    );
  };

  const handleSshMessage = async (payload: Uint8Array) => {
    const msgType = payload[0]!;
    if (msgType === SSH_MSG_IGNORE || msgType === SSH_MSG_DEBUG || msgType === SSH_MSG_UNIMPLEMENTED) {
      return;
    }
    if (msgType === SSH_MSG_GLOBAL_REQUEST) {
      const wantReply = payload.length > 0 && payload[parseSshText(payload, 1).next] === 1;
      if (wantReply) enqueuePacket(new Uint8Array([SSH_MSG_REQUEST_FAILURE]));
      return;
    }
    if (msgType === SSH_MSG_USERAUTH_BANNER) {
      const bannerText = parseSshText(payload, 1).value;
      if (bannerText) opts.onData(bannerText.replace(/\n/g, '\r\n'));
      return;
    }
    if (msgType === SSH_MSG_DISCONNECT) {
      const reasonCode = readU32(payload, 1);
      const desc = parseSshText(payload, 5).value;
      throw new Error(`SSH disconnected (${reasonCode}): ${desc}`);
    }

    if (stage === 'kexinit' && msgType === SSH_MSG_KEXINIT) {
      serverKexInitPayload = payload;
      let off = 17; // msg(1) + cookie(16)
      const kexList = parseSshText(payload, off); off = kexList.next;
      const hkList = parseSshText(payload, off); off = hkList.next;
      const encC2S = parseSshText(payload, off); off = encC2S.next;
      const encS2C = parseSshText(payload, off); off = encS2C.next;
      const mC2S = parseSshText(payload, off); off = mC2S.next;
      const mS2C = parseSshText(payload, off);

      kexAlg = firstMatch(SUPPORTED_KEX, kexList.value, 'key exchange');
      hostKeyAlg = firstMatch(SUPPORTED_HOST_KEY, hkList.value, 'host key');
      cipherC2S = firstMatch(SUPPORTED_CIPHER, encC2S.value, 'cipher c2s');
      cipherS2C = firstMatch(SUPPORTED_CIPHER, encS2C.value, 'cipher s2c');
      macC2S = firstMatch(SUPPORTED_MAC, mC2S.value, 'mac c2s');
      macS2C = firstMatch(SUPPORTED_MAC, mS2C.value, 'mac s2c');

      if (kexAlg.startsWith('curve25519')) {
        const kp = x25519.keygen();
        ephX25519Secret = kp.secretKey;
        ephClientPub = kp.publicKey;
      } else {
        ephP256Pair = await crypto.subtle.generateKey(
          { name: 'ECDH', namedCurve: 'P-256' },
          true,
          ['deriveBits'],
        );
        ephClientPub = new Uint8Array(await crypto.subtle.exportKey('raw', ephP256Pair.publicKey));
      }

      stage = 'kex_reply';
      opts.onStatus?.('Đang kiểm tra khóa máy chủ (TOFU)…');
      enqueuePacket(concat(new Uint8Array([SSH_MSG_KEX_ECDH_INIT]), sshStr(ephClientPub)));
      return;
    }

    if (stage === 'kex_reply' && msgType === SSH_MSG_KEX_ECDH_REPLY) {
      const pKs = parseSshStr(payload, 1);
      const pQs = parseSshStr(payload, pKs.next);
      const pSig = parseSshStr(payload, pQs.next);

      let sharedRaw: Uint8Array;
      if (kexAlg.startsWith('curve25519')) {
        if (!ephX25519Secret) throw new Error('Missing X25519 ephemeral key');
        sharedRaw = x25519.getSharedSecret(ephX25519Secret, pQs.value);
        ephX25519Secret.fill(0);
      } else {
        if (!ephP256Pair) throw new Error('Missing P-256 ephemeral key');
        const peerPub = await crypto.subtle.importKey(
          'raw',
          new Uint8Array(pQs.value),
          { name: 'ECDH', namedCurve: 'P-256' },
          false,
          [],
        );
        sharedRaw = new Uint8Array(
          await crypto.subtle.deriveBits({ name: 'ECDH', public: peerPub }, ephP256Pair.privateKey, 256),
        );
      }

      const kMpint = sshMpint(sharedRaw);
      const exchangeHash = await sha256(
        concat(
          sshText(CLIENT_BANNER),
          sshText(serverBanner),
          sshStr(clientKexInitPayload),
          sshStr(serverKexInitPayload),
          sshStr(pKs.value),
          sshStr(ephClientPub),
          sshStr(pQs.value),
          kMpint,
        ),
      );
      if (sessionId.length === 0) sessionId = exchangeHash;

      // 1. Cryptographic signature verification BEFORE trusting host key
      await verifyServerHostSignature(hostKeyAlg, pKs.value, pSig.value, exchangeHash);

      // 2. Strict TOFU pinning verification BEFORE completing KEX / userauth
      const fingerprintSha256 = await computeSshKeyFingerprint(pKs.value);
      const trusted = await opts.onVerifyHostKey({
        algorithm: hostKeyAlg,
        keyBlob: pKs.value,
        fingerprintSha256,
      });
      if (!trusted) {
        throw new Error('host_key_changed: Host key was not trusted or changed.');
      }

      const [ivC, ivS, keyC, keyS, macKC, macKS] = await Promise.all([
        deriveSshKeyBytes(kMpint, exchangeHash, 'A', sessionId, 16),
        deriveSshKeyBytes(kMpint, exchangeHash, 'B', sessionId, 16),
        deriveSshKeyBytes(kMpint, exchangeHash, 'C', sessionId, 32),
        deriveSshKeyBytes(kMpint, exchangeHash, 'D', sessionId, 32),
        deriveSshKeyBytes(kMpint, exchangeHash, 'E', sessionId, 64),
        deriveSshKeyBytes(kMpint, exchangeHash, 'F', sessionId, 64),
      ]);

      pendingNewKeysDerived = {
        send: await makeCipherState(cipherC2S, macC2S, keyC, ivC, macKC),
        recv: await makeCipherState(cipherS2C, macS2C, keyS, ivS, macKS),
      };

      stage = 'newkeys';
      await enqueuePacket(new Uint8Array([SSH_MSG_NEWKEYS]));
      return;
    }

    if (stage === 'newkeys' && msgType === SSH_MSG_NEWKEYS) {
      if (!pendingNewKeysDerived) throw new Error('Missing derived keys for NEWKEYS');
      // Preserve seqNum continuity after BOTH client & server SSH_MSG_NEWKEYS packets per RFC 4253 §7.3
      pendingNewKeysDerived.send.seqNum = sendState.seqNum;
      pendingNewKeysDerived.recv.seqNum = recvState.seqNum;
      sendState = pendingNewKeysDerived.send;
      recvState = pendingNewKeysDerived.recv;
      pendingNewKeysDerived = null;
      stage = 'service';
      opts.onStatus?.('Đang xác thực khóa thiết bị không trích xuất…');
      enqueuePacket(concat(new Uint8Array([SSH_MSG_SERVICE_REQUEST]), sshText('ssh-userauth')));
      return;
    }

    if (stage === 'service' && msgType === SSH_MSG_SERVICE_ACCEPT) {
      stage = 'userauth_pk';
      // Query whether server accepts our on-device non-extractable public key (hasSig=false)
      enqueuePacket(
        concat(
          new Uint8Array([SSH_MSG_USERAUTH_REQUEST]),
          sshText(opts.username),
          sshText('ssh-connection'),
          sshText('publickey'),
          new Uint8Array([0]),
          sshText(opts.deviceIdentity.algorithm),
          sshStr(opts.deviceIdentity.publicKeyBlob),
        ),
      );
      return;
    }

    if (stage === 'userauth_pk' && msgType === SSH_MSG_USERAUTH_PK_OK) {
      // Server accepts our public key — sign challenge strictly inside non-extractable WebCrypto
      const challenge = concat(
        sshStr(sessionId),
        new Uint8Array([SSH_MSG_USERAUTH_REQUEST]),
        sshText(opts.username),
        sshText('ssh-connection'),
        sshText('publickey'),
        new Uint8Array([1]),
        sshText(opts.deviceIdentity.algorithm),
        sshStr(opts.deviceIdentity.publicKeyBlob),
      );
      const sigBlob = await signWithDeviceSshIdentity(opts.deviceIdentity, challenge);
      enqueuePacket(
        concat(
          new Uint8Array([SSH_MSG_USERAUTH_REQUEST]),
          sshText(opts.username),
          sshText('ssh-connection'),
          sshText('publickey'),
          new Uint8Array([1]),
          sshText(opts.deviceIdentity.algorithm),
          sshStr(opts.deviceIdentity.publicKeyBlob),
          sshStr(sigBlob),
        ),
      );
      return;
    }

    if ((stage === 'userauth_pk' || stage === 'userauth_pw') && msgType === SSH_MSG_USERAUTH_SUCCESS) {
      openSessionChannel();
      return;
    }

    if (stage === 'userauth_pk' && msgType === SSH_MSG_USERAUTH_FAILURE) {
      const methodsCsv = parseSshText(payload, 1).value;
      const methods = methodsCsv.split(',').map((m) => m.trim()).filter(Boolean);
      const password = await opts.onPublicKeyRejected?.(methods);
      if (password !== null && password !== undefined && methods.includes('password')) {
        stage = 'userauth_pw';
        enqueuePacket(
          concat(
            new Uint8Array([SSH_MSG_USERAUTH_REQUEST]),
            sshText(opts.username),
            sshText('ssh-connection'),
            sshText('password'),
            new Uint8Array([0]),
            sshText(password),
          ),
        );
        return;
      }
      throw new Error(
        `Public key not yet authorized on VPS for user "${opts.username}". Add your device public key to ~/.ssh/authorized_keys first.`,
      );
    }

    if (stage === 'userauth_pw' && msgType === SSH_MSG_USERAUTH_FAILURE) {
      throw new Error(`Authentication failed for user "${opts.username}".`);
    }

    if (stage === 'channel_open' && msgType === SSH_MSG_CHANNEL_OPEN_CONFIRMATION) {
      remoteChannel = readU32(payload, 5);
      remoteWindow = readU32(payload, 9);
      stage = 'pty_req';
      enqueuePacket(
        concat(
          new Uint8Array([SSH_MSG_CHANNEL_REQUEST]),
          u32be(remoteChannel),
          sshText('pty-req'),
          new Uint8Array([1]),
          sshText('xterm-256color'),
          u32be(cols),
          u32be(rows),
          u32be(0),
          u32be(0),
          sshStr(new Uint8Array([0])), // TTY_OP_END
        ),
      );
      return;
    }

    if (stage === 'channel_open' && msgType === SSH_MSG_CHANNEL_OPEN_FAILURE) {
      throw new Error(`SSH refused to open session channel: ${parseSshText(payload, 9).value}`);
    }

    if (stage === 'pty_req' && (msgType === SSH_MSG_CHANNEL_SUCCESS || msgType === SSH_MSG_CHANNEL_FAILURE)) {
      stage = 'shell_req';
      enqueuePacket(
        concat(
          new Uint8Array([SSH_MSG_CHANNEL_REQUEST]),
          u32be(remoteChannel),
          sshText('shell'),
          new Uint8Array([1]),
        ),
      );
      return;
    }

    if (stage === 'shell_req' && msgType === SSH_MSG_CHANNEL_SUCCESS) {
      stage = 'active';
      opts.onStatus?.('Đã kết nối SSH2 an toàn.');
      opts.onConnected?.();
      return;
    }

    if (msgType === SSH_MSG_CHANNEL_WINDOW_ADJUST) {
      remoteWindow += readU32(payload, 5);
      return;
    }

    if (msgType === SSH_MSG_CHANNEL_DATA) {
      const dataStr = parseSshStr(payload, 5).value;
      opts.onData(new TextDecoder().decode(dataStr));
      enqueuePacket(
        concat(new Uint8Array([SSH_MSG_CHANNEL_WINDOW_ADJUST]), u32be(remoteChannel), u32be(dataStr.byteLength)),
      );
      return;
    }

    if (msgType === SSH_MSG_CHANNEL_EXTENDED_DATA) {
      const dataStr = parseSshStr(payload, 9).value;
      opts.onData(new TextDecoder().decode(dataStr));
      enqueuePacket(
        concat(new Uint8Array([SSH_MSG_CHANNEL_WINDOW_ADJUST]), u32be(remoteChannel), u32be(dataStr.byteLength)),
      );
      return;
    }

    if (msgType === SSH_MSG_CHANNEL_EOF || msgType === SSH_MSG_CHANNEL_CLOSE) {
      closed = true;
      ws.close(1000, 'Remote channel closed');
      opts.onClose?.('Phiên SSH đã đóng.');
    }
  };

  const processIncomingBuffer = async () => {
    if (closed) return;

    if (stage === 'sandbox_plain') {
      if (rxBuf.byteLength > 0) {
        opts.onData(new TextDecoder().decode(rxBuf));
        rxBuf = new Uint8Array(0);
      }
      return;
    }

    if (stage === 'banner') {
      const partialView = new TextDecoder().decode(rxBuf);
      if (partialView.includes('[dktx sandbox]')) {
        throw new Error('Rejected unexpected plaintext sandbox marker on real SSH2 connection.');
      }
      let preambleLines = 0;

      while (true) {
        const lfIdx = rxBuf.indexOf(10); // '\n'
        if (lfIdx < 0) {
          if (rxBuf.byteLength > 4096) {
            throw new Error('SSH server banner exceeded maximum length without SSH-2.0 identification.');
          }
          return;
        }
        const lineBytes = rxBuf.subarray(0, lfIdx + 1);
        rxBuf = new Uint8Array(rxBuf.subarray(lfIdx + 1));
        const line = new TextDecoder().decode(lineBytes).replace(/\r?\n$/, '');
        if (line.startsWith('SSH-2.0-') || line.startsWith('SSH-1.99-')) {
          serverBanner = line;
          opts.onBannerDetected?.(line);
          stage = 'kexinit';
          clientKexInitPayload = buildKexInit();
          enqueuePacket(clientKexInitPayload);
          break;
        }
        preambleLines += 1;
        if (preambleLines > 16 || line.includes('[dktx sandbox]')) {
          throw new Error(`Invalid SSH server identification line: "${line.slice(0, 64)}"`);
        }
      }
    }

    while (!closed) {
      const st = recvState;
      if (rxBuf.byteLength < 4) return;

      if (st.mode === 'gcm' && st.key && st.gcmFixed4 && st.gcmInitialCounter !== undefined) {
        const packetLen = readU32(rxBuf, 0);
        if (packetLen < 16 || packetLen > 512 * 1024) {
          throw new Error(`Invalid encrypted SSH packet length: ${packetLen}`);
        }
        const totalWire = 4 + packetLen + 16;
        if (rxBuf.byteLength < totalWire) return;
        const aad = rxBuf.subarray(0, 4);
        const cipherAndTag = rxBuf.subarray(4, totalWire);
        rxBuf = new Uint8Array(rxBuf.subarray(totalWire));

        const iv = incrementGcmIv(st.gcmFixed4, st.gcmInitialCounter, st.gcmInvocationSeq);
        st.gcmInvocationSeq += 1n;
        st.seqNum = (st.seqNum + 1) >>> 0;

        const decrypted = new Uint8Array(
          await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv, additionalData: new Uint8Array(aad), tagLength: 128 },
            st.key,
            new Uint8Array(cipherAndTag),
          ),
        );
        const padLen = decrypted[0]!;
        const payload = decrypted.subarray(1, decrypted.byteLength - padLen);
        await handleSshMessage(payload);
        continue;
      }

      if (st.mode === 'ctr' && st.key && st.macKey && st.ctrIv && st.macLen) {
        // Need first 16-byte block to inspect packet_length
        if (rxBuf.byteLength < 16) return;
        const firstCounter = addBlocksToCtrIv(st.ctrIv, st.ctrBlocks);
        const firstDec = new Uint8Array(
          await crypto.subtle.decrypt(
            { name: 'AES-CTR', counter: firstCounter, length: 64 },
            st.key,
            new Uint8Array(rxBuf.subarray(0, 16)),
          ),
        );
        const packetLen = readU32(firstDec, 0);
        if (packetLen < 12 || packetLen > 512 * 1024) {
          throw new Error(`Invalid CTR SSH packet length: ${packetLen}`);
        }
        const encLen = 4 + packetLen;
        const totalWire = encLen + st.macLen;
        if (rxBuf.byteLength < totalWire) return;

        const cipherBytes = rxBuf.subarray(0, encLen);
        const tagBytes = rxBuf.subarray(encLen, totalWire);
        rxBuf = new Uint8Array(rxBuf.subarray(totalWire));

        const allCounter = addBlocksToCtrIv(st.ctrIv, st.ctrBlocks);
        st.ctrBlocks += BigInt(encLen / 16);
        const plainPacket = new Uint8Array(
          await crypto.subtle.decrypt(
            { name: 'AES-CTR', counter: allCounter, length: 64 },
            st.key,
            new Uint8Array(cipherBytes),
          ),
        );
        const seqBytes = u32be(st.seqNum);
        st.seqNum = (st.seqNum + 1) >>> 0;
        const valid = await crypto.subtle.verify(
          'HMAC',
          st.macKey,
          new Uint8Array(tagBytes),
          new Uint8Array(concat(seqBytes, plainPacket)),
        );
        if (!valid) throw new Error('SSH packet MAC verification failed.');
        const padLen = plainPacket[4]!;
        const payload = plainPacket.subarray(5, 4 + packetLen - padLen);
        await handleSshMessage(payload);
        continue;
      }

      // Unencrypted pre-NEWKEYS framing
      const packetLen = readU32(rxBuf, 0);
      if (packetLen < 2 || packetLen > 512 * 1024) {
        throw new Error(`Invalid SSH packet length: ${packetLen}`);
      }
      const totalWire = 4 + packetLen;
      if (rxBuf.byteLength < totalWire) return;
      const packet = rxBuf.subarray(0, totalWire);
      rxBuf = new Uint8Array(rxBuf.subarray(totalWire));
      st.seqNum = (st.seqNum + 1) >>> 0;
      const padLen = packet[4]!;
      const payload = packet.subarray(5, totalWire - padLen);
      await handleSshMessage(payload);
    }
  };

  ws.onopen = () => {
    if (opts.sandboxMode === true) {
      opts.onStatus?.('Đang chạy phiên mô phỏng Sandbox an toàn.');
      opts.onConnected?.();
      return;
    }
    opts.onStatus?.('Đang trao đổi khóa SSH2…');
    ws.send(new TextEncoder().encode(`${CLIENT_BANNER}\r\n`));
  };

  ws.onmessage = (event) => {
    const incoming =
      event.data instanceof ArrayBuffer
        ? new Uint8Array(event.data)
        : typeof event.data === 'string'
          ? new TextEncoder().encode(event.data)
          : new Uint8Array(0);
    if (incoming.byteLength === 0) return;
    rxBuf = new Uint8Array(concat(rxBuf, incoming));
    recvQueue = recvQueue.then(processIncomingBuffer).catch(fail);
  };

  ws.onerror = () => fail(new Error('Không giữ được kết nối WebSocket qua mạng riêng.'));
  ws.onclose = (ev) => {
    if (!closed) {
      closed = true;
      opts.onClose?.(ev.reason || 'Phiên SSH đã kết thúc.');
    }
  };

  return {
    sendInput(text: string) {
      if (closed || ws.readyState !== WS.OPEN) return;
      if (stage === 'sandbox_plain') {
        ws.send(text);
        return;
      }
      if (stage !== 'active') return;
      const bytes = new TextEncoder().encode(text);
      if (bytes.byteLength === 0) return;
      enqueuePacket(
        concat(new Uint8Array([SSH_MSG_CHANNEL_DATA]), u32be(remoteChannel), sshStr(bytes)),
      );
    },
    resize(nextCols: number, nextRows: number) {
      if (closed || stage !== 'active' || ws.readyState !== WS.OPEN) return;
      enqueuePacket(
        concat(
          new Uint8Array([SSH_MSG_CHANNEL_REQUEST]),
          u32be(remoteChannel),
          sshText('window-change'),
          new Uint8Array([0]),
          u32be(nextCols),
          u32be(nextRows),
          u32be(0),
          u32be(0),
        ),
      );
    },
    close() {
      if (closed) return;
      closed = true;
      try {
        if (stage === 'active' && ws.readyState === WS.OPEN) {
          enqueuePacket(concat(new Uint8Array([SSH_MSG_CHANNEL_EOF]), u32be(remoteChannel)));
          enqueuePacket(concat(new Uint8Array([SSH_MSG_CHANNEL_CLOSE]), u32be(remoteChannel)));
        }
        ws.close(1000, 'Closed by user');
      } catch {
        // Ignore close errors.
      }
      opts.onClose?.('Đã ngắt kết nối.');
    },
  };
}
