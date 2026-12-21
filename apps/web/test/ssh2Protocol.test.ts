import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import {
  connectBrowserSsh2,
  type BrowserSsh2ConnectOptions,
  type SshHostKeyInfo,
} from '../src/utils/browserSsh2.js';
import { computeSshKeyFingerprint, type DeviceSshIdentity } from '../src/utils/deviceSshKey.js';

function u32be(v: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, v >>> 0, false);
  return b;
}

function readU32(buf: Uint8Array, offset: number): number {
  return new DataView(buf.buffer, buf.byteOffset + offset, 4).getUint32(0, false);
}

function concatBytes(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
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
  return concatBytes(u32be(bytes.byteLength), bytes);
}

function sshText(text: string): Uint8Array {
  return sshStr(new TextEncoder().encode(text));
}

function sshMpint(raw: Uint8Array): Uint8Array {
  let i = 0;
  while (i < raw.length && raw[i] === 0) i += 1;
  const trimmed = raw.subarray(i);
  if (trimmed.length === 0) return u32be(0);
  if (trimmed[0]! >= 0x80) return sshStr(concatBytes(new Uint8Array([0]), trimmed));
  return sshStr(trimmed);
}

function parseSshStr(buf: Uint8Array, offset: number): { value: Uint8Array; next: number } {
  const len = readU32(buf, offset);
  return { value: buf.subarray(offset + 4, offset + 4 + len), next: offset + 4 + len };
}

function parseSshText(buf: Uint8Array, offset: number): { value: string; next: number } {
  const { value, next } = parseSshStr(buf, offset);
  return { value: new TextDecoder().decode(value), next };
}

function addBlocksCtr(iv16: Uint8Array, blocks: bigint): Buffer {
  const out = Buffer.from(iv16);
  const lo = out.readBigUInt64BE(8);
  const nextLo = lo + blocks;
  const carry = nextLo >> 64n;
  out.writeBigUInt64BE(nextLo & 0xffff_ffff_ffff_ffffn, 8);
  if (carry > 0n) {
    out.writeBigUInt64BE((out.readBigUInt64BE(0) + carry) & 0xffff_ffff_ffff_ffffn, 0);
  }
  return out;
}

function gcmIv(fixed4: Uint8Array, initialCounter: bigint, seq: bigint): Buffer {
  const out = Buffer.alloc(12);
  out.set(fixed4, 0);
  out.writeBigUInt64BE((initialCounter + seq) & 0xffff_ffff_ffff_ffffn, 4);
  return out;
}

function deriveKey(kMpint: Uint8Array, h: Uint8Array, letter: string, sid: Uint8Array, needed: number): Uint8Array<ArrayBuffer> {
  let acc: Uint8Array<ArrayBuffer> = Uint8Array.from(
    crypto.createHash('sha256').update(concatBytes(kMpint, h, new Uint8Array([letter.charCodeAt(0)]), sid)).digest(),
  );
  while (acc.byteLength < needed) {
    acc = concatBytes(
      acc,
      Uint8Array.from(crypto.createHash('sha256').update(concatBytes(kMpint, h, acc)).digest()),
    );
  }
  return acc.subarray(0, needed);
}

async function createTestDeviceIdentity(): Promise<DeviceSshIdentity> {
  const kp = (await crypto.subtle.generateKey({ name: 'Ed25519' } as AlgorithmIdentifier, false, [
    'sign',
    'verify',
  ])) as CryptoKeyPair;
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', kp.publicKey));
  const rawPub = spki.subarray(spki.byteLength - 32);
  const blob = concatBytes(sshText('ssh-ed25519'), sshStr(rawPub));
  const fp = await computeSshKeyFingerprint(blob);
  return {
    algorithm: 'ssh-ed25519',
    publicKeyOpenSsh: `ssh-ed25519 ${Buffer.from(blob).toString('base64')} test`,
    publicKeyBlob: blob,
    fingerprintSha256: fp,
    nonExtractable: true,
    createdAt: new Date().toISOString(),
    privateKey: kp.privateKey,
    publicKey: kp.publicKey,
  };
}

interface MockSshServerOpts {
  cipher: 'aes256-ctr' | 'aes256-gcm@openssh.com';
  tamperFirstPostNewkeysMac?: boolean;
  tamperHostKeySignature?: boolean;
  wireSandboxSpoof?: boolean;
  sandboxEcho?: boolean;
  hostPrivSeed?: Uint8Array;
}

function createMockWebSocketClass(serverOpts: MockSshServerOpts) {
  const hostSeed = serverOpts.hostPrivSeed ?? crypto.randomBytes(32);
  const hostPub = ed25519.getPublicKey(hostSeed);
  const hostKeyBlob = concatBytes(sshText('ssh-ed25519'), sshStr(hostPub));
  const serverBanner = 'SSH-2.0-MockOpenSSH_9.6';

  return class MockWebSocket {
    static readonly CONNECTING = 0;
    static readonly OPEN = 1;
    static readonly CLOSING = 2;
    static readonly CLOSED = 3;
    readyState = MockWebSocket.CONNECTING;
    binaryType: BinaryType = 'arraybuffer';
    onopen: ((ev: Event) => void) | null = null;
    onmessage: ((ev: MessageEvent) => void) | null = null;
    onerror: ((ev: Event) => void) | null = null;
    onclose: ((ev: CloseEvent) => void) | null = null;
    userauthStarted = false;

    private clientBanner = '';
    private clientKexInit: Uint8Array<ArrayBuffer> = new Uint8Array(0);
    private serverKexInit: Uint8Array<ArrayBuffer> = new Uint8Array(0);
    private rx: Uint8Array<ArrayBuffer> = new Uint8Array(0);
    private gotBanner = false;
    private c2sSeq = 0;
    private s2cSeq = 0;
    private encMode: 'none' | 'ctr' | 'gcm' = 'none';
    private s2cKey: Uint8Array<ArrayBuffer> = new Uint8Array(0);
    private s2cIv: Uint8Array<ArrayBuffer> = new Uint8Array(0);
    private s2cMacKey: Uint8Array<ArrayBuffer> = new Uint8Array(0);
    private s2cCtrBlocks = 0n;
    private s2cGcmSeq = 0n;
    private c2sKey: Uint8Array<ArrayBuffer> = new Uint8Array(0);
    private c2sIv: Uint8Array<ArrayBuffer> = new Uint8Array(0);
    private c2sMacKey: Uint8Array<ArrayBuffer> = new Uint8Array(0);
    private c2sCtrBlocks = 0n;
    private c2sGcmSeq = 0n;
    private pendingDerived: {
      c2sKey: Uint8Array<ArrayBuffer>;
      c2sIv: Uint8Array<ArrayBuffer>;
      c2sMac: Uint8Array<ArrayBuffer>;
      s2cKey: Uint8Array<ArrayBuffer>;
      s2cIv: Uint8Array<ArrayBuffer>;
      s2cMac: Uint8Array<ArrayBuffer>;
    } | null = null;
    private clientChannel = 0;
    private tamperedAlready = false;

    constructor(_url: string) {
      queueMicrotask(() => {
        if (this.readyState === MockWebSocket.CLOSED) return;
        this.readyState = MockWebSocket.OPEN;
        this.onopen?.(new Event('open'));
        if (serverOpts.wireSandboxSpoof) {
          this.deliverText('[dktx sandbox] ubuntu@spoof:~$ ');
          return;
        }
        if (serverOpts.sandboxEcho) {
          this.deliverText('[dktx sandbox] ready\r\n');
          return;
        }
        this.deliverBytes(new TextEncoder().encode(`${serverBanner}\r\n`));
        this.serverKexInit = concatBytes(
          new Uint8Array([20]),
          crypto.randomBytes(16),
          sshText('curve25519-sha256'),
          sshText('ssh-ed25519'),
          sshText(serverOpts.cipher),
          sshText(serverOpts.cipher),
          sshText('hmac-sha2-256'),
          sshText('hmac-sha2-256'),
          sshText('none'),
          sshText('none'),
          sshText(''),
          sshText(''),
          new Uint8Array([0]),
          u32be(0),
        );
        this.sendSshPacket(this.serverKexInit);
      });
    }

    private deliverBytes(bytes: Uint8Array) {
      if (this.readyState !== MockWebSocket.OPEN) return;
      const ab = bytes.slice().buffer;
      this.onmessage?.({ data: ab } as MessageEvent);
    }

    private deliverText(text: string) {
      if (this.readyState !== MockWebSocket.OPEN) return;
      this.onmessage?.({ data: text } as MessageEvent);
    }

    private sendSshPacket(payload: Uint8Array) {
      if (this.encMode === 'none') {
        let padLen = 8 - ((5 + payload.byteLength) % 8);
        if (padLen < 4) padLen += 8;
        const pktLen = 1 + payload.byteLength + padLen;
        const pkt = concatBytes(u32be(pktLen), new Uint8Array([padLen]), payload, crypto.randomBytes(padLen));
        this.s2cSeq = (this.s2cSeq + 1) >>> 0;
        this.deliverBytes(pkt);
        return;
      }

      if (this.encMode === 'gcm') {
        let padLen = 16 - ((1 + payload.byteLength) % 16);
        if (padLen < 4) padLen += 16;
        const totalLen = 1 + payload.byteLength + padLen;
        const plaintext = concatBytes(new Uint8Array([padLen]), payload, crypto.randomBytes(padLen));
        const aad = u32be(totalLen);
        const fixed4 = this.s2cIv.subarray(0, 4);
        const initCtr = new DataView(this.s2cIv.buffer, this.s2cIv.byteOffset + 4, 8).getBigUint64(0, false);
        const iv = gcmIv(fixed4, initCtr, this.s2cGcmSeq);
        this.s2cGcmSeq += 1n;
        this.s2cSeq = (this.s2cSeq + 1) >>> 0;
        const cipher = crypto.createCipheriv('aes-256-gcm', this.s2cKey, iv);
        cipher.setAAD(aad);
        const enc = concatBytes(cipher.update(plaintext), cipher.final());
        const tag = new Uint8Array(cipher.getAuthTag());
        if (serverOpts.tamperFirstPostNewkeysMac && !this.tamperedAlready) {
          this.tamperedAlready = true;
          tag[0] = tag[0]! ^ 0xff;
        }
        this.deliverBytes(concatBytes(aad, enc, tag));
        return;
      }

      // AES-256-CTR + HMAC-SHA2-256
      let padLen = 16 - ((5 + payload.byteLength) % 16);
      if (padLen < 4) padLen += 16;
      const pktLen = 1 + payload.byteLength + padLen;
      const rawPacket = concatBytes(u32be(pktLen), new Uint8Array([padLen]), payload, crypto.randomBytes(padLen));
      const seqBytes = u32be(this.s2cSeq);
      this.s2cSeq = (this.s2cSeq + 1) >>> 0;
      const mac = new Uint8Array(
        crypto.createHmac('sha256', this.s2cMacKey).update(concatBytes(seqBytes, rawPacket)).digest(),
      );
      if (serverOpts.tamperFirstPostNewkeysMac && !this.tamperedAlready) {
        this.tamperedAlready = true;
        mac[0] = mac[0]! ^ 0xff;
      }
      const ctr = addBlocksCtr(this.s2cIv, this.s2cCtrBlocks);
      this.s2cCtrBlocks += BigInt(rawPacket.byteLength / 16);
      const cipher = crypto.createCipheriv('aes-256-ctr', this.s2cKey, ctr);
      const enc = concatBytes(cipher.update(rawPacket), cipher.final());
      this.deliverBytes(concatBytes(enc, mac));
    }

    send(data: string | ArrayBuffer | Uint8Array) {
      if (this.readyState !== MockWebSocket.OPEN) return;
      if (serverOpts.sandboxEcho && typeof data === 'string') {
        this.deliverText(`ECHO:${data}`);
        return;
      }
      const bytes =
        typeof data === 'string'
          ? new TextEncoder().encode(data)
          : data instanceof ArrayBuffer
            ? new Uint8Array(data)
            : new Uint8Array(data);
      this.rx = concatBytes(this.rx, bytes);
      this.drainRx();
    }

    private drainRx() {
      if (!this.gotBanner) {
        const lf = this.rx.indexOf(10);
        if (lf < 0) return;
        this.clientBanner = new TextDecoder().decode(this.rx.subarray(0, lf)).replace(/\r$/, '');
        this.rx = this.rx.subarray(lf + 1);
        this.gotBanner = true;
      }

      while (true) {
        if (this.rx.byteLength < 4) return;
        let payload: Uint8Array<ArrayBuffer>;
        if (this.encMode === 'none') {
          const pktLen = readU32(this.rx, 0);
          if (this.rx.byteLength < 4 + pktLen) return;
          const pkt = this.rx.subarray(0, 4 + pktLen);
          this.rx = this.rx.subarray(4 + pktLen);
          this.c2sSeq = (this.c2sSeq + 1) >>> 0;
          payload = pkt.subarray(5, pkt.byteLength - pkt[4]!);
        } else if (this.encMode === 'gcm') {
          const pktLen = readU32(this.rx, 0);
          const total = 4 + pktLen + 16;
          if (this.rx.byteLength < total) return;
          const aad = this.rx.subarray(0, 4);
          const enc = this.rx.subarray(4, 4 + pktLen);
          const tag = this.rx.subarray(4 + pktLen, total);
          this.rx = this.rx.subarray(total);
          const fixed4 = this.c2sIv.subarray(0, 4);
          const initCtr = new DataView(this.c2sIv.buffer, this.c2sIv.byteOffset + 4, 8).getBigUint64(0, false);
          const iv = gcmIv(fixed4, initCtr, this.c2sGcmSeq);
          this.c2sGcmSeq += 1n;
          this.c2sSeq = (this.c2sSeq + 1) >>> 0;
          const decipher = crypto.createDecipheriv('aes-256-gcm', this.c2sKey, iv);
          decipher.setAAD(aad);
          decipher.setAuthTag(tag);
          const dec = concatBytes(decipher.update(enc), decipher.final());
          payload = dec.subarray(1, dec.byteLength - dec[0]!);
        } else {
          if (this.rx.byteLength < 16) return;
          const peekDec = crypto
            .createDecipheriv('aes-256-ctr', this.c2sKey, addBlocksCtr(this.c2sIv, this.c2sCtrBlocks))
            .update(this.rx.subarray(0, 16));
          const pktLen = readU32(peekDec, 0);
          const encLen = 4 + pktLen;
          if (this.rx.byteLength < encLen + 32) return;
          const enc = this.rx.subarray(0, encLen);
          const tag = this.rx.subarray(encLen, encLen + 32);
          this.rx = this.rx.subarray(encLen + 32);
          const decipher = crypto.createDecipheriv('aes-256-ctr', this.c2sKey, addBlocksCtr(this.c2sIv, this.c2sCtrBlocks));
          this.c2sCtrBlocks += BigInt(encLen / 16);
          const plain = concatBytes(decipher.update(enc), decipher.final());
          const seqBytes = u32be(this.c2sSeq);
          this.c2sSeq = (this.c2sSeq + 1) >>> 0;
          const expMac = new Uint8Array(
            crypto.createHmac('sha256', this.c2sMacKey).update(concatBytes(seqBytes, plain)).digest(),
          );
          if (!crypto.timingSafeEqual(tag, expMac)) throw new Error('Mock server c2s MAC failed');
          payload = plain.subarray(5, plain.byteLength - plain[4]!);
        }
        this.onPacket(payload);
      }
    }

    private onPacket(payload: Uint8Array<ArrayBuffer>) {
      const t = payload[0]!;
      if (t === 20) {
        this.clientKexInit = payload;
        return;
      }
      if (t === 30) {
        const clientEphPub = parseSshStr(payload, 1).value;
        const srvKp = x25519.keygen();
        const sharedRaw = x25519.getSharedSecret(srvKp.secretKey, clientEphPub);
        const kMpint = sshMpint(sharedRaw);
        const h = new Uint8Array(
          crypto
            .createHash('sha256')
            .update(
              concatBytes(
                sshText(this.clientBanner),
                sshText(serverBanner),
                sshStr(this.clientKexInit),
                sshStr(this.serverKexInit),
                sshStr(hostKeyBlob),
                sshStr(clientEphPub),
                sshStr(srvKp.publicKey),
                kMpint,
              ),
            )
            .digest(),
        );
        const rawSig = new Uint8Array(ed25519.sign(h, hostSeed));
        if (serverOpts.tamperHostKeySignature) {
          rawSig[0] = rawSig[0]! ^ 0xff;
        }
        const sigBlob = concatBytes(sshText('ssh-ed25519'), sshStr(rawSig));
        this.pendingDerived = {
          c2sIv: deriveKey(kMpint, h, 'A', h, 16),
          s2cIv: deriveKey(kMpint, h, 'B', h, 16),
          c2sKey: deriveKey(kMpint, h, 'C', h, 32),
          s2cKey: deriveKey(kMpint, h, 'D', h, 32),
          c2sMac: deriveKey(kMpint, h, 'E', h, 32),
          s2cMac: deriveKey(kMpint, h, 'F', h, 32),
        };
        this.sendSshPacket(concatBytes(new Uint8Array([31]), sshStr(hostKeyBlob), sshStr(srvKp.publicKey), sshStr(sigBlob)));
        this.sendSshPacket(new Uint8Array([21])); // SSH_MSG_NEWKEYS
        return;
      }
      if (t === 21 && this.pendingDerived) {
        const d = this.pendingDerived;
        this.pendingDerived = null;
        this.c2sKey = d.c2sKey;
        this.c2sIv = d.c2sIv;
        this.c2sMacKey = d.c2sMac;
        this.s2cKey = d.s2cKey;
        this.s2cIv = d.s2cIv;
        this.s2cMacKey = d.s2cMac;
        this.encMode = serverOpts.cipher === 'aes256-gcm@openssh.com' ? 'gcm' : 'ctr';
        return;
      }
      if (t === 5) {
        this.sendSshPacket(concatBytes(new Uint8Array([6]), sshText('ssh-userauth')));
        return;
      }
      if (t === 50) {
        this.userauthStarted = true;
        const userP = parseSshText(payload, 1);
        const svcP = parseSshText(payload, userP.next);
        const methP = parseSshText(payload, svcP.next);
        if (methP.value === 'publickey') {
          const hasSig = payload[methP.next] === 1;
          if (!hasSig) {
            const algP = parseSshText(payload, methP.next + 1);
            const keyP = parseSshStr(payload, algP.next);
            this.sendSshPacket(concatBytes(new Uint8Array([60]), sshText(algP.value), sshStr(keyP.value)));
          } else {
            this.sendSshPacket(new Uint8Array([52])); // USERAUTH_SUCCESS
          }
        }
        return;
      }
      if (t === 90) {
        const kindP = parseSshText(payload, 1);
        this.clientChannel = readU32(payload, kindP.next);
        this.sendSshPacket(
          concatBytes(new Uint8Array([91]), u32be(this.clientChannel), u32be(7), u32be(1_048_576), u32be(32768)),
        );
        return;
      }
      if (t === 98) {
        const reqNameP = parseSshText(payload, 5);
        this.sendSshPacket(concatBytes(new Uint8Array([99]), u32be(this.clientChannel)));
        if (reqNameP.value === 'shell') {
          this.sendSshPacket(
            concatBytes(new Uint8Array([94]), u32be(this.clientChannel), sshText(`welcome-${serverOpts.cipher}\r\n`)),
          );
        }
        return;
      }
      if (t === 94) {
        const txt = parseSshText(payload, 5).value;
        this.sendSshPacket(concatBytes(new Uint8Array([94]), u32be(this.clientChannel), sshText(`OUT:${txt}`)));
      }
    }

    close(_code?: number, reason?: string) {
      if (this.readyState === MockWebSocket.CLOSED) return;
      this.readyState = MockWebSocket.CLOSED;
      this.onclose?.({ reason: reason ?? '' } as CloseEvent);
    }
  };
}

async function runSession(
  opts: Partial<BrowserSsh2ConnectOptions> & { WebSocketCtor: typeof WebSocket },
  waitForText?: string,
): Promise<{ output: string; error: Error | null; connected: boolean }> {
  const id = await createTestDeviceIdentity();
  return new Promise((resolve) => {
    let output = '';
    let error: Error | null = null;
    let connected = false;
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      resolve({ output, error, connected });
    };
    const timer = setTimeout(finish, 2500);
    const session = connectBrowserSsh2({
      wsUrl: 'ws://mock.local/ws',
      username: 'ubuntu',
      deviceIdentity: id,
      onVerifyHostKey: async () => true,
      onConnected: () => {
        connected = true;
        if (!waitForText) {
          clearTimeout(timer);
          session.close();
          finish();
        } else {
          // Trigger echo deterministically once USERAUTH finishes (avoids CPU-load 80ms races)
          session.sendInput('ping\r');
        }
      },
      onData: (chunk) => {
        output += chunk;
        if (waitForText && output.includes(waitForText)) {
          clearTimeout(timer);
          session.close();
          finish();
        }
      },
      onError: (err) => {
        error = err;
        clearTimeout(timer);
        finish();
      },
      ...opts,
    });
  });
}

test('connectBrowserSsh2 completes full KEX + seqNum continuity for both aes256-ctr+hmac-sha2-256 and aes256-gcm', async () => {
  for (const cipher of ['aes256-ctr', 'aes256-gcm@openssh.com'] as const) {
    const MockWs = createMockWebSocketClass({ cipher }) as unknown as typeof WebSocket;
    const res = await runSession({ WebSocketCtor: MockWs, sandboxMode: false }, 'OUT:ping\r');
    assert.equal(res.error, null, `Unexpected error for ${cipher}: ${res.error?.message}`);
    assert.equal(res.connected, true);
    assert.match(res.output, new RegExp(`welcome-${cipher}`));
    assert.match(res.output, /OUT:ping/);
  }
});

test('connectBrowserSsh2 fails closed on MAC / AEAD tag corruption after NEWKEYS', async () => {
  for (const cipher of ['aes256-ctr', 'aes256-gcm@openssh.com'] as const) {
    const MockWs = createMockWebSocketClass({
      cipher,
      tamperFirstPostNewkeysMac: true,
    }) as unknown as typeof WebSocket;
    const res = await runSession({ WebSocketCtor: MockWs, sandboxMode: false }, 'welcome');
    assert.ok(res.error, `Expected MAC/tag error for ${cipher}`);
    assert.equal(res.connected, false);
  }
});

test('connectBrowserSsh2 aborts on host-key mismatch and invalid KEX signature before USERAUTH', async () => {
  const hostSeed1 = crypto.randomBytes(32);
  const hostSeed2 = crypto.randomBytes(32);
  let pinnedFingerprint: string | null = null;

  const verifyTofu = async (info: SshHostKeyInfo): Promise<boolean> => {
    if (!pinnedFingerprint) {
      pinnedFingerprint = info.fingerprintSha256;
      return true;
    }
    return pinnedFingerprint === info.fingerprintSha256;
  };

  const Ws1 = createMockWebSocketClass({ cipher: 'aes256-ctr', hostPrivSeed: hostSeed1 }) as unknown as typeof WebSocket;
  const ok1 = await runSession({ WebSocketCtor: Ws1, onVerifyHostKey: verifyTofu }, 'welcome-aes256-ctr');
  assert.equal(ok1.error, null);
  assert.ok(pinnedFingerprint);

  // Changed host key must abort with host_key_changed BEFORE userauth
  const Ws2 = createMockWebSocketClass({ cipher: 'aes256-ctr', hostPrivSeed: hostSeed2 }) as unknown as typeof WebSocket;
  const mismatch = await runSession({ WebSocketCtor: Ws2, onVerifyHostKey: verifyTofu }, 'welcome');
  assert.ok(mismatch.error);
  assert.match(mismatch.error.message, /host_key_changed/);
  assert.equal(mismatch.connected, false);

  // Invalid Ed25519 signature fails even before TOFU prompt is consulted
  let tofuCalled = false;
  const WsBadSig = createMockWebSocketClass({
    cipher: 'aes256-gcm@openssh.com',
    tamperHostKeySignature: true,
  }) as unknown as typeof WebSocket;
  const badSig = await runSession(
    {
      WebSocketCtor: WsBadSig,
      onVerifyHostKey: async () => {
        tofuCalled = true;
        return true;
      },
    },
    'welcome',
  );
  assert.ok(badSig.error);
  assert.match(badSig.error.message, /signature verification failed/i);
  assert.equal(tofuCalled, false);
});

test('connectBrowserSsh2 never switches to sandbox from wire data; requires server sandboxMode', async () => {
  const SpoofWs = createMockWebSocketClass({
    cipher: 'aes256-ctr',
    wireSandboxSpoof: true,
  }) as unknown as typeof WebSocket;

  const refused = await runSession({ WebSocketCtor: SpoofWs, sandboxMode: false }, 'spoof');
  assert.ok(refused.error);
  assert.match(refused.error.message, /sandbox/i);
  assert.equal(refused.connected, false);
  assert.equal(refused.output, '');

  // Only explicit server-side sandboxMode: true enters sandbox_plain
  const SandboxWs = createMockWebSocketClass({
    cipher: 'aes256-ctr',
    sandboxEcho: true,
  }) as unknown as typeof WebSocket;
  const allowed = await runSession({ WebSocketCtor: SandboxWs, sandboxMode: true }, 'ECHO:ping');
  assert.equal(allowed.error, null);
  assert.equal(allowed.connected, true);
  assert.match(allowed.output, /ECHO:ping/);
});
