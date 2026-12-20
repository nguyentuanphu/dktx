import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomUUID,
  sign as cryptoSign,
  verify as cryptoVerify,
  type KeyObject,
} from 'node:crypto';
import { chmodSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import {
  isPrivateMeshHost,
  type HelperSshTicketClaims,
  type HelperSshTicketResponse,
  type Role,
} from '@dktx/shared';
import type { DktxRepositories } from '../db/repositories.js';

export const HELPER_SSH_TICKET_SIGN_DOMAIN = 'HNMO-HVR-HELPER-SSH-V1\n';
export const DEFAULT_HELPER_SSH_TICKET_TTL_MS = 60_000;

const KV_HELPER_TICKET_PRIVATE_PEM = 'helper_ssh_ticket_ed25519_private_pem';
const KV_HELPER_TICKET_PUBLIC_PEM = 'helper_ssh_ticket_ed25519_public_pem';

export type HelperTicketPurpose = 'ssh' | 'admin_tunnel';

export interface IssueHelperSshTicketInput {
  purpose?: HelperTicketPurpose;
  userId: string;
  loginName: string;
  role: Role;
  instanceId: string;
  displayName: string;
  host: string;
  port: number;
  username: string;
  remoteAdminPort?: number;
}

export interface HelperSshTicketServiceOptions {
  kvConfig?: Pick<DktxRepositories['kvConfig'], 'get' | 'set'>;
  publicKeySnapshotPath?: string;
  ttlMs?: number;
  nowMs?: () => number;
  allowLoopback?: boolean;
}

function computeEd25519KeyId(publicKey: KeyObject): string {
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
  return createHash('sha256').update(spkiDer).digest('hex').slice(0, 16);
}

/**
 * Issues short-lived Ed25519-signed tickets binding a server-verified 2FA step-up
 * session to a server-chosen private-mesh SSH target (`host`/`port`/`username`/`instanceId`)
 * so the Windows Helper never trusts browser-supplied connection targets.
 */
export class HelperSshTicketService {
  private readonly ttlMs: number;
  private readonly nowMs: () => number;
  private readonly allowLoopback: boolean;
  private readonly privateKey: KeyObject;
  private readonly publicKey: KeyObject;
  readonly publicKeyPem: string;
  readonly keyId: string;

  constructor(options: HelperSshTicketServiceOptions = {}) {
    this.ttlMs = options.ttlMs ?? DEFAULT_HELPER_SSH_TICKET_TTL_MS;
    if (this.ttlMs <= 0 || this.ttlMs > 60_000) {
      throw new Error('Helper SSH ticket TTL must be within 1..60s.');
    }
    this.nowMs = options.nowMs ?? (() => Date.now());
    this.allowLoopback = options.allowLoopback ?? true;

    const existingPriv = options.kvConfig?.get(KV_HELPER_TICKET_PRIVATE_PEM);
    const existingPub = options.kvConfig?.get(KV_HELPER_TICKET_PUBLIC_PEM);
    if (existingPriv && existingPub) {
      this.privateKey = createPrivateKey(existingPriv);
      this.publicKey = createPublicKey(existingPub);
      this.publicKeyPem = existingPub.trim();
    } else {
      const pair = generateKeyPairSync('ed25519');
      const privPem = (
        pair.privateKey.export({ type: 'pkcs8', format: 'pem' }) as string
      ).trim();
      const pubPem = (
        pair.publicKey.export({ type: 'spki', format: 'pem' }) as string
      ).trim();
      options.kvConfig?.set(KV_HELPER_TICKET_PRIVATE_PEM, privPem, true);
      options.kvConfig?.set(KV_HELPER_TICKET_PUBLIC_PEM, pubPem, false);
      this.privateKey = pair.privateKey;
      this.publicKey = pair.publicKey;
      this.publicKeyPem = pubPem;
    }

    this.keyId = computeEd25519KeyId(this.publicKey);

    if (options.publicKeySnapshotPath) {
      try {
        mkdirSync(dirname(options.publicKeySnapshotPath), { recursive: true });
        writeFileSync(
          options.publicKeySnapshotPath,
          JSON.stringify(
            {
              keyId: this.keyId,
              publicKeyPem: this.publicKeyPem,
              updatedAt: new Date(this.nowMs()).toISOString(),
            },
            null,
            2,
          ),
          { encoding: 'utf8', mode: 0o600 },
        );
        try {
          chmodSync(options.publicKeySnapshotPath, 0o600);
        } catch {
          // Best effort across Windows / non-POSIX filesystems.
        }
      } catch {
        // Non-fatal: remote clients fetch public key via GET /api/helper-ticket-public-key.
      }
    }
  }

  getPublicKeyInfo(): { keyId: string; publicKeyPem: string } {
    return {
      keyId: this.keyId,
      publicKeyPem: this.publicKeyPem,
    };
  }

  issue(input: IssueHelperSshTicketInput): HelperSshTicketResponse & { jti: string } {
    const purpose: HelperTicketPurpose = input.purpose ?? 'ssh';
    const cleanHost = input.host.trim();
    if (!isPrivateMeshHost(cleanHost, this.allowLoopback)) {
      throw new Error(
        `Refusing Helper SSH ticket for non-private-mesh host "${input.host}".`,
      );
    }
    if (!Number.isInteger(input.port) || input.port < 1 || input.port > 65535) {
      throw new Error(`Invalid SSH port: ${input.port}`);
    }
    const cleanUser = input.username.trim();
    if (!cleanUser) {
      throw new Error('SSH username is required.');
    }

    let cleanRemoteAdminPort: number | undefined;
    if (purpose === 'admin_tunnel') {
      const candidatePort = input.remoteAdminPort ?? 8095;
      if (!Number.isInteger(candidatePort) || candidatePort < 1 || candidatePort > 65535) {
        throw new Error(`Invalid remote admin port: ${candidatePort}`);
      }
      cleanRemoteAdminPort = candidatePort;
    }

    const issuedMs = this.nowMs();
    const expMs = issuedMs + this.ttlMs;
    const iat = Math.floor(issuedMs / 1000);
    const exp = Math.ceil(expMs / 1000);
    const jti = randomUUID();
    const cleanDisplayName = (input.displayName || cleanHost).trim();

    const claims: HelperSshTicketClaims = {
      v: 1,
      jti,
      keyId: this.keyId,
      purpose,
      sub: input.userId,
      loginName: input.loginName,
      role: input.role,
      instanceId: input.instanceId,
      displayName: cleanDisplayName,
      host: cleanHost,
      port: input.port,
      username: cleanUser,
      ...(cleanRemoteAdminPort !== undefined ? { remoteAdminPort: cleanRemoteAdminPort } : {}),
      iat,
      exp,
    };

    const payloadB64 = Buffer.from(JSON.stringify(claims), 'utf8').toString('base64url');
    const message = Buffer.from(`${HELPER_SSH_TICKET_SIGN_DOMAIN}${payloadB64}`, 'utf8');
    const signature = cryptoSign(null, message, this.privateKey);
    const ticket = `${payloadB64}.${signature.toString('base64url')}`;

    return {
      ticket,
      jti,
      keyId: this.keyId,
      expiresAt: new Date(expMs).toISOString(),
      connectInfo: {
        instanceId: input.instanceId,
        displayName: cleanDisplayName,
        host: cleanHost,
        port: input.port,
        username: cleanUser,
        ...(cleanRemoteAdminPort !== undefined ? { remoteAdminPort: cleanRemoteAdminPort } : {}),
      },
    };
  }

  verify(ticket: string, expectedPurpose?: HelperTicketPurpose): HelperSshTicketClaims | null {
    const dot = ticket.indexOf('.');
    if (dot <= 0 || dot >= ticket.length - 1 || ticket.indexOf('.', dot + 1) !== -1) {
      return null;
    }
    const payloadB64 = ticket.slice(0, dot);
    const sigB64 = ticket.slice(dot + 1);
    let sigBuf: Buffer;
    try {
      sigBuf = Buffer.from(sigB64, 'base64url');
    } catch {
      return null;
    }
    if (sigBuf.byteLength !== 64) {
      return null;
    }

    const message = Buffer.from(`${HELPER_SSH_TICKET_SIGN_DOMAIN}${payloadB64}`, 'utf8');
    if (!cryptoVerify(null, message, this.publicKey, sigBuf)) {
      return null;
    }

    try {
      const parsed = JSON.parse(
        Buffer.from(payloadB64, 'base64url').toString('utf8'),
      ) as HelperSshTicketClaims;
      if (parsed.v !== 1 || parsed.keyId !== this.keyId) {
        return null;
      }
      const actualPurpose: HelperTicketPurpose = parsed.purpose ?? 'ssh';
      if (expectedPurpose && actualPurpose !== expectedPurpose) {
        return null;
      }
      if (
        actualPurpose === 'admin_tunnel' &&
        (!Number.isInteger(parsed.remoteAdminPort) ||
          (parsed.remoteAdminPort ?? 0) < 1 ||
          (parsed.remoteAdminPort ?? 0) > 65535)
      ) {
        return null;
      }
      const nowSec = Math.floor(this.nowMs() / 1000);
      if (parsed.exp < nowSec || parsed.iat > nowSec + 60) {
        return null;
      }
      if (!isPrivateMeshHost(parsed.host, this.allowLoopback)) {
        return null;
      }
      return parsed;
    } catch {
      return null;
    }
  }
}
