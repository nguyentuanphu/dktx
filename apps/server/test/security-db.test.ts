import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import {
  existsSync,
  lstatSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  rmdirSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';
import { DEFAULT_ALERT_RULES } from '@dktx/shared';
import { loadConfig } from '../src/config.js';
import { openDatabase, withTransaction } from '../src/db/database.js';
import { DktxRepositories } from '../src/db/repositories.js';
import { AuditLogger, AUDIT_GENESIS_HASH } from '../src/security/audit.js';
import {
  buildTotpUri,
  ChallengeStore,
  computeTotpCode,
  consumeChallenge,
  createPasskeyAuthenticationOptions,
  createPasskeyRegistrationOptions,
  generateRandomToken,
  generateRecoveryCodes,
  generateTotpSecret,
  hashPassword,
  hashRecoveryCode,
  hashToken,
  setChallenge,
  validatePasswordStrength,
  verifyAndConsumeRecoveryCode,
  verifyPasskeyAuthentication,
  verifyPasskeyRegistration,
  verifyPassword,
  verifyTotpCode,
} from '../src/security/auth.js';
import { CryptoVault } from '../src/security/cryptoVault.js';
import {
  auditLocalStorageSecurity,
  auditPosixMode,
  auditWindowsAclOutput,
  wipeLocalFileIfPresent,
} from '../src/security/cryptoVault.js';
import { generateOciApiKeyPair } from '../src/oci/signer.js';
import {
  computeLockoutDurationMs,
  computeLockoutEnd,
  SlidingRateLimiter,
} from '../src/security/rateLimit.js';

const tempDirs: string[] = [];

function createTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'dktx-server-test-'));
  tempDirs.push(dir);
  return dir;
}

after(() => {
  for (const dir of tempDirs) {
    rmSync(dir, { recursive: true, force: true });
  }
});

describe('config.ts', () => {
  it('loads safe defaults when env vars are absent', () => {
    const keys = [
      'PORT',
      'HOST',
      'DKTX_DATA_DIR',
      'DKTX_DB_PATH',
      'DKTX_MASTER_KEY_PATH',
      'DKTX_RP_ID',
      'DKTX_RP_ORIGIN',
      'DKTX_SESSION_IDLE_MS',
      'DKTX_SESSION_ABS_MS',
      'DKTX_SYNC_INTERVAL_MS',
      'DKTX_SAFETY_LOCK_SECONDS',
    ] as const;
    const saved = new Map<string, string | undefined>();
    for (const k of keys) {
      saved.set(k, process.env[k]);
      delete process.env[k];
    }

    try {
      const cfg = loadConfig();
      assert.equal(cfg.host, '127.0.0.1');
      assert.equal(cfg.port, 3410);
      assert.equal(cfg.dataDir, './data');
      assert.equal(cfg.rpId, 'localhost');
      assert.equal(cfg.rpOrigin, 'http://localhost:3410');
      assert.equal(cfg.sessionIdleMs, 1_800_000);
      assert.equal(cfg.sessionAbsoluteMs, 28_800_000);
      assert.equal(cfg.syncIntervalMs, 60_000);
      assert.equal(cfg.safetyLockDefaultSeconds, 120);
      assert.equal(cfg.cookieSecure, false);
    } finally {
      for (const [k, v] of saved.entries()) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    }
  });

  it('reads env vars and respects explicit overrides', () => {
    const savedPort = process.env.PORT;
    const savedIdle = process.env.DKTX_SESSION_IDLE_MS;
    const savedOrigin = process.env.DKTX_RP_ORIGIN;

    process.env.PORT = '4410';
    process.env.DKTX_SESSION_IDLE_MS = '900000';
    process.env.DKTX_RP_ORIGIN = 'https://control.localhost.invalid';

    try {
      const cfg = loadConfig({ host: '127.0.0.1', safetyLockDefaultSeconds: 90 });
      assert.equal(cfg.port, 4410);
      assert.equal(cfg.sessionIdleMs, 900_000);
      assert.equal(cfg.rpOrigin, 'https://control.localhost.invalid');
      assert.equal(cfg.cookieSecure, true);
      assert.equal(cfg.safetyLockDefaultSeconds, 90);
    } finally {
      if (savedPort === undefined) delete process.env.PORT;
      else process.env.PORT = savedPort;
      if (savedIdle === undefined) delete process.env.DKTX_SESSION_IDLE_MS;
      else process.env.DKTX_SESSION_IDLE_MS = savedIdle;
      if (savedOrigin === undefined) delete process.env.DKTX_RP_ORIGIN;
      else process.env.DKTX_RP_ORIGIN = savedOrigin;
    }
  });
});

describe('db/database.ts', () => {
  it('creates all 17 tables, enables WAL and foreign keys, and handles transactions', () => {
    const dir = createTempDir();
    const dbPath = join(dir, 'nested', 'dktx.sqlite');
    const db = openDatabase(dbPath);

    try {
      const journalRow = db.prepare('PRAGMA journal_mode').get() as {
        journal_mode: string;
      };
      assert.equal(journalRow.journal_mode.toLowerCase(), 'wal');

      const fkRow = db.prepare('PRAGMA foreign_keys').get() as {
        foreign_keys: number;
      };
      assert.equal(fkRow.foreign_keys, 1);

      const tableRows = db
        .prepare(
          "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
        )
        .all() as Array<{ name: string }>;
      const tableNames = new Set(tableRows.map((r) => r.name));

      const expectedTables = [
        'users',
        'passkeys',
        'sessions',
        'paired_devices',
        'oracle_accounts',
        'oracle_compartments',
        'instances',
        'instance_metrics',
        'instance_volumes',
        'account_usages',
        'alerts',
        'alert_rules',
        'push_subscriptions',
        'safety_locks',
        'hnmo_links',
        'audit_log',
        'kv_config',
      ];
      for (const name of expectedTables) {
        assert.ok(tableNames.has(name), `Missing table ${name}`);
      }

      // Verify transaction rollback and nested savepoint behavior
      db.prepare(
        "INSERT INTO kv_config (key, value, is_encrypted, updated_at) VALUES ('k1', 'v1', 0, '2026-01-01T00:00:00Z')",
      ).run();

      assert.throws(() => {
        withTransaction(db, () => {
          db.prepare(
            "INSERT INTO kv_config (key, value, is_encrypted, updated_at) VALUES ('k2', 'v2', 0, '2026-01-01T00:00:00Z')",
          ).run();
          throw new Error('force rollback');
        });
      }, /force rollback/);

      const rolledBack = db
        .prepare("SELECT value FROM kv_config WHERE key = 'k2'")
        .get();
      assert.equal(rolledBack, undefined);

      // Nested savepoint inside outer transaction
      withTransaction(db, () => {
        db.prepare(
          "INSERT INTO kv_config (key, value, is_encrypted, updated_at) VALUES ('k3', 'v3', 0, '2026-01-01T00:00:00Z')",
        ).run();
        assert.throws(() => {
          withTransaction(db, () => {
            db.prepare(
              "INSERT INTO kv_config (key, value, is_encrypted, updated_at) VALUES ('k4', 'v4', 0, '2026-01-01T00:00:00Z')",
            ).run();
            throw new Error('inner rollback');
          });
        }, /inner rollback/);
      });

      assert.ok(
        db.prepare("SELECT value FROM kv_config WHERE key = 'k3'").get(),
      );
      assert.equal(
        db.prepare("SELECT value FROM kv_config WHERE key = 'k4'").get(),
        undefined,
      );
    } finally {
      db.close();
    }
  });
});

describe('security/cryptoVault.ts', () => {
  it('encrypts and decrypts with AES-256-GCM v1 format and rejects tampering', () => {
    const key = randomBytes(32);
    const vault = new CryptoVault(key);

    const ct1 = vault.encrypt('synthetic-secret-payload');
    const ct2 = vault.encrypt('synthetic-secret-payload');

    assert.notEqual(ct1, ct2);
    assert.match(ct1, /^v1:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/);
    assert.equal(vault.decrypt(ct1), 'synthetic-secret-payload');
    assert.equal(vault.decrypt(ct2), 'synthetic-secret-payload');

    const parts = ct1.split(':');
    const tamperedTag = Buffer.from(parts[2], 'base64');
    tamperedTag[0] ^= 0xff;
    parts[2] = tamperedTag.toString('base64');
    assert.throws(() => vault.decrypt(parts.join(':')));
  });

  it('loads base64/hex env keys or creates and reloads key file', () => {
    const dir = createTempDir();
    const keyPath = join(dir, 'vault', 'master.key');

    const generatedVault = CryptoVault.loadOrCreate({
      masterKeyEnv: undefined,
      masterKeyPath: keyPath,
    });
    assert.ok(existsSync(keyPath));
    const persistedB64 = readFileSync(keyPath, 'utf8').trim();
    assert.equal(Buffer.from(persistedB64, 'base64').length, 32);

    if (process.platform !== 'win32') {
      const mode = statSync(keyPath).mode & 0o777;
      assert.equal(mode, 0o600);
    } else {
      const aclText = execFileSync('icacls', [keyPath], { encoding: 'utf8' });
      assert.equal(aclText.includes('BUILTIN\\Users'), false);
      assert.equal(aclText.includes('Everyone'), false);
    }

    const reloadedVault = CryptoVault.loadOrCreate({
      masterKeyEnv: undefined,
      masterKeyPath: keyPath,
    });
    const encrypted = generatedVault.encrypt('roundtrip-data');
    assert.equal(reloadedVault.decrypt(encrypted), 'roundtrip-data');

    const hexKey = randomBytes(32).toString('hex');
    const hexVault = CryptoVault.loadOrCreate({
      masterKeyEnv: hexKey,
      masterKeyPath: join(dir, 'unused.key'),
    });
    const ct = hexVault.encrypt('hex-key-check');
    assert.equal(hexVault.decrypt(ct), 'hex-key-check');
    assert.equal(existsSync(join(dir, 'unused.key')), false);
  });

  it('masks OCIDs and deeply redacts sensitive object keys', () => {
    const masked = CryptoVault.maskOcid(
      'ocid1.tenancy.oc1..testtenancyuniqueid123456',
    );
    assert.equal(masked, 'ocid1.tenancy.oc1..***123456');

    const regionalMasked = CryptoVault.maskOcid(
      'ocid1.instance.oc1.test-region-1.uniquexyz987654',
    );
    assert.equal(regionalMasked, 'ocid1.instance.oc1.test-region-1.***987654');

    const circular: Record<string, unknown> = {
      safeName: 'node-alpha',
      password: 'not-real-password',
      nested: {
        apiToken: 'tok-123',
        privateKeyPem: 'dummy-pem',
        totpCode: '123456',
        authorization: 'Bearer xyz',
        cookie: 'sid=abc',
        clientSecret: 'sec-1',
        keep: 42,
      },
    };
    circular.self = circular;

    const redacted = CryptoVault.redactObject(circular);
    assert.equal(redacted.safeName, 'node-alpha');
    assert.equal(redacted.password, '[REDACTED]');
    assert.equal(redacted.self, '[Circular]');
    const nested = redacted.nested as Record<string, unknown>;
    assert.equal(nested.apiToken, '[REDACTED]');
    assert.equal(nested.privateKeyPem, '[REDACTED]');
    assert.equal(nested.totpCode, '[REDACTED]');
    assert.equal(nested.authorization, '[REDACTED]');
    assert.equal(nested.cookie, '[REDACTED]');
    assert.equal(nested.clientSecret, '[REDACTED]');
    assert.equal(nested.keep, 42);
  });
});

describe('security/auth.ts', () => {
  it('validates password strength and hashes/verifies with scrypt', () => {
    assert.equal(validatePasswordStrength('short1A!').valid, false);
    assert.equal(validatePasswordStrength('onlylowercasechars').valid, false);
    assert.equal(validatePasswordStrength('OnlyTwoClasses').valid, false);
    assert.equal(validatePasswordStrength('ValidPassphrase12').valid, true);
    assert.equal(validatePasswordStrength('ValidPassphrase!12').valid, true);

    const hash = hashPassword('ValidPassphrase!12');
    assert.ok(hash.startsWith('scrypt$'));
    assert.equal(verifyPassword('ValidPassphrase!12', hash), true);
    assert.equal(verifyPassword('WrongPassphrase!12', hash), false);
    assert.equal(verifyPassword('ValidPassphrase!12', 'invalid-format'), false);
  });

  it('implements RFC 6238 SHA-1 TOTP with +/-1 window and strict anti-replay', () => {
    // RFC 6238 SHA-1 test seed "12345678901234567890" -> Base32
    const rfcSecret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
    assert.equal(computeTotpCode(rfcSecret, 1), '287082');

    const secret = generateTotpSecret();
    const uri = buildTotpUri({
      secretBase32: secret,
      loginName: 'admin',
      issuer: 'dktx',
    });
    assert.ok(uri.startsWith('otpauth://totp/dktx:admin?'));
    assert.ok(uri.includes(`secret=${secret}`));

    const baseStep = 59_000_000;
    const nowMs = baseStep * 30_000 + 5_000;

    const prevCode = computeTotpCode(secret, baseStep - 1);
    const currCode = computeTotpCode(secret, baseStep);
    const nextCode = computeTotpCode(secret, baseStep + 1);
    const farCode = computeTotpCode(secret, baseStep + 2);

    // Out-of-window code fails
    assert.deepEqual(verifyTotpCode(secret, farCode, -1, nowMs), {
      valid: false,
      matchedStep: null,
    });

    // Current step code succeeds when lastAcceptedStep < baseStep
    const first = verifyTotpCode(secret, currCode, -1, nowMs);
    assert.deepEqual(first, { valid: true, matchedStep: baseStep });

    // Replay of SAME step must be blocked!
    const replaySame = verifyTotpCode(secret, currCode, baseStep, nowMs);
    assert.deepEqual(replaySame, { valid: false, matchedStep: null });

    // Replay of EARLIER (t-1) step must also be blocked!
    const replayPrev = verifyTotpCode(secret, prevCode, baseStep, nowMs);
    assert.deepEqual(replayPrev, { valid: false, matchedStep: null });

    // Next step (t+1) is strictly > baseStep, so it succeeds
    const nextOk = verifyTotpCode(secret, nextCode, baseStep, nowMs);
    assert.deepEqual(nextOk, { valid: true, matchedStep: baseStep + 1 });
  });

  it('generates and consumes single-use recovery codes and random tokens', () => {
    const codes = generateRecoveryCodes(8);
    assert.equal(codes.length, 8);
    const hashes = codes.map((c) => hashRecoveryCode(c));

    const firstTry = verifyAndConsumeRecoveryCode(
      codes[2].toLowerCase().replace('-', ''),
      hashes,
    );
    assert.equal(firstTry.valid, true);
    assert.equal(firstTry.remainingHashes.length, 7);

    // Reusing the same recovery code fails
    const secondTry = verifyAndConsumeRecoveryCode(
      codes[2],
      firstTry.remainingHashes,
    );
    assert.equal(secondTry.valid, false);
    assert.equal(secondTry.remainingHashes.length, 7);

    const token = generateRandomToken(32);
    assert.ok(token.length >= 40);
    assert.equal(hashToken(token).length, 64);
  });

  it('manages short-lived single-use WebAuthn challenges and option generation', async () => {
    const store = new ChallengeStore();
    store.setChallenge(
      'c1',
      { challenge: 'abc-challenge', userId: 'u1', purpose: 'register' },
      5_000,
      1_000,
    );

    // Wrong purpose still consumes or fails? Must reject and keep single-use
    assert.equal(store.consumeChallenge('c1', 'authenticate', 2_000), null);
    // Already consumed
    assert.equal(store.consumeChallenge('c1', 'register', 2_000), null);

    // Expired challenge rejected
    store.setChallenge(
      'c2',
      { challenge: 'expired-ch', purpose: 'authenticate' },
      1_000,
      10_000,
    );
    assert.equal(store.consumeChallenge('c2', 'authenticate', 12_000), null);

    // Module-level challenge store
    setChallenge('mod-1', { challenge: 'mod-ch', purpose: 'stepup' }, 60_000);
    const got = consumeChallenge('mod-1', 'stepup');
    assert.equal(got?.challenge, 'mod-ch');
    assert.equal(consumeChallenge('mod-1', 'stepup'), null);

    // WebAuthn wrappers
    const regOpts = await createPasskeyRegistrationOptions({
      rpName: 'dktx Test',
      rpID: 'localhost',
      userId: 'user-1',
      loginName: 'operator',
    });
    assert.equal(regOpts.rp.id, 'localhost');
    assert.equal(regOpts.user.name, 'operator');
    assert.ok(regOpts.challenge.length > 10);

    const authOpts = await createPasskeyAuthenticationOptions({
      rpID: 'localhost',
      allowCredentials: [{ id: 'cred-1' }],
    });
    assert.equal(authOpts.rpId, 'localhost');
    assert.equal(authOpts.allowCredentials?.length, 1);

    // Verify functions exist and reject invalid attestation/assertion payloads
    await assert.rejects(
      verifyPasskeyRegistration({
        response: {
          id: 'bad',
          rawId: 'bad',
          type: 'public-key',
          clientExtensionResults: {},
          response: {
            clientDataJSON: 'bad',
            attestationObject: 'bad',
          },
        },
        expectedChallenge: regOpts.challenge,
        expectedOrigin: 'http://localhost:3410',
        expectedRPID: 'localhost',
      }),
    );

    await assert.rejects(
      verifyPasskeyAuthentication({
        response: {
          id: 'bad',
          rawId: 'bad',
          type: 'public-key',
          clientExtensionResults: {},
          response: {
            clientDataJSON: 'bad',
            authenticatorData: 'bad',
            signature: 'bad',
          },
        },
        expectedChallenge: authOpts.challenge,
        expectedOrigin: 'http://localhost:3410',
        expectedRPID: 'localhost',
        credential: {
          id: 'bad',
          publicKey: new Uint8Array(32),
          counter: 0,
        },
      }),
    );
  });
});

describe('security/rateLimit.ts', () => {
  it('enforces sliding window rate limits and exponential lockout backoff', () => {
    const limiter = new SlidingRateLimiter();
    const baseMs = 1_000_000;

    assert.deepEqual(limiter.check('ip:192.0.2.1', 2, 10_000, baseMs), {
      allowed: true,
      remaining: 1,
      retryAfterMs: 0,
    });
    assert.deepEqual(limiter.check('ip:192.0.2.1', 2, 10_000, baseMs + 2_000), {
      allowed: true,
      remaining: 0,
      retryAfterMs: 0,
    });

    const blocked = limiter.check('ip:192.0.2.1', 2, 10_000, baseMs + 3_000);
    assert.equal(blocked.allowed, false);
    assert.equal(blocked.remaining, 0);
    assert.equal(blocked.retryAfterMs, 7_000);

    // Once oldest entry leaves 10s window, request succeeds again
    const recovered = limiter.check('ip:192.0.2.1', 2, 10_000, baseMs + 10_001);
    assert.equal(recovered.allowed, true);
    assert.equal(recovered.remaining, 0);

    assert.equal(computeLockoutEnd(1, baseMs), null);
    assert.equal(computeLockoutEnd(4, baseMs), null);
    assert.equal(computeLockoutDurationMs(5), 30_000);
    assert.equal(computeLockoutDurationMs(6), 60_000);
    assert.equal(computeLockoutDurationMs(7), 120_000);
    assert.equal(computeLockoutDurationMs(20), 3_600_000);

    const lockoutIso = computeLockoutEnd(5, baseMs);
    assert.equal(lockoutIso, new Date(baseMs + 30_000).toISOString());
  });
});

describe('security/audit.ts', () => {
  it('chains SHA-256 hashes, redacts secrets, paginates, and detects tampering', () => {
    const db = openDatabase(':memory:');
    try {
      const audit = new AuditLogger(db);

      const e1 = audit.log({
        actorUserId: 'u-admin',
        actorLoginName: 'admin',
        actorRole: 'Administrator',
        sourceIp: '127.0.0.1',
        operation: 'oci:account_write',
        targetType: 'oracle_account',
        targetId: 'acc-1',
        outcome: 'success',
        details: {
          label: 'prod-main',
          privateKeyPem: 'dummy-secret-value',
          token: 'secret-token',
        },
      });
      assert.equal(e1.seq, 1);
      assert.equal(e1.prevHash, AUDIT_GENESIS_HASH);
      assert.match(e1.detailsJson, /\[REDACTED\]/);
      assert.ok(!e1.detailsJson.includes('dummy-secret-value'));

      const e2 = audit.log({
        actorUserId: 'u-admin',
        actorLoginName: 'admin',
        actorRole: 'Administrator',
        sourceIp: '127.0.0.1',
        operation: 'instance:power',
        targetType: 'instance',
        targetId: 'inst-1',
        outcome: 'denied',
        details: { reason: 'step-up required' },
      });
      assert.equal(e2.seq, 2);
      assert.equal(e2.prevHash, e1.entryHash);

      const e3 = audit.log({
        actorLoginName: 'system',
        actorRole: 'Administrator',
        sourceIp: '127.0.0.1',
        operation: 'safety_lock:revert',
        targetType: 'safety_lock',
        targetId: 'lock-1',
        outcome: 'success',
      });
      assert.equal(e3.seq, 3);
      assert.equal(e3.prevHash, e2.entryHash);

      assert.deepEqual(audit.verifyChain(), { valid: true, checkedCount: 3 });

      const page1 = audit.list(2, 0);
      assert.equal(page1.total, 3);
      assert.deepEqual(
        page1.entries.map((e) => e.seq),
        [3, 2],
      );

      const page2 = audit.list(2, 2);
      assert.deepEqual(
        page2.entries.map((e) => e.seq),
        [1],
      );

      // Tamper with row 2 details_json and verify chain fails at seq 2
      db.prepare("UPDATE audit_log SET details_json = '{\"tampered\":true}' WHERE seq = 2").run();
      const tampered = audit.verifyChain();
      assert.equal(tampered.valid, false);
      assert.equal(tampered.brokenAtSeq, 2);
    } finally {
      db.close();
    }
  });
});

describe('db/repositories.ts', () => {
  it('provides full typed CRUD and never leaks encrypted secrets in summary DTOs', () => {
    const db = openDatabase(':memory:');
    const vault = new CryptoVault(randomBytes(32));
    const repos = new DktxRepositories(db, vault);

    try {
      // 1. Users + TOTP + Passkeys + Sessions + Paired Devices
      const user = repos.users.create({
        loginName: 'AdminUser',
        passwordHash: hashPassword('StrongTestPass!123'),
        role: 'Administrator',
      });
      assert.equal(user.loginName, 'AdminUser');
      assert.equal('passwordHash' in user, false);

      repos.users.setTotpSecret(user.id, 'JBSWY3DPEHPK3PXP');
      assert.equal(repos.users.getDecryptedTotpSecret(user.id), 'JBSWY3DPEHPK3PXP');
      repos.users.enableTotp(user.id, 100, [hashRecoveryCode('ABCDE-FGHIJ')]);
      repos.users.updateTotpLastStep(user.id, 101);
      assert.equal(repos.users.findByLoginName('adminuser')?.totpLastStep, 101);

      const pk = repos.passkeys.create({
        userId: user.id,
        credentialId: 'cred-b64url-1',
        publicKey: new Uint8Array([1, 2, 3, 4]),
        counter: 0,
        deviceType: 'singleDevice',
        backedUp: false,
        transports: ['internal'],
        label: 'Test Key',
      });
      assert.equal(pk.credentialId, 'cred-b64url-1');
      repos.passkeys.updateCounter('cred-b64url-1', 5, true);
      assert.equal(repos.passkeys.findByCredentialId('cred-b64url-1')?.counter, 5);

      const rawToken = generateRandomToken();
      const session = repos.sessions.create({
        userId: user.id,
        tokenHash: hashToken(rawToken),
        ipAddress: '127.0.0.1',
        userAgent: 'dktx-test',
        deviceLabel: 'Test Browser',
        mfaVerified: true,
        idleMs: 60_000,
        absoluteMs: 120_000,
      });
      assert.ok(repos.sessions.findActiveByTokenHash(hashToken(rawToken)));
      assert.equal(repos.sessions.listByUserId(user.id, session.id)[0]?.current, true);
      assert.equal(repos.sessions.revoke(session.id, user.id), true);
      assert.equal(repos.sessions.findActiveByTokenHash(hashToken(rawToken)), null);

      const { publicKey } = generateKeyPairSync('ed25519');
      const pubPem = publicKey.export({ format: 'pem', type: 'spki' }).toString();
      const device = repos.pairedDevices.create({
        userId: user.id,
        deviceName: 'WinHelper-Test',
        publicKeyPem: pubPem,
        publicKeyFingerprint: 'sha256:testfp',
        roleCap: 'Operator',
      });
      assert.equal(device.deviceName, 'WinHelper-Test');
      assert.equal(repos.pairedDevices.revoke(device.id), true);

      // 2. Oracle Accounts & secret isolation check
      const syntheticPem = `-----BEGIN TEST KEY-----\n${randomBytes(24).toString('base64')}\n-----END TEST KEY-----`;
      const syntheticTenancy = 'ocid1.tenancy.oc1..testtenancyuniqueid123456';
      const syntheticUser = 'ocid1.user.oc1..testuseruniqueid654321';

      const originalDecrypt = vault.decrypt.bind(vault);
      let decryptCallCount = 0;
      vault.decrypt = ((payload: string) => {
        decryptCallCount += 1;
        return originalDecrypt(payload);
      }) as typeof vault.decrypt;

      const createdAccount = repos.oracleAccounts.createAccount({
        label: 'Test Account',
        tenancyOcid: syntheticTenancy,
        userOcid: syntheticUser,
        homeRegion: 'ap-tokyo-1',
        keyFingerprint: 'aa:bb:cc:dd',
        privateKeyPem: syntheticPem,
        privilegeMode: 'operator',
        providerMode: 'sandbox_mock',
      });

      repos.oracleAccounts.upsertCompartments(createdAccount.id, [
        {
          id: 'ocid1.compartment.oc1..comp111111',
          name: 'root',
          lifecycleState: 'ACTIVE',
        },
      ]);

      // Listing and fetching summaries MUST NOT call vault.decrypt or expose secrets
      decryptCallCount = 0;
      const listedAccounts = repos.oracleAccounts.listAccounts();
      const fetchedAccount = repos.oracleAccounts.getAccountById(createdAccount.id);
      assert.equal(decryptCallCount, 0);
      assert.equal(listedAccounts.length, 1);
      assert.ok(fetchedAccount);

      const serializedSummary = JSON.stringify(fetchedAccount);
      assert.equal(serializedSummary.includes(syntheticPem), false);
      assert.equal(serializedSummary.includes(syntheticTenancy), false);
      assert.equal(serializedSummary.includes(syntheticUser), false);
      assert.equal(fetchedAccount.hasPrivateKey, true);
      assert.equal(fetchedAccount.tenancyOcidMasked, 'ocid1.tenancy.oc1..***123456');
      assert.equal(fetchedAccount.userOcidMasked, 'ocid1.user.oc1..***654321');
      assert.equal(fetchedAccount.compartments.length, 1);

      // Only getDecryptedAccountCredentials decrypts secrets
      const creds = repos.oracleAccounts.getDecryptedAccountCredentials(
        createdAccount.id,
      );
      assert.ok(decryptCallCount > 0);
      assert.equal(creds?.privateKeyPem, syntheticPem);
      assert.equal(creds?.tenancyOcid, syntheticTenancy);
      assert.equal(creds?.userOcid, syntheticUser);

      // 3. Instances, metrics, volumes, usages
      const instance = repos.instances.upsertInstance({
        oracleAccountId: createdAccount.id,
        compartmentId: 'ocid1.compartment.oc1..comp111111',
        compartmentName: 'root',
        region: 'ap-tokyo-1',
        ociInstanceId: 'ocid1.instance.oc1.ap-tokyo-1.inst123456',
        displayName: 'vm-alpha',
        shape: 'VM.Standard.A1.Flex',
        ocpus: 2,
        memoryGb: 12,
        osType: 'linux',
        osName: 'Ubuntu 24.04',
        lifecycleState: 'RUNNING',
        tailscaleIp: '100.64.0.10',
        isAlwaysFreeCandidate: true,
      });

      repos.instances.recordMetric(instance.id, {
        timestampUtc: '2026-01-01T00:00:00.000Z',
        cpuPercent: 18.5,
        memoryPercent: 42.1,
        diskUsedPercent: 31.0,
        diskReadBytesPerSec: 100,
        diskWriteBytesPerSec: 200,
        netInBytesPerSec: 500,
        netOutBytesPerSec: 600,
        uptimeSeconds: 3600,
      });
      repos.instances.replaceVolumes(instance.id, createdAccount.id, [
        {
          id: 'vol-boot-1',
          displayName: 'boot-vol',
          sizeGb: 50,
          isBootVolume: true,
          state: 'AVAILABLE',
          backupsCount: 2,
          lastBackupAt: '2026-01-01T00:00:00.000Z',
        },
      ]);

      const hydratedInst = repos.instances.getInstanceById(instance.id);
      assert.equal(hydratedInst?.latestMetric?.cpuPercent, 18.5);
      assert.equal(hydratedInst?.volumes.length, 1);

      repos.accountUsages.upsertUsage({
        accountId: createdAccount.id,
        periodStart: '2026-01-01T00:00:00.000Z',
        periodEnd: '2026-01-31T23:59:59.000Z',
        totalCostUsd: 0,
        forecastMonthEndUsd: 0,
        currency: 'USD',
        ampereOcpuHoursUsed: 400,
        ampereGbHoursUsed: 2400,
        amdMicroCountUsed: 0,
        blockStorageGbUsed: 50,
        volumeBackupsCountUsed: 2,
        outboundEgressGbUsed: 12,
        usageSource: 'sandbox_mock',
      });
      assert.equal(repos.accountUsages.listLatestUsages().length, 1);
      assert.equal(repos.oracleAccounts.getAccountById(createdAccount.id)?.runningCount, 1);

      // 4. Alerts, alert rules, push subscriptions, safety locks
      const alert = repos.alerts.createAlert({
        category: 'high_cpu',
        severity: 'warning',
        oracleAccountId: createdAccount.id,
        instanceId: instance.id,
        instanceName: instance.displayName,
        title: 'High CPU',
        message: 'CPU exceeded threshold',
        metricValue: 95,
        thresholdValue: 90,
        dedupeKey: `cpu:${instance.id}`,
      });
      assert.equal(repos.alerts.hasRecentUnackedAlert(`cpu:${instance.id}`, 60), true);
      const acked = repos.alerts.acknowledgeAlert(alert.id, 'AdminUser');
      assert.equal(acked?.acknowledgedBy, 'AdminUser');
      assert.equal(repos.alerts.getAlertRules().cpuHighPercent, DEFAULT_ALERT_RULES.cpuHighPercent);
      assert.equal(
        repos.alerts.updateAlertRules({ cpuHighPercent: 92 }, 'AdminUser').cpuHighPercent,
        92,
      );

      repos.pushSubscriptions.upsert({
        userId: user.id,
        endpoint: 'https://push.localhost.invalid/sub/1',
        p256dh: 'p256dh-test',
        auth: 'auth-test',
      });
      assert.equal(repos.pushSubscriptions.listByUserId(user.id).length, 1);

      const lock = repos.safetyLocks.create({
        instanceId: instance.id,
        kind: 'firewall',
        description: 'Restrict SSH port',
        proposedBy: 'AdminUser',
        deadlineAt: new Date(Date.now() - 1_000).toISOString(),
        rollbackSummary: 'Restore previous ufw rule',
        rollbackPayload: { rule: 'allow 22' },
      });
      assert.equal(repos.safetyLocks.listDuePending().length, 1);
      assert.deepEqual(repos.safetyLocks.getDecryptedRollbackPayload(lock.id), {
        rule: 'allow 22',
      });
      assert.equal(repos.safetyLocks.resolve(lock.id, 'reverted')?.status, 'reverted');

      // 5. HNMO Paired Link secret isolation + private URL enforcement
      assert.throws(() =>
        repos.hnmoLinks.upsertPairedLink({
          instanceId: instance.id,
          bridgeBaseUrl: 'https://public-host.example.com',
          bearerToken: 'secret-bearer-token',
          pairedDeviceId: 'dev-bad',
          pairedDeviceName: 'Test HVR',
          pairedRole: 'Administrator',
        }),
      );

      const secretBearerToken = 'super-secret-hnmo-bearer-token';
      const linkSummary = repos.hnmoLinks.upsertPairedLink({
        instanceId: instance.id,
        bridgeBaseUrl: 'http://100.64.0.10:8080/',
        bearerToken: secretBearerToken,
        pairedDeviceId: 'dev-1',
        pairedDeviceName: 'Owner HVR',
        pairedRole: 'Administrator',
      });

      decryptCallCount = 0;
      const fetchedLink = repos.hnmoLinks.getLinkByInstanceId(instance.id);
      const listedLinks = repos.hnmoLinks.listLinks();
      assert.equal(decryptCallCount, 0);
      assert.equal(linkSummary.bridgeBaseUrl, 'http://100.64.0.10:8080');
      assert.equal(fetchedLink?.hasPairedDevice, true);
      assert.equal(fetchedLink?.pairedDeviceId, 'dev-1');
      assert.equal(fetchedLink?.pairedRole, 'Administrator');
      assert.equal(listedLinks.length, 1);
      assert.equal(JSON.stringify(fetchedLink).includes(secretBearerToken), false);
      assert.equal(JSON.stringify(listedLinks).includes(secretBearerToken), false);

      const decryptedLink = repos.hnmoLinks.getDecryptedCredentials(instance.id);
      assert.ok(decryptCallCount > 0);
      assert.equal(decryptedLink?.bearerToken, secretBearerToken);
      assert.equal(decryptedLink?.authMode, 'bearer');
      assert.equal(fetchedLink?.rePairRequired, false);

      // URL change clears paired device token & forces re-pair so old token is never sent to a new host
      const urlChangedLink = repos.hnmoLinks.upsertLink({
        instanceId: instance.id,
        bridgeBaseUrl: 'http://100.64.0.99:8080',
        enabled: true,
      });
      assert.equal(urlChangedLink.hasHostToken, false);
      assert.equal(urlChangedLink.hasPairedDevice, false);
      assert.equal(urlChangedLink.pairedDeviceId, null);
      assert.equal(urlChangedLink.rePairRequired, true);
      assert.equal(repos.hnmoLinks.getDecryptedCredentials(instance.id), null);

      // Legacy unpaired link (non-empty host_token_enc, null paired_device_id) surfaces rePairRequired and never decrypts legacy token
      const rawVault = new CryptoVault(randomBytes(32));
      const legacyEnc = rawVault.encrypt('legacy-shared-host-token');
      db.prepare(
        `UPDATE hnmo_links SET host_token_enc = ?, paired_device_id = NULL, paired_device_name = NULL, paired_role = NULL, last_error = NULL WHERE instance_id = ?`,
      ).run(legacyEnc, instance.id);
      const legacySummary = repos.hnmoLinks.getLinkByInstanceId(instance.id);
      assert.equal(legacySummary?.hasHostToken, true);
      assert.equal(legacySummary?.hasPairedDevice, false);
      assert.equal(legacySummary?.rePairRequired, true);
      assert.match(legacySummary?.rePairReason ?? '', /re-pair/i);
      assert.equal(repos.hnmoLinks.getDecryptedCredentials(instance.id), null);

      // 6. KV config
      repos.kvConfig.set('vapid_private', 'secret-vapid-value', true);
      assert.equal(repos.kvConfig.get('vapid_private'), 'secret-vapid-value');
    } finally {
      db.close();
    }
  });
});

describe('Local folder ACL audits, generated OCI key isolation, & eraseAllLocalData', () => {
  it('detects exposed Windows ACL / Administrators / POSIX modes, blocks symlinks, and confirms strict owner-only entries', () => {
    const strictIcacls = [
      'AppData\\Local\\HVR-Remote DESKTOP\\owner:(OI)(CI)(F)',
      'Successfully processed 1 files; Failed processing 0 files',
    ].join('\n');
    const strictAudit = auditWindowsAclOutput(
      strictIcacls,
      'DESKTOP\\owner',
      'AppData\\Local\\HVR-Remote',
    );
    assert.equal(strictAudit.userOnly, true, strictAudit.issues.join('; '));

    const exposedIcacls = [
      'Shared\\HVR-Remote BUILTIN\\Users:(OI)(CI)(RX)',
      '                   BUILTIN\\Administrators:(OI)(CI)(F)',
      '                   NT AUTHORITY\\SYSTEM:(OI)(CI)(F)',
      '                   Everyone:(OI)(CI)(R)',
      '                   DESKTOP\\otherperson:(F)',
    ].join('\n');
    const exposedAudit = auditWindowsAclOutput(
      exposedIcacls,
      'DESKTOP\\owner',
      'Shared\\HVR-Remote',
    );
    assert.equal(exposedAudit.userOnly, false);
    assert.ok(exposedAudit.issues.some((i) => /BUILTIN\\Users/i.test(i)));
    assert.ok(exposedAudit.issues.some((i) => /Administrators/i.test(i)));
    assert.ok(exposedAudit.issues.some((i) => /SYSTEM/i.test(i)));
    assert.ok(exposedAudit.issues.some((i) => /Everyone/i.test(i)));
    assert.ok(exposedAudit.issues.some((i) => /otherperson/i.test(i)));

    assert.equal(auditPosixMode(0o700, 1000, 1000).userOnly, true);
    assert.equal(auditPosixMode(0o755, 1000, 1000).userOnly, false);
    assert.equal(auditPosixMode(0o700, 1001, 1000).userOnly, false);

    const dir = createTempDir();
    const keyPath = join(dir, 'master.key');
    const vault = CryptoVault.loadOrCreate({ masterKeyPath: keyPath });
    assert.equal(vault.decrypt(vault.encrypt('ok')), 'ok');
    const localCheck = auditLocalStorageSecurity({
      dataDir: dir,
      masterKeyPath: keyPath,
      setupTokenPath: join(dir, 'bootstrap.token'),
    });
    assert.ok(localCheck.folders.length >= 1);

    // Symlink/junction safety: audit flags symlinked storage directory & file symlinks do not wipe targets
    const targetDir = createTempDir();
    const junctionDir = join(dir, 'linked-vault');
    const linkType = process.platform === 'win32' ? 'junction' : 'dir';
    symlinkSync(targetDir, junctionDir, linkType);
    try {
      const symlinkAudit = auditLocalStorageSecurity({
        dataDir: junctionDir,
        masterKeyPath: join(dir, 'master.key'),
        setupTokenPath: join(dir, 'bootstrap.token'),
      });
      assert.equal(symlinkAudit.folders[0]?.userOnly, false);
      assert.match(symlinkAudit.folders[0]?.issues.join(' ') ?? '', /symbolic link|junction/i);
    } finally {
      if (process.platform === 'win32') rmdirSync(junctionDir);
      else rmSync(junctionDir, { force: true });
    }

    if (process.platform !== 'win32') {
      const secretTarget = join(targetDir, 'keep.txt');
      writeFileSync(secretTarget, 'do-not-overwrite');
      const fileLink = join(dir, 'file-link.txt');
      symlinkSync(secretTarget, fileLink, 'file');
      assert.equal(wipeLocalFileIfPresent(fileLink), true);
      assert.equal(lstatSync(secretTarget).isFile(), true);
      assert.equal(readFileSync(secretTarget, 'utf8'), 'do-not-overwrite');
    }

    assert.equal(wipeLocalFileIfPresent(keyPath), true);
    assert.equal(existsSync(keyPath), false);
    assert.equal(wipeLocalFileIfPresent(keyPath), false);
  });

  it('stores generated OCI keys with expiry, nulls ciphertext on consume, scrubs on rotate/delete, and erases DB', async () => {
    const db = openDatabase(':memory:');
    try {
      const vault = new CryptoVault(randomBytes(32));
      const repos = new DktxRepositories(db, vault);
      const user = repos.users.create({
        loginName: 'OwnerAdmin',
        passwordHash: hashPassword('Strong-Password-123!'),
        role: 'Administrator',
      });

      // Expired key must be rejected & swept
      const expiringPair = generateOciApiKeyPair();
      const shortKey = repos.oracleAccounts.storeGeneratedKey({
        fingerprint: expiringPair.fingerprint,
        publicKeyPem: expiringPair.publicKeyPem,
        privateKeyPem: expiringPair.privateKeyPem,
        createdByUserId: user.id,
        ttlMs: 15,
      });
      await new Promise((r) => setTimeout(r, 35));
      assert.equal(repos.oracleAccounts.getPendingGeneratedKey(shortKey.keyId), null);
      assert.throws(() => repos.oracleAccounts.consumeGeneratedKey(shortKey.keyId), /expired|consumed|not found/i);

      // Consume nulls private_key_pem_enc in SQLite immediately
      const keyPair = generateOciApiKeyPair();
      const summary = repos.oracleAccounts.storeGeneratedKey({
        fingerprint: keyPair.fingerprint,
        publicKeyPem: keyPair.publicKeyPem,
        privateKeyPem: keyPair.privateKeyPem,
        createdByUserId: user.id,
      });
      assert.equal('privateKeyPem' in summary, false);

      const consumed = repos.oracleAccounts.consumeGeneratedKey(summary.keyId);
      assert.equal(consumed.privateKeyPem, keyPair.privateKeyPem);
      const dbRowAfterConsume = db
        .prepare('SELECT private_key_pem_enc, consumed_at FROM generated_oci_keys WHERE id = ?')
        .get(summary.keyId) as { private_key_pem_enc: string | null; consumed_at: string | null };
      assert.equal(dbRowAfterConsume.private_key_pem_enc, null);
      assert.ok(dbRowAfterConsume.consumed_at);

      // Rotation & deletion scrub old encrypted key rows
      const account = repos.oracleAccounts.createAccount({
        label: 'Rotate Scrub Tenancy',
        tenancyOcid: 'ocid1.tenancy.oc1..rotatescrub111',
        userOcid: 'ocid1.user.oc1..rotatescrub222',
        homeRegion: 'ap-singapore-1',
        keyFingerprint: keyPair.fingerprint,
        privateKeyPem: consumed.privateKeyPem,
        providerMode: 'oci',
      });
      const nextPair = generateOciApiKeyPair();
      repos.oracleAccounts.updateAccount(account.id, {
        keyFingerprint: nextPair.fingerprint,
        privateKeyPem: nextPair.privateKeyPem,
      });
      assert.equal(
        db.prepare('SELECT COUNT(*) AS c FROM generated_oci_keys WHERE fingerprint = ?').get(keyPair.fingerprint) as unknown as { c: number } ?
          (db.prepare('SELECT COUNT(*) AS c FROM generated_oci_keys WHERE fingerprint = ?').get(keyPair.fingerprint) as { c: number }).c : -1,
        0,
      );
      assert.equal(repos.oracleAccounts.deleteAccount(account.id), true);
      assert.equal(repos.oracleAccounts.getDecryptedAccountCredentials(account.id), null);

      repos.kvConfig.set('tailscale_acl_tailnet', 'example.ts.net');
      repos.audit.log({
        actorUserId: user.id,
        actorLoginName: user.loginName,
        actorRole: user.role,
        sourceIp: '127.0.0.1',
        operation: 'test.seed',
        targetType: 'system',
        targetId: '1',
        outcome: 'success',
      });

      assert.equal(repos.users.countUsers(), 1);
      repos.eraseAllLocalData();
      assert.equal(repos.users.countUsers(), 0);
      assert.equal(repos.kvConfig.get('tailscale_acl_tailnet'), null);
      assert.equal(repos.audit.verifyChain().checkedCount, 0);
    } finally {
      db.close();
    }
  });

  it('migrates generated_oci_keys with ISO expires_at and checkpoints WAL after key scrubs', () => {
    const tmpDir = mkdtempSync(join(tmpdir(), 'dktx-db-mig-wal-'));
    const dbPath = join(tmpDir, 'dktx.sqlite');
    const walPath = `${dbPath}-wal`;
    const vault = new CryptoVault(randomBytes(32));

    try {
      // Simulate pre-migration generated_oci_keys schema (NOT NULL private_key_pem_enc, no expires_at column)
      const legacyDb = new DatabaseSync(dbPath);
      const pendingPair = generateOciApiKeyPair();
      const consumedPair = generateOciApiKeyPair();
      const pendingEnc = vault.encrypt(pendingPair.privateKeyPem);
      const consumedEnc = vault.encrypt(consumedPair.privateKeyPem);
      const createdAt = new Date().toISOString();

      try {
        legacyDb.exec(`
          PRAGMA journal_mode = WAL;
          CREATE TABLE generated_oci_keys (
            id TEXT PRIMARY KEY,
            fingerprint TEXT NOT NULL,
            public_key_pem TEXT NOT NULL,
            private_key_pem_enc TEXT NOT NULL,
            created_by_user_id TEXT,
            created_at TEXT NOT NULL,
            consumed_at TEXT
          );
        `);
        legacyDb
          .prepare(
            `INSERT INTO generated_oci_keys (id, fingerprint, public_key_pem, private_key_pem_enc, created_by_user_id, created_at, consumed_at)
             VALUES (?, ?, ?, ?, NULL, ?, NULL)`,
          )
          .run('pending-legacy-key', pendingPair.fingerprint, pendingPair.publicKeyPem, pendingEnc, createdAt);
        legacyDb
          .prepare(
            `INSERT INTO generated_oci_keys (id, fingerprint, public_key_pem, private_key_pem_enc, created_by_user_id, created_at, consumed_at)
             VALUES (?, ?, ?, ?, NULL, ?, ?)`,
          )
          .run('consumed-legacy-key', consumedPair.fingerprint, consumedPair.publicKeyPem, consumedEnc, createdAt, createdAt);
      } finally {
        legacyDb.close();
      }

      const migratedDb = openDatabase(dbPath);
      try {
        // Migration must truncate -wal after scrubbing consumed ciphertext
        assert.equal(existsSync(walPath) ? statSync(walPath).size : 0, 0);

        const migratedRow = migratedDb
          .prepare('SELECT expires_at, private_key_pem_enc FROM generated_oci_keys WHERE id = ?')
          .get('pending-legacy-key') as { expires_at: string; private_key_pem_enc: string | null };
        assert.match(migratedRow.expires_at, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
        assert.ok(migratedRow.expires_at > new Date().toISOString());

        const consumedMigrated = migratedDb
          .prepare('SELECT private_key_pem_enc FROM generated_oci_keys WHERE id = ?')
          .get('consumed-legacy-key') as { private_key_pem_enc: string | null };
        assert.equal(consumedMigrated.private_key_pem_enc, null);

        // Migrated pending key must still be consumable (not falsely purged as expired by string comparison)
        const repos = new DktxRepositories(migratedDb, vault);
        const pendingLoaded = repos.oracleAccounts.getPendingGeneratedKey('pending-legacy-key');
        assert.ok(pendingLoaded);
        assert.equal(pendingLoaded.privateKeyPem, pendingPair.privateKeyPem);

        const consumed = repos.oracleAccounts.consumeGeneratedKey('pending-legacy-key');
        assert.equal(consumed.privateKeyPem, pendingPair.privateKeyPem);
        assert.equal(existsSync(walPath) ? statSync(walPath).size : 0, 0);

        // Create account, rotate key, delete account -> each scrub checkpoints WAL back to 0 bytes
        const account = repos.oracleAccounts.createAccount({
          label: 'WAL Checkpoint Tenancy',
          tenancyOcid: 'ocid1.tenancy.oc1..waltest111',
          userOcid: 'ocid1.user.oc1..waltest222',
          homeRegion: 'ap-singapore-1',
          keyFingerprint: pendingPair.fingerprint,
          privateKeyPem: consumed.privateKeyPem,
          providerMode: 'oci',
        });

        const nextPair = generateOciApiKeyPair();
        repos.oracleAccounts.updateAccount(account.id, {
          keyFingerprint: nextPair.fingerprint,
          privateKeyPem: nextPair.privateKeyPem,
        });
        assert.equal(existsSync(walPath) ? statSync(walPath).size : 0, 0);

        assert.equal(repos.oracleAccounts.deleteAccount(account.id), true);
        assert.equal(existsSync(walPath) ? statSync(walPath).size : 0, 0);
      } finally {
        migratedDb.close();
      }
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
