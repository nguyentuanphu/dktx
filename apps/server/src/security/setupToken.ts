import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { constantTimeStringEquals } from './googleAuth.js';
import { restrictSecretFilePermissions } from './cryptoVault.js';

/**
 * Generates or loads the single-use setup token required to bootstrap the first
 * Administrator account (`POST /api/auth/bootstrap`).
 *
 * Stored with restrictive file permissions (`0600` on POSIX / user+SYSTEM ACLs on Windows)
 * and permanently deleted immediately once used or once any user exists in SQLite.
 */
export function ensureBootstrapSetupToken(
  setupTokenPath: string,
  usersCount: number,
): { token: string | null; generatedNow: boolean } {
  if (usersCount > 0) {
    invalidateBootstrapSetupToken(setupTokenPath);
    return { token: null, generatedNow: false };
  }

  if (existsSync(setupTokenPath)) {
    try {
      const existing = readFileSync(setupTokenPath, 'utf8').trim();
      if (existing.length >= 16) {
        restrictSecretFilePermissions(setupTokenPath);
        return { token: existing, generatedNow: false };
      }
    } catch {
      // Fall through to regenerate cleanly if unreadable or empty.
    }
  }

  mkdirSync(dirname(setupTokenPath), { recursive: true, mode: 0o700 });
  const token = randomBytes(24).toString('base64url');
  writeFileSync(setupTokenPath, `${token}\n`, { encoding: 'utf8', mode: 0o600 });
  restrictSecretFilePermissions(setupTokenPath);
  return { token, generatedNow: true };
}

export function verifyBootstrapSetupToken(
  setupTokenPath: string,
  candidate: string | undefined,
): boolean {
  const submitted = typeof candidate === 'string' ? candidate.trim() : '';
  if (!submitted || !existsSync(setupTokenPath)) {
    return false;
  }

  try {
    const stored = readFileSync(setupTokenPath, 'utf8').trim();
    if (!stored || stored.length < 16) {
      return false;
    }
    return constantTimeStringEquals(submitted, stored);
  } catch {
    return false;
  }
}

export function invalidateBootstrapSetupToken(setupTokenPath: string): void {
  for (const target of [setupTokenPath, join(dirname(setupTokenPath), 'bootstrap.log')]) {
    try {
      if (existsSync(target)) {
        writeFileSync(target, '\0'.repeat(64), { encoding: 'utf8', mode: 0o600 });
        rmSync(target, { force: true });
      }
    } catch {
      // Best-effort overwrite & unlink.
    }
  }
}
