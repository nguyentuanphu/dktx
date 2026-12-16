import type { SafetyLockKind, SafetyLockRecord } from '@dktx/shared';
import type { DktxRepositories } from '../db/repositories.js';
import type { AuditLogInput, AuditLogger } from '../security/audit.js';

export type SafetyLockActor =
  | string
  | {
      userId?: string | null;
      loginName: string;
      role?: string;
      sourceIp?: string;
      deviceId?: string | null;
    };

export interface SafetyLockProposeInput {
  instanceId?: string | null;
  kind: SafetyLockKind;
  description: string;
  proposedBy: string;
  rollbackSummary: string;
  rollbackPayload?: Record<string, unknown>;
  ttlSeconds?: number;
}

export interface SafetyLockRepositories {
  safetyLocks: Pick<
    DktxRepositories['safetyLocks'],
    | 'create'
    | 'getById'
    | 'getDecryptedRollbackPayload'
    | 'list'
    | 'resolve'
  >;
}

export interface SafetyLockAuditLogger {
  log(input: AuditLogInput): unknown;
}

export type SafetyLockRevertHandler = (
  lock: SafetyLockRecord,
  rollbackPayload: Record<string, unknown>,
) => Promise<void>;

export interface SafetyLockRecoverySummary {
  armed: number;
  reverted: number;
  failed: number;
}

function normalizeActor(actor: SafetyLockActor): {
  userId: string | null;
  loginName: string;
  role: string;
  sourceIp: string;
  deviceId: string | null;
} {
  if (typeof actor === 'string') {
    const trimmed = actor.trim() || 'system';
    return {
      userId: null,
      loginName: trimmed,
      role: trimmed.startsWith('system') ? 'System' : 'Administrator',
      sourceIp: '127.0.0.1',
      deviceId: null,
    };
  }
  return {
    userId: actor.userId ?? null,
    loginName: actor.loginName.trim() || 'system',
    role: actor.role ?? 'Administrator',
    sourceIp: actor.sourceIp ?? '127.0.0.1',
    deviceId: actor.deviceId ?? null,
  };
}

function normalizePayload(raw: unknown): Record<string, unknown> {
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
    return raw as Record<string, unknown>;
  }
  return {};
}

/**
 * 120-second commit-confirmed safety lock watchdog for risky network, SSH, firewall,
 * and auth policy changes. Automatically triggers `onRevert` unless explicitly confirmed
 * before the deadline, and recovers pending locks across server restarts.
 */
export class SafetyLockManager {
  private readonly repos: SafetyLockRepositories;
  private readonly auditLogger: SafetyLockAuditLogger;
  private readonly onRevert?: SafetyLockRevertHandler;
  private readonly timers = new Map<string, NodeJS.Timeout>();
  private readonly payloads = new Map<string, Record<string, unknown>>();
  private readonly inFlightReverts = new Map<string, Promise<SafetyLockRecord>>();

  constructor(
    repos: DktxRepositories | SafetyLockRepositories,
    auditLogger: AuditLogger | SafetyLockAuditLogger,
    onRevert?: SafetyLockRevertHandler,
  ) {
    this.repos = repos;
    this.auditLogger = auditLogger;
    this.onRevert = onRevert;
  }

  private clearTimer(lockId: string): void {
    const timer = this.timers.get(lockId);
    if (timer) {
      clearTimeout(timer);
      this.timers.delete(lockId);
    }
  }

  private scheduleAutoRevert(lockId: string, delayMs: number): void {
    this.clearTimer(lockId);
    const boundedDelay = Math.max(1, Math.round(delayMs));
    const timer = setTimeout(() => {
      this.timers.delete(lockId);
      void this.revert(
        lockId,
        'system:watchdog',
        'commit_confirmation_timeout',
      ).catch(() => {
        // Auto-revert errors are persisted to lock status and audit log.
      });
    }, boundedDelay);
    timer.unref();
    this.timers.set(lockId, timer);
  }

  private safeAudit(input: AuditLogInput): void {
    try {
      this.auditLogger.log(input);
    } catch {
      // Never allow audit storage failure to crash a watchdog revert timer.
    }
  }

  /**
   * Creates a pending safety lock with a countdown timer (`ttlSeconds`, default 120s).
   */
  async propose(input: SafetyLockProposeInput): Promise<SafetyLockRecord> {
    const ttlSeconds = input.ttlSeconds ?? 120;
    if (!Number.isFinite(ttlSeconds) || ttlSeconds <= 0) {
      throw new Error('Safety lock ttlSeconds must be a positive number.');
    }

    const delayMs = Math.max(1, Math.round(ttlSeconds * 1000));
    const deadlineAt = new Date(Date.now() + delayMs).toISOString();
    const payload = normalizePayload(input.rollbackPayload);

    const record = this.repos.safetyLocks.create({
      instanceId: input.instanceId ?? null,
      kind: input.kind,
      description: input.description,
      proposedBy: input.proposedBy,
      deadlineAt,
      rollbackSummary: input.rollbackSummary,
      rollbackPayload: payload,
    });

    this.payloads.set(record.id, payload);
    this.scheduleAutoRevert(record.id, delayMs);

    const actor = normalizeActor(input.proposedBy);
    this.safeAudit({
      actorUserId: actor.userId,
      actorLoginName: actor.loginName,
      actorRole: actor.role,
      sourceIp: actor.sourceIp,
      deviceId: actor.deviceId,
      operation: 'safety_lock.propose',
      targetType: 'safety_lock',
      targetId: record.id,
      outcome: 'success',
      details: {
        instanceId: record.instanceId,
        kind: record.kind,
        ttlSeconds,
        deadlineAt: record.deadlineAt,
        rollbackSummary: record.rollbackSummary,
      },
    });

    return record;
  }

  /**
   * Confirms a pending safety lock before its deadline, disarming auto-revert.
   */
  async confirm(
    lockId: string,
    actorInput: SafetyLockActor,
  ): Promise<SafetyLockRecord> {
    if (this.inFlightReverts.has(lockId)) {
      throw new Error('Safety lock revert is already in progress.');
    }

    const existing = this.repos.safetyLocks.getById(lockId);
    if (!existing) {
      throw new Error(`Safety lock "${lockId}" not found.`);
    }
    if (existing.status !== 'pending') {
      throw new Error(
        `Safety lock "${lockId}" cannot be confirmed from status "${existing.status}".`,
      );
    }

    this.clearTimer(lockId);
    const resolved = this.repos.safetyLocks.resolve(lockId, 'confirmed', null);
    if (!resolved) {
      throw new Error(`Safety lock "${lockId}" is no longer pending.`);
    }
    this.payloads.delete(lockId);

    const actor = normalizeActor(actorInput);
    this.safeAudit({
      actorUserId: actor.userId,
      actorLoginName: actor.loginName,
      actorRole: actor.role,
      sourceIp: actor.sourceIp,
      deviceId: actor.deviceId,
      operation: 'safety_lock.confirm',
      targetType: 'safety_lock',
      targetId: lockId,
      outcome: 'success',
      details: {
        instanceId: resolved.instanceId,
        kind: resolved.kind,
        resolvedAt: resolved.resolvedAt,
      },
    });

    return resolved;
  }

  /**
   * Executes the rollback handler for a pending safety lock and records `reverted` or `revert_failed`.
   */
  async revert(
    lockId: string,
    actorInput: SafetyLockActor,
    reason = 'manual_revert',
  ): Promise<SafetyLockRecord> {
    const existingInFlight = this.inFlightReverts.get(lockId);
    if (existingInFlight) {
      return existingInFlight;
    }

    const runRevert = async (): Promise<SafetyLockRecord> => {
      this.clearTimer(lockId);

      const existing = this.repos.safetyLocks.getById(lockId);
      if (!existing) {
        throw new Error(`Safety lock "${lockId}" not found.`);
      }
      if (existing.status === 'confirmed') {
        throw new Error(
          `Safety lock "${lockId}" is already confirmed and cannot be reverted.`,
        );
      }
      if (existing.status === 'reverted' || existing.status === 'revert_failed') {
        return existing;
      }

      const cachedPayload = this.payloads.get(lockId);
      const dbPayload =
        cachedPayload ?? this.repos.safetyLocks.getDecryptedRollbackPayload(lockId);
      const rollbackPayload = normalizePayload(dbPayload);
      const actor = normalizeActor(actorInput);

      try {
        if (this.onRevert) {
          await this.onRevert(existing, rollbackPayload);
        }

        const updated =
          this.repos.safetyLocks.resolve(lockId, 'reverted', null) ??
          this.repos.safetyLocks.getById(lockId) ?? {
            ...existing,
            status: 'reverted' as const,
            resolvedAt: new Date().toISOString(),
            errorMessage: null,
          };

        this.payloads.delete(lockId);
        this.safeAudit({
          actorUserId: actor.userId,
          actorLoginName: actor.loginName,
          actorRole: actor.role,
          sourceIp: actor.sourceIp,
          deviceId: actor.deviceId,
          operation: 'safety_lock.revert',
          targetType: 'safety_lock',
          targetId: lockId,
          outcome: 'success',
          details: {
            reason,
            instanceId: existing.instanceId,
            kind: existing.kind,
            rollbackSummary: existing.rollbackSummary,
          },
        });

        return updated;
      } catch (err) {
        const errorMessage = err instanceof Error ? err.message : String(err);
        const updated =
          this.repos.safetyLocks.resolve(lockId, 'revert_failed', errorMessage) ??
          this.repos.safetyLocks.getById(lockId) ?? {
            ...existing,
            status: 'revert_failed' as const,
            resolvedAt: new Date().toISOString(),
            errorMessage,
          };

        this.payloads.delete(lockId);
        this.safeAudit({
          actorUserId: actor.userId,
          actorLoginName: actor.loginName,
          actorRole: actor.role,
          sourceIp: actor.sourceIp,
          deviceId: actor.deviceId,
          operation: 'safety_lock.revert',
          targetType: 'safety_lock',
          targetId: lockId,
          outcome: 'failed',
          details: {
            reason,
            error: errorMessage,
            instanceId: existing.instanceId,
            kind: existing.kind,
            rollbackSummary: existing.rollbackSummary,
          },
        });

        return updated;
      } finally {
        this.inFlightReverts.delete(lockId);
      }
    };

    const promise = runRevert();
    this.inFlightReverts.set(lockId, promise);
    return promise;
  }

  /**
   * Re-arms timers for unconfirmed locks still within their deadline and immediately reverts
   * any pending locks whose deadline already elapsed while the server was offline.
   */
  async recoverOnStartup(): Promise<SafetyLockRecoverySummary> {
    const pendingLocks = this.repos.safetyLocks.list({
      status: 'pending',
      limit: 200,
    });
    const summary: SafetyLockRecoverySummary = {
      armed: 0,
      reverted: 0,
      failed: 0,
    };

    const nowMs = Date.now();
    for (const lock of pendingLocks) {
      const deadlineMs = Date.parse(lock.deadlineAt);
      const remainingMs = Number.isFinite(deadlineMs) ? deadlineMs - nowMs : 0;

      if (remainingMs <= 0) {
        const result = await this.revert(
          lock.id,
          'system:watchdog',
          'deadline_elapsed_during_downtime',
        );
        if (result.status === 'reverted') {
          summary.reverted += 1;
        } else if (result.status === 'revert_failed') {
          summary.failed += 1;
        }
      } else {
        this.scheduleAutoRevert(lock.id, remainingMs);
        summary.armed += 1;
      }
    }

    return summary;
  }

  /**
   * Cancels all armed in-memory timers (used on server shutdown or test teardown).
   */
  dispose(): void {
    for (const timer of this.timers.values()) {
      clearTimeout(timer);
    }
    this.timers.clear();
  }
}
