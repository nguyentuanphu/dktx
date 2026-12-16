import { createHash, randomUUID } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { AuditLogEntry } from '@dktx/shared';
import { withTransaction } from '../db/database.js';
import { CryptoVault } from './cryptoVault.js';

export const AUDIT_GENESIS_HASH = '0'.repeat(64);

export interface AuditLogInput {
  actorUserId?: string | null;
  actorLoginName: string;
  actorRole: string;
  sourceIp: string;
  deviceId?: string | null;
  operation: string;
  targetType: string;
  targetId: string;
  outcome: 'success' | 'denied' | 'failed';
  details?: unknown;
  detailsJson?: string;
  timestampUtc?: string;
}

export interface AuditVerifyResult {
  valid: boolean;
  checkedCount: number;
  brokenAtSeq?: number;
  reason?: string;
}

export interface AuditListResult {
  entries: AuditLogEntry[];
  total: number;
}

function serializeRedactedDetails(
  details: unknown,
  detailsJson: string | undefined,
): string {
  if (details !== undefined) {
    return JSON.stringify(CryptoVault.redactObject(details));
  }
  if (detailsJson !== undefined) {
    try {
      const parsed: unknown = JSON.parse(detailsJson);
      return JSON.stringify(CryptoVault.redactObject(parsed));
    } catch {
      return JSON.stringify({ raw: CryptoVault.redactObject(detailsJson) });
    }
  }
  return '{}';
}

function computeEntryHash(fields: {
  seq: number;
  id: string;
  timestampUtc: string;
  actorUserId: string | null;
  actorLoginName: string;
  actorRole: string;
  sourceIp: string;
  deviceId: string | null;
  operation: string;
  targetType: string;
  targetId: string;
  outcome: 'success' | 'denied' | 'failed';
  detailsJson: string;
  prevHash: string;
}): string {
  const canonicalPayload = JSON.stringify([
    fields.seq,
    fields.id,
    fields.timestampUtc,
    fields.actorUserId ?? '',
    fields.actorLoginName,
    fields.actorRole,
    fields.sourceIp,
    fields.deviceId ?? '',
    fields.operation,
    fields.targetType,
    fields.targetId,
    fields.outcome,
    fields.detailsJson,
    fields.prevHash,
  ]);
  return createHash('sha256').update(canonicalPayload, 'utf8').digest('hex');
}

function mapAuditRow(row: Record<string, unknown>): AuditLogEntry {
  return {
    id: String(row.id),
    seq: Number(row.seq),
    timestampUtc: String(row.timestamp_utc),
    actorUserId: row.actor_user_id === null ? null : String(row.actor_user_id),
    actorLoginName: String(row.actor_login_name),
    actorRole: String(row.actor_role),
    sourceIp: String(row.source_ip),
    deviceId: row.device_id === null ? null : String(row.device_id),
    operation: String(row.operation),
    targetType: String(row.target_type),
    targetId: String(row.target_id),
    outcome: String(row.outcome) as AuditLogEntry['outcome'],
    detailsJson: String(row.details_json),
    prevHash: String(row.prev_hash),
    entryHash: String(row.entry_hash),
  };
}

/**
 * Append-only tamper-evident audit log backed by SQLite with SHA-256 hash chaining.
 */
export class AuditLogger {
  private readonly db: DatabaseSync;

  constructor(db: DatabaseSync) {
    this.db = db;
  }

  /**
   * Appends a redacted audit log entry chained to the previous entry's SHA-256 hash.
   */
  log(input: AuditLogInput): AuditLogEntry {
    return withTransaction(this.db, () => {
      const last = this.db
        .prepare('SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1')
        .get() as { seq: number; entry_hash: string } | undefined;

      const nextSeq = last ? Number(last.seq) + 1 : 1;
      const prevHash = last ? String(last.entry_hash) : AUDIT_GENESIS_HASH;
      const id = randomUUID();
      const timestampUtc = input.timestampUtc ?? new Date().toISOString();
      const actorUserId = input.actorUserId ?? null;
      const deviceId = input.deviceId ?? null;
      const detailsJson = serializeRedactedDetails(
        input.details,
        input.detailsJson,
      );

      const entryHash = computeEntryHash({
        seq: nextSeq,
        id,
        timestampUtc,
        actorUserId,
        actorLoginName: input.actorLoginName,
        actorRole: input.actorRole,
        sourceIp: input.sourceIp,
        deviceId,
        operation: input.operation,
        targetType: input.targetType,
        targetId: input.targetId,
        outcome: input.outcome,
        detailsJson,
        prevHash,
      });

      this.db
        .prepare(
          `INSERT INTO audit_log (
            seq, id, timestamp_utc, actor_user_id, actor_login_name, actor_role,
            source_ip, device_id, operation, target_type, target_id,
            outcome, details_json, prev_hash, entry_hash
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          nextSeq,
          id,
          timestampUtc,
          actorUserId,
          input.actorLoginName,
          input.actorRole,
          input.sourceIp,
          deviceId,
          input.operation,
          input.targetType,
          input.targetId,
          input.outcome,
          detailsJson,
          prevHash,
          entryHash,
        );

      return {
        id,
        seq: nextSeq,
        timestampUtc,
        actorUserId,
        actorLoginName: input.actorLoginName,
        actorRole: input.actorRole,
        sourceIp: input.sourceIp,
        deviceId,
        operation: input.operation,
        targetType: input.targetType,
        targetId: input.targetId,
        outcome: input.outcome,
        detailsJson,
        prevHash,
        entryHash,
      };
    });
  }

  /**
   * Verifies the full SHA-256 hash chain from genesis (`seq = 1`) through the latest entry.
   */
  verifyChain(): AuditVerifyResult {
    const stmt = this.db.prepare(
      `SELECT seq, id, timestamp_utc, actor_user_id, actor_login_name, actor_role,
              source_ip, device_id, operation, target_type, target_id,
              outcome, details_json, prev_hash, entry_hash
       FROM audit_log
       ORDER BY seq ASC`,
    );

    let expectedSeq = 1;
    let expectedPrevHash = AUDIT_GENESIS_HASH;
    let checkedCount = 0;

    for (const rawRow of stmt.iterate()) {
      const entry = mapAuditRow(rawRow as Record<string, unknown>);
      checkedCount += 1;

      if (entry.seq !== expectedSeq) {
        return {
          valid: false,
          checkedCount,
          brokenAtSeq: entry.seq,
          reason: `Sequence gap or out-of-order seq: expected ${expectedSeq}, got ${entry.seq}`,
        };
      }

      if (entry.prevHash !== expectedPrevHash) {
        return {
          valid: false,
          checkedCount,
          brokenAtSeq: entry.seq,
          reason: 'prev_hash mismatch',
        };
      }

      const recomputed = computeEntryHash({
        seq: entry.seq,
        id: entry.id,
        timestampUtc: entry.timestampUtc,
        actorUserId: entry.actorUserId,
        actorLoginName: entry.actorLoginName,
        actorRole: entry.actorRole,
        sourceIp: entry.sourceIp,
        deviceId: entry.deviceId,
        operation: entry.operation,
        targetType: entry.targetType,
        targetId: entry.targetId,
        outcome: entry.outcome,
        detailsJson: entry.detailsJson,
        prevHash: entry.prevHash,
      });

      if (entry.entryHash !== recomputed) {
        return {
          valid: false,
          checkedCount,
          brokenAtSeq: entry.seq,
          reason: 'entry_hash mismatch',
        };
      }

      expectedSeq += 1;
      expectedPrevHash = entry.entryHash;
    }

    return { valid: true, checkedCount };
  }

  /**
   * Lists audit entries newest-first with limit/offset pagination and total count.
   */
  list(limit = 50, offset = 0): AuditListResult {
    const safeLimit = Math.max(1, Math.min(500, Math.floor(limit)));
    const safeOffset = Math.max(0, Math.floor(offset));

    const totalRow = this.db
      .prepare('SELECT COUNT(*) AS total FROM audit_log')
      .get() as { total: number } | undefined;
    const total = totalRow ? Number(totalRow.total) : 0;

    const rows = this.db
      .prepare(
        `SELECT seq, id, timestamp_utc, actor_user_id, actor_login_name, actor_role,
                source_ip, device_id, operation, target_type, target_id,
                outcome, details_json, prev_hash, entry_hash
         FROM audit_log
         ORDER BY seq DESC
         LIMIT ? OFFSET ?`,
      )
      .all(safeLimit, safeOffset) as Record<string, unknown>[];

    return {
      entries: rows.map(mapAuditRow),
      total,
    };
  }
}
