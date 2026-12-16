import { useCallback, useEffect, useState } from 'react';
import {
  canPerform,
  type SafetyLockRecord,
  type StepUpProof,
  type UserProfile,
} from '@dktx/shared';
import { ApiError, api } from '../api/client';
import { StepUpDialog } from './StepUpDialog';

export interface SafetyLockBannerProps {
  user: UserProfile;
  /** Optional filter to only show locks for a specific VPS instance. */
  instanceId?: string;
  /** Optional map of instanceId -> displayName for typed target confirmation. */
  instanceNamesById?: Record<string, string>;
  /** Polling interval in milliseconds (defaults to 3000 ms). */
  pollIntervalMs?: number;
  /** Invoked when a lock is confirmed or reverted so callers can refresh state. */
  onLockResolved?: (lock: SafetyLockRecord) => void;
}

interface PendingDialogAction {
  mode: 'confirm' | 'revert';
  lock: SafetyLockRecord;
}

function getDurationAndRemaining(lock: SafetyLockRecord, nowMs: number): {
  totalMs: number;
  remainingMs: number;
  remainingSeconds: number;
  progressPct: number;
} {
  const createdMs = Date.parse(lock.createdAt);
  const deadlineMs = Date.parse(lock.deadlineAt);
  const totalMs =
    Number.isFinite(createdMs) && Number.isFinite(deadlineMs) && deadlineMs > createdMs
      ? deadlineMs - createdMs
      : 120_000;
  const remainingMs = Number.isFinite(deadlineMs) ? Math.max(0, deadlineMs - nowMs) : 0;
  const remainingSeconds = Math.ceil(remainingMs / 1000);
  const progressPct = Math.min(100, Math.max(0, (remainingMs / totalMs) * 100));
  return { totalMs, remainingMs, remainingSeconds, progressPct };
}

/**
 * Polls `/api/safety-locks` for active 120-second safety locks and renders a live
 * countdown bar with "Confirm Change" and "Revert Immediately" operator controls.
 */
export function SafetyLockBanner({
  user,
  instanceId,
  instanceNamesById,
  pollIntervalMs = 3000,
  onLockResolved,
}: SafetyLockBannerProps) {
  const [locks, setLocks] = useState<SafetyLockRecord[]>([]);
  const [nowMs, setNowMs] = useState<number>(() => Date.now());
  const [busyId, setBusyId] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [dialogAction, setDialogAction] = useState<PendingDialogAction | null>(null);
  const [dialogError, setDialogError] = useState<string | null>(null);

  const canManage = canPerform(user.role, 'safety_lock:manage');

  const fetchLocks = useCallback(async () => {
    try {
      const records = await api.listSafetyLocks();
      const filtered = records.filter((lock) => {
        if (instanceId && lock.instanceId !== instanceId) {
          return false;
        }
        return lock.status === 'pending' || lock.status === 'revert_failed';
      });
      setLocks(filtered);
    } catch {
      // Background polling failures should not disrupt the active page.
    }
  }, [instanceId]);

  useEffect(() => {
    void fetchLocks();
    const pollTimer = window.setInterval(() => {
      void fetchLocks();
    }, pollIntervalMs);
    return () => window.clearInterval(pollTimer);
  }, [fetchLocks, pollIntervalMs]);

  const hasPendingLocks = locks.some((l) => l.status === 'pending');

  useEffect(() => {
    if (!hasPendingLocks) return;
    setNowMs(Date.now());
    const tickTimer = window.setInterval(() => {
      setNowMs(Date.now());
    }, 250);
    return () => window.clearInterval(tickTimer);
  }, [hasPendingLocks]);

  const handleRevertClick = async (lock: SafetyLockRecord) => {
    if (!canManage) return;
    setActionError(null);
    setBusyId(lock.id);
    try {
      const updated = await api.revertSafetyLock(lock.id);
      setLocks((prev) => prev.filter((item) => item.id !== lock.id));
      onLockResolved?.(updated);
      void fetchLocks();
    } catch (err) {
      if (err instanceof ApiError && (err.requiresStepUp || err.status === 403 || err.status === 428)) {
        setDialogError(null);
        setDialogAction({ mode: 'revert', lock });
      } else {
        setActionError(err instanceof Error ? err.message : 'Failed to revert safety lock.');
      }
    } finally {
      setBusyId(null);
    }
  };

  const handleConfirmClick = (lock: SafetyLockRecord) => {
    if (!canManage) return;
    setActionError(null);
    setDialogError(null);
    setDialogAction({ mode: 'confirm', lock });
  };

  const handleStepUpSubmit = async (proof: StepUpProof) => {
    if (!dialogAction) return;
    const { mode, lock } = dialogAction;
    setDialogError(null);
    setBusyId(lock.id);
    try {
      const updated =
        mode === 'confirm'
          ? await api.confirmSafetyLock(lock.id, proof)
          : await api.revertSafetyLock(lock.id, proof);
      setDialogAction(null);
      setLocks((prev) => prev.filter((item) => item.id !== lock.id));
      onLockResolved?.(updated);
      void fetchLocks();
    } catch (err) {
      setDialogError(err instanceof Error ? err.message : 'Safety lock action failed.');
    } finally {
      setBusyId(null);
    }
  };

  if (locks.length === 0) {
    return null;
  }

  const targetNameForLock = (lock: SafetyLockRecord): string => {
    if (lock.instanceId && instanceNamesById?.[lock.instanceId]) {
      return instanceNamesById[lock.instanceId];
    }
    return lock.kind;
  };

  return (
    <section className="dktx-safety-stack" aria-label="Active safety locks">
      {actionError && (
        <div className="dktx-alert-banner dktx-alert-error" role="alert">
          <span>{actionError}</span>
          <button
            type="button"
            className="dktx-btn dktx-btn-ghost dktx-btn-sm"
            onClick={() => setActionError(null)}
          >
            Dismiss
          </button>
        </div>
      )}

      {locks.map((lock) => {
        const isFailed = lock.status === 'revert_failed';
        const { remainingSeconds, progressPct, totalMs } = getDurationAndRemaining(lock, nowMs);
        const totalSeconds = Math.round(totalMs / 1000);
        const isBusy = busyId === lock.id;
        const machineName =
          lock.instanceId && instanceNamesById?.[lock.instanceId]
            ? instanceNamesById[lock.instanceId]
            : lock.instanceId;

        return (
          <div
            key={lock.id}
            className={`dktx-safety-banner${isFailed ? ' critical' : ''}`}
            role="status"
          >
            <div className="dktx-safety-header">
              <div style={{ display: 'flex', flexDirection: 'column', gap: 4, minWidth: 0 }}>
                <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 8 }}>
                  <span className={`dktx-badge ${isFailed ? 'dktx-badge-danger' : 'dktx-badge-warn'}`}>
                    {isFailed ? 'AUTO-REVERT FAILED' : 'SAFETY LOCK ACTIVE'}
                  </span>
                  <span className="dktx-badge dktx-badge-muted">{lock.kind}</span>
                  {machineName && <span className="dktx-code">{machineName}</span>}
                  {!isFailed && (
                    <strong style={{ color: '#fde68a', fontSize: 13 }}>
                      {remainingSeconds > 0
                        ? `${remainingSeconds}s / ${totalSeconds}s remaining`
                        : 'Deadline reached — auto-reverting…'}
                    </strong>
                  )}
                </div>

                <div style={{ fontWeight: 600, color: '#f8fafc', fontSize: 14 }}>
                  {lock.description}
                </div>
                <div className="dktx-hint">
                  Auto-rollback plan: {lock.rollbackSummary} • Proposed by {lock.proposedBy}
                </div>
                {lock.errorMessage && (
                  <div className="dktx-hint" style={{ color: '#fca5a5' }}>
                    Error: {lock.errorMessage}
                  </div>
                )}
              </div>

              <div className="dktx-safety-actions">
                <button
                  type="button"
                  className="dktx-btn dktx-btn-warning dktx-btn-sm"
                  disabled={!canManage || isBusy || isFailed}
                  title={canManage ? 'Confirm and keep change permanently' : 'Administrator role required'}
                  onClick={() => handleConfirmClick(lock)}
                >
                  Confirm Change
                </button>
                <button
                  type="button"
                  className="dktx-btn dktx-btn-danger dktx-btn-sm"
                  disabled={!canManage || isBusy}
                  title={canManage ? 'Roll back change immediately' : 'Administrator role required'}
                  onClick={() => void handleRevertClick(lock)}
                >
                  {isBusy ? 'Processing…' : 'Revert Immediately'}
                </button>
              </div>
            </div>

            {!isFailed && (
              <div
                className="dktx-countdown-track"
                role="progressbar"
                aria-valuemin={0}
                aria-valuemax={totalSeconds}
                aria-valuenow={remainingSeconds}
                aria-label="Safety lock countdown"
              >
                <div
                  className="dktx-countdown-fill"
                  style={{ width: `${progressPct.toFixed(1)}%` }}
                />
              </div>
            )}
          </div>
        );
      })}

      <StepUpDialog
        open={dialogAction !== null}
        title={
          dialogAction?.mode === 'confirm'
            ? 'Confirm Safety-Locked Change'
            : 'Authorize Immediate Rollback'
        }
        description={
          dialogAction?.mode === 'confirm'
            ? `Confirming permanently keeps "${dialogAction.lock.description}" and cancels automatic rollback (${dialogAction.lock.rollbackSummary}).`
            : `Authorize immediate rollback of "${dialogAction?.lock.description ?? ''}".`
        }
        confirmLabel={dialogAction?.mode === 'confirm' ? 'Confirm Change' : 'Revert Immediately'}
        requiredTargetName={
          dialogAction ? targetNameForLock(dialogAction.lock) : undefined
        }
        totpEnabled={user.totpEnabled}
        passkeyCount={user.passkeyCount}
        busy={dialogAction ? busyId === dialogAction.lock.id : false}
        error={dialogError}
        onCancel={() => {
          setDialogAction(null);
          setDialogError(null);
        }}
        onConfirm={handleStepUpSubmit}
      />
    </section>
  );
}
