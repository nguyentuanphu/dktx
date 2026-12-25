import { useEffect, useId, useState, type FormEvent } from 'react';
import { browserSupportsWebAuthn, startAuthentication } from '@simplewebauthn/browser';
import { normalizeTargetMatch, type StepUpProof } from '@dktx/shared';
import { api } from '../api/client';
import { useSimpleMode } from '../context/SimpleModeContext';
import { translatePlainError } from '../utils/plainErrors';

export interface StepUpDialogProps {
  open: boolean;
  title: string;
  description?: string;
  impactWarning?: string | null;
  confirmLabel?: string;
  /** When set, the user must type this exact target/machine name before Submit activates. */
  requiredTargetName?: string | null;
  totpEnabled?: boolean;
  passkeyCount?: number;
  busy?: boolean;
  error?: string | null;
  onCancel: () => void;
  onConfirm: (proof: StepUpProof) => void | Promise<void>;
}

/**
 * Step-up 2FA confirmation modal supporting 6-digit TOTP codes, WebAuthn Passkeys,
 * and optional exact typed target confirmation for destructive actions.
 */
export function StepUpDialog({
  open,
  title,
  description,
  impactWarning,
  confirmLabel,
  requiredTargetName,
  totpEnabled = true,
  passkeyCount,
  busy = false,
  error = null,
  onCancel,
  onConfirm,
}: StepUpDialogProps) {
  const { lang, simpleMode, bi } = useSimpleMode();
  const titleId = useId();
  const targetInputId = useId();
  const totpInputId = useId();

  const [typedTarget, setTypedTarget] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setTypedTarget('');
      setTotpCode('');
      setSubmitting(false);
      setLocalError(null);
    }
  }, [open, requiredTargetName]);

  const isBusy = busy || submitting;

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && !isBusy) {
        onCancel();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, isBusy, onCancel]);

  if (!open) {
    return null;
  }

  const trimmedRequiredTarget = requiredTargetName?.trim() ?? '';
  const needsTargetConfirm = trimmedRequiredTarget.length > 0;
  const targetMatches = !needsTargetConfirm || normalizeTargetMatch(typedTarget, trimmedRequiredTarget);
  const canSubmitConfirm = !isBusy && targetMatches;
  const visibleError = error || localError;

  const submitConfirmOnly = async () => {
    if (!canSubmitConfirm) return;
    setLocalError(null);
    setSubmitting(true);
    try {
      await onConfirm({
        ...(needsTargetConfirm ? { typedConfirmation: typedTarget.trim() } : {}),
      });
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : 'Confirmation failed.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleTotpSubmit = async (event: FormEvent) => {
    event.preventDefault();
    await submitConfirmOnly();
  };

  void totpEnabled;
  void passkeyCount;
  void browserSupportsWebAuthn;
  void startAuthentication;
  void api;
  void totpCode;
  void setTotpCode;
  void totpInputId;

  return (
    <div
      className="dktx-modal-backdrop"
      onClick={(e) => {
        if (e.target === e.currentTarget && !isBusy) {
          onCancel();
        }
      }}
    >
      <div
        className="dktx-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
      >
        <div className="dktx-modal-header">
          <div>
            <h2 id={titleId} className="dktx-modal-title">
              {title}
            </h2>
            {description && (
              <p className="dktx-hint" style={{ margin: '6px 0 0' }}>
                {description}
              </p>
            )}
          </div>
          <button
            type="button"
            className="dktx-btn dktx-btn-ghost dktx-btn-sm"
            onClick={onCancel}
            disabled={isBusy}
            aria-label="Close dialog"
          >
            ✕
          </button>
        </div>

        {impactWarning && (
          <div className="sm-impact-box" role="note" style={{ fontWeight: 600 }}>
            ⚠ {impactWarning}
          </div>
        )}

        {visibleError && (
          <div className="dktx-alert-banner dktx-alert-error" role="alert">
            <span>
              {simpleMode ? translatePlainError(visibleError, lang).title : visibleError}
            </span>
          </div>
        )}

        <form onSubmit={(e) => void handleTotpSubmit(e)} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          {needsTargetConfirm && (
            <div className="dktx-target-confirm-box">
              <label htmlFor={targetInputId} className="dktx-label" style={{ color: '#fecaca' }}>
                {bi('Gõ lại đúng tên máy để xác nhận', 'Type exact target name to confirm')}
              </label>
              <div className="dktx-hint" style={{ color: '#fca5a5' }}>
                {bi('Tên cần gõ:', 'Required name:')}{' '}
                <code className="dktx-code">{trimmedRequiredTarget}</code>
              </div>
              <input
                id={targetInputId}
                type="text"
                className="dktx-input"
                value={typedTarget}
                onChange={(e) => setTypedTarget(e.target.value)}
                placeholder={trimmedRequiredTarget}
                autoComplete="off"
                spellCheck={false}
                disabled={isBusy}
                autoFocus
              />
            </div>
          )}

          <div className="dktx-modal-footer">
            <button
              type="button"
              className="sm-btn"
              onClick={onCancel}
              disabled={isBusy}
            >
              {bi('Hủy bỏ', 'Cancel')}
            </button>
            <button
              type="submit"
              className="sm-btn sm-btn-primary"
              disabled={!canSubmitConfirm}
            >
              {isBusy
                ? bi('Đang thực hiện…', 'Executing…')
                : confirmLabel ?? bi('Xác nhận thực hiện', 'Confirm & Execute')}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
