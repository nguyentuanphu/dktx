import { useEffect, useId, useState, type FormEvent } from 'react';
import { browserSupportsWebAuthn, startAuthentication } from '@simplewebauthn/browser';
import { normalizeTargetMatch, type StepUpProof } from '@dktx/shared';
import { api } from '../api/client';

export interface StepUpDialogProps {
  open: boolean;
  title: string;
  description?: string;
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
  confirmLabel = 'Verify & Execute',
  requiredTargetName,
  totpEnabled = true,
  passkeyCount,
  busy = false,
  error = null,
  onCancel,
  onConfirm,
}: StepUpDialogProps) {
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
  const sanitizedTotp = totpCode.replace(/\D/g, '').slice(0, 6);
  const totpReady = sanitizedTotp.length === 6;
  const webauthnAvailable =
    browserSupportsWebAuthn() && (passkeyCount === undefined || passkeyCount > 0);
  const noMethodsEnrolled = totpEnabled === false && passkeyCount === 0;
  const canSubmitTotp = !isBusy && !noMethodsEnrolled && targetMatches && totpReady;
  const canUsePasskey = !isBusy && !noMethodsEnrolled && targetMatches && webauthnAvailable;
  const visibleError = error || localError;

  const submitProof = async (proof: StepUpProof) => {
    setLocalError(null);
    setSubmitting(true);
    try {
      await onConfirm(proof);
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : 'Step-up verification failed.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleTotpSubmit = async (event: FormEvent) => {
    event.preventDefault();
    if (!canSubmitTotp) return;
    await submitProof({
      totpCode: sanitizedTotp,
      ...(needsTargetConfirm ? { typedConfirmation: typedTarget.trim() } : {}),
    });
  };

  const handlePasskeyVerify = async () => {
    if (!canUsePasskey) return;
    setLocalError(null);
    setSubmitting(true);
    try {
      const optionsJSON = await api.getWebAuthnStepUpOptions();
      const assertion = await startAuthentication({ optionsJSON });
      await onConfirm({
        webauthnResponse: assertion,
        ...(needsTargetConfirm ? { typedConfirmation: typedTarget.trim() } : {}),
      });
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : 'Passkey verification cancelled or failed.');
    } finally {
      setSubmitting(false);
    }
  };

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

        {noMethodsEnrolled && (
          <div className="dktx-alert-banner dktx-alert-warning" role="alert">
            No 2FA method is enrolled on your account. Configure TOTP or a Passkey in Audit &amp; Security first.
          </div>
        )}

        {visibleError && (
          <div className="dktx-alert-banner dktx-alert-error" role="alert">
            <span>{visibleError}</span>
          </div>
        )}

        <form onSubmit={(e) => void handleTotpSubmit(e)} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          {needsTargetConfirm && (
            <div className="dktx-target-confirm-box">
              <label htmlFor={targetInputId} className="dktx-label" style={{ color: '#fecaca' }}>
                Type exact target name to confirm
              </label>
              <div className="dktx-hint" style={{ color: '#fca5a5' }}>
                Required target: <code className="dktx-code">{trimmedRequiredTarget}</code>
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

          {totpEnabled !== false && (
            <div className="dktx-field">
              <label htmlFor={totpInputId} className="dktx-label">
                Authenticator 6-digit TOTP code
              </label>
              <input
                id={totpInputId}
                type="text"
                inputMode="numeric"
                pattern="[0-9]{6}"
                maxLength={6}
                autoComplete="one-time-code"
                className="dktx-input dktx-totp-input"
                placeholder="000000"
                value={sanitizedTotp}
                onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                disabled={isBusy || noMethodsEnrolled}
                autoFocus={!needsTargetConfirm}
              />
            </div>
          )}

          {webauthnAvailable && (
            <>
              {totpEnabled !== false && <div className="dktx-divider">or verify with passkey</div>}
              <button
                type="button"
                className="dktx-btn dktx-btn-secondary"
                disabled={!canUsePasskey}
                onClick={() => void handlePasskeyVerify()}
              >
                <span aria-hidden="true">&#128273;</span>
                <span>Verify with Passkey (WebAuthn)</span>
              </button>
              {needsTargetConfirm && !targetMatches && (
                <div className="dktx-hint">
                  Enter the exact target name above before activating TOTP or Passkey verification.
                </div>
              )}
            </>
          )}

          <div className="dktx-modal-footer">
            <button
              type="button"
              className="dktx-btn dktx-btn-ghost"
              onClick={onCancel}
              disabled={isBusy}
            >
              Cancel
            </button>
            <button
              type="submit"
              className="dktx-btn dktx-btn-primary"
              disabled={!canSubmitTotp}
            >
              {isBusy ? 'Verifying…' : confirmLabel}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
