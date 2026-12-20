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

        {impactWarning && (
          <div className="sm-impact-box" role="note" style={{ fontWeight: 600 }}>
            ⚠ {impactWarning}
          </div>
        )}

        {noMethodsEnrolled && (
          <div className="dktx-alert-banner dktx-alert-warning" role="alert">
            {bi(
              'Bạn chưa bật bảo mật 2 lớp (2FA). Hãy bật TOTP hoặc Passkey trong mục Bảo mật trước.',
              'No 2FA method is enrolled on your account. Configure TOTP or a Passkey in Security first.',
            )}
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

          {totpEnabled !== false && (
            <div className="dktx-field">
              <label htmlFor={totpInputId} className="dktx-label">
                {bi('Mã bảo mật 2 lớp (6 số trên điện thoại)', 'Authenticator 6-digit 2FA code')}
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
              {totpEnabled !== false && (
                <div className="dktx-divider">
                  {bi('hoặc xác nhận bằng vân tay / Passkey', 'or verify with passkey')}
                </div>
              )}
              <button
                type="button"
                className="dktx-btn dktx-btn-secondary"
                disabled={!canUsePasskey}
                onClick={() => void handlePasskeyVerify()}
              >
                <span aria-hidden="true">&#128273;</span>
                <span>{bi('Xác nhận bằng Passkey / Vân tay', 'Verify with Passkey (WebAuthn)')}</span>
              </button>
              {needsTargetConfirm && !targetMatches && (
                <div className="dktx-hint">
                  {bi(
                    'Hãy gõ đúng tên máy ở trên trước khi nhập mã xác nhận.',
                    'Enter the exact target name above before activating 2FA verification.',
                  )}
                </div>
              )}
            </>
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
              disabled={!canSubmitTotp}
            >
              {isBusy
                ? bi('Đang xác nhận…', 'Verifying…')
                : confirmLabel ?? bi('Xác nhận thực hiện', 'Verify & Execute')}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
