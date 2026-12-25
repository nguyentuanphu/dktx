import { useEffect, useId, useState, type ChangeEvent } from 'react';
import { useSimpleMode } from '../context/SimpleModeContext';

export interface SafeSecretInputProps {
  id?: string;
  name?: string;
  label: string;
  value: string;
  onChange: (nextValue: string) => void;
  hasExistingSecret?: boolean;
  /** Optional masked preview or key fingerprint shown when a secret is stored at rest. */
  maskedPreview?: string | null;
  /** Alias for maskedPreview when callers pass a key fingerprint directly. */
  fingerprint?: string | null;
  placeholder?: string;
  /** Render a multi-line secret field (for PEM private keys) instead of a single-line input. */
  multiline?: boolean;
  rows?: number;
  /** Allow reading a local .pem/.key file into browser memory only (never uploaded as a file). */
  allowFileUpload?: boolean;
  accept?: string;
  required?: boolean;
  disabled?: boolean;
  autoComplete?: string;
  securityHint?: string;
}

const MAX_CLIENT_SECRET_FILE_BYTES = 64 * 1024;

/**
 * Write-only secret input component.
 * Never displays stored secret values; shows encrypted-at-rest status and an explicit
 * "Replace secret" toggle when a secret already exists.
 */
export function SafeSecretInput({
  id,
  name,
  label,
  value,
  onChange,
  hasExistingSecret = false,
  maskedPreview,
  fingerprint,
  placeholder,
  multiline = false,
  rows = 5,
  allowFileUpload = false,
  accept = '.pem,.key,.txt',
  required = false,
  disabled = false,
  autoComplete = 'new-password',
  securityHint,
}: SafeSecretInputProps) {
  const { bi } = useSimpleMode();
  const autoId = useId();
  const effectiveHint =
    securityHint ?? bi('Chỉ nhập tại máy — không gửi lên chat', 'Enter locally — never share in chat');
  const inputId = id ?? `secret-${autoId}`;
  const [replacing, setReplacing] = useState(false);
  const [revealed, setRevealed] = useState(false);
  const [fileStatus, setFileStatus] = useState<string | null>(null);
  const [fileError, setFileError] = useState<string | null>(null);

  useEffect(() => {
    if (hasExistingSecret && value === '') {
      setReplacing(false);
      setRevealed(false);
      setFileStatus(null);
      setFileError(null);
    }
  }, [hasExistingSecret, value]);

  const previewText = maskedPreview ?? fingerprint ?? null;
  const showStoredBanner = hasExistingSecret && !replacing;

  const handleToggleReplace = () => {
    setReplacing(true);
    setRevealed(false);
    setFileStatus(null);
    setFileError(null);
    onChange('');
  };

  const handleCancelReplace = () => {
    setReplacing(false);
    setRevealed(false);
    setFileStatus(null);
    setFileError(null);
    onChange('');
  };

  const handleFileChange = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;

    setFileError(null);
    setFileStatus(null);

    if (file.size > MAX_CLIENT_SECRET_FILE_BYTES) {
      setFileError('Selected file exceeds 64 KB safety limit for a key/secret.');
      return;
    }

    try {
      const content = await file.text();
      if (!content.trim()) {
        setFileError('Selected file is empty.');
        return;
      }
      onChange(content.trim());
      setFileStatus(`Loaded "${file.name}" (${file.size} bytes) into local input memory`);
    } catch {
      setFileError('Could not read file in browser memory.');
    }
  };

  return (
    <div className="dktx-field dktx-secret-box">
      <div className="dktx-label">
        <label htmlFor={inputId}>{label}</label>
        <span className="dktx-security-hint">
          <span aria-hidden="true">&#128274;</span>
          {effectiveHint}
        </span>
      </div>

      {showStoredBanner ? (
        <div className="dktx-secret-stored" role="status">
          <div className="dktx-secret-stored-info">
            <span style={{ fontWeight: 600, color: '#6ee7b7', fontSize: 13 }}>
              Stored securely (encrypted at rest)
            </span>
            {previewText && (
              <span className="dktx-hint">
                Fingerprint / preview: <code className="dktx-code">{previewText}</code>
              </span>
            )}
          </div>
          <button
            type="button"
            className="dktx-btn dktx-btn-secondary dktx-btn-sm"
            onClick={handleToggleReplace}
            disabled={disabled}
          >
            Replace secret
          </button>
        </div>
      ) : (
        <>
          <div className="dktx-secret-input-row">
            {multiline ? (
              <textarea
                id={inputId}
                name={name}
                className={`dktx-textarea${revealed ? '' : ' dktx-secret-masked'}`}
                rows={rows}
                value={value}
                onChange={(e) => onChange(e.target.value)}
                placeholder={placeholder ?? bi('Dán khóa bí mật hoặc PEM tại máy', 'Paste secret or PEM private key locally')}
                required={required && !hasExistingSecret}
                disabled={disabled}
                spellCheck={false}
                autoComplete="off"
              />
            ) : (
              <input
                id={inputId}
                name={name}
                type={revealed ? 'text' : 'password'}
                className="dktx-input"
                value={value}
                onChange={(e) => onChange(e.target.value)}
                placeholder={placeholder ?? bi('Nhập bí mật tại máy', 'Enter secret locally')}
                required={required && !hasExistingSecret}
                disabled={disabled}
                autoComplete={autoComplete}
                spellCheck={false}
              />
            )}
          </div>

          <div className="dktx-secret-actions">
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
              <button
                type="button"
                className="dktx-btn dktx-btn-ghost dktx-btn-sm"
                onClick={() => setRevealed((prev) => !prev)}
                disabled={disabled}
              >
                {revealed ? bi('Ẩn', 'Mask') : bi('Hiện tại máy', 'Reveal locally')}
              </button>

              {allowFileUpload && (
                <label className="dktx-file-label">
                  <span aria-hidden="true">&#128196;</span>
                  <span>{bi('Chọn file .pem', 'Load .pem file')}</span>
                  <input
                    type="file"
                    accept={accept}
                    disabled={disabled}
                    onChange={(e) => void handleFileChange(e)}
                  />
                </label>
              )}

              {value.length > 0 && (
                <button
                  type="button"
                  className="dktx-btn dktx-btn-ghost dktx-btn-sm"
                  onClick={() => {
                    onChange('');
                    setFileStatus(null);
                  }}
                  disabled={disabled}
                >
                  {bi('Xóa', 'Clear')}
                </button>
              )}
            </div>

            {hasExistingSecret && (
              <button
                type="button"
                className="dktx-btn dktx-btn-ghost dktx-btn-sm"
                onClick={handleCancelReplace}
                disabled={disabled}
              >
                {bi('Hủy thay đổi', 'Cancel replace')}
              </button>
            )}
          </div>

          {fileStatus && <div className="dktx-hint" style={{ color: '#6ee7b7' }}>{fileStatus}</div>}
          {fileError && <div className="dktx-hint" style={{ color: '#fca5a5' }}>{fileError}</div>}
        </>
      )}
    </div>
  );
}
