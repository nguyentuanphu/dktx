import { useState } from 'react';
import { useSimpleMode } from '../context/SimpleModeContext';
import { translatePlainError } from '../utils/plainErrors';

export function HelpButton({
  open,
  onToggle,
  ariaLabel,
}: {
  open: boolean;
  onToggle: () => void;
  ariaLabel?: string;
}) {
  const { bi } = useSimpleMode();
  return (
    <button
      type="button"
      className={`sm-help-btn${open ? ' open' : ''}`}
      onClick={onToggle}
      aria-expanded={open}
      aria-label={ariaLabel ?? bi('Giải thích nhanh', 'Quick help')}
      title={bi('Bấm để xem giải thích dễ hiểu', 'Tap for plain explanation')}
    >
      ?
    </button>
  );
}

export function HelpBox({
  open,
  viText,
  enText,
}: {
  open: boolean;
  viText: string;
  enText: string;
}) {
  const { bi } = useSimpleMode();
  if (!open) return null;
  return (
    <div className="sm-help-box" role="note">
      <strong>{bi('Giải thích nhanh: ', 'Quick guide: ')}</strong>
      {bi(viText, enText)}
    </div>
  );
}

export function PlainErrorAlert({
  error,
  onRetry,
  onDismiss,
}: {
  error: unknown;
  onRetry?: () => void;
  onDismiss?: () => void;
}) {
  const { lang, simpleMode, bi } = useSimpleMode();
  const [showTech, setShowTech] = useState(false);

  if (!error) return null;
  const info = translatePlainError(error, lang);

  return (
    <div className="sm-plain-alert" role="alert">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
        <span className="dktx-badge dktx-badge-danger">{bi('Cần kiểm tra', 'Needs attention')}</span>
        {onDismiss && (
          <button
            type="button"
            className="dktx-btn dktx-btn-ghost dktx-btn-sm"
            onClick={onDismiss}
          >
            {bi('Đóng', 'Close')}
          </button>
        )}
      </div>
      <h3 className="sm-plain-alert-title">{info.title}</h3>
      <p className="sm-plain-alert-desc">{info.summary}</p>
      <ul className="sm-checklist">
        {info.steps.map((step) => (
          <li key={step}>{step}</li>
        ))}
      </ul>
      <div className="sm-btn-row">
        {onRetry && (
          <button type="button" className="dktx-btn dktx-btn-primary" onClick={onRetry}>
            {bi('Thử lại ngay', 'Try again')}
          </button>
        )}
        {!simpleMode && info.technical && (
          <button
            type="button"
            className="dktx-btn dktx-btn-ghost dktx-btn-sm"
            onClick={() => setShowTech((v) => !v)}
          >
            {showTech ? bi('Ẩn chi tiết kỹ thuật', 'Hide technical info') : bi('Xem chi tiết kỹ thuật', 'Show technical details')}
          </button>
        )}
      </div>
      {!simpleMode && showTech && info.technical && (
        <pre className="sm-code-box" style={{ marginTop: 8 }}>{info.technical}</pre>
      )}
    </div>
  );
}
