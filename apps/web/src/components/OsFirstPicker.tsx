import { useState } from 'react';
import { useSimpleMode } from '../context/SimpleModeContext';
import { getOsKindLabel, type SimpleOsKind } from '../utils/osSelection';

export interface OsFirstPickerProps {
  value: SimpleOsKind;
  onChange: (next: SimpleOsKind) => void;
  autoDetected?: boolean;
  initialOpen?: boolean;
}

/**
 * Asks `"Máy này chạy gì? Windows / Ubuntu / Linux khác"` upfront, auto-selecting from known
 * Oracle image metadata with a 1-tap `"Đổi"` link so non-applicable OS instructions stay hidden.
 */
export function OsFirstPicker({
  value,
  onChange,
  autoDetected = false,
  initialOpen = false,
}: OsFirstPickerProps) {
  const { lang, bi } = useSimpleMode();
  const [editing, setEditing] = useState(initialOpen);

  const icon = value === 'windows' ? '🪟' : value === 'ubuntu' ? '🐧' : '⚙️';

  return (
    <div className="sm-os-picker">
      <div className="sm-os-picker-top">
        <div style={{ minWidth: 0 }}>
          <div style={{ fontSize: 12.5, color: 'var(--text-secondary)', fontWeight: 700 }}>
            {bi('Máy này chạy gì?', 'Which OS does this machine run?')}
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 6, marginTop: 4 }}>
            <strong style={{ fontSize: 14.5 }}>
              {icon} {getOsKindLabel(value, lang)}
            </strong>
            {autoDetected && (
              <span className="dktx-badge dktx-badge-info" style={{ fontSize: 11 }}>
                {bi('Tự nhận từ ảnh Oracle', 'Auto-selected from Oracle image')}
              </span>
            )}
          </div>
        </div>
        <button
          type="button"
          className="sm-chip-btn"
          onClick={() => setEditing((v) => !v)}
        >
          {editing ? bi('Xong', 'Done') : bi('Đổi', 'Change')}
        </button>
      </div>

      {editing && (
        <div className="sm-btn-grid-3" role="radiogroup" aria-label={bi('Chọn hệ điều hành', 'Select OS')}>
          {(
            [
              { key: 'windows', label: '🪟 Windows' },
              { key: 'ubuntu', label: '🐧 Ubuntu' },
              {
                key: 'linux_other',
                label: bi('⚙️ Linux khác', '⚙️ Other Linux'),
              },
            ] as const
          ).map((item) => {
            const active = value === item.key;
            return (
              <button
                key={item.key}
                type="button"
                role="radio"
                aria-checked={active}
                className={`sm-chip-btn${active ? ' active' : ''}`}
                style={{ width: '100%' }}
                onClick={() => {
                  onChange(item.key);
                  setEditing(false);
                }}
              >
                {item.label}
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}
