import { useMemo } from 'react';
import {
  groupOciRegionsForSelect,
  isOutsideHomeRegion,
  type OciApiRegionEntry,
  type OciRegionDisplayEntry,
} from '@dktx/shared';
import { useSimpleMode } from '../context/SimpleModeContext';

export interface OciRegionSelectProps {
  id?: string;
  value: string;
  onChange: (regionId: string) => void;
  apiRegions?: readonly OciApiRegionEntry[];
  pregrouped?: {
    asiaPacific: OciRegionDisplayEntry[];
    other: OciRegionDisplayEntry[];
  };
  homeRegion?: string | null;
  disabled?: boolean;
  showFreeTierExplanation?: boolean;
}

/**
 * OCI Region dropdown sourced from official `oci-common` SDK + live `/20160918/regions`,
 * listing Asia-Pacific regions first and grouping remaining commercial regions under "Khu vực khác".
 */
export function OciRegionSelect({
  id,
  value,
  onChange,
  apiRegions,
  pregrouped,
  homeRegion,
  disabled = false,
  showFreeTierExplanation = false,
}: OciRegionSelectProps) {
  const { lang, bi } = useSimpleMode();

  const grouped = useMemo(
    () => pregrouped ?? groupOciRegionsForSelect(apiRegions),
    [pregrouped, apiRegions],
  );

  const normalizedHome = homeRegion?.trim().toLowerCase() ?? '';
  const outsideHome = Boolean(normalizedHome && isOutsideHomeRegion(value, normalizedHome));

  const formatOptionLabel = (item: OciRegionDisplayEntry): string => {
    const base = lang === 'vi' ? item.labelVi : item.labelEn;
    if (normalizedHome && item.id === normalizedHome) {
      return `${base} — ★ ${bi('Khu vực gốc', 'Home Region')}`;
    }
    return base;
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
      <select
        id={id}
        className="dktx-input"
        value={value}
        disabled={disabled}
        onChange={(e) => onChange(e.target.value)}
      >
        <optgroup label={bi('Châu Á - Thái Bình Dương (Ưu tiên)', 'Asia-Pacific')}>
          {grouped.asiaPacific.map((region) => (
            <option key={region.id} value={region.id}>
              {formatOptionLabel(region)}
            </option>
          ))}
        </optgroup>
        <optgroup label={bi('Khu vực khác', 'Other regions')}>
          {grouped.other.map((region) => (
            <option key={region.id} value={region.id}>
              {formatOptionLabel(region)}
            </option>
          ))}
        </optgroup>
      </select>

      {showFreeTierExplanation && (
        <div className="dktx-hint">
          {bi(
            'Mẹo: Gói Miễn phí (Always Free) của Oracle gắn cố định với Khu vực gốc (Home Region) lúc tạo tài khoản.',
            'Tip: Oracle Always Free machines belong to the account Home Region set at sign-up.',
          )}
        </div>
      )}

      {outsideHome && (
        <div className="sm-impact-box" role="note">
          ⚠{' '}
          {bi(
            `Khu vực bạn chọn đang khác với Khu vực gốc (${normalizedHome}). Máy miễn phí của Oracle gắn với Khu vực gốc — tạo hoặc dùng thêm ở ngoài có thể bị tính phí.`,
            `Selected region differs from your Home Region (${normalizedHome}). Always Free compute is tied to the Home Region — actions outside it may incur charges.`,
          )}
        </div>
      )}
    </div>
  );
}

export interface MonitoredRegionsPickerProps {
  selectedRegions: string[];
  homeRegion: string;
  subscribedRegions?: string[];
  onChange: (nextRegions: string[]) => void;
  apiRegions?: readonly OciApiRegionEntry[];
  pregrouped?: {
    asiaPacific: OciRegionDisplayEntry[];
    other: OciRegionDisplayEntry[];
  };
}

/**
 * Multi-region selector for one Oracle account (e.g. monitoring both Singapore & Sydney),
 * marking Home Region and subscribed regions clearly.
 */
export function MonitoredRegionsPicker({
  selectedRegions,
  homeRegion,
  subscribedRegions = [],
  onChange,
  apiRegions,
  pregrouped,
}: MonitoredRegionsPickerProps) {
  const { lang, bi } = useSimpleMode();
  const grouped = useMemo(
    () => pregrouped ?? groupOciRegionsForSelect(apiRegions),
    [pregrouped, apiRegions],
  );

  const normalizedHome = homeRegion.trim().toLowerCase();
  const selectedSet = new Set(selectedRegions.map((r) => r.trim().toLowerCase()));
  const subscribedSet = new Set(subscribedRegions.map((r) => r.trim().toLowerCase()));

  const toggleRegion = (regionId: string) => {
    const clean = regionId.toLowerCase();
    if (clean === normalizedHome) return; // Home region always monitored.
    const next = new Set(selectedSet);
    if (next.has(clean)) {
      next.delete(clean);
    } else {
      next.add(clean);
    }
    if (normalizedHome) next.add(normalizedHome);
    onChange(Array.from(next));
  };

  const renderGroup = (title: string, items: OciRegionDisplayEntry[]) => (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
      <div className="dktx-hint" style={{ fontWeight: 700, color: 'var(--text-primary)' }}>
        {title}
      </div>
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fill, minmax(210px, 1fr))',
          gap: 6,
        }}
      >
        {items.map((item) => {
          const isHome = item.id === normalizedHome;
          const isSubscribed = subscribedSet.has(item.id);
          const checked = isHome || selectedSet.has(item.id);
          return (
            <label
              key={item.id}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: 8,
                padding: '7px 9px',
                borderRadius: 9,
                border: `1px solid ${checked ? 'rgba(56, 189, 248, 0.45)' : 'var(--border-subtle)'}`,
                background: checked ? 'rgba(56, 189, 248, 0.08)' : 'var(--bg-input)',
                cursor: isHome ? 'default' : 'pointer',
                fontSize: 12.5,
              }}
            >
              <input
                type="checkbox"
                checked={checked}
                disabled={isHome}
                onChange={() => toggleRegion(item.id)}
              />
              <span style={{ flex: 1, minWidth: 0 }}>
                {lang === 'vi' ? item.labelVi : item.labelEn}
              </span>
              {isHome && (
                <span className="dktx-badge dktx-badge-ok" style={{ fontSize: 10 }}>
                  {bi('Gốc', 'Home')}
                </span>
              )}
              {!isHome && isSubscribed && (
                <span className="dktx-badge dktx-badge-info" style={{ fontSize: 10 }}>
                  {bi('Đã bật', 'Subscribed')}
                </span>
              )}
            </label>
          );
        })}
      </div>
    </div>
  );

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
      {renderGroup(bi('Châu Á - Thái Bình Dương', 'Asia-Pacific'), grouped.asiaPacific)}
      <details>
        <summary style={{ cursor: 'pointer', fontSize: 12.5, color: 'var(--text-secondary)' }}>
          {bi(
            `Khu vực khác (${grouped.other.length} vùng)`,
            `Other regions (${grouped.other.length})`,
          )}
        </summary>
        <div style={{ marginTop: 8 }}>
          {renderGroup(bi('Khu vực khác', 'Other regions'), grouped.other)}
        </div>
      </details>
    </div>
  );
}
