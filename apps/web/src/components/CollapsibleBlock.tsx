import { useEffect, useRef, useState, type ReactNode } from 'react';
import { useSimpleMode } from '../context/SimpleModeContext';
import {
  hasExplicitCollapsePref,
  readCollapsePref,
  writeCollapsePref,
} from '../utils/collapsePrefs';

export interface CollapsibleBlockProps {
  storageKey: string;
  summary: string;
  badgeText?: string;
  badgeClass?: string;
  defaultExpanded?: boolean;
  children: ReactNode;
}

/**
 * Collapses long or wide technical/policy/region/guide blocks by default into a 1-line summary
 * plus `"Xem thêm / Thu gọn"` toggle, remembering the choice per device in `localStorage`.
 */
export function CollapsibleBlock({
  storageKey,
  summary,
  badgeText,
  badgeClass = 'dktx-badge dktx-badge-neutral',
  defaultExpanded = false,
  children,
}: CollapsibleBlockProps) {
  const { bi } = useSimpleMode();
  const [expanded, setExpanded] = useState<boolean>(() =>
    readCollapsePref(storageKey, defaultExpanded),
  );
  const userToggledKeyRef = useRef<string | null>(null);

  useEffect(() => {
    if (hasExplicitCollapsePref(storageKey)) {
      setExpanded(readCollapsePref(storageKey, defaultExpanded));
      return;
    }
    if (userToggledKeyRef.current !== storageKey) {
      setExpanded(defaultExpanded);
    }
  }, [storageKey, defaultExpanded]);

  const toggle = () => {
    userToggledKeyRef.current = storageKey;
    setExpanded((prev) => {
      const next = !prev;
      writeCollapsePref(storageKey, next);
      return next;
    });
  };

  return (
    <div className="sm-collapse-box">
      <div className="sm-collapse-head">
        <div className="sm-collapse-summary-wrap">
          {badgeText && (
            <span className={badgeClass} style={{ flexShrink: 0 }}>
              {badgeText}
            </span>
          )}
          <span className="sm-collapse-summary">{summary}</span>
        </div>
        <button
          type="button"
          className="sm-chip-btn"
          aria-expanded={expanded}
          onClick={toggle}
        >
          {expanded ? bi('Thu gọn ▲', 'Collapse ▲') : bi('Xem thêm ▼', 'Show more ▼')}
        </button>
      </div>
      {expanded && <div className="sm-collapse-body">{children}</div>}
    </div>
  );
}
