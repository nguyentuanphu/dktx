export type HvrThemeId = 'green' | 'blue' | 'gold' | 'red' | 'violet';

export const DEFAULT_HVR_THEME: HvrThemeId = 'green';

export interface HvrThemeTokens {
  '--bg-root': string;
  '--bg-surface': string;
  '--bg-surface-elevated': string;
  '--bg-surface-hover': string;
  '--bg-input': string;
  '--border-subtle': string;
  '--border-strong': string;
  '--text-primary': string;
  '--text-secondary': string;
  '--text-muted': string;
  '--accent': string;
  '--accent-hover': string;
  '--accent-soft': string;
  '--btn-bg': string;
  '--btn-border': string;
  '--success': string;
  '--success-soft': string;
  '--warning': string;
  '--warning-soft': string;
  '--danger': string;
  '--danger-soft': string;
}

export interface HvrThemePreset {
  id: HvrThemeId;
  labelVi: string;
  labelEn: string;
  swatchHex: string;
  tokens: HvrThemeTokens;
}

/**
 * Shared warning & danger colors kept constant across all themes.
 */
const SHARED_ALERT_TOKENS = {
  '--success': '#9ed6ae',
  '--success-soft': '#24372b',
  '--warning': '#f1c67e',
  '--warning-soft': '#3a2f21',
  '--danger': '#f5a68f',
  '--danger-soft': '#3c2923',
} as const;

export const HVR_THEMES: Record<HvrThemeId, HvrThemePreset> = {
  green: {
    id: 'green',
    labelVi: 'Xanh rêu (Mặc định)',
    labelEn: 'Green (Default)',
    swatchHex: '#9ed6ae',
    tokens: {
      '--bg-root': '#111613',
      '--bg-surface': '#191f1b',
      '--bg-surface-elevated': '#1d251f',
      '--bg-surface-hover': '#24372b',
      '--bg-input': '#141a16',
      '--border-subtle': '#303b32',
      '--border-strong': '#6f8a77',
      '--text-primary': '#edf1e9',
      '--text-secondary': '#a3b1a6',
      '--text-muted': '#8f9e92',
      '--accent': '#9ed6ae',
      '--accent-hover': '#b4e3c1',
      '--accent-soft': '#24372b',
      '--btn-bg': '#37483c',
      '--btn-border': '#6f8a77',
      ...SHARED_ALERT_TOKENS,
    },
  },
  blue: {
    id: 'blue',
    labelVi: 'Xanh dương',
    labelEn: 'Blue',
    swatchHex: '#7dd3fc',
    tokens: {
      '--bg-root': '#070b12',
      '--bg-surface': '#0e1624',
      '--bg-surface-elevated': '#142033',
      '--bg-surface-hover': '#1b2b44',
      '--bg-input': '#09101b',
      '--border-subtle': '#273549',
      '--border-strong': '#5b7aa6',
      '--text-primary': '#f1f5f9',
      '--text-secondary': '#a5b4c8',
      '--text-muted': '#8fa1b8',
      '--accent': '#7dd3fc',
      '--accent-hover': '#bae6fd',
      '--accent-soft': '#162942',
      '--btn-bg': '#1e3552',
      '--btn-border': '#5b7aa6',
      ...SHARED_ALERT_TOKENS,
    },
  },
  gold: {
    id: 'gold',
    labelVi: 'Vàng đồng',
    labelEn: 'Gold',
    swatchHex: '#fef08a',
    tokens: {
      '--bg-root': '#15130f',
      '--bg-surface': '#1e1b15',
      '--bg-surface-elevated': '#252119',
      '--bg-surface-hover': '#332c20',
      '--bg-input': '#171410',
      '--border-subtle': '#3a3326',
      '--border-strong': '#8b7752',
      '--text-primary': '#f4efe6',
      '--text-secondary': '#bdb29f',
      '--text-muted': '#a79b87',
      '--accent': '#fef08a',
      '--accent-hover': '#fef9c3',
      '--accent-soft': '#332919',
      '--btn-bg': '#433826',
      '--btn-border': '#8b7752',
      ...SHARED_ALERT_TOKENS,
    },
  },
  red: {
    id: 'red',
    labelVi: 'Đỏ hoa hồng',
    labelEn: 'Red',
    swatchHex: '#f49bb4',
    tokens: {
      '--bg-root': '#161111',
      '--bg-surface': '#201818',
      '--bg-surface-elevated': '#271e1e',
      '--bg-surface-hover': '#352525',
      '--bg-input': '#191313',
      '--border-subtle': '#3d2c2c',
      '--border-strong': '#8f6666',
      '--text-primary': '#f4eceb',
      '--text-secondary': '#c0aaaa',
      '--text-muted': '#aa9494',
      '--accent': '#f49bb4',
      '--accent-hover': '#f9bccd',
      '--accent-soft': '#36211d',
      '--btn-bg': '#472d2a',
      '--btn-border': '#8f6666',
      ...SHARED_ALERT_TOKENS,
    },
  },
  violet: {
    id: 'violet',
    labelVi: 'Tím',
    labelEn: 'Violet',
    swatchHex: '#c4b5fd',
    tokens: {
      '--bg-root': '#121018',
      '--bg-surface': '#1a1724',
      '--bg-surface-elevated': '#211d2e',
      '--bg-surface-hover': '#2d2640',
      '--bg-input': '#14111c',
      '--border-subtle': '#352e4a',
      '--border-strong': '#7b6da6',
      '--text-primary': '#f0edf7',
      '--text-secondary': '#b5acc9',
      '--text-muted': '#9f96b6',
      '--accent': '#c4b5fd',
      '--accent-hover': '#ddd6fe',
      '--accent-soft': '#282040',
      '--btn-bg': '#362d52',
      '--btn-border': '#7b6da6',
      ...SHARED_ALERT_TOKENS,
    },
  },
};

export const HVR_THEME_LIST: HvrThemePreset[] = [
  HVR_THEMES.green,
  HVR_THEMES.blue,
  HVR_THEMES.gold,
  HVR_THEMES.red,
  HVR_THEMES.violet,
];

export function isHvrThemeId(value: unknown): value is HvrThemeId {
  return typeof value === 'string' && Object.prototype.hasOwnProperty.call(HVR_THEMES, value);
}

/**
 * Optional brand color overlay applied over the active theme (contrast-adjusted in follow-up PR).
 */
export interface HvrBrandOverlay {
  accent?: string | null;
  background?: string | null;
  surface?: string | null;
  text?: string | null;
}

/**
 * Interface for syncing theme preference and optional brand overlay per user
 * (and with paired HNMO launcher when connected).
 */
export interface HvrThemeSyncAdapter {
  readTheme: (userId?: string | null) => HvrThemeId;
  writeTheme: (theme: HvrThemeId, userId?: string | null) => void;
  readBrandOverlay?: (userId?: string | null) => HvrBrandOverlay | null;
}

const THEME_STORAGE_PREFIX = 'dktx.ui.theme';

function themeStorageKey(userId?: string | null): string {
  const clean = typeof userId === 'string' ? userId.trim() : '';
  return clean ? `${THEME_STORAGE_PREFIX}.${clean}` : THEME_STORAGE_PREFIX;
}

export const localThemeSyncAdapter: HvrThemeSyncAdapter = {
  readTheme(userId?: string | null): HvrThemeId {
    if (typeof window === 'undefined') return DEFAULT_HVR_THEME;
    try {
      const scoped = window.localStorage.getItem(themeStorageKey(userId));
      if (isHvrThemeId(scoped)) return scoped;
      const fallback = window.localStorage.getItem(THEME_STORAGE_PREFIX);
      if (isHvrThemeId(fallback)) return fallback;
    } catch {
      // Ignore storage errors cleanly.
    }
    return DEFAULT_HVR_THEME;
  },
  writeTheme(theme: HvrThemeId, userId?: string | null): void {
    if (typeof window === 'undefined') return;
    try {
      window.localStorage.setItem(THEME_STORAGE_PREFIX, theme);
      if (userId && userId.trim()) {
        window.localStorage.setItem(themeStorageKey(userId), theme);
      }
    } catch {
      // Ignore storage errors cleanly.
    }
  },
};

function isHexColor(val: unknown): val is string {
  return typeof val === 'string' && /^#[0-9a-fA-F]{6}$/.test(val.trim());
}

function adjustContrastHex(fgHex: string, bgHex: string, minRatio = 4.5): string {
  if (contrastRatio(fgHex, bgHex) >= minRatio) return fgHex;
  const bgLum = relativeLuminance(bgHex);
  const target: [number, number, number] = bgLum < 0.5 ? [255, 255, 255] : [17, 22, 19];
  const [r, g, b] = parseHexRgb(fgHex);
  for (let step = 1; step <= 20; step += 1) {
    const t = step / 20;
    const nr = Math.round(r + (target[0] - r) * t);
    const ng = Math.round(g + (target[1] - g) * t);
    const nb = Math.round(b + (target[2] - b) * t);
    const candidate = `#${nr.toString(16).padStart(2, '0')}${ng.toString(16).padStart(2, '0')}${nb.toString(16).padStart(2, '0')}`;
    if (contrastRatio(candidate, bgHex) >= minRatio) {
      return candidate;
    }
  }
  return bgLum < 0.5 ? '#ffffff' : '#111613';
}

/**
 * Resolves final theme tokens with an optional host `brandOverlay`.
 * Brand colors win over the selected theme preset, while enforcing >= 4.5:1 WCAG contrast.
 */
export function resolveThemeTokens(
  themeId: HvrThemeId,
  brandOverlay?: HvrBrandOverlay | null,
): HvrThemeTokens {
  const preset = HVR_THEMES[themeId] ?? HVR_THEMES[DEFAULT_HVR_THEME];
  const tokens: HvrThemeTokens = { ...preset.tokens };
  if (!brandOverlay) return tokens;

  if (isHexColor(brandOverlay.background)) {
    tokens['--bg-root'] = brandOverlay.background.trim();
  }
  if (isHexColor(brandOverlay.surface)) {
    tokens['--bg-surface'] = brandOverlay.surface.trim();
    tokens['--bg-surface-elevated'] = brandOverlay.surface.trim();
  }
  if (isHexColor(brandOverlay.text)) {
    tokens['--text-primary'] = brandOverlay.text.trim();
  }
  if (isHexColor(brandOverlay.accent)) {
    tokens['--accent'] = brandOverlay.accent.trim();
  }

  // Enforce >= 4.5:1 contrast for primary text and accent against both root and surface.
  tokens['--text-primary'] = adjustContrastHex(tokens['--text-primary'], tokens['--bg-root'], 4.5);
  tokens['--text-primary'] = adjustContrastHex(tokens['--text-primary'], tokens['--bg-surface'], 4.5);
  tokens['--accent'] = adjustContrastHex(tokens['--accent'], tokens['--bg-root'], 4.5);
  tokens['--accent'] = adjustContrastHex(tokens['--accent'], tokens['--bg-surface'], 4.5);
  return tokens;
}

export function applyThemeToDocument(themeId: HvrThemeId, brandOverlay?: HvrBrandOverlay | null): void {
  if (typeof document === 'undefined') return;
  const preset = HVR_THEMES[themeId] ?? HVR_THEMES[DEFAULT_HVR_THEME];
  const tokens = resolveThemeTokens(themeId, brandOverlay);
  const root = document.documentElement;
  root.dataset.theme = preset.id;
  for (const [varName, value] of Object.entries(tokens)) {
    root.style.setProperty(varName, value);
  }
}

export function hexColorDistance(hexA: string, hexB: string): number {
  const [r1, g1, b1] = parseHexRgb(hexA);
  const [r2, g2, b2] = parseHexRgb(hexB);
  return Math.hypot(r1 - r2, g1 - g2, b1 - b2);
}

function parseHexRgb(hex: string): [number, number, number] {
  const clean = hex.replace(/^#/, '');
  if (clean.length !== 6) {
    throw new Error(`Expected 6-digit hex color, got "${hex}"`);
  }
  return [
    parseInt(clean.slice(0, 2), 16),
    parseInt(clean.slice(2, 4), 16),
    parseInt(clean.slice(4, 6), 16),
  ];
}

export function relativeLuminance(hex: string): number {
  const [r, g, b] = parseHexRgb(hex).map((c) => {
    const s = c / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r! + 0.7152 * g! + 0.0722 * b!;
}

export function contrastRatio(fgHex: string, bgHex: string): number {
  const l1 = relativeLuminance(fgHex);
  const l2 = relativeLuminance(bgHex);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}
