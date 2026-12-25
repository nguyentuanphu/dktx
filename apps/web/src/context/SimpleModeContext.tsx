import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import {
  applyThemeToDocument,
  DEFAULT_HVR_THEME,
  localThemeSyncAdapter,
  type HvrThemeId,
} from '../utils/themes';

export type UiLang = 'vi' | 'en';

const STORAGE_LANG_KEY = 'dktx.ui.lang';
const STORAGE_MODE_KEY = 'dktx.ui.mode';

export interface SimpleModeContextValue {
  lang: UiLang;
  setLang: (next: UiLang) => void;
  toggleLang: () => void;
  simpleMode: boolean;
  setSimpleMode: (next: boolean) => void;
  toggleSimpleMode: () => void;
  theme: HvrThemeId;
  setTheme: (next: HvrThemeId) => void;
  setThemeUserScope: (userId?: string | null) => void;
  bi: (viText: string, enText: string) => string;
}

const SimpleModeContext = createContext<SimpleModeContextValue>({
  lang: 'vi',
  setLang: () => undefined,
  toggleLang: () => undefined,
  simpleMode: true,
  setSimpleMode: () => undefined,
  toggleSimpleMode: () => undefined,
  theme: DEFAULT_HVR_THEME,
  setTheme: () => undefined,
  setThemeUserScope: () => undefined,
  bi: (viText) => viText,
});

function readStoredLang(): UiLang {
  if (typeof window === 'undefined') return 'vi';
  try {
    return window.localStorage.getItem(STORAGE_LANG_KEY) === 'en' ? 'en' : 'vi';
  } catch {
    return 'vi';
  }
}

function readStoredSimpleMode(): boolean {
  if (typeof window === 'undefined') return true;
  try {
    return window.localStorage.getItem(STORAGE_MODE_KEY) !== 'advanced';
  } catch {
    return true;
  }
}

export function SimpleModeProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<UiLang>(readStoredLang);
  const [simpleMode, setSimpleModeState] = useState<boolean>(readStoredSimpleMode);
  const [themeUserId, setThemeUserId] = useState<string | null>(null);
  const [theme, setThemeState] = useState<HvrThemeId>(() => localThemeSyncAdapter.readTheme(null));

  useEffect(() => {
    applyThemeToDocument(theme);
  }, [theme]);

  const setTheme = useCallback(
    (next: HvrThemeId) => {
      setThemeState(next);
      localThemeSyncAdapter.writeTheme(next, themeUserId);
    },
    [themeUserId],
  );

  const setThemeUserScope = useCallback((userId?: string | null) => {
    const clean = typeof userId === 'string' && userId.trim() ? userId.trim() : null;
    setThemeUserId(clean);
    setThemeState(localThemeSyncAdapter.readTheme(clean));
  }, []);

  const setLang = useCallback((next: UiLang) => {
    setLangState(next);
    if (typeof window !== 'undefined') {
      try {
        window.localStorage.setItem(STORAGE_LANG_KEY, next);
      } catch {
        // Ignore storage quota errors cleanly.
      }
    }
  }, []);

  const toggleLang = useCallback(() => {
    setLang(lang === 'vi' ? 'en' : 'vi');
  }, [lang, setLang]);

  const setSimpleMode = useCallback((next: boolean) => {
    setSimpleModeState(next);
    if (typeof window !== 'undefined') {
      try {
        window.localStorage.setItem(STORAGE_MODE_KEY, next ? 'simple' : 'advanced');
      } catch {
        // Ignore storage quota errors cleanly.
      }
    }
  }, []);

  const toggleSimpleMode = useCallback(() => {
    setSimpleMode(!simpleMode);
  }, [simpleMode, setSimpleMode]);

  const bi = useCallback(
    (viText: string, enText: string) => (lang === 'vi' ? viText : enText),
    [lang],
  );

  const value = useMemo(
    () => ({
      lang,
      setLang,
      toggleLang,
      simpleMode,
      setSimpleMode,
      toggleSimpleMode,
      theme,
      setTheme,
      setThemeUserScope,
      bi,
    }),
    [lang, setLang, toggleLang, simpleMode, setSimpleMode, toggleSimpleMode, theme, setTheme, setThemeUserScope, bi],
  );

  return <SimpleModeContext.Provider value={value}>{children}</SimpleModeContext.Provider>;
}

export function useSimpleMode(): SimpleModeContextValue {
  return useContext(SimpleModeContext);
}
