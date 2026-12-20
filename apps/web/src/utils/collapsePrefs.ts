export interface SimpleStorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

const PREFIX = 'dktx.ui.collapse.';
const USED_PREFIX = 'dktx.ui.used.';

function getSafeStorage(storage?: SimpleStorageLike | null): SimpleStorageLike | null {
  if (storage !== undefined) return storage;
  try {
    return typeof window !== 'undefined' && window.localStorage ? window.localStorage : null;
  } catch {
    return null;
  }
}

export function hasExplicitCollapsePref(
  id: string,
  storage?: SimpleStorageLike | null,
): boolean {
  const store = getSafeStorage(storage);
  if (!store) return false;
  try {
    const raw = store.getItem(`${PREFIX}${id}`);
    return raw === '1' || raw === 'true' || raw === '0' || raw === 'false';
  } catch {
    return false;
  }
}

export function readCollapsePref(
  id: string,
  defaultExpanded = false,
  storage?: SimpleStorageLike | null,
): boolean {
  const store = getSafeStorage(storage);
  if (!store) return defaultExpanded;
  try {
    const raw = store.getItem(`${PREFIX}${id}`);
    if (raw === '1' || raw === 'true') return true;
    if (raw === '0' || raw === 'false') return false;
    return defaultExpanded;
  } catch {
    return defaultExpanded;
  }
}

export function writeCollapsePref(
  id: string,
  expanded: boolean,
  storage?: SimpleStorageLike | null,
): void {
  const store = getSafeStorage(storage);
  if (!store) return;
  try {
    store.setItem(`${PREFIX}${id}`, expanded ? '1' : '0');
  } catch {
    // Ignore storage quota / private mode restrictions cleanly.
  }
}

export function hasGuideBeenUsed(id: string, storage?: SimpleStorageLike | null): boolean {
  const store = getSafeStorage(storage);
  if (!store) return false;
  try {
    return store.getItem(`${USED_PREFIX}${id}`) === '1';
  } catch {
    return false;
  }
}

export function markGuideUsed(id: string, storage?: SimpleStorageLike | null): void {
  const store = getSafeStorage(storage);
  if (!store) return;
  try {
    store.setItem(`${USED_PREFIX}${id}`, '1');
  } catch {
    // Ignore storage quota restrictions cleanly.
  }
}
