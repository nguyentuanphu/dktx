import type { VpsInstance } from '@dktx/shared';

export type SimpleOsKind = 'windows' | 'ubuntu' | 'linux_other';

/**
 * Auto-selects `"Windows" / "Ubuntu" / "Linux khác"` from known Oracle image / OS metadata.
 */
export function detectOsKindFromInstance(
  instance?: Pick<VpsInstance, 'osType' | 'osName' | 'sshUsername'> | null,
): SimpleOsKind {
  if (!instance) return 'ubuntu';
  if (instance.osType === 'windows' || instance.osName?.toLowerCase().includes('windows')) {
    return 'windows';
  }
  const osLower = (instance.osName ?? '').toLowerCase();
  if (osLower.includes('ubuntu') || instance.sshUsername?.trim().toLowerCase() === 'ubuntu') {
    return 'ubuntu';
  }
  if (
    osLower.includes('oracle') ||
    osLower.includes('rocky') ||
    osLower.includes('centos') ||
    osLower.includes('alma') ||
    osLower.includes('debian') ||
    osLower.includes('fedora') ||
    instance.sshUsername?.trim().toLowerCase() === 'opc'
  ) {
    return 'linux_other';
  }
  return instance.osType === 'linux' ? 'ubuntu' : 'linux_other';
}

export function getOsKindLabel(kind: SimpleOsKind, lang: 'vi' | 'en'): string {
  if (kind === 'windows') return 'Windows';
  if (kind === 'ubuntu') return 'Ubuntu';
  return lang === 'vi' ? 'Linux khác (Oracle Linux / Debian…)' : 'Other Linux (Oracle Linux / Debian…)';
}

export function getDefaultUsernameForOsKind(kind: SimpleOsKind): string {
  if (kind === 'windows') return 'Administrator';
  if (kind === 'ubuntu') return 'ubuntu';
  return 'opc';
}
