import type { HnmoLinkSummary } from '@dktx/shared';

export interface CrashRecoveryDisplay {
  bridgeOffline: boolean;
  showStartButton: boolean;
  messageEn: string | null;
  messageVi: string | null;
}

/**
 * Determines whether the HNMO launcher bridge is reachable enough for a remote
 * "Start HNMO" button to work, or if the launcher itself is offline.
 */
export function getCrashRecoveryDisplay(link: HnmoLinkSummary | null): CrashRecoveryDisplay {
  if (!link) {
    return { bridgeOffline: false, showStartButton: false, messageEn: null, messageVi: null };
  }
  const hasBridgeError = typeof link.lastError === 'string' && link.lastError.trim().length > 0;
  const crashed = Boolean(link.lastStatus?.crashState?.crashed);

  if (hasBridgeError) {
    return {
      bridgeOffline: true,
      showStartButton: false,
      messageEn: "HNMO isn't running on that computer, start it there.",
      messageVi: 'HNMO hiện không chạy trên máy đó, hãy mở HNMO trực tiếp trên máy chủ.',
    };
  }

  if (crashed) {
    return {
      bridgeOffline: false,
      showStartButton: true,
      messageEn:
        link.lastStatus?.crashState?.messageEn ||
        'HNMO process stopped.',
      messageVi:
        link.lastStatus?.crashState?.messageVi ||
        'Dịch vụ HNMO đã dừng.',
    };
  }

  return { bridgeOffline: false, showStartButton: false, messageEn: null, messageVi: null };
}
