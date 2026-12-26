import type { AppTab } from '../api/client.js';

export interface OnboardingNoticeInput {
  hasComputer: boolean;
  twoFactorMissing: boolean;
  activeTab: AppTab;
  updateAvailable: boolean;
  activeAlertsCount: number;
  criticalAlertsCount: number;
}

export interface OnboardingNoticeState {
  /** Single-line 2FA prompt shown only after at least one computer is connected. */
  showTwoFactorBanner: boolean;
  /** HVR update notice lives inside the hamburger menu with a small indicator dot. */
  showUpdateInMenu: boolean;
  /** Alerts badge is deferred while no computer is connected unless a critical alert exists. */
  showAlertsBadge: boolean;
}

/**
 * Derive first-5-minutes onboarding visibility so new users with 0 computers see
 * only the pairing flow, while users with a computer see a single 2FA line and
 * the update notice tucked inside the menu.
 */
export function deriveOnboardingNotices(input: OnboardingNoticeInput): OnboardingNoticeState {
  return {
    showTwoFactorBanner: input.hasComputer && input.twoFactorMissing && input.activeTab !== 'security',
    showUpdateInMenu: input.updateAvailable,
    showAlertsBadge: input.activeAlertsCount > 0 && (input.hasComputer || input.criticalAlertsCount > 0),
  };
}
