import { test } from 'node:test';
import assert from 'node:assert/strict';
import { deriveOnboardingNotices } from '../src/utils/onboardingNotices.js';

test('deriveOnboardingNotices defers 2FA banner, update banner, and non-critical alert badge when 0 computers', () => {
  const state = deriveOnboardingNotices({
    hasComputer: false,
    twoFactorMissing: true,
    activeTab: 'dashboard',
    updateAvailable: true,
    activeAlertsCount: 1,
    criticalAlertsCount: 0,
  });

  assert.equal(state.showTwoFactorBanner, false);
  assert.equal(state.showUpdateInMenu, true);
  assert.equal(state.showAlertsBadge, false);
});

test('deriveOnboardingNotices shows single-line 2FA banner and keeps update in menu once a computer exists', () => {
  const state = deriveOnboardingNotices({
    hasComputer: true,
    twoFactorMissing: true,
    activeTab: 'dashboard',
    updateAvailable: true,
    activeAlertsCount: 1,
    criticalAlertsCount: 1,
  });

  assert.equal(state.showTwoFactorBanner, true);
  assert.equal(state.showUpdateInMenu, true);
  assert.equal(state.showAlertsBadge, true);
});

test('deriveOnboardingNotices hides 2FA banner on security tab or when 2FA is already enabled', () => {
  assert.equal(
    deriveOnboardingNotices({
      hasComputer: true,
      twoFactorMissing: true,
      activeTab: 'security',
      updateAvailable: false,
      activeAlertsCount: 0,
      criticalAlertsCount: 0,
    }).showTwoFactorBanner,
    false,
  );
  assert.equal(
    deriveOnboardingNotices({
      hasComputer: true,
      twoFactorMissing: false,
      activeTab: 'dashboard',
      updateAvailable: false,
      activeAlertsCount: 0,
      criticalAlertsCount: 0,
    }).showTwoFactorBanner,
    false,
  );
});
