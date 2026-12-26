import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { HnmoControlStatus, HnmoLinkSummary } from '@dktx/shared';
import {
  formatHnmoUpdateAvailabilityLabel,
  getCrashRecoveryDisplay,
  hasHnmoUpdateTimedOut,
  isHnmoUpdateDone,
  isHnmoUpdateFailedState,
  shouldApplyUpdateCheckResponse,
  translateHnmoUpdateRefusal,
} from '../src/utils/hnmoHelpers.js';

function makeLink(overrides: Partial<HnmoLinkSummary> = {}): HnmoLinkSummary {
  return {
    instanceId: 'inst-1',
    bridgeBaseUrl: 'http://100.64.0.10:8080',
    hasHostToken: true,
    enabled: true,
    lastStatus: null,
    lastPolledAt: null,
    lastError: null,
    ...overrides,
  };
}

test('getCrashRecoveryDisplay hides Start button and shows offline message when bridge is unreachable', () => {
  const display = getCrashRecoveryDisplay(
    makeLink({
      lastError: 'connect ECONNREFUSED 100.64.0.10:8080',
      lastStatus: {
        apiVersion: 'v2',
        healthy: false,
        crashState: { crashed: true, messageEn: 'Crashed' },
      } as unknown as HnmoControlStatus,
    }),
  );

  assert.equal(display.bridgeOffline, true);
  assert.equal(display.showStartButton, false);
  assert.match(display.messageEn ?? '', /HNMO isn't running on that computer, start it there/i);
});

test('getCrashRecoveryDisplay shows Start button when bridge is alive and child process crashed', () => {
  const display = getCrashRecoveryDisplay(
    makeLink({
      lastError: null,
      lastStatus: {
        apiVersion: 'v2',
        healthy: false,
        crashState: { crashed: true, messageEn: 'GameServer stopped' },
      } as unknown as HnmoControlStatus,
    }),
  );

  assert.equal(display.bridgeOffline, false);
  assert.equal(display.showStartButton, true);
  assert.equal(display.messageEn, 'GameServer stopped');
});

test('formatHnmoUpdateAvailabilityLabel formats 1.0.8->1.0.9, up-to-date, and unsupported', () => {
  assert.equal(
    formatHnmoUpdateAvailabilityLabel(
      { available: true, currentVersion: '1.0.8', targetVersion: '1.0.9', state: 'idle', percent: 0 },
      'en',
    ),
    'HNMO 1.0.8, newest 1.0.9',
  );
  assert.equal(
    formatHnmoUpdateAvailabilityLabel(
      { available: true, currentVersion: '1.0.8', targetVersion: '1.0.9', state: 'idle', percent: 0 },
      'vi',
    ),
    'HNMO 1.0.8, mới nhất 1.0.9',
  );
  assert.match(
    formatHnmoUpdateAvailabilityLabel(
      { available: false, currentVersion: '1.0.9', targetVersion: null, state: 'idle', percent: 0 },
      'en',
    ),
    /HNMO is up to date \(1\.0\.9\)/,
  );
  assert.match(
    formatHnmoUpdateAvailabilityLabel(
      { available: false, unsupported: true, currentVersion: '1.0.8', targetVersion: null, state: 'unsupported', percent: 0 },
      'vi',
    ),
    /1\.0\.8.*1\.0\.9/,
  );
});

test('translateHnmoUpdateRefusal maps locked, backup/restore, and already-updating in EN and VI', () => {
  const lockedEn = translateHnmoUpdateRefusal({ bridgeErrorCode: 'locked' }, 'en');
  const lockedVi = translateHnmoUpdateRefusal({ bridgeErrorCode: 'locked' }, 'vi');
  assert.match(lockedEn.message, /locked/i);
  assert.match(lockedVi.message, /khóa/i);

  const backupEn = translateHnmoUpdateRefusal({ bridgeErrorCode: 'backup_running' }, 'en');
  const restoreVi = translateHnmoUpdateRefusal({ bridgeErrorCode: 'restore_running' }, 'vi');
  assert.match(backupEn.message, /backup or restore/i);
  assert.match(restoreVi.message, /sao lưu hoặc khôi phục/i);

  const updatingEn = translateHnmoUpdateRefusal({ bridgeErrorCode: 'already_updating' }, 'en');
  const updatingVi = translateHnmoUpdateRefusal({ bridgeErrorCode: 'already_updating' }, 'vi');
  assert.equal(updatingEn.isAlreadyUpdating, true);
  assert.equal(updatingVi.isAlreadyUpdating, true);
  assert.match(updatingEn.message, /already updating/i);
  assert.match(updatingVi.message, /đang trong quá trình cập nhật/i);
});

test('isHnmoUpdateDone requires healthy new version AND running enabled seasons', () => {
  const baseStatus = {
    apiVersion: 'v2',
    healthy: true,
    version: '1.0.9',
    realms: [{ season: 's6', name: 'Season 6.3', enabled: true, running: true, onlinePlayers: 5 }],
  } as unknown as HnmoControlStatus;

  assert.equal(isHnmoUpdateDone(makeLink({ lastStatus: { ...baseStatus, version: '1.0.8' } }), '1.0.9'), false);
  assert.equal(
    isHnmoUpdateDone(
      makeLink({
        lastStatus: {
          ...baseStatus,
          realms: [{ season: 's6', name: 'Season 6.3', enabled: true, running: false, onlinePlayers: 0 }],
        } as unknown as HnmoControlStatus,
      }),
      '1.0.9',
    ),
    false,
  );
  assert.equal(isHnmoUpdateDone(makeLink({ lastStatus: baseStatus }), '1.0.9'), true);
});

test('shouldApplyUpdateCheckResponse drops stale responses when another machine is chosen', () => {
  assert.equal(shouldApplyUpdateCheckResponse('inst-2', 'inst-1'), false);
  assert.equal(shouldApplyUpdateCheckResponse('inst-2', 'inst-2'), true);
  assert.equal(shouldApplyUpdateCheckResponse(null, 'inst-2'), false);
});

test('isHnmoUpdateFailedState and hasHnmoUpdateTimedOut detect failed state and 10m silence', () => {
  assert.equal(isHnmoUpdateFailedState('failed'), true);
  assert.equal(isHnmoUpdateFailedState('ERROR'), true);
  assert.equal(isHnmoUpdateFailedState('downloading'), false);

  const start = 1_000_000;
  assert.equal(hasHnmoUpdateTimedOut(start, start + 9 * 60_000), false);
  assert.equal(hasHnmoUpdateTimedOut(start, start + 10 * 60_000), true);
});
