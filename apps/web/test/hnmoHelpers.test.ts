import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { HnmoControlStatus, HnmoLinkSummary } from '@dktx/shared';
import { getCrashRecoveryDisplay } from '../src/utils/hnmoHelpers.js';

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
