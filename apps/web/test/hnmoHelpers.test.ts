import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import type { HnmoControlStatus, HnmoLinkSummary } from '@dktx/shared';
import {
  formatHnmoConnectionState,
  HNMO_REFUSAL_MESSAGES,
  formatHnmoUpdateAvailabilityLabel,
  formatFriendlyUserAgent,
  getCrashRecoveryDisplay,
  getEncryptedBackupPhoneWarnings,
  getHnmoUpdateButtonState,
  hasHnmoUpdateTimedOut,
  isHnmoUpdateDone,
  isHnmoUpdateFailedState,
  shouldApplyUpdateCheckResponse,
  translateHnmoActionError,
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

test('getHnmoUpdateButtonState covers available, up_to_date, unsupported, updating, checking, offline, and unchecked states', () => {
  const availableInfo = {
    available: true,
    currentVersion: '1.0.8',
    targetVersion: '1.0.9',
    state: 'idle',
    percent: 0,
  };
  const upToDateInfo = {
    available: false,
    currentVersion: '1.0.9',
    targetVersion: null,
    state: 'idle',
    percent: 0,
  };
  const unsupportedInfo = {
    available: false,
    unsupported: true,
    currentVersion: '1.0.8',
    targetVersion: null,
    state: 'unsupported',
    percent: 0,
  };

  const avail = getHnmoUpdateButtonState({ info: availableInfo, checking: false, updating: false, offline: false, lang: 'en' });
  assert.equal(avail.visualState, 'available');
  assert.equal(avail.disabled, false);
  assert.equal(avail.className, 'sm-btn sm-btn-update-available');
  assert.equal(avail.label, '⬆ Update HNMO (1.0.9)');

  const offlineWithCachedAvail = getHnmoUpdateButtonState({
    info: availableInfo,
    checking: false,
    updating: false,
    offline: true,
    lang: 'vi',
  });
  assert.equal(offlineWithCachedAvail.visualState, 'offline');
  assert.equal(offlineWithCachedAvail.disabled, true);
  assert.equal(offlineWithCachedAvail.className, 'sm-btn');
  assert.equal(offlineWithCachedAvail.label, '⬆ Cập nhật HNMO (1.0.9)');

  const updating = getHnmoUpdateButtonState({
    info: availableInfo,
    checking: false,
    updating: true,
    offline: true,
    lang: 'en',
  });
  assert.equal(updating.visualState, 'updating');
  assert.equal(updating.disabled, true);
  assert.equal(updating.className, 'sm-btn sm-btn-update-busy');
  assert.equal(updating.label, '⏳ Updating HNMO...');

  const checking = getHnmoUpdateButtonState({
    info: null,
    checking: true,
    updating: false,
    offline: false,
    lang: 'vi',
  });
  assert.equal(checking.visualState, 'checking');
  assert.equal(checking.disabled, true);
  assert.equal(checking.className, 'sm-btn sm-btn-update-busy');
  assert.equal(checking.label, '… Đang kiểm tra');

  const unsupported = getHnmoUpdateButtonState({
    info: unsupportedInfo,
    checking: false,
    updating: false,
    offline: false,
    lang: 'en',
  });
  assert.equal(unsupported.visualState, 'unsupported');
  assert.equal(unsupported.disabled, true);
  assert.equal(unsupported.className, 'sm-btn sm-btn-update-current');
  assert.equal(unsupported.label, 'Needs HNMO 1.0.9+');

  const current = getHnmoUpdateButtonState({
    info: upToDateInfo,
    checking: false,
    updating: false,
    offline: false,
    lang: 'vi',
  });
  assert.equal(current.visualState, 'up_to_date');
  assert.equal(current.disabled, true);
  assert.equal(current.className, 'sm-btn sm-btn-update-current');
  assert.equal(current.label, '✓ HNMO đã mới nhất');

  const unchecked = getHnmoUpdateButtonState({
    info: null,
    checking: false,
    updating: false,
    offline: false,
    lang: 'en',
  });
  assert.equal(unchecked.visualState, 'unchecked');
  assert.equal(unchecked.disabled, false);
  assert.equal(unchecked.className, 'sm-btn');
  assert.equal(unchecked.label, '⬆ Update HNMO');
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

test('translateHnmoActionError handles 404, 409, 401, slow timeout, and broken JSON in VI and EN without "failed"', () => {
  for (const lang of ['vi', 'en'] as const) {
    const m404 = translateHnmoActionError({ status: 404, code: 'NEEDS_HNMO_109', message: 'HTTP 404' }, lang);
    assert.match(m404, /1\.0\.9/);
    assert.doesNotMatch(m404, /\bfailed\b/i);

    const m409 = translateHnmoActionError({ status: 409, message: 'HNMO Bridge failed with HTTP 409.' }, lang);
    assert.doesNotMatch(m409, /\bfailed\b/i);
    assert.doesNotMatch(m409, /HTTP 409/i);

    const mLastVisible = translateHnmoActionError(
      {
        status: 409,
        bridgeErrorCode: 'last_visible_season',
        message: 'At least one season must stay visible in the launcher.',
        messageVi: 'Cần giữ ít nhất một season hiển thị trên launcher.',
      },
      lang,
    );
    assert.equal(
      mLastVisible,
      lang === 'vi'
        ? 'Cần giữ ít nhất một season hiển thị trên launcher.'
        : 'At least one season must stay visible in the launcher.',
    );

    const m401 = translateHnmoActionError({ status: 403, code: 'REPAIR_REQUIRED', message: 'HTTP 401' }, lang);
    assert.match(m401, lang === 'vi' ? /ghép nối lại/i : /pair again/i);
    assert.doesNotMatch(m401, /\bfailed\b/i);

    const mSlow = translateHnmoActionError({ status: 504, code: 'HNMO_TIMEOUT', message: 'request timed out' }, lang);
    assert.match(mSlow, lang === 'vi' ? /quá chậm/i : /too long/i);
    assert.doesNotMatch(mSlow, /\bfailed\b/i);

    const mJson = translateHnmoActionError({ status: 502, code: 'INVALID_RESPONSE', message: 'non-JSON payload' }, lang);
    assert.match(mJson, /1\.0\.9/);
    assert.doesNotMatch(mJson, /\bfailed\b/i);

    const m109Backup = translateHnmoActionError(
      {
        status: 404,
        code: 'HTTP_ERROR',
        bridgeErrorCode: 'backup_not_found',
        message: 'Backup file no longer exists on HNMO.',
        messageVi: 'Bản sao lưu không còn trên máy chủ HNMO.',
      },
      lang,
    );
    assert.equal(
      m109Backup,
      lang === 'vi' ? 'Bản sao lưu không còn trên máy chủ HNMO.' : 'Backup file no longer exists on HNMO.',
    );

    const mInsufficient = translateHnmoActionError(
      {
        status: 403,
        code: 'HTTP_ERROR',
        bridgeErrorCode: 'insufficient_role',
        message: 'This device may only view; this button needs a higher role.',
        messageVi: 'Thiết bị này chỉ được xem, nút này cần quyền cao hơn.',
      },
      lang,
    );
    assert.equal(
      mInsufficient,
      lang === 'vi'
        ? 'Thiết bị này chỉ được xem, nút này cần quyền cao hơn.'
        : 'This device may only view; this button needs a higher role.',
    );

    const mForbiddenPeer = translateHnmoActionError(
      {
        status: 403,
        code: 'HTTP_ERROR',
        bridgeErrorCode: 'forbidden_peer',
        message: 'This peer address is not allowed by HNMO.',
        messageVi: 'Địa chỉ máy này không nằm trong danh sách cho phép của HNMO.',
      },
      lang,
    );
    assert.equal(
      mForbiddenPeer,
      lang === 'vi'
        ? 'Địa chỉ máy này không nằm trong danh sách cho phép của HNMO.'
        : 'This peer address is not allowed by HNMO.',
    );
  }
});

test('formatFriendlyUserAgent shortens Mozilla strings and keeps readable browser+OS', () => {
  const chromeWin =
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
  assert.equal(formatFriendlyUserAgent(chromeWin, 'vi'), 'Chrome trên Windows');
  assert.equal(formatFriendlyUserAgent(chromeWin, 'en'), 'Chrome on Windows');
  assert.equal(formatFriendlyUserAgent(`${chromeWin} DktxHvrDesktop/1`, 'vi'), 'Ứng dụng HVR trên Windows');
});

test('formatHnmoConnectionState reports HNMO đang tắt only for healthy=false or ECONNREFUSED', () => {
  const stoppedByHost = formatHnmoConnectionState(makeLink({ lastError: null }), { healthy: false }, 'vi');
  assert.equal(stoppedByHost.kind, 'stopped');
  assert.equal(stoppedByHost.shortLabel, 'HNMO đang tắt');

  const refusedPort = formatHnmoConnectionState(
    makeLink({ lastError: 'HNMO Bridge unreachable at http://127.0.0.1:8080/api/control/v2/status: fetch failed (ECONNREFUSED)' }),
    null,
    'vi',
  );
  assert.equal(refusedPort.kind, 'stopped');
  assert.equal(refusedPort.shortLabel, 'HNMO đang tắt');
});

test('formatHnmoConnectionState reports Không kết nối được with specific reason for no internet, re-pair, expired, cert changed, and timeout', () => {
  const noNet = formatHnmoConnectionState(makeLink({ lastError: 'fetch failed (ENETUNREACH)' }), null, 'vi');
  assert.equal(noNet.kind, 'unreachable');
  assert.equal(noNet.shortLabel, 'Không kết nối được');
  assert.match(noNet.detailReason, /chưa có mạng/i);

  const rePair = formatHnmoConnectionState(
    makeLink({ rePairRequired: true, rePairReason: '401 rejected' }),
    null,
    'vi',
  );
  assert.equal(rePair.kind, 'unreachable');
  assert.equal(rePair.shortLabel, 'Không kết nối được');
  assert.match(rePair.detailReason, /ghép nối lại/i);

  const expired = formatHnmoConnectionState(makeLink({ lastError: 'HTTP 401 unauthorized' }), null, 'vi');
  assert.equal(expired.kind, 'unreachable');
  assert.equal(expired.shortLabel, 'Không kết nối được');
  assert.match(expired.detailReason, /hết hạn/i);

  const certChanged = formatHnmoConnectionState(
    makeLink({ lastError: 'TLS certificate fingerprint mismatch' }),
    null,
    'vi',
  );
  assert.equal(certChanged.kind, 'unreachable');
  assert.equal(certChanged.shortLabel, 'Không kết nối được');
  assert.match(certChanged.detailReason, /chứng chỉ/i);

  const timeout = formatHnmoConnectionState(makeLink({ lastError: 'request timed out after 5000ms' }), null, 'vi');
  assert.equal(timeout.kind, 'unreachable');
  assert.equal(timeout.shortLabel, 'Không kết nối được');
  assert.match(timeout.detailReason, /server không phản hồi/i);

  const older108Vi = formatHnmoConnectionState(
    makeLink({ lastError: 'HNMO Bridge HTTP 404 on /api/control/v2/status' }),
    null,
    'vi',
  );
  assert.equal(older108Vi.kind, 'unreachable');
  assert.equal(older108Vi.shortLabel, 'Cần HNMO 1.0.9');
  assert.match(older108Vi.detailReason, /1\.0\.9/);

  const older108En = formatHnmoConnectionState(
    makeLink({ lastError: 'NEEDS_HNMO_109' }),
    null,
    'en',
  );
  assert.equal(older108En.kind, 'unreachable');
  assert.equal(older108En.shortLabel, 'Needs HNMO 1.0.9');
  assert.match(older108En.detailReason, /1\.0\.9/);

  const refused403 = formatHnmoConnectionState(makeLink({ lastError: 'HTTP 403 forbidden' }), null, 'vi');
  assert.equal(refused403.kind, 'unreachable');
  assert.equal(refused403.shortLabel, 'Không kết nối được');
  assert.match(refused403.detailReason, /hết hạn/i);

  const timeoutIp405 = formatHnmoConnectionState(
    makeLink({ lastError: 'request timed out connecting to 10.1.0.9:44405' }),
    null,
    'vi',
  );
  assert.equal(timeoutIp405.kind, 'unreachable');
  assert.equal(timeoutIp405.shortLabel, 'Không kết nối được');
  assert.match(timeoutIp405.detailReason, /server không phản hồi/i);

  const timeoutPort403 = formatHnmoConnectionState(
    makeLink({ lastError: 'request timed out connecting to 10.4.0.1:4403' }),
    null,
    'vi',
  );
  assert.equal(timeoutPort403.kind, 'unreachable');
  assert.equal(timeoutPort403.shortLabel, 'Không kết nối được');
  assert.match(timeoutPort403.detailReason, /server không phản hồi/i);

  const unknown = formatHnmoConnectionState(makeLink({ lastError: null, rePairRequired: false }), null, 'vi');
  assert.equal(unknown.kind, 'unknown');
  assert.equal(unknown.shortLabel, 'Chưa biết (chưa đồng bộ)');

  const browserOff = formatHnmoConnectionState(
    makeLink({ lastError: 'fetch failed (ECONNREFUSED)' }),
    null,
    'vi',
    true,
  );
  assert.equal(browserOff.kind, 'unreachable');
  assert.equal(browserOff.shortLabel, 'Không kết nối được');
  assert.match(browserOff.detailReason, /chưa có mạng/i);
});

test('translateHnmoActionError translates all batch-8 error codes cleanly in VI and EN', () => {
  const codes = [
    'invalid_player',
    'player_not_online',
    'season_not_on',
    'season_no_answer',
    'invalid_message',
    'autostart_failed',
    'invalid_theme',
    'settings_not_saved',
  ];
  for (const bridgeErrorCode of codes) {
    for (const lang of ['vi', 'en'] as const) {
      const msg = translateHnmoActionError({ status: 400, code: 'HTTP_ERROR', bridgeErrorCode }, lang);
      assert.ok(msg.length > 5, `${bridgeErrorCode} (${lang}) should have a non-empty message`);
      assert.doesNotMatch(msg, /\bfailed\b/i);
    }
  }
});

test('getEncryptedBackupPhoneWarnings covers disk full, machine away, key missing, and >2d stale backup with one plain sentence each', () => {
  const now = Date.parse('2026-12-27T12:00:00Z');
  const freshAt = new Date(now - 6 * 60 * 60 * 1000).toISOString();
  const staleAt = new Date(now - 49 * 60 * 60 * 1000).toISOString();

  for (const lang of ['vi', 'en'] as const) {
    // Healthy: key confirmed, recent backup, no error, online
    assert.deepEqual(
      getEncryptedBackupPhoneWarnings(
        { lastBackupAt: freshAt, lastError: null, recoveryKeyConfirmedAt: freshAt },
        'ok',
        lang,
        now,
      ),
      [],
    );

    // 1) Disk full
    const diskFull = getEncryptedBackupPhoneWarnings(
      { lastBackupAt: freshAt, lastError: 'ENOSPC: only 40 MiB free (need 64 MiB)', recoveryKeyConfirmedAt: freshAt },
      'ok',
      lang,
      now,
    );
    assert.equal(diskFull.length, 1);
    assert.equal(diskFull[0].kind, 'disk_full');
    assert.doesNotMatch(diskFull[0].message, /ENOSPC|64 MiB|máy chủ/i);

    // 2) Machine away: unreachable right now does NOT say "during backup"; lastError DOES say "during backup"
    const awayByConn = getEncryptedBackupPhoneWarnings(
      { lastBackupAt: freshAt, lastError: null, recoveryKeyConfirmedAt: freshAt },
      'unreachable',
      lang,
      now,
    );
    assert.equal(awayByConn.length, 1);
    assert.equal(awayByConn[0].kind, 'machine_away');
    assert.doesNotMatch(awayByConn[0].message, /ECONNREFUSED|unreachable|máy chủ|during backup|lúc sao lưu/i);

    const awayByErr = getEncryptedBackupPhoneWarnings(
      { lastBackupAt: freshAt, lastError: 'fetch failed (ECONNREFUSED)', recoveryKeyConfirmedAt: freshAt },
      'unreachable',
      lang,
      now,
    );
    assert.equal(awayByErr.length, 1);
    assert.equal(awayByErr[0].kind, 'machine_away');
    assert.match(awayByErr[0].message, /during backup|lúc sao lưu/i);

    // 3) Key missing
    const keyMissing = getEncryptedBackupPhoneWarnings(
      { lastBackupAt: freshAt, lastError: null, recoveryKeyConfirmedAt: null },
      'ok',
      lang,
      now,
    );
    assert.equal(keyMissing.length, 1);
    assert.equal(keyMissing[0].kind, 'key_missing');
    assert.doesNotMatch(keyMissing[0].message, /máy chủ/i);

    // 4a) Nightly backup enabled, never backed up yet (lastBackupAt empty)
    const neverBackedUp = getEncryptedBackupPhoneWarnings(
      { nightlyEnabled: true, lastBackupAt: null, lastError: null, recoveryKeyConfirmedAt: freshAt },
      'ok',
      lang,
      now,
    );
    assert.equal(neverBackedUp.length, 1);
    assert.equal(neverBackedUp[0].kind, 'never_backed_up');
    assert.doesNotMatch(neverBackedUp[0].message, /máy chủ/i);

    // Nightly backup disabled and never backed up -> no never_backed_up warning
    assert.deepEqual(
      getEncryptedBackupPhoneWarnings(
        { nightlyEnabled: false, lastBackupAt: null, lastError: null, recoveryKeyConfirmedAt: freshAt },
        'ok',
        lang,
        now,
      ),
      [],
    );

    // 4b) Last backup older than 2 days
    const stale = getEncryptedBackupPhoneWarnings(
      { lastBackupAt: staleAt, lastError: null, recoveryKeyConfirmedAt: freshAt },
      'ok',
      lang,
      now,
    );
    assert.equal(stale.length, 1);
    assert.equal(stale[0].kind, 'stale_backup');
    assert.doesNotMatch(stale[0].message, /máy chủ/i);
  }
});

test('every HNMO Control API refusal code maps to a plain VI/EN sentence without raw codes or BRIDGE_HTTP_ERROR', () => {
  // Source of truth:
  // 1) contracts/control-v2/error.schema.json (read dynamically below so schema additions auto-check)
  // 2) HNMO client/web/bridge/ControlV2Endpoints.cs & ControlEndpoints.cs (9d0d32c60 + #1199 a72026d79)
  const testDir = dirname(fileURLToPath(import.meta.url));
  const errorSchemaPath = resolve(testDir, '../../../../contracts/control-v2/error.schema.json');
  const errorSchema = JSON.parse(readFileSync(errorSchemaPath, 'utf8')) as {
    properties?: { error?: { enum?: string[] } };
  };
  const schemaCodes = errorSchema.properties?.error?.enum ?? [];

  const allHnmoCodes = Array.from(new Set([
    ...schemaCodes,
    'unauthorized',
    'forbidden_peer',
    'insufficient_role',
    'needs_google',
    'invalid_pairing_code',
    'pairing_expired',
    'invalid_name',
    'invalid_role',
    'device_not_found',
    'rate_limited',
    'confirmation_required',
    'host_locked',
    'launcher_disabled',
    'invalid_realm',
    'invalid_log_file',
    'invalid_backup_filename',
    'invalid_minutes',
    'invalid_json',
    'invalid_visibility',
    'last_visible_season',
    'operation_not_found',
    'backup_not_found',
    'not_found',
    'update_in_progress',
    'restore_in_progress',
    'backup_in_progress',
    'season_starting',
    'install_id_choice_required',
    'restore_missing_realms',
    'legacy_backup_unverified',
    'backup_failed',
    'update_failed',
    'restore_failed',
    'operation_failed',
    'payload_too_large',
    'invalid_player',
    'player_not_online',
    'season_not_on',
    'season_no_answer',
    'invalid_message',
    'autostart_failed',
    'invalid_theme',
    'settings_not_saved',
  ]));

  for (const code of allHnmoCodes) {
    assert.ok(
      Object.prototype.hasOwnProperty.call(HNMO_REFUSAL_MESSAGES, code),
      `Missing HNMO refusal mapping for code: ${code}`,
    );
    for (const lang of ['vi', 'en'] as const) {
      const text = translateHnmoActionError(
        { status: 400, code: 'BRIDGE_HTTP_ERROR', bridgeErrorCode: code },
        lang,
      );
      assert.ok(text.length > 10, `Empty translation for ${code} (${lang})`);
      assert.doesNotMatch(text, /BRIDGE_HTTP_ERROR|\bHTTP [45]\d\d\b|\bfailed\b/i, `Leaked raw error in ${code} (${lang}): ${text}`);
      assert.equal(text.includes(code), false, `Leaked raw code ${code} in (${lang}): ${text}`);
    }
  }

  const startingVi = translateHnmoActionError(
    { status: 409, code: 'BRIDGE_HTTP_ERROR', message: 'Season is starting right now' },
    'vi',
  );
  const startingEn = translateHnmoActionError(
    { status: 409, code: 'BRIDGE_HTTP_ERROR', message: 'Season is starting right now' },
    'en',
  );
  assert.match(startingVi, /Đợi season khởi động xong/);
  assert.match(startingEn, /Wait until the season has started/);

  const hostLockedVi = translateHnmoActionError(
    { status: 423, code: 'BRIDGE_HTTP_ERROR', bridgeErrorCode: 'host_locked', message: 'BRIDGE_HTTP_ERROR' },
    'vi',
  );
  const hostLockedEn = translateHnmoActionError(
    { status: 423, code: 'BRIDGE_HTTP_ERROR', bridgeErrorCode: 'host_locked', message: 'BRIDGE_HTTP_ERROR' },
    'en',
  );
  assert.equal(hostLockedVi, 'HNMO đang khóa khẩn cấp. Hãy mở khóa trước khi điều khiển tiếp.');
  assert.equal(hostLockedEn, 'HNMO is in emergency lock. Unlock it before running this action.');
});
