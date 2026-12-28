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

export interface HnmoUpdateCheckInfo {
  available: boolean;
  unsupported?: boolean;
  currentVersion: string;
  targetVersion: string | null;
  notesEn?: string | null;
  notesVi?: string | null;
  state: string;
  percent: number;
  message?: string | null;
  messageVi?: string | null;
  offerSigned?: boolean;
}

export function formatHnmoUpdateAvailabilityLabel(
  info: HnmoUpdateCheckInfo | null,
  lang: 'vi' | 'en',
): string {
  if (!info) {
    return lang === 'vi' ? 'Chưa kiểm tra phiên bản HNMO' : 'HNMO version not checked yet';
  }
  if (info.unsupported) {
    return lang === 'vi'
      ? 'HNMO 1.0.8 chưa hỗ trợ cập nhật từ HVR; tính năng này bắt đầu từ HNMO 1.0.9.'
      : 'HNMO 1.0.8 cannot be updated from HVR yet; remote updates start with HNMO 1.0.9.';
  }
  if (info.available && info.targetVersion) {
    return lang === 'vi'
      ? `HNMO ${info.currentVersion}, mới nhất ${info.targetVersion}`
      : `HNMO ${info.currentVersion}, newest ${info.targetVersion}`;
  }
  return lang === 'vi'
    ? `HNMO đã mới nhất (${info.currentVersion})`
    : `HNMO is up to date (${info.currentVersion})`;
}

export type HnmoUpdateButtonVisualState =
  | 'offline'
  | 'updating'
  | 'checking'
  | 'unsupported'
  | 'up_to_date'
  | 'available'
  | 'unchecked';

export interface HnmoUpdateButtonState {
  visualState: HnmoUpdateButtonVisualState;
  disabled: boolean;
  label: string;
  title: string;
  className: string;
}

/**
 * Computes the visual state, disabled flag, CSS modifier class, and VI/EN label
 * for the "Update HNMO" action button so it never shows an active accent highlight
 * while offline/updating or a misleading "Update HNMO" label on 1.0.8.
 */
export function getHnmoUpdateButtonState(input: {
  info: HnmoUpdateCheckInfo | null;
  checking: boolean;
  updating: boolean;
  offline: boolean;
  lang: 'vi' | 'en';
}): HnmoUpdateButtonState {
  const { info, checking, updating, offline, lang } = input;
  const vi = lang === 'vi';
  const title = formatHnmoUpdateAvailabilityLabel(info, lang);

  if (updating) {
    return {
      visualState: 'updating',
      disabled: true,
      label: vi ? '⏳ Đang cập nhật HNMO...' : '⏳ Updating HNMO...',
      title: vi ? 'HNMO đang được cập nhật.' : 'HNMO update is in progress.',
      className: 'sm-btn sm-btn-update-busy',
    };
  }

  if (offline) {
    const versionSuffix =
      info?.available && !info.unsupported && info.targetVersion ? ` (${info.targetVersion})` : '';
    return {
      visualState: 'offline',
      disabled: true,
      label: vi ? `⬆ Cập nhật HNMO${versionSuffix}` : `⬆ Update HNMO${versionSuffix}`,
      title: vi
        ? 'HNMO đang tắt hoặc không kết nối được.'
        : 'HNMO is stopped or unreachable.',
      className: 'sm-btn',
    };
  }

  if (checking) {
    return {
      visualState: 'checking',
      disabled: true,
      label: vi ? '… Đang kiểm tra' : '… Checking...',
      title: vi ? 'Đang kiểm tra bản mới...' : 'Checking for updates...',
      className: 'sm-btn sm-btn-update-busy',
    };
  }

  if (info?.unsupported) {
    return {
      visualState: 'unsupported',
      disabled: true,
      label: vi ? 'Cần HNMO 1.0.9+' : 'Needs HNMO 1.0.9+',
      title,
      className: 'sm-btn sm-btn-update-current',
    };
  }

  if (info && !info.available) {
    return {
      visualState: 'up_to_date',
      disabled: true,
      label: vi ? '✓ HNMO đã mới nhất' : '✓ HNMO is up to date',
      title,
      className: 'sm-btn sm-btn-update-current',
    };
  }

  if (info?.available) {
    const versionSuffix = info.targetVersion ? ` (${info.targetVersion})` : '';
    return {
      visualState: 'available',
      disabled: false,
      label: vi ? `⬆ Cập nhật HNMO${versionSuffix}` : `⬆ Update HNMO${versionSuffix}`,
      title,
      className: 'sm-btn sm-btn-update-available',
    };
  }

  return {
    visualState: 'unchecked',
    disabled: false,
    label: vi ? '⬆ Cập nhật HNMO' : '⬆ Update HNMO',
    title,
    className: 'sm-btn',
  };
}

export function translateHnmoUpdateRefusal(
  input: { code?: string | null; bridgeErrorCode?: string | null; message?: string | null; messageVi?: string | null },
  lang: 'vi' | 'en',
): { message: string; isAlreadyUpdating: boolean } {
  const codeRaw = `${input.bridgeErrorCode ?? ''} ${input.code ?? ''} ${input.message ?? ''}`.toLowerCase();

  if (codeRaw.includes('already_updating') || codeRaw.includes('update_in_progress') || codeRaw.includes('updating')) {
    return {
      isAlreadyUpdating: true,
      message:
        lang === 'vi'
          ? 'HNMO đang trong quá trình cập nhật. Vui lòng theo dõi tiến trình bên dưới.'
          : 'HNMO is already updating right now. Watch the progress below.',
    };
  }

  if (codeRaw.includes('backup') || codeRaw.includes('restore')) {
    return {
      isAlreadyUpdating: false,
      message:
        lang === 'vi'
          ? 'HNMO đang chạy sao lưu hoặc khôi phục dữ liệu. Vui lòng đợi xong rồi thử lại.'
          : 'A backup or restore is currently running on HNMO. Wait until it finishes, then try again.',
    };
  }

  if (codeRaw.includes('locked') || codeRaw.includes('maintenance')) {
    return {
      isAlreadyUpdating: false,
      message:
        lang === 'vi'
          ? 'HNMO đang bị khóa. Hãy mở khóa hoặc tắt chế độ bảo trì trước khi cập nhật.'
          : 'HNMO is locked right now. Unlock or clear maintenance mode before updating.',
    };
  }

  if (lang === 'vi' && input.messageVi) {
    return { isAlreadyUpdating: false, message: input.messageVi };
  }

  return {
    isAlreadyUpdating: false,
    message:
      input.message ||
      (lang === 'vi' ? 'HNMO từ chối cập nhật lúc này.' : 'HNMO refused the update request.'),
  };
}

/**
 * Complete mapping of HNMO Control API refusal/error codes to one plain sentence
 * in Vietnamese and English explaining what to do (never exposing raw codes).
 */
export const HNMO_REFUSAL_MESSAGES: Record<string, { vi: string; en: string }> = {
  unauthorized: {
    vi: 'Server HNMO từ chối mã ghép nối này. Hãy ghép nối lại bằng mã 1 lần mới.',
    en: 'The HNMO server rejected this pairing code. Pair again with a new one-time code.',
  },
  forbidden_peer: {
    vi: 'Địa chỉ thiết bị này chưa được phép điều khiển HNMO. Hãy kiểm tra lại mạng riêng.',
    en: 'This device address is not allowed by HNMO. Check your private network.',
  },
  insufficient_role: {
    vi: 'Thiết bị này chỉ có quyền xem, nút này cần quyền cao hơn trên HNMO.',
    en: 'This device only has view rights; this action needs a higher role on HNMO.',
  },
  needs_google: {
    vi: 'Hãy đăng nhập Google trên server HNMO để dùng điều khiển từ xa.',
    en: 'Sign in with Google on the HNMO server to use remote control.',
  },
  invalid_pairing_code: {
    vi: 'Mã ghép nối không đúng. Hãy tạo mã mới trên HNMO rồi nhập lại.',
    en: 'The pairing code is not valid. Create a new code on HNMO and try again.',
  },
  pairing_expired: {
    vi: 'Mã ghép nối đã hết hạn. Hãy tạo mã mới trên HNMO rồi thử lại.',
    en: 'The pairing code expired. Create a new code on HNMO and try again.',
  },
  invalid_name: {
    vi: 'Tên thiết bị chưa hợp lệ. Hãy nhập tên ngắn gọn bằng chữ hoặc số.',
    en: 'That device name is not valid. Enter a short name using letters or numbers.',
  },
  invalid_role: {
    vi: 'Quyền thiết bị chưa hợp lệ. Hãy chọn quyền Xem, Điều khiển hoặc Quản trị.',
    en: 'That device role is not valid. Choose Viewer, Operator, or Administrator.',
  },
  device_not_found: {
    vi: 'Không tìm thấy thiết bị này trên HNMO. Hãy ghép nối lại nếu cần.',
    en: 'This device was not found on HNMO. Pair again if needed.',
  },
  rate_limited: {
    vi: 'Bạn thao tác hơi nhanh. Hãy đợi một lát rồi thử lại.',
    en: 'Too many requests at once. Wait a moment and try again.',
  },
  confirmation_required: {
    vi: 'Cần nhập đúng tên server để xác nhận thao tác này.',
    en: 'Type the exact server name to confirm this action.',
  },
  host_locked: {
    vi: 'HNMO đang khóa khẩn cấp. Hãy mở khóa trước khi điều khiển tiếp.',
    en: 'HNMO is in emergency lock. Unlock it before running this action.',
  },
  launcher_disabled: {
    vi: 'Điều khiển từ xa đang tắt trên máy chạy HNMO. Hãy bật lại trên máy đó.',
    en: 'Remote control is turned off on the HNMO computer. Enable it there first.',
  },
  invalid_realm: {
    vi: 'Season này không tồn tại trên HNMO. Hãy tải lại trang rồi thử lại.',
    en: 'That season was not recognized by HNMO. Refresh and try again.',
  },
  invalid_log_file: {
    vi: 'Tệp nhật ký không hợp lệ. Hãy chọn lại tệp trong danh sách.',
    en: 'That log file name is not valid. Pick a file from the list.',
  },
  invalid_backup_filename: {
    vi: 'Tên bản sao lưu không hợp lệ. Hãy chọn bản sao lưu trong danh sách.',
    en: 'That backup file name is not valid. Pick a backup from the list.',
  },
  invalid_minutes: {
    vi: 'Số phút hẹn giờ chưa đúng. Hãy nhập số phút hợp lệ rồi thử lại.',
    en: 'The countdown minutes value is not valid. Enter a valid number of minutes.',
  },
  invalid_json: {
    vi: 'Dữ liệu gửi đi chưa đúng định dạng. Hãy tải lại trang rồi thử lại.',
    en: 'The request format was not accepted. Refresh the page and try again.',
  },
  invalid_visibility: {
    vi: 'Trạng thái ẩn/hiện season chưa hợp lệ. Hãy thử gạt lại công tắc.',
    en: 'The season visibility value is not valid. Toggle the switch again.',
  },
  last_visible_season: {
    vi: 'Cần giữ ít nhất một season hiển thị trên launcher.',
    en: 'At least one season must stay visible in the launcher.',
  },
  operation_not_found: {
    vi: 'Không tìm thấy tác vụ đang chạy này. Hãy kiểm tra lại trạng thái server.',
    en: 'That running operation was not found. Refresh the server status.',
  },
  backup_not_found: {
    vi: 'Không tìm thấy bản sao lưu này trên server. Hãy tải lại danh sách.',
    en: 'That backup was not found on the server. Refresh the backups list.',
  },
  not_found: {
    vi: 'Nút này cần HNMO bản 1.0.9 trở lên trên server.',
    en: 'This button needs HNMO 1.0.9 or later on the server.',
  },
  update_in_progress: {
    vi: 'HNMO đang cập nhật. Hãy đợi cập nhật xong rồi thử lại.',
    en: 'HNMO is updating right now. Wait until the update finishes, then try again.',
  },
  restore_in_progress: {
    vi: 'HNMO đang khôi phục sao lưu. Hãy đợi xong rồi thử lại.',
    en: 'HNMO is restoring a backup right now. Wait until it finishes, then try again.',
  },
  backup_in_progress: {
    vi: 'HNMO đang tạo bản sao lưu. Hãy đợi sao lưu xong rồi thử lại.',
    en: 'HNMO is creating a backup right now. Wait until it finishes, then try again.',
  },
  season_starting: {
    vi: 'Đợi season khởi động xong rồi thử lại.',
    en: 'Wait until the season has started, then try again.',
  },
  install_id_choice_required: {
    vi: 'Bản sao lưu này thuộc máy cài khác. Hãy xác nhận trên trang quản trị HNMO trước khi khôi phục.',
    en: 'This backup belongs to another installation. Confirm the installation choice on HNMO first.',
  },
  restore_missing_realms: {
    vi: 'Bản sao lưu thiếu dữ liệu một số season. Hãy kiểm tra lại trước khi khôi phục.',
    en: 'This backup is missing data for some seasons. Review it before restoring.',
  },
  legacy_backup_unverified: {
    vi: 'Bản sao lưu cũ này chưa có chữ ký xác thực. Hãy xác nhận khôi phục bản cũ nếu bạn tin cậy.',
    en: 'This older backup has no verification signature. Confirm legacy restore only if you trust it.',
  },
  backup_failed: {
    vi: 'Chưa tạo được bản sao lưu. Hãy kiểm tra dung lượng đĩa trên máy chạy HNMO rồi thử lại.',
    en: 'Could not create the backup. Check free disk space on the HNMO computer and try again.',
  },
  update_failed: {
    vi: 'Cập nhật HNMO chưa xong. Hãy xem chẩn đoán lỗi trên server rồi thử lại.',
    en: 'Could not complete the HNMO update. Check host diagnostics and try again.',
  },
  restore_failed: {
    vi: 'Chưa khôi phục được bản sao lưu. Hãy kiểm tra tệp sao lưu và thử lại.',
    en: 'Could not restore the backup. Check the backup file and try again.',
  },
  operation_failed: {
    vi: 'Chưa thực hiện được thao tác này. Hãy kiểm tra xem server và database đã bật chưa.',
    en: 'Could not complete this action. Check that the server and database are running.',
  },
  payload_too_large: {
    vi: 'Dữ liệu gửi đi quá lớn. Hãy thu gọn nội dung rồi thử lại.',
    en: 'The request is too large. Shorten the input and try again.',
  },
  invalid_player: {
    vi: 'Tên nhân vật không hợp lệ. Hãy nhập đúng tên nhân vật.',
    en: 'That character name is not valid. Check the spelling and try again.',
  },
  player_not_online: {
    vi: 'Nhân vật này hiện không online.',
    en: 'That character is not online right now.',
  },
  season_not_on: {
    vi: 'Season này hiện đang tắt. Hãy mở season trước rồi thử lại.',
    en: 'That season is currently turned off. Start it first and try again.',
  },
  season_no_answer: {
    vi: 'Season chưa trả lời. Hãy thử lại sau một phút.',
    en: 'That season did not answer. Try again in a minute.',
  },
  invalid_message: {
    vi: 'Nội dung thông báo cần dài từ 1 đến 160 ký tự.',
    en: 'Message must be between 1 and 160 characters.',
  },
  autostart_failed: {
    vi: 'Chưa đổi được cài đặt tự bật cùng máy tính trên máy chạy HNMO.',
    en: 'Could not save the start-with-the-computer setting on the HNMO computer.',
  },
  invalid_theme: {
    vi: 'Màu giao diện không hợp lệ. Hãy chọn lại một trong 5 màu có sẵn.',
    en: 'That colour theme is not valid. Choose one of the five available themes.',
  },
  settings_not_saved: {
    vi: 'Chưa lưu được cài đặt trên máy chạy HNMO. Hãy thử lại sau.',
    en: 'Could not save settings on the HNMO computer. Try again shortly.',
  },
};

/**
 * Translates any HNMO button/command error (404/405/501 on HNMO 1.0.8, 409 conflict, 401/403 rejected,
 * slow timeout, or broken JSON) into plain Vietnamese or English without "failed" or raw HTTP errors.
 */
export function translateHnmoActionError(
  input: {
    status?: number | null;
    code?: string | null;
    bridgeErrorCode?: string | null;
    message?: string | null;
    messageVi?: string | null;
  },
  lang: 'vi' | 'en',
): string {
  const code = (input.code ?? '').toUpperCase();
  const bridgeCode = (input.bridgeErrorCode ?? '').toLowerCase();
  const msg = (input.message ?? '').toLowerCase();

  const hasStructured404 =
    input.status === 404 &&
    code !== 'NEEDS_HNMO_109' &&
    Boolean(bridgeCode && bridgeCode !== 'not_found');

  if (
    code === 'NEEDS_HNMO_109' ||
    (!hasStructured404 &&
      (input.status === 404 ||
        input.status === 405 ||
        input.status === 501 ||
        msg.includes('http 404') ||
        msg.includes('http 405') ||
        msg.includes('http 501') ||
        msg.includes('1.0.9')))
  ) {
    return lang === 'vi'
      ? 'Nút này cần HNMO bản 1.0.9 trở lên trên server.'
      : 'This button needs HNMO 1.0.9 or later on the server.';
  }

  // Prefer HNMO's own clean bilingual text when present; otherwise use our complete refusal table.
  if (bridgeCode && Object.prototype.hasOwnProperty.call(HNMO_REFUSAL_MESSAGES, bridgeCode)) {
    if (lang === 'vi' && input.messageVi && !/\bfailed\b|BRIDGE_HTTP_ERROR/i.test(input.messageVi)) {
      return input.messageVi;
    }
    if (input.message && !/\bfailed\b|BRIDGE_HTTP_ERROR|HTTP [45]\d\d/i.test(input.message)) {
      return input.message.replace(/^HNMO Bridge HTTP \d+ on [^:]+:\s*/i, '');
    }
    const mapped = HNMO_REFUSAL_MESSAGES[bridgeCode];
    return lang === 'vi' ? mapped.vi : mapped.en;
  }

  if (
    code === 'REPAIR_REQUIRED' ||
    input.status === 401 ||
    input.status === 403 ||
    msg.includes('http 401') ||
    msg.includes('http 403')
  ) {
    return lang === 'vi' ? HNMO_REFUSAL_MESSAGES.unauthorized.vi : HNMO_REFUSAL_MESSAGES.unauthorized.en;
  }

  if (
    code === 'HNMO_TIMEOUT' ||
    input.status === 504 ||
    msg.includes('timed out') ||
    msg.includes('timeout') ||
    msg.includes('aborted')
  ) {
    return lang === 'vi'
      ? 'Server HNMO trả lời quá chậm. Hãy kiểm tra mạng riêng rồi thử lại.'
      : 'The HNMO server took too long to answer. Check the private network and try again.';
  }

  if (
    code === 'INVALID_RESPONSE' ||
    msg.includes('non-json') ||
    msg.includes('unreadable data') ||
    msg.includes('unexpected token') ||
    msg.includes('json')
  ) {
    return lang === 'vi'
      ? 'Server HNMO gửi về dữ liệu không đọc được (cần HNMO bản 1.0.9 trở lên).'
      : 'The HNMO server sent unreadable data (needs HNMO 1.0.9 or later).';
  }

  if (input.status === 409 || msg.includes('http 409')) {
    if (code === 'NEEDS_GOOGLE') {
      return lang === 'vi' ? HNMO_REFUSAL_MESSAGES.needs_google.vi : HNMO_REFUSAL_MESSAGES.needs_google.en;
    }
    if (msg.includes('starting') || msg.includes('khởi động')) {
      return lang === 'vi' ? HNMO_REFUSAL_MESSAGES.season_starting.vi : HNMO_REFUSAL_MESSAGES.season_starting.en;
    }
    const refusal = translateHnmoUpdateRefusal(input, lang).message;
    if (
      refusal.includes('từ chối') ||
      refusal.includes('refused') ||
      /\bfailed\b|BRIDGE_HTTP_ERROR/i.test(refusal) ||
      /HTTP [45]\d\d/i.test(refusal)
    ) {
      return lang === 'vi'
        ? 'Đợi season khởi động xong hoặc tác vụ hiện tại hoàn tất rồi thử lại.'
        : 'Wait until the season has started or the current task finishes, then try again.';
    }
    return refusal;
  }

  if (lang === 'vi') {
    if (input.messageVi && !/\bfailed\b|BRIDGE_HTTP_ERROR/i.test(input.messageVi)) {
      return input.messageVi;
    }
    return 'Server HNMO chưa thực hiện được thao tác này. Hãy kiểm tra kết nối và phiên bản HNMO (1.0.9 trở lên).';
  }

  if (input.message && !/\bfailed\b|BRIDGE_HTTP_ERROR/i.test(input.message) && !/HTTP [45]\d\d/i.test(input.message)) {
    return input.message.replace(/^HNMO Bridge HTTP \d+ on [^:]+:\s*/i, '');
  }
  return 'The HNMO server could not complete this action right now.';
}

export type HnmoConnectionKind = 'ok' | 'stopped' | 'unreachable' | 'unknown';

export interface HnmoConnectionDisplay {
  kind: HnmoConnectionKind;
  shortLabel: string;
  detailReason: string;
}

/**
 * Classifies an HNMO link + status into a clear user-facing state.
 * Only reports "HNMO đang tắt" when HNMO itself answered healthy === false
 * or its host machine answered and the HNMO port refused (ECONNREFUSED).
 */
export function formatHnmoConnectionState(
  link: {
    lastError?: string | null;
    rePairRequired?: boolean;
    rePairReason?: string | null;
  } | null | undefined,
  status: { healthy?: boolean } | null | undefined,
  lang: 'vi' | 'en',
  browserOffline = false,
): HnmoConnectionDisplay {
  const vi = lang === 'vi';

  if (browserOffline) {
    return {
      kind: 'unreachable',
      shortLabel: vi ? 'Không kết nối được' : 'Cannot connect',
      detailReason: vi
        ? 'Không kết nối được — HVR chưa có mạng.'
        : 'Cannot connect — HVR has no internet connection.',
    };
  }

  if (status && status.healthy === false) {
    return {
      kind: 'stopped',
      shortLabel: vi ? 'HNMO đang tắt' : 'HNMO is off',
      detailReason: vi ? 'Server báo HNMO đang dừng.' : 'The host reported HNMO is stopped.',
    };
  }

  if (status && status.healthy === true && !link?.rePairRequired && !link?.lastError) {
    return {
      kind: 'ok',
      shortLabel: vi ? 'Bình thường' : 'Online',
      detailReason: '',
    };
  }

  if (link?.rePairRequired) {
    const raw = (link.rePairReason || link.lastError || '').toLowerCase();
    const isRemovedOrExpired =
      raw.includes('401') ||
      raw.includes('403') ||
      raw.includes('revoked') ||
      raw.includes('rejected') ||
      raw.includes('removed');
    return {
      kind: 'unreachable',
      shortLabel: vi ? 'Không kết nối được' : 'Cannot connect',
      detailReason: isRemovedOrExpired
        ? vi
          ? 'Không kết nối được — ghép nối đã bị gỡ hoặc hết hạn, cần ghép nối lại.'
          : 'Cannot connect — pairing was removed or expired, please re-pair.'
        : vi
          ? 'Không kết nối được — cần ghép nối lại với HNMO.'
          : 'Cannot connect — please re-pair with HNMO.',
    };
  }

  if (link?.lastError) {
    const err = link.lastError.toLowerCase();
    if (
      err.includes('econnrefused') ||
      err.includes('connection refused') ||
      err.includes('actively refused')
    ) {
      return {
        kind: 'stopped',
        shortLabel: vi ? 'HNMO đang tắt' : 'HNMO is off',
        detailReason: vi
          ? 'Server vẫn bật nhưng cổng HNMO từ chối kết nối.'
          : 'The host is reachable, but the HNMO port refused the connection.',
      };
    }

    if (
      err.includes('cert') ||
      err.includes('tls') ||
      err.includes('ssl') ||
      err.includes('self_signed') ||
      err.includes('self-signed') ||
      err.includes('fingerprint')
    ) {
      return {
        kind: 'unreachable',
        shortLabel: vi ? 'Không kết nối được' : 'Cannot connect',
        detailReason: vi
          ? 'Không kết nối được — chứng chỉ bảo mật server đã đổi.'
          : 'Cannot connect — the server certificate changed.',
      };
    }

    if (
      err.includes('enetunreach') ||
      err.includes('ehostunreach') ||
      err.includes('enotfound') ||
      err.includes('offline') ||
      err.includes('no internet') ||
      err.includes('network is unreachable')
    ) {
      return {
        kind: 'unreachable',
        shortLabel: vi ? 'Không kết nối được' : 'Cannot connect',
        detailReason: vi
          ? 'Không kết nối được — HVR chưa có mạng hoặc không tìm thấy server.'
          : 'Cannot connect — HVR is offline or could not reach the host.',
      };
    }

    if (/\bhttp (404|405|501)\b/.test(err) || err.includes('needs_hnmo_109')) {
      return {
        kind: 'unreachable',
        shortLabel: vi ? 'Cần HNMO 1.0.9' : 'Needs HNMO 1.0.9',
        detailReason: vi
          ? 'Server đang chạy HNMO cũ (cần HNMO 1.0.9 trở lên).'
          : 'This server runs an older HNMO (needs HNMO 1.0.9 or later).',
      };
    }

    if (
      /\bhttp (401|403)\b/.test(err) ||
      err.includes('unauthorized') ||
      err.includes('forbidden') ||
      err.includes('expired')
    ) {
      return {
        kind: 'unreachable',
        shortLabel: vi ? 'Không kết nối được' : 'Cannot connect',
        detailReason: vi
          ? 'Không kết nối được — phiên đăng nhập hoặc mã ghép nối đã hết hạn.'
          : 'Cannot connect — sign-in or pairing token expired.',
      };
    }

    return {
      kind: 'unreachable',
      shortLabel: vi ? 'Không kết nối được' : 'Cannot connect',
      detailReason: vi
        ? 'Không kết nối được — server không phản hồi.'
        : 'Cannot connect — the server did not respond.',
    };
  }

  return {
    kind: 'unknown',
    shortLabel: vi ? 'Chưa biết (chưa đồng bộ)' : 'Unknown (not synced yet)',
    detailReason: vi ? 'Chưa đồng bộ trạng thái từ server.' : 'Status has not been synced yet.',
  };
}

export const ENCRYPTED_BACKUP_STALE_MS = 2 * 24 * 60 * 60 * 1000;

export type EncryptedBackupPhoneWarningKind =
  | 'disk_full'
  | 'machine_away'
  | 'key_missing'
  | 'never_backed_up'
  | 'stale_backup'
  | 'other_error';

export interface EncryptedBackupPhoneWarning {
  kind: EncryptedBackupPhoneWarningKind;
  message: string;
}

function classifyEncryptedBackupError(rawError: string | null | undefined): EncryptedBackupPhoneWarningKind | null {
  const lower = (rawError ?? '').trim().toLowerCase();
  if (!lower) return null;
  if (
    lower.includes('disk space') ||
    lower.includes('disk full') ||
    lower.includes('no space') ||
    lower.includes('enospc') ||
    lower.includes('64 mib') ||
    lower.includes('not enough free')
  ) {
    return 'disk_full';
  }
  if (
    lower.includes('recovery_key_missing') ||
    lower.includes('key_missing') ||
    lower.includes('missing key') ||
    lower.includes('no recovery key') ||
    lower.includes('key not found') ||
    lower.includes('decryption key')
  ) {
    return 'key_missing';
  }
  if (
    lower.includes('econnrefused') ||
    lower.includes('unreachable') ||
    lower.includes('fetch failed') ||
    lower.includes('timed out') ||
    lower.includes('enotfound') ||
    lower.includes('enetunreach') ||
    lower.includes('ehostunreach') ||
    lower.includes('econnreset') ||
    lower.includes('epipe') ||
    lower.includes('offline') ||
    lower.includes('away')
  ) {
    return 'machine_away';
  }
  return 'other_error';
}

/**
 * Translates encrypted nightly backup errors into one plain Vietnamese/English sentence.
 */
export function translateEncryptedBackupError(
  rawError: string | null | undefined,
  lang: 'vi' | 'en',
): string {
  const raw = (rawError ?? '').trim();
  const lower = raw.toLowerCase();
  const vi = lang === 'vi';
  if (!raw) return '';

  const kind = classifyEncryptedBackupError(raw);
  if (kind === 'disk_full') {
    return vi
      ? 'Ổ đĩa trên máy này không đủ chỗ trống để lưu bản sao lưu mã hóa.'
      : 'Not enough free disk space on this machine to save the encrypted backup.';
  }
  if (kind === 'key_missing') {
    return vi
      ? 'Bạn chưa lưu khóa khôi phục trong HNMO trên server đó; hãy lưu trước khi cần dùng.'
      : 'The recovery key is not saved in HNMO on that server yet; save it before you need it.';
  }
  if (lower.includes('404') || lower.includes('501') || lower.includes('not supported') || lower.includes('1.0.9')) {
    return vi
      ? 'Server HNMO bản cũ (1.0.8 trở xuống) chưa hỗ trợ sao lưu mã hóa từ xa.'
      : 'Older HNMO server (1.0.8 or earlier) does not support remote encrypted backup.';
  }
  if (lower.includes('sha-256') || lower.includes('sha256') || lower.includes('mismatch')) {
    return vi
      ? 'File sao lưu tải về bị sai mã kiểm tra (SHA-256) nên đã bị hủy để giữ an toàn.'
      : 'Downloaded backup failed SHA-256 verification and was discarded safely.';
  }
  if (lower.includes('backup_in_progress') || lower.includes('already running')) {
    return vi
      ? 'HNMO đang chạy một bản sao lưu khác; HVR sẽ thử lại sau.'
      : 'HNMO is already running another backup; HVR will retry later.';
  }
  if (lower.includes('restore_in_progress') || lower.includes('update_in_progress')) {
    return vi
      ? 'HNMO đang cập nhật hoặc khôi phục dữ liệu nên tạm hoãn sao lưu.'
      : 'HNMO is updating or restoring, so backup is postponed.';
  }
  if (lower.includes('backup_without_players')) {
    return vi
      ? 'HNMO tạm từ chối sao lưu lúc này (chưa sẵn sàng).'
      : 'HNMO could not run encrypted backup right now.';
  }
  if (kind === 'machine_away') {
    return vi
      ? 'Không kết nối được tới server HNMO lúc sao lưu; HVR sẽ tự thử lại sau.'
      : 'Could not reach the HNMO server during backup; HVR will retry automatically.';
  }
  return vi ? 'Sao lưu chưa thành công; HVR sẽ thử lại sau.' : 'Backup did not complete; HVR will retry automatically.';
}

/**
 * Returns plain one-sentence phone warnings for the nightly encrypted backup section:
 * disk full, machine away, missing recovery key, never backed up while enabled, or last backup older than 2 days.
 */
export function getEncryptedBackupPhoneWarnings(
  backup:
    | {
        nightlyEnabled?: boolean | null;
        lastBackupAt?: string | null;
        lastError?: string | null;
        recoveryKeyConfirmedAt?: string | null;
      }
    | null
    | undefined,
  connectionKind: 'ok' | 'stopped' | 'unreachable' | 'unknown',
  lang: 'vi' | 'en',
  nowMs: number = Date.now(),
): EncryptedBackupPhoneWarning[] {
  const vi = lang === 'vi';
  const warnings: EncryptedBackupPhoneWarning[] = [];
  const seenKinds = new Set<EncryptedBackupPhoneWarningKind>();

  const rawError = (backup?.lastError ?? '').trim();
  if (rawError) {
    const errKind = classifyEncryptedBackupError(rawError) ?? 'other_error';
    seenKinds.add(errKind);
    warnings.push({
      kind: errKind,
      message: translateEncryptedBackupError(rawError, lang),
    });
  }

  if (connectionKind === 'unreachable' && !seenKinds.has('machine_away')) {
    seenKinds.add('machine_away');
    warnings.push({
      kind: 'machine_away',
      message: vi
        ? 'Hiện không kết nối được tới HNMO trên server này.'
        : 'Cannot reach HNMO on this server right now.',
    });
  }

  if (!backup?.recoveryKeyConfirmedAt && !seenKinds.has('key_missing')) {
    seenKinds.add('key_missing');
    warnings.push({
      kind: 'key_missing',
      message: vi
        ? 'Bạn chưa lưu khóa khôi phục trong HNMO trên server đó; hãy lưu trước khi cần dùng.'
        : 'The recovery key is not saved in HNMO on that server yet; save it before you need it.',
    });
  }

  if (!backup?.lastBackupAt) {
    if (backup?.nightlyEnabled !== false) {
      warnings.push({
        kind: 'never_backed_up',
        message: vi
          ? 'Sao lưu hằng đêm đang bật nhưng chưa có bản nào được tạo; hãy kiểm tra server HNMO.'
          : 'Nightly backup is on, but no backup has been made yet; please check the HNMO server.',
      });
    }
  } else {
    const lastTs = Date.parse(backup.lastBackupAt);
    if (Number.isFinite(lastTs) && nowMs - lastTs > ENCRYPTED_BACKUP_STALE_MS) {
      warnings.push({
        kind: 'stale_backup',
        message: vi
          ? 'Bản sao lưu mã hóa gần nhất đã quá 2 ngày; hãy kiểm tra lại server HNMO.'
          : 'The last encrypted backup is more than 2 days old; please check the HNMO server.',
      });
    }
  }

  return warnings;
}

/** Shortens a raw browser User-Agent string (e.g. "Mozilla/5.0 ...") into "Chrome trên Windows" / "Chrome on Windows". */
export function formatFriendlyUserAgent(ua: string | null | undefined, lang: 'vi' | 'en'): string {
  const raw = (ua ?? '').trim();
  if (!raw) {
    return lang === 'vi' ? 'Thiết bị không rõ' : 'Unknown device';
  }
  let browser = lang === 'vi' ? 'Trình duyệt' : 'Browser';
  if (/DktxHvrDesktop/i.test(raw)) {
    browser = lang === 'vi' ? 'Ứng dụng HVR' : 'HVR App';
  } else if (/Edg\//i.test(raw)) {
    browser = 'Edge';
  } else if (/OPR\/|Opera/i.test(raw)) {
    browser = 'Opera';
  } else if (/Firefox\//i.test(raw)) {
    browser = 'Firefox';
  } else if (/Chrome\/|CriOS\//i.test(raw)) {
    browser = 'Chrome';
  } else if (/Safari\//i.test(raw)) {
    browser = 'Safari';
  }

  let os: string | null = null;
  if (/Windows/i.test(raw)) os = 'Windows';
  else if (/Android/i.test(raw)) os = 'Android';
  else if (/iPhone|iPad|iOS/i.test(raw)) os = 'iPhone/iPad';
  else if (/Macintosh|Mac OS X/i.test(raw)) os = 'Mac';
  else if (/Linux/i.test(raw)) os = 'Linux';

  return os ? (lang === 'vi' ? `${browser} trên ${os}` : `${browser} on ${os}`) : browser;
}

export function isHnmoUpdateDone(
  link: HnmoLinkSummary | null,
  targetVersion: string | null,
): boolean {
  if (!link || link.lastError || !link.lastStatus?.healthy) {
    return false;
  }
  const runningVersion = (link.lastStatus.version ?? '').trim().replace(/^v/i, '');
  const expectedVersion = (targetVersion ?? '').trim().replace(/^v/i, '');
  if (!expectedVersion || runningVersion !== expectedVersion) {
    return false;
  }
  const realms = link.lastStatus.realms ?? [];
  const enabledRealms = realms.filter((r) => r.enabled);
  if (enabledRealms.length === 0) {
    return realms.some((r) => r.running);
  }
  return enabledRealms.some((r) => r.running);
}

export const HNMO_UPDATE_UNREACHABLE_TIMEOUT_MS = 10 * 60_000;

export function shouldApplyUpdateCheckResponse(
  activeInstanceId: string | null | undefined,
  responseInstanceId: string | null | undefined,
): boolean {
  return Boolean(activeInstanceId && responseInstanceId && activeInstanceId === responseInstanceId);
}

export function isHnmoUpdateFailedState(state: string | null | undefined): boolean {
  const norm = (state ?? '').trim().toLowerCase();
  return norm === 'failed' || norm === 'error';
}

export function hasHnmoUpdateTimedOut(
  lastReachableAtMs: number,
  nowMs: number = Date.now(),
): boolean {
  return nowMs - lastReachableAtMs >= HNMO_UPDATE_UNREACHABLE_TIMEOUT_MS;
}

export function formatHnmoUpdateStateLabel(
  state: string | null | undefined,
  lang: 'vi' | 'en',
): string {
  const norm = (state ?? '').trim().toLowerCase();
  if (norm === 'starting') return lang === 'vi' ? 'Đang bắt đầu' : 'Starting';
  if (norm === 'checking') return lang === 'vi' ? 'Đang kiểm tra' : 'Checking';
  if (norm === 'downloading') return lang === 'vi' ? 'Đang tải xuống' : 'Downloading';
  if (norm === 'verifying') return lang === 'vi' ? 'Đang xác thực' : 'Verifying';
  if (norm === 'installing' || norm === 'extracting') return lang === 'vi' ? 'Đang cài đặt' : 'Installing';
  if (norm === 'restarting') return lang === 'vi' ? 'Đang khởi động lại' : 'Restarting';
  if (norm === 'done') return lang === 'vi' ? 'Hoàn tất' : 'Done';
  if (norm === 'failed' || norm === 'error') return lang === 'vi' ? 'Thất bại' : 'Failed';
  return lang === 'vi' ? 'Đang cập nhật' : 'Updating';
}

function normalizeHnmoUrlForMatch(raw: string | null | undefined): string {
  return String(raw ?? '').trim().toLowerCase().replace(/\/+$/, '');
}

/**
 * Name the screen already knows for the HNMO server at `bridgeUrl` (the private-network
 * peer name from a scan), sent along when pairing a new server in case HNMO reports none.
 */
export function pickHnmoServerNameHint(
  bridgeUrl: string,
  endpoints: ReadonlyArray<{ url: string; peerName?: string | null }> | null | undefined,
): string | null {
  const target = normalizeHnmoUrlForMatch(bridgeUrl);
  if (!target || !endpoints) return null;
  const match = endpoints.find((ep) => normalizeHnmoUrlForMatch(ep.url) === target);
  const name = match?.peerName?.trim() ?? '';
  return name ? name : null;
}

/**
 * Plain message for a failed "pair with a new HNMO server" attempt, in the page language.
 */
export function describePairNewHnmoError(
  err: { message?: string | null; messageVi?: string | null; status?: number | null } | null | undefined,
  lang: 'vi' | 'en',
): string {
  const vi = err?.messageVi?.trim();
  const en = err?.message?.trim();
  if (lang === 'vi' && vi) return vi;
  if (lang === 'en' && en && vi) return en;
  if (err?.status === 0 || (!vi && !en)) {
    return lang === 'vi'
      ? 'Không ghép nối được. Hãy kiểm tra kết nối mạng rồi thử lại.'
      : 'Pairing did not work. Check your network connection and try again.';
  }
  return lang === 'vi'
    ? 'Không ghép nối được. Hãy kiểm tra địa chỉ và mã ghép nối rồi thử lại.'
    : en || 'Pairing did not work. Check the address and the pairing code, then try again.';
}
