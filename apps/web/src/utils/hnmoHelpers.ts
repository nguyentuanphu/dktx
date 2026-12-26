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
