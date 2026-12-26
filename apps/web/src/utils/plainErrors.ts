export type PlainUiLang = 'vi' | 'en';

export interface PlainErrorInfo {
  title: string;
  summary: string;
  steps: string[];
  technical?: string;
}

function extractRawMessage(errOrMessage: unknown): string {
  if (!errOrMessage) return '';
  if (typeof errOrMessage === 'string') return errOrMessage.trim();
  if (errOrMessage instanceof Error) return errOrMessage.message.trim();
  if (typeof errOrMessage === 'object' && 'message' in errOrMessage) {
    return String((errOrMessage as { message: unknown }).message ?? '').trim();
  }
  return String(errOrMessage).trim();
}

/**
 * Translates technical backend, network, Tailscale, OCI, or HNMO errors into plain language
 * with concrete next steps (hiding raw HTTP status codes and stack traces in Simple Mode).
 */
export function translatePlainError(errOrMessage: unknown, lang: PlainUiLang): PlainErrorInfo {
  const raw = extractRawMessage(errOrMessage);
  const lower = raw.toLowerCase();
  const vi = lang === 'vi';

  if (
    lower.includes('vui lòng') ||
    lower.includes('please fill') ||
    lower.includes('please enter') ||
    lower.includes('is required') ||
    lower.includes('missing required')
  ) {
    return {
      title: vi ? 'Cần điền thêm thông tin còn thiếu' : 'Missing required fields',
      summary: raw || (vi ? 'Bạn hãy kiểm tra lại các ô đang để trống bên dưới.' : 'Please fill in the highlighted fields below.'),
      steps: vi
        ? [
            'Xem lại từng ô đang trống hoặc còn sai định dạng.',
            'Điền xong rồi bấm Tiếp tục.',
          ]
        : [
            'Review any empty or highlighted input field.',
            'Fill it in and continue.',
          ],
      technical: raw || undefined,
    };
  }

  if (
    lower.includes('bridge_unreachable') ||
    lower.includes('econnrefused') ||
    lower.includes('etimedout') ||
    lower.includes('ehostunreach') ||
    lower.includes('unable to reach') ||
    lower.includes('failed to fetch') ||
    lower.includes('private-mesh') ||
    lower.includes('private network') ||
    ((lower.includes('tailscale') || lower.includes('100.64.')) &&
      !lower.includes('ổ đĩa') &&
      !lower.includes('disk') &&
      !lower.includes('quota'))
  ) {
    return {
      title: vi ? 'Chưa kết nối được tới máy chủ' : 'Could not reach the server',
      summary: vi
        ? 'Ứng dụng không chạm tới được máy qua mạng riêng Tailscale (có thể Tailscale trên máy này chưa bật hoặc máy đang tắt).'
        : 'Could not reach the machine over private Tailscale mesh (Tailscale may be off on this device or the machine is turned off).',
      steps: vi
        ? [
            'Mở ứng dụng Tailscale trên điện thoại hoặc máy tính và gạt nút kết nối sang màu xanh.',
            'Kiểm tra xem máy chủ còn đang chạy hay đã bị tắt.',
            'Đợi vài giây rồi bấm nút Thử lại.',
          ]
        : [
            'Open the Tailscale app on this device and make sure the switch is green.',
            'Check that the remote machine is turned on.',
            'Wait a moment and tap Try again.',
          ],
      technical: raw || undefined,
    };
  }

  if (
    lower.includes('read-only') ||
    lower.includes('read_only') ||
    lower.includes('permission') ||
    lower.includes('notauthorizedornotfound') ||
    lower.includes('policy')
  ) {
    return {
      title: vi ? 'Tài khoản Oracle đang ở chế độ Chỉ xem' : 'Oracle account is in Read-only mode',
      summary: vi
        ? 'Bạn xem được tình trạng máy và chi phí, nhưng chưa mở quyền bấm nút Nguồn hoặc tạo sao lưu qua Oracle.'
        : 'You can check machine health and free-tier status, but remote power and backup permissions are not added in Oracle yet.',
      steps: vi
        ? [
            'Vào mục Thiết lập -> Cho phép bật/tắt máy từ xa.',
            'Làm theo Bước 0 (tạo nhóm hvr-control-plane và thêm tài khoản API) rồi dán 2 dòng quyền bổ sung trên Oracle Cloud.',
          ]
        : [
            'Open Setup -> Allow Remote Power On/Off.',
            'Complete Step 0 (create group & add API user) and paste the 2 extra rules in Oracle Cloud.',
          ],
      technical: raw || undefined,
    };
  }

  if (
    lower.includes('step-up') ||
    lower.includes('step_up') ||
    lower.includes('totp') ||
    lower.includes('2fa') ||
    lower.includes('mfa') ||
    lower.includes('passkey')
  ) {
    return {
      title: vi ? 'Cần mã xác nhận bảo mật 2 lớp (2FA)' : 'Two-factor verification required',
      summary: vi
        ? 'Thao tác quan trọng này đòi hỏi mã 6 số từ app xác thực hoặc vân tay/FaceID để bảo vệ máy của bạn.'
        : 'This important action requires a fresh 6-digit code or Passkey check.',
      steps: vi
        ? [
            'Kiểm tra lại mã 6 số đang hiện trên điện thoại (tránh dùng mã đã qua 30 giây).',
            'Nếu chưa bật 2FA, vào mục Bảo mật để quét mã QR trong 30 giây.',
          ]
        : [
            'Enter the current 6-digit code from your authenticator app.',
            'If 2FA is not set up yet, enable it in Security settings first.',
          ],
      technical: raw || undefined,
    };
  }

  if (lower.includes('confirmation_required') || lower.includes('confirmtext') || lower.includes('typed confirmation')) {
    return {
      title: vi ? 'Cần gõ đúng tên máy để xác nhận' : 'Please type the exact machine name',
      summary: vi
        ? 'Để tránh bấm nhầm làm tắt máy hoặc đá người chơi ra ngoài, bạn cần gõ chính xác tên máy đang hiển thị.'
        : 'To prevent accidental downtime, type the displayed machine name before confirming.',
      steps: vi
        ? [
            'Gõ lại đúng từng chữ tên máy (hoặc sao chép tên máy ở khung hướng dẫn).',
            'Nhập mã 2FA và bấm xác nhận lại.',
          ]
        : [
            'Enter the exact machine name shown in the dialog.',
            'Provide your 2FA code and confirm again.',
          ],
      technical: raw || undefined,
    };
  }

  if (
    lower.includes('pairing_expired') ||
    lower.includes('invalid_pairing_code') ||
    lower.includes('invalid_name') ||
    lower.includes('pairing')
  ) {
    return {
      title: vi ? 'Mã ghép nối HNMO không đúng hoặc đã hết hạn' : 'HNMO pairing code invalid or expired',
      summary: vi
        ? 'Mã ghép nối chỉ dùng một lần trong thời gian ngắn để đảm bảo an toàn cho máy chủ game.'
        : 'Pairing codes are single-use and short-lived to keep your game server secure.',
      steps: vi
        ? [
            'Mở trang quản trị HNMO -> Thiết bị quản lý (Management devices) và tạo một mã/QR mới.',
            'Quét mã QR hoặc dán mã mới vào ô ghép nối ngay trong vài phút.',
          ]
        : [
            'Open HNMO Admin Panel -> Management devices and generate a new code or QR.',
            'Scan or paste the fresh code right away.',
          ],
      technical: raw || undefined,
    };
  }

  if (
    lower.includes('insufficient_role') ||
    lower.includes('unauthorized') ||
    lower.includes('forbidden')
  ) {
    return {
      title: vi ? 'Tài khoản chưa đủ quyền cho thao tác này' : 'Higher permission role required',
      summary: vi
        ? 'Tài khoản đăng nhập hoặc thiết bị ghép nối này hiện không được cấp quyền thực hiện lệnh vừa rồi.'
        : 'Your current account or paired device role cannot perform this action.',
      steps: vi
        ? [
            'Nếu đang ghép nối HNMO, hãy tạo mã ghép nối mới với quyền Operator hoặc Administrator.',
            'Hoặc đăng nhập bằng tài khoản Quản trị viên (Administrator).',
          ]
        : [
            'Pair again with Operator or Administrator role if using HNMO management.',
            'Or sign in with an Administrator account.',
          ],
      technical: raw || undefined,
    };
  }

  if (lower.includes('host_key_changed') || lower.includes('host key mismatch')) {
    return {
      title: vi ? 'Cảnh báo: Dấu vân tay máy chủ SSH vừa thay đổi!' : 'Warning: Server SSH fingerprint changed!',
      summary: vi
        ? 'Máy này đang dùng một khóa nhận diện khác với lần đầu bạn kết nối. HVR đã chặn kết nối để bảo vệ bạn.'
        : 'This server presented a different host key than your saved fingerprint. Connection blocked for safety.',
      steps: vi
        ? [
            'Chỉ xác nhận tin cậy khóa mới nếu bạn chắc chắn vừa cài lại hệ điều hành hoặc đổi khóa trên VPS này.',
            'Nếu không phải bạn làm, KHÔNG bấm kết nối tiếp và kiểm tra lại Tailscale.',
          ]
        : [
            'Only accept the new key if you intentionally rebuilt the server or rotated SSH host keys.',
            'Otherwise do NOT proceed and verify the server over Tailscale.',
          ],
      technical: raw || undefined,
    };
  }

  if (
    !lower.includes('always free') &&
    !lower.includes('quota') &&
    (lower.includes('notauthenticated') ||
      lower.includes('authentication') ||
      lower.includes('signing') ||
      lower.includes('invalid key') ||
      lower.includes('bad fingerprint') ||
      (lower.includes('oracle') && !lower.includes('warning')) ||
      lower.includes('fingerprint'))
  ) {
    return {
      title: vi ? 'Oracle chưa nhận khóa hoặc sai thông tin tài khoản' : 'Oracle rejected the key or account ID',
      summary: vi
        ? 'Kiểm tra lại bạn đã dán đúng Khóa công khai lên mục API Keys của đúng người dùng trên Oracle Cloud chưa.'
        : 'Double-check that the public key was pasted and saved under API Keys for the same Oracle user.',
      steps: vi
        ? [
            'Vào Oracle Cloud -> User Settings -> API Keys -> kiểm tra khóa vừa dán đã bấm Add lưu chưa.',
            'So lại mã Tenancy OCID, User OCID và Khu vực (Region) xem có dư khoảng trắng hoặc thiếu chữ không.',
          ]
        : [
            'In Oracle Cloud -> User Settings -> API Keys, verify the public key was saved.',
            'Check Tenancy OCID, User OCID, and Home Region for typos.',
          ],
      technical: raw || undefined,
    };
  }

  if (
    lower.includes('hnmo service/realm down') ||
    (lower.includes('hnmo') && lower.includes('stopped:'))
  ) {
    const onMatch = raw.match(/on\s+([^\n·(]+)/i);
    const stoppedMatch = raw.match(/stopped:\s*([^\n·)]+)/i);
    const host = onMatch ? onMatch[1].trim() : vi ? 'máy chủ HNMO' : 'HNMO host';
    const season = stoppedMatch ? stoppedMatch[1].trim() : '';
    return {
      title: season
        ? vi
          ? `${season} đã dừng trên ${host}`
          : `${season} stopped on ${host}`
        : vi
          ? `Dịch vụ HNMO đã dừng trên ${host}`
          : `HNMO service stopped on ${host}`,
      summary: vi
        ? 'Một hoặc nhiều season trên máy chủ HNMO vừa dừng. Mở khu vực HNMO để kiểm tra hoặc khởi động lại.'
        : 'One or more HNMO seasons stopped on this host. Open the HNMO tab to inspect or restart them.',
      steps: vi
        ? [
            'Mở tab HNMO để xem season nào đang tắt và bấm Mở season.',
            'Nếu cả máy chủ không phản hồi, kiểm tra lại HNMO trên máy chủ đó.',
          ]
        : [
            'Open the HNMO tab to see which season stopped and tap Start.',
            'If the whole host is unreachable, check HNMO on that computer.',
          ],
      technical: raw || undefined,
    };
  }

  return {
    title: vi ? 'Chưa thực hiện được thao tác này' : 'Could not complete that action',
    summary: vi
      ? 'Đã có trục trặc nhẹ khi xử lý yêu cầu. Bạn có thể xem lại kết nối mạng riêng rồi thử lại.'
      : 'Something interrupted this request. Check your private network connection and try again.',
    steps: vi
      ? [
          'Kiểm tra Tailscale đã bật màu xanh trên thiết bị.',
          'Bấm Thử lại hoặc mở mục Kiểm tra lỗi để xem chi tiết.',
        ]
      : [
          'Verify Tailscale is turned on.',
          'Tap Retry or open Troubleshooting for guidance.',
        ],
    technical: raw || undefined,
  };
}

export interface PlainAlertInput {
  category: string;
  severity?: string;
  title: string;
  message: string;
  instanceName?: string | null;
  metricValue?: number | string | null;
  thresholdValue?: number | string | null;
}

function formatAlertMetric(val: number | string | null | undefined, fallback: string): string {
  if (val === null || val === undefined || val === '') return fallback;
  return typeof val === 'number' ? String(val) : val;
}

/**
 * Translates structured alerts (disk, quota/cost, idle reclamation, down, backup, cert, HNMO)
 * into plain VI/EN action cards without misclassifying keywords like `OCI` or `Tailscale`.
 */
export function translatePlainAlert(alert: PlainAlertInput, lang: PlainUiLang): PlainErrorInfo {
  const cat = alert.category.toLowerCase();
  const text = `${alert.title} ${alert.message}`.toLowerCase();
  const vi = lang === 'vi';
  const target = alert.instanceName ? ` (${alert.instanceName})` : '';

  if (cat.includes('disk') || text.includes('ổ đĩa') || text.includes('disk')) {
    const metricText =
      typeof alert.metricValue === 'number'
        ? `${alert.metricValue}%`
        : formatAlertMetric(alert.metricValue, 'cao');
    const threshText =
      typeof alert.thresholdValue === 'number'
        ? `${alert.thresholdValue}%`
        : formatAlertMetric(alert.thresholdValue, '85%');
    return {
      title: vi ? `Ổ đĩa sắp đầy${target}` : `Disk space running low${target}`,
      summary: vi
        ? `Dung lượng ổ đĩa đang chạm ngưỡng ${metricText} (mức cảnh báo ${threshText}). Nếu đầy 100%, máy hoặc HNMO có thể ngừng lưu dữ liệu.`
        : `Disk usage reached ${metricText} (threshold ${threshText}). A full disk can stop logs, saves, or backups.`,
      steps: vi
        ? [
            'Mở cửa sổ lệnh (SSH2) trên máy này.',
            'Dọn log cũ, bản sao lưu thừa hoặc mở rộng ổ đĩa trên Oracle.',
            'Tạo một bản sao lưu mới nếu cần giữ dữ liệu quan trọng.',
          ]
        : [
            'Open the shell (SSH2) on this machine.',
            'Clean up old logs or redundant archive files.',
            'Optionally snapshot the boot volume before deleting large data.',
          ],
      technical: alert.message,
    };
  }

  if (
    cat.includes('quota') ||
    cat.includes('cost') ||
    cat.includes('free_tier') ||
    text.includes('always free') ||
    text.includes('quota') ||
    text.includes('billing')
  ) {
    return {
      title: vi ? 'Sắp chạm giới hạn Gói Miễn phí Oracle' : 'Approaching Oracle Always Free limit',
      summary: vi
        ? 'Tài nguyên hoặc băng thông hàng tháng trên tài khoản Oracle này đang vượt ngưỡng an toàn và có thể phát sinh phí nếu tiếp tục dùng thêm.'
        : 'Usage on this Oracle account is nearing Always Free limits and may incur billing if usage grows.',
      steps: vi
        ? [
            'Mở chi tiết tài khoản Oracle hoặc xem các máy đang chạy Windows / cấu hình cao.',
            'Tắt hoặc giảm bớt máy không dùng, đặc biệt các máy ngoài Khu vực gốc (Home Region).',
            'Kiểm tra phần chi phí dự kiến trên trang chủ Oracle.',
          ]
        : [
            'Review running Windows or flex instances on this Oracle account.',
            'Stop unused instances to stay inside Always Free limits.',
            'Check Billing & Cost Management in Oracle Console if needed.',
          ],
      technical: alert.message,
    };
  }

  if (cat.includes('idle') || text.includes('idle') || text.includes('reclaim')) {
    return {
      title: vi ? `Máy có nguy cơ bị Oracle thu hồi do quá nhàn rỗi${target}` : `Idle reclamation risk${target}`,
      summary: vi
        ? 'CPU, RAM và mạng dùng quá thấp liên tục nhiều ngày có thể khiến Oracle tự thu hồi máy Miễn phí.'
        : 'Sustained ultra-low utilization may cause Oracle to reclaim Always Free compute instances.',
      steps: vi
        ? [
            'Tạo bản sao lưu (Snapshot) cho dữ liệu quan trọng.',
            'Nếu không cần máy này nữa, hãy tắt gọn thay vì để chạy không.',
          ]
        : [
            'Take a volume snapshot if the machine holds important state.',
            'Keep normal lightweight service activity or stop if no longer needed.',
          ],
      technical: alert.message,
    };
  }

  if (cat.includes('memory') || cat.includes('ram') || cat.includes('cpu') || text.includes('memory') || text.includes('cpu')) {
    return {
      title: vi ? `Máy đang tải cao (${alert.category.toUpperCase()})${target}` : `High resource usage${target}`,
      summary: vi
        ? 'CPU hoặc bộ nhớ RAM đang tăng cao bất thường, có thể gây giật lag hoặc rớt người chơi.'
        : 'CPU or RAM utilization exceeded threshold, which can cause lag.',
      steps: vi
        ? [
            'Mở cửa sổ lệnh hoặc khu vực HNMO để xem tiến trình đang ngốn tài nguyên.',
            'Khởi động lại dịch vụ hoặc máy nếu bị treo.',
          ]
        : [
            'Inspect top processes via SSH2 or check HNMO status.',
            'Restart stalled services or reboot if unresponsive.',
          ],
      technical: alert.message,
    };
  }

  if (cat.includes('backup') || text.includes('backup') || text.includes('sao lưu')) {
    return {
      title: vi ? `Bản sao lưu gần nhất gặp sự cố${target}` : `Backup warning${target}`,
      summary: vi
        ? 'Sao lưu tự động chưa hoàn tất hoặc đã quá lâu chưa có bản sao lưu mới.'
        : 'The latest backup failed or is overdue.',
      steps: vi
        ? [
            'Mở tab Nguồn & Sao lưu (hoặc Khu vực HNMO) và bấm Sao lưu ngay.',
            'Kiểm tra lại dung lượng ổ đĩa còn trống.',
          ]
        : [
            'Open Power & Backup (or HNMO Console) and trigger a manual backup.',
            'Verify free disk space is sufficient.',
          ],
      technical: alert.message,
    };
  }

  return translatePlainError(`${alert.title} ${alert.message}`, lang);
}
