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
    lower.includes('tailscale') ||
    lower.includes('private-mesh') ||
    lower.includes('private network') ||
    lower.includes('100.64.') ||
    lower.includes('bridge_unreachable') ||
    lower.includes('econnrefused') ||
    lower.includes('etimedout') ||
    lower.includes('ehostunreach') ||
    lower.includes('unable to reach') ||
    lower.includes('failed to fetch')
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

  if (lower.includes('oci') || lower.includes('oracle') || lower.includes('tenancy') || lower.includes('fingerprint')) {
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
