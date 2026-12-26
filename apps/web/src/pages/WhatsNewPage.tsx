import { useState } from 'react';
import type { HvrUpdateStatus } from '@dktx/shared';
import { useSimpleMode } from '../context/SimpleModeContext';

interface WhatsNewPageProps {
  updateStatus: HvrUpdateStatus | null;
  onBack: () => void;
}

interface ReleaseEntry {
  version: string | null;
  date: string;
  titleVi: string;
  titleEn: string;
  itemsVi: string[];
  itemsEn: string[];
}

const RELEASE_ENTRIES: readonly ReleaseEntry[] = [
  {
    version: null,
    date: '27 Dec 2026',
    titleVi: 'Ghép nối HNMO khi chưa có máy, tự điền mã cài đặt và thông báo dễ hiểu hơn',
    titleEn: 'Pair with HNMO from an empty start, auto-filled setup code, and clearer messages',
    itemsVi: [
      'Có thể ghép nối thẳng với HNMO ngay cả khi chưa thêm tài khoản Oracle hoặc máy nào; trang bắt đầu hiển thị rõ hai lựa chọn: Ghép nối với HNMO và Thêm tài khoản Oracle.',
      'Mở lại HVR khi ứng dụng đang chạy ở khay hệ thống sẽ đưa cửa sổ HVR lên lại ngay.',
      'Trên máy tính cài đặt, HVR tự điền mã cài đặt một lần và tự đồng bộ ngôn ngữ thanh trên cùng theo ngôn ngữ của trang.',
      'Trang Bảo mật & Nhật ký viết lại bằng ngôn ngữ dễ hiểu, tự tạo mã QR khi bật mã 6 số sau này, và hiển thị danh sách người dùng dạng thẻ gọn trên điện thoại.',
      'Thông báo rõ ràng bằng Tiếng Việt và Tiếng Anh khi máy chủ HNMO dùng bản cũ (1.0.8), chưa đủ quyền hoặc trả lời chậm, đồng thời giữ nguyên bản HVR đang chạy nếu quá trình tự cập nhật bị gián đoạn.',
    ],
    itemsEn: [
      'Pair with an HNMO server directly even when HVR has no machines yet; the empty start page shows both Pair with HNMO and Add an Oracle account.',
      'Launching HVR again while it is running in the system tray now brings its window back to the front.',
      'On your computer, the HVR window fills in the one-time setup code automatically and keeps its top bar in the same language as the page.',
      'Rewrote the Security page in plain language, added a local QR code when turning on the 6-digit code later, and stacked the users table into cards on phones.',
      'Clearer Vietnamese and English messages when an HNMO server is older (1.0.8), lacks permission, or is slow to answer, plus safer HVR self-updates that keep the running version working if a download fails.',
    ],
  },
  {
    version: 'v0.2.116',
    date: '26 Dec 2026',
    titleVi: 'Nút cập nhật HNMO, mã QR khi thiết lập và cập nhật vào đúng thư mục',
    titleEn: 'Update button for HNMO, QR code at setup, and updates in the right folder',
    itemsVi: [
      'Bản cập nhật HVR luôn được cài vào đúng thư mục HVR đang chạy.',
      'Thêm nút "Cập nhật HNMO" kèm tiến độ từng bước. Nút này dùng được khi máy chủ chạy HNMO 1.0.9 trở lên.',
      'Lần mở đầu tiên hiện tiếng Việt, có mã QR để thêm mã xác thực 2 bước vào điện thoại.',
      'Khi chưa ghép nối máy nào, trang đầu ghi rõ "Chưa có máy nào" và chỉ cách ghép nối.',
      'Các dòng cụm game gọn hơn trên điện thoại.',
      'Thêm trang "Có gì mới" này.',
      'Lưu ý nâng cấp từ bản 0.2.103 trở về trước: nếu bạn từng chuyển thư mục HVR sang chỗ mới, hãy đóng HVR trước, tải gói mới một lần bằng tay và giải nén đè vào thư mục đang chạy.',
    ],
    itemsEn: [
      'HVR updates are now always installed into the folder HVR is running from.',
      'Added an "Update HNMO" button that shows each step. It works once the server runs HNMO 1.0.9 or later.',
      'The first start is in Vietnamese and shows a QR code for adding the two-step code to your phone.',
      'With no paired machine yet, the start page says "No machines yet" and shows how to pair one.',
      'Tidier season rows on phones.',
      'Added this "What\'s new" page.',
      'Upgrade note for 0.2.103 and earlier: if you ever moved HVR to a new folder, close HVR first, download the new zip once by hand, and extract it over your running folder.',
    ],
  },
  {
    version: 'v0.2.103',
    date: '26 Dec 2026',
    titleVi: 'Giao diện tối, Trang Quản Trị trong HVR, Sao lưu mã hoá & Kiểm tra cổng',
    titleEn: 'Dark Themes, Embedded Admin Panel, Nightly Encrypted Backups & Port Checks',
    itemsVi: [
      'Thêm 5 màu giao diện tối (Mặc định xanh rêu khớp launcher HNMO, Xanh dương, Vàng đồng, Đỏ hoa hồng, Tím) đồng bộ với màu thương hiệu của máy chủ.',
      'Mở Trang Quản Trị HNMO ngay trong cửa sổ HVR trên máy tính (giữ nguyên thanh công cụ HVR, không lưu mật khẩu, chỉ mở đúng địa chỉ mạng riêng của máy đang chọn).',
      'Thêm nút mở Trang Quản Trị HNMO rõ ràng trên điện thoại và trình duyệt, kèm hướng dẫn bật Tailscale khi không kết nối được.',
      'Tự động sao lưu mã hóa HNMO hằng đêm sang máy chủ ghép nối (mặc định bật khi ghép nối, giữ 7 bản tự động tách riêng với bản sao lưu tay, không lưu khóa khôi phục trên máy nhận).',
      'Thêm cảnh báo khi HNMO dừng đột ngột kèm nút bật lại, thông báo rõ khi máy chủ không phản hồi, và chẩn đoán lỗi bằng ngôn ngữ dễ hiểu.',
      'Thêm kiểm tra cổng kết nối trên máy chủ và kiểm tra từ bên ngoài bằng địa chỉ IP công khai.',
      'Thêm điều khiển kick nhân vật, gửi thông báo trong game (chỉ Quản trị viên), công tắc ẩn/hiện cụm game, và tự bật HNMO cùng Windows.',
      'Hiển thị thông báo song ngữ rõ ràng nếu máy chủ HNMO chưa đăng nhập Google để dùng điều khiển từ xa.',
    ],
    itemsEn: [
      'Added 5 dark color themes (default green matching the HNMO launcher, blue, gold, red, and violet) with host brand color support.',
      'Embedded the paired HNMO Admin Panel inside the HVR desktop window (keeping the HVR menu visible, storing no passwords, and locking navigation to the active paired host).',
      'Added a clear Open HNMO Admin Panel button on phone and browser, with plain Tailscale guidance when the host is unreachable.',
      'Added automatic nightly encrypted HNMO backups to the paired machine (enabled on pairing, keeps 7 nightly copies separate from manual copies, never stores the recovery key on the receiver).',
      'Added plain-language crash notices with a one-click Start button, clear "no answer since" status when the host is offline, and simplified host diagnostics.',
      'Added local port checks and external reachability checks using the server public IP address.',
      'Added Administrator-only player kick and in-game broadcast controls, season visibility switches, and Start-with-Windows toggle.',
      'Added a bilingual sign-in prompt when the HNMO host has not signed in with Google for remote control.',
    ],
  },
];

export function WhatsNewPage({ updateStatus, onBack }: WhatsNewPageProps) {
  const { lang, bi } = useSimpleMode();
  const [showBothLanguages, setShowBothLanguages] = useState(false);

  return (
    <div className="dktx-stack">
      <div className="dktx-card">
        <div className="dktx-card-header" style={{ flexWrap: 'wrap', gap: 10 }}>
          <div>
            <h1 className="dktx-page-title" style={{ marginBottom: 4 }}>
              {bi('Có gì mới trong HVR', "What's new in HVR")}
            </h1>
            <div className="dktx-hint">
              {bi(
                'Ghi chú cập nhật chi tiết bằng Tiếng Việt và Tiếng Anh.',
                'Detailed release notes in English and Vietnamese.',
              )}
            </div>
          </div>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
            <button
              type="button"
              className="dktx-btn dktx-btn-secondary dktx-btn-sm"
              onClick={() => setShowBothLanguages((prev) => !prev)}
            >
              {showBothLanguages
                ? bi('Chỉ hiện ngôn ngữ đang chọn', 'Show active language only')
                : bi('Hiện cả Tiếng Việt & English', 'Show both EN & VI')}
            </button>
            <button type="button" className="dktx-btn dktx-btn-ghost dktx-btn-sm" onClick={onBack}>
              ← {bi('Quay lại Thiết lập', 'Back to Setup')}
            </button>
          </div>
        </div>

        {updateStatus?.latestVersion && (
          <div
            style={{
              padding: '10px 12px',
              borderRadius: 10,
              background: 'var(--bg-surface-elevated)',
              border: '1px solid var(--border-subtle)',
              fontSize: 13,
              marginBottom: 14,
            }}
          >
            <strong>{bi('Phiên bản hiện tại:', 'Current version:')}</strong> v{updateStatus.currentVersion}
            {' · '}
            <strong>{bi('Mới nhất trên Hub:', 'Hub latest:')}</strong> v{updateStatus.latestVersion}
          </div>
        )}

        <div className="dktx-stack" style={{ gap: 16 }}>
          {RELEASE_ENTRIES.map((entry) => {
            const showVi = showBothLanguages || lang === 'vi';
            const showEn = showBothLanguages || lang === 'en';
            return (
              <article
                key={entry.version ?? 'this-version'}
                style={{
                  padding: '14px 16px',
                  borderRadius: 12,
                  background: 'var(--bg-surface-elevated)',
                  border: '1px solid var(--border-subtle)',
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap', marginBottom: 10 }}>
                  <div style={{ fontWeight: 700, fontSize: 16 }}>
                    {entry.version ?? bi('Bản này', 'This version')} — {lang === 'vi' ? entry.titleVi : entry.titleEn}
                  </div>
                  <span className="dktx-badge dktx-badge-ok">{entry.date}</span>
                </div>

                {showVi && (
                  <div style={{ marginBottom: showEn ? 14 : 0 }}>
                    {showBothLanguages && (
                      <div style={{ fontWeight: 600, fontSize: 13, marginBottom: 6 }}>Tiếng Việt</div>
                    )}
                    <ul style={{ margin: 0, paddingLeft: 20, display: 'grid', gap: 6, fontSize: 13.5, lineHeight: 1.5 }}>
                      {entry.itemsVi.map((item, idx) => (
                        <li key={idx}>{item}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {showEn && (
                  <div>
                    {showBothLanguages && (
                      <div style={{ fontWeight: 600, fontSize: 13, marginBottom: 6 }}>English</div>
                    )}
                    <ul style={{ margin: 0, paddingLeft: 20, display: 'grid', gap: 6, fontSize: 13.5, lineHeight: 1.5 }}>
                      {entry.itemsEn.map((item, idx) => (
                        <li key={idx}>{item}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </article>
            );
          })}
        </div>
      </div>
    </div>
  );
}
