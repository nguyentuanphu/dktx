import { useState } from 'react';
import {
  getOciRegionShortLabel,
  type AutoDiscoveryReport,
  type SetupChecklistStatus,
  type UserProfile,
  type VpsInstance,
} from '@dktx/shared';
import type { AppTab, HelperBridgeStatus } from '../api/client';
import { useSimpleMode } from '../context/SimpleModeContext';
import { HelpBox, HelpButton, PlainErrorAlert } from './HelpToggle';

export interface SimpleSetupViewProps {
  user: UserProfile;
  instances: VpsInstance[];
  setupStatus: SetupChecklistStatus | null;
  helperStatus: HelperBridgeStatus | null;
  discovery: AutoDiscoveryReport | null;
  discovering: boolean;
  banner: { kind: 'success' | 'info' | 'error'; text: string } | null;
  pairingResult: { deviceName: string; pairingCode?: string } | null;
  step1Done: boolean;
  step2Done: boolean;
  step3Done: boolean;
  onScanNetwork: () => Promise<void>;
  onApplyMatches: () => void;
  onSeedSandbox: () => void;
  onPairHelper: () => void;
  onDismissBanner: () => void;
  onNavigate: (tab: AppTab, subView?: string) => void;
}

/**
 * Simple Mode First-Run & 3-Step Setup ("Thiết lập" / Screen 4): guides users cleanly through
 * 2FA, Adding Oracle (Singapore/Sydney + Free Tier default), and Auto-detecting HVR + Tailscale.
 */
export function SimpleSetupView({
  instances,
  setupStatus,
  helperStatus,
  discovery,
  discovering,
  banner,
  pairingResult,
  step1Done,
  step2Done,
  step3Done,
  onScanNetwork,
  onApplyMatches,
  onSeedSandbox,
  onPairHelper,
  onDismissBanner,
  onNavigate,
}: SimpleSetupViewProps) {
  const { lang, bi } = useSimpleMode();
  const [helpOpen, setHelpOpen] = useState(false);

  const completedCount = [step1Done, step2Done, step3Done].filter(Boolean).length;
  const pct = Math.round((completedCount / 3) * 100);

  return (
    <div className="sm-page">
      <div className="sm-page-head">
        <div>
          <h1 className="sm-page-title">{bi('Thiết lập lần đầu', 'First-time Setup')}</h1>
          <p className="sm-page-desc">
            {bi(
              'Chỉ 3 bước ngắn gọn — bạn làm theo đúng thứ tự là xong.',
              'Only 3 short steps — follow them in order to get connected.',
            )}
          </p>
        </div>
        <HelpButton open={helpOpen} onToggle={() => setHelpOpen((v) => !v)} />
      </div>

      <HelpBox
        open={helpOpen}
        viText="Mọi kết nối đi qua mạng riêng Tailscale nên không cần mở cổng máy chủ ra Internet. Nếu mới dùng thử trên máy tính, bạn có thể bấm Nạp máy mẫu (Sandbox) để bấm thử ngay."
        enText="Everything runs over private Tailscale mesh without exposing management ports to the public Internet. You can also load Sandbox sample servers to preview safely."
      />

      {banner && banner.kind === 'error' && (
        <PlainErrorAlert error={banner.text} onDismiss={onDismissBanner} />
      )}
      {banner && banner.kind !== 'error' && (
        <div className="sm-safe-note">✓ {banner.text}</div>
      )}

      {/* Progress Card */}
      <section className="sm-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <div>
            <strong style={{ fontSize: 16 }}>
              {bi(`Tiến độ thiết lập (${completedCount}/3 bước)`, `Setup progress (${completedCount}/3 steps)`)}
            </strong>
            <div className="dktx-hint">
              {completedCount === 3
                ? bi('Hệ thống đã sẵn sàng để điều khiển hàng ngày!', 'Your control plane is ready for everyday use!')
                : bi('Làm từng bước ngay bên dưới.', 'Complete the remaining steps below.')}
            </div>
          </div>
          <span className={`dktx-badge ${completedCount === 3 ? 'dktx-badge-ok' : 'dktx-badge-warn'}`}>
            {pct}%
          </span>
        </div>
        <div className="sm-wizard-track">
          <div className="sm-wizard-fill" style={{ width: `${pct}%` }} />
        </div>
      </section>

      {/* Step 1: 2FA */}
      <section className="sm-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
          <strong style={{ fontSize: 15.5 }}>
            {bi('Bước 1: Bật mã bảo vệ 2 lớp (2FA)', 'Step 1: Turn on 2FA protection')}
          </strong>
          <span className={`dktx-badge ${step1Done ? 'dktx-badge-ok' : 'dktx-badge-warn'}`}>
            {step1Done ? bi('✓ Đã bật', '✓ Ready') : bi('Cần làm', 'To do')}
          </span>
        </div>
        <p className="sm-page-desc" style={{ marginTop: 0 }}>
          {bi(
            'Quét mã QR bằng điện thoại trong 30 giây để chặn người lạ bấm nhầm nút tắt máy hoặc vào cửa sổ lệnh.',
            'Scan a 30-second QR code on your phone so nobody can enter servers or turn them off.',
          )}
        </p>
        <button
          type="button"
          className={`sm-btn ${step1Done ? '' : 'sm-btn-primary'}`}
          onClick={() => onNavigate('security')}
        >
          {step1Done
            ? bi('Quản lý 2FA & Bảo mật →', 'Manage 2FA & Security →')
            : bi('Bật bảo mật 2 lớp ngay →', 'Set up 2FA now →')}
        </button>
      </section>

      {/* Step 2: Add Oracle Accounts & Regions */}
      <section className="sm-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
          <strong style={{ fontSize: 15.5 }}>
            {bi('Bước 2: Kết nối tài khoản Oracle Cloud', 'Step 2: Connect Oracle Cloud')}
          </strong>
          <span className={`dktx-badge ${step2Done ? 'dktx-badge-ok' : 'dktx-badge-warn'}`}>
            {step2Done
              ? bi(`✓ ${setupStatus?.readiness.oracleAccountsCount ?? 1} tài khoản`, `✓ ${setupStatus?.readiness.oracleAccountsCount ?? 1} linked`)
              : bi('Chưa thêm', 'Not yet')}
          </span>
        </div>
        <p className="sm-page-desc" style={{ marginTop: 0 }}>
          {bi(
            'Chỉ nhập 4 ô đơn giản — tự quét cả máy ở Singapore, Sydney và kiểm tra Gói Miễn phí.',
            '4 simple fields — automatically watches your Singapore, Sydney, and subscribed regions.',
          )}
        </p>
        <div className="sm-btn-grid-2">
          <button
            type="button"
            className="sm-btn sm-btn-primary"
            onClick={() => onNavigate('accounts', 'add')}
          >
            {bi('+ Thêm Oracle (3 bước)', '+ Add Oracle (3 steps)')}
          </button>
          <button
            type="button"
            className="sm-btn"
            onClick={() => onNavigate('accounts', 'control')}
          >
            {bi('⚡ Quyền bật/tắt máy', '⚡ Power permissions')}
          </button>
        </div>
        {!step2Done && (
          <button type="button" className="sm-btn" style={{ fontSize: 13 }} onClick={onSeedSandbox}>
            {bi('🌱 Nạp thử 2 máy mẫu (Sandbox) để xem trước', '🌱 Load 2 Demo Sandbox Servers')}
          </button>
        )}
      </section>

      {/* Step 3: Auto-detect HVR, Tailscale & HNMO */}
      <section className="sm-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
          <strong style={{ fontSize: 15.5 }}>
            {bi('Bước 3: Tự kết nối HVR & Mạng riêng', 'Step 3: Auto-link HVR & Private Mesh')}
          </strong>
          <span className={`dktx-badge ${step3Done ? 'dktx-badge-ok' : 'dktx-badge-warn'}`}>
            {helperStatus?.available
              ? bi('✓ HVR sẵn sàng', '✓ HVR Ready')
              : step3Done
                ? bi('✓ Đã ghép nối', '✓ Paired')
                : bi('Tùy chọn PC', 'PC Helper')}
          </span>
        </div>
        <p className="sm-page-desc" style={{ marginTop: 0 }}>
          {helperStatus?.available
            ? bi(
                'Đã tự nhận thấy HVR.exe đang chạy trên máy tính này — bấm vào màn hình Windows rất nhanh.',
                'Detected HVR.exe running on this Windows PC — instant desktop RDP launch ready.',
              )
            : bi(
                'Trên điện thoại, bạn vẫn vào SSH và mở Windows App trực tiếp. Trên máy tính Windows, mở HVR.exe để tự nhận ghép nối.',
                'On phones, browser SSH2 and Windows App work directly. On Windows PC, run HVR.exe to auto-connect.',
              )}
        </p>

        {pairingResult?.pairingCode && (
          <div className="sm-safe-note">
            <strong>{bi('Mã ghép nối cho HVR.exe:', 'Pairing code for HVR.exe:')}</strong>{' '}
            <code className="dktx-code">{pairingResult.pairingCode}</code>
          </div>
        )}

        <div className="sm-btn-grid-2">
          <button
            type="button"
            className="sm-btn"
            disabled={discovering}
            onClick={() => void onScanNetwork()}
          >
            {discovering
              ? bi('Đang quét mạng riêng…', 'Scanning mesh…')
              : bi('🔄 Quét máy qua Tailscale', '🔄 Scan Tailscale')}
          </button>
          <button type="button" className="sm-btn" onClick={onPairHelper}>
            {bi('🖥 Tạo mã ghép HVR.exe', '🖥 Pair Windows HVR')}
          </button>
        </div>

        {discovery && discovery.suggestedInstanceMatches.length > 0 && (
          <div className="sm-power-box">
            <strong style={{ fontSize: 13 }}>
              {bi(
                `Tìm thấy ${discovery.suggestedInstanceMatches.length} máy trùng khớp chính xác trên Tailscale:`,
                `Found ${discovery.suggestedInstanceMatches.length} exact Tailscale match(es):`,
              )}
            </strong>
            <ul className="sm-checklist">
              {discovery.suggestedInstanceMatches.map((m) => (
                <li key={m.instanceId}>
                  <strong>{m.displayName}</strong> ← {m.peerHostName} ({m.tailscaleIp})
                </li>
              ))}
            </ul>
            <button
              type="button"
              className="sm-btn sm-btn-primary"
              onClick={onApplyMatches}
            >
              {bi('✓ Lưu địa chỉ mạng riêng cho các máy này', '✓ Save verified Tailscale matches')}
            </button>
          </div>
        )}

        {instances.length > 0 && (
          <div className="dktx-hint">
            {bi('Các vùng đang có máy:', 'Active machine regions:')}{' '}
            {Array.from(new Set(instances.map((i) => getOciRegionShortLabel(i.region, lang)))).join(', ')}
          </div>
        )}

        <button
          type="button"
          className="sm-btn sm-btn-primary"
          onClick={() => onNavigate('dashboard')}
        >
          {bi('Xem tất cả Máy của tôi →', 'Go to My machines →')}
        </button>
      </section>
    </div>
  );
}
