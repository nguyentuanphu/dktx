import { useState } from 'react';
import type { AlertItem } from '@dktx/shared';
import type { AppTab } from '../api/client';
import { useSimpleMode } from '../context/SimpleModeContext';
import { formatShortTimestamp } from '../utils/dashboardFilters';
import { translatePlainAlert } from '../utils/plainErrors';
import { CollapsibleBlock } from './CollapsibleBlock';
import { HelpBox, HelpButton, PlainErrorAlert } from './HelpToggle';

export interface SimpleAlertsViewProps {
  alerts: AlertItem[];
  loading: boolean;
  error: unknown;
  pushSupported: boolean;
  pushEnabled: boolean;
  pushBusy: boolean;
  canAck: boolean;
  ackingId: string | null;
  banner: { kind: 'success' | 'info' | 'warning' | 'error'; text: string } | null;
  onRefresh: () => Promise<void>;
  onAck: (alert: AlertItem) => Promise<void>;
  onEnablePush: () => Promise<void>;
  onDisablePush: () => Promise<void>;
  onSendTestPush: () => Promise<void>;
  onDismissBanner: () => void;
  onNavigate?: (tab: AppTab, subView?: string) => void;
}

/**
 * Simple Mode Troubleshooting & Alerts ("Kiểm tra lỗi" / Screen 5): plain-language diagnosis
 * and actionable fix buttons without stack traces or raw status codes.
 */
export function SimpleAlertsView({
  alerts,
  loading,
  error,
  pushSupported,
  pushEnabled,
  pushBusy,
  canAck,
  ackingId,
  banner,
  onRefresh,
  onAck,
  onEnablePush,
  onDisablePush,
  onSendTestPush,
  onDismissBanner,
  onNavigate,
}: SimpleAlertsViewProps) {
  const { lang, bi } = useSimpleMode();
  const [helpOpen, setHelpOpen] = useState(false);

  const activeAlerts = alerts.filter((a) => a.acknowledgedAt === null);

  return (
    <div className="sm-page">
      <div className="sm-page-head">
        <div>
          <h1 className="sm-page-title">{bi('Kiểm tra lỗi & Cảnh báo', 'Troubleshooting & Alerts')}</h1>
          <p className="sm-page-desc">
            {bi(
              'Giải thích dễ hiểu khi có sự cố máy chủ, ổ đĩa hoặc chi phí và cách xử lý nhanh.',
              'Plain-language guidance whenever a machine, disk, or cost alert fires.',
            )}
          </p>
        </div>
        <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
          <button
            type="button"
            className="sm-chip-btn"
            disabled={loading}
            onClick={() => void onRefresh()}
          >
            {loading ? '…' : bi('🔄 Kiểm tra lại', '🔄 Recheck')}
          </button>
          <HelpButton open={helpOpen} onToggle={() => setHelpOpen((v) => !v)} />
        </div>
      </div>

      <HelpBox
        open={helpOpen}
        viText="Mọi lỗi khó hiểu đều được dịch sang tiếng Việt kèm từng việc cần làm. Bạn có thể bật thông báo đẩy để nhận tin báo ngay trên điện thoại khi máy sập hoặc ổ đĩa gần đầy."
        enText="Every issue is translated into plain steps. Turn on push alerts to be notified on your phone if a server stops or fills up."
      />

      {error ? <PlainErrorAlert error={error} onRetry={() => void onRefresh()} /> : null}
      {banner && banner.kind === 'error' && (
        <PlainErrorAlert error={banner.text} onDismiss={onDismissBanner} />
      )}
      {banner && banner.kind !== 'error' && (
        <div className="sm-safe-note">✓ {banner.text}</div>
      )}

      {/* Health overview */}
      {activeAlerts.length === 0 ? (
        <section className="sm-card">
          <div className="sm-safe-note">
            <div style={{ fontSize: 16, fontWeight: 800, marginBottom: 4 }}>
              🟢 {bi('Mọi máy chủ đang hoạt động bình thường', 'Everything looks healthy')}
            </div>
            <div>
              {bi(
                'Không có cảnh báo nào chưa xử lý. Gói Miễn phí Oracle, chứng chỉ và kết nối mạng riêng đều đang ổn định.',
                'Zero unacknowledged alerts across servers, Oracle free tier, certificates, and backups.',
              )}
            </div>
          </div>
          {onNavigate && (
            <div className="sm-btn-grid-2">
              <button
                type="button"
                className="sm-btn"
                onClick={() => onNavigate('guide')}
              >
                {bi('✨ Quét lại kết nối mạng riêng', '✨ Recheck Setup & Mesh')}
              </button>
              <button
                type="button"
                className="sm-btn sm-btn-primary"
                onClick={() => onNavigate('dashboard')}
              >
                {bi('Về Máy của tôi →', 'Back to My machines →')}
              </button>
            </div>
          )}
        </section>
      ) : (
        activeAlerts.map((alert) => {
          const info = translatePlainAlert(alert, lang);
          return (
            <section key={alert.id} className="sm-card sm-card-error">
              <div className="sm-plain-alert">
                <span className="dktx-badge dktx-badge-danger" style={{ alignSelf: 'flex-start' }}>
                  {bi('Cần kiểm tra', 'Needs attention')}
                </span>
                <h3 className="sm-plain-alert-title">{info.title}</h3>
                <p className="sm-plain-alert-desc">{info.summary}</p>
                {info.steps.length > 0 && (
                  <CollapsibleBlock
                    storageKey={`alert-steps-${alert.id}`}
                    summary={bi(
                      `Cách xử lý (${info.steps.length} bước)`,
                      `How to fix (${info.steps.length} steps)`,
                    )}
                    defaultExpanded={false}
                  >
                    <ul className="sm-checklist">
                      {info.steps.map((step, i) => (
                        <li key={i}>{step}</li>
                      ))}
                    </ul>
                  </CollapsibleBlock>
                )}
              </div>
              <div className="dktx-hint">
                {bi('Ghi nhận lúc:', 'Detected:')} {formatShortTimestamp(alert.createdAt, lang)} ·{' '}
                <strong>
                  {lang === 'vi' && alert.title.startsWith('HNMO service/realm down on ')
                    ? `Dịch vụ / season HNMO ngừng hoạt động trên ${alert.title.slice('HNMO service/realm down on '.length)}`
                    : alert.title}
                </strong>
              </div>
              <div className="sm-btn-grid-2">
                {onNavigate && (
                  <button
                    type="button"
                    className="sm-btn"
                    onClick={() => onNavigate('guide')}
                  >
                    {bi('🔧 Mở Thiết lập sửa lỗi', '🔧 Open Setup')}
                  </button>
                )}
                {canAck && (
                  <button
                    type="button"
                    className="sm-btn sm-btn-primary"
                    disabled={ackingId === alert.id}
                    onClick={() => void onAck(alert)}
                  >
                    {ackingId === alert.id
                      ? bi('Đang lưu…', 'Saving…')
                      : bi('✓ Tôi đã kiểm tra xong', '✓ Mark checked')}
                  </button>
                )}
              </div>
            </section>
          );
        })
      )}

      {/* Push Notifications Card */}
      <section className="sm-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
          <strong style={{ fontSize: 15.5 }}>
            📲 {bi('Thông báo đẩy về điện thoại', 'Phone Push Notifications')}
          </strong>
          <span className={`dktx-badge ${pushEnabled ? 'dktx-badge-ok' : 'dktx-badge-muted'}`}>
            {pushEnabled ? bi('Đang bật', 'Enabled') : bi('Đang tắt', 'Off')}
          </span>
        </div>
        <p className="sm-page-desc" style={{ marginTop: 0 }}>
          {pushSupported
            ? bi(
                'Bật để điện thoại reo báo ngay khi có máy tắt đột ngột, ổ đĩa đầy hoặc chi phí vượt mức miễn phí.',
                'Get instant alerts if a server goes down, fills its disk, or exceeds free-tier limits.',
              )
            : bi(
                'Trình duyệt này chưa hỗ trợ thông báo đẩy — hãy cài thành app (Add to Home Screen) trên điện thoại để dùng.',
                'Install as a Home Screen PWA on mobile or use a modern desktop browser for push alerts.',
              )}
        </p>
        {pushSupported && (
          <div className="sm-btn-grid-2">
            {pushEnabled ? (
              <>
                <button
                  type="button"
                  className="sm-btn"
                  disabled={pushBusy}
                  onClick={() => void onDisablePush()}
                >
                  {bi('Tắt thông báo', 'Turn off')}
                </button>
                <button
                  type="button"
                  className="sm-btn sm-btn-primary"
                  disabled={pushBusy}
                  onClick={() => void onSendTestPush()}
                >
                  {bi('Gửi thử 1 tin', 'Send test')}
                </button>
              </>
            ) : (
              <button
                type="button"
                className="sm-btn sm-btn-primary"
                disabled={pushBusy}
                onClick={() => void onEnablePush()}
              >
                {pushBusy
                  ? bi('Đang bật…', 'Enabling…')
                  : bi('🔔 Bật thông báo trên thiết bị này', '🔔 Enable notifications here')}
              </button>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
