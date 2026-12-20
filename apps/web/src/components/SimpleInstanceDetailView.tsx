import { useState, type ReactNode } from 'react';
import {
  canPerform,
  getOciRegionShortLabel,
  isOutsideHomeRegion,
  type InstancePowerAction,
  type OracleAccountSummary,
  type StepUpProof,
  type UserProfile,
  type VolumeBackupSummary,
  type VpsInstance,
} from '@dktx/shared';
import { api, type AppTab } from '../api/client';
import { useSimpleMode } from '../context/SimpleModeContext';
import { formatPercent, formatShortTimestamp } from '../utils/dashboardFilters';
import { CollapsibleBlock } from './CollapsibleBlock';
import { HelpBox, HelpButton, PlainErrorAlert } from './HelpToggle';
import { StepUpDialog } from './StepUpDialog';

export interface SimpleInstanceDetailViewProps {
  user: UserProfile;
  instance: VpsInstance;
  account: OracleAccountSummary | null;
  backups: VolumeBackupSummary[];
  onBack: () => void;
  onRefresh: () => Promise<void>;
  onNavigate?: (tab: AppTab, subView?: string) => void;
  connectSlot: ReactNode;
}

type DetailTabKey = 'connect' | 'power' | 'hnmo';

type PendingDetailAction =
  | {
      kind: 'power';
      action: InstancePowerAction;
      title: string;
      description: string;
      impactWarning?: string | null;
      requiredTargetName: string | null;
      confirmLabel: string;
    }
  | {
      kind: 'snapshot';
      volumeId: string;
      title: string;
      description: string;
      impactWarning?: string | null;
      requiredTargetName: string;
      confirmLabel: string;
    };

/**
 * Simple Mode Instance Detail ("Chi tiết máy" / Screen 2): 3 clean tabs
 * (`Kết nối`, `Nguồn & Sao lưu`, `HNMO`), region/Home badges, `?` help toggle, and 2FA confirm.
 */
export function SimpleInstanceDetailView({
  user,
  instance,
  account,
  backups,
  onBack,
  onRefresh,
  onNavigate,
  connectSlot,
}: SimpleInstanceDetailViewProps) {
  const { lang, bi } = useSimpleMode();
  const [tab, setTab] = useState<DetailTabKey>('connect');
  const [helpOpen, setHelpOpen] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [err, setErr] = useState<unknown>(null);

  const [pendingAction, setPendingAction] = useState<PendingDetailAction | null>(null);
  const [stepUpBusy, setStepUpBusy] = useState(false);
  const [stepUpError, setStepUpError] = useState<string | null>(null);

  const canPower = canPerform(user.role, 'instance:power');
  const canBackup = canPerform(user.role, 'instance:snapshot');
  const acctOperator = account?.privilegeMode === 'operator';
  const outsideHome = isOutsideHomeRegion(instance.region, account?.homeRegion);
  const isRunning = instance.lifecycleState === 'RUNNING';
  const bootVol = instance.volumes?.find((v) => v.isBootVolume) ?? instance.volumes?.[0] ?? null;

  const openPower = (action: InstancePowerAction) => {
    const verb =
      action === 'START'
        ? bi('Mở máy', 'Start machine')
        : action === 'STOP' || action === 'SOFTSTOP'
          ? bi('Tắt máy', 'Stop machine')
          : bi('Khởi động lại máy', 'Restart machine');
    const warnings: string[] = [];
    if (action !== 'START' && instance.hnmoLinked) {
      warnings.push(
        bi(
          'Người chơi HNMO đang online trên máy này sẽ bị ngắt kết nối tạm thời.',
          'HNMO players currently online will be disconnected briefly.',
        ),
      );
    }
    if (outsideHome && account) {
      warnings.push(
        bi(
          `Máy này ở ${getOciRegionShortLabel(instance.region, lang)} (ngoài Khu vực gốc ${getOciRegionShortLabel(account.homeRegion, lang)}).`,
          `Machine is outside Home Region (${getOciRegionShortLabel(account.homeRegion, lang)}).`,
        ),
      );
    }
    setStepUpError(null);
    setPendingAction({
      kind: 'power',
      action,
      title: `${verb}: ${instance.displayName}`,
      description: bi(
        'Thao tác này bấm nút nguồn qua Oracle và yêu cầu mã bảo mật 2 lớp.',
        'Sends power command via Oracle Cloud with 2FA verification.',
      ),
      impactWarning: warnings.length > 0 ? warnings.join(' ') : null,
      requiredTargetName: action === 'START' ? null : instance.displayName,
      confirmLabel: verb,
    });
  };

  const handleConfirm = async (proof: StepUpProof) => {
    if (!pendingAction) return;
    setStepUpBusy(true);
    setStepUpError(null);
    setErr(null);
    try {
      if (pendingAction.kind === 'power') {
        await api.powerInstance(instance.id, pendingAction.action, proof);
        setNotice(
          bi(
            `Đã gửi lệnh cho máy "${instance.displayName}".`,
            `Power command sent for "${instance.displayName}".`,
          ),
        );
      } else {
        await api.createSnapshot(
          instance.id,
          {
            volumeId: pendingAction.volumeId,
            displayName: `hvr-snap-${new Date().toISOString().slice(0, 10)}`,
            type: 'INCREMENTAL',
          },
          proof,
        );
        setNotice(
          bi(
            `Đã tạo bản sao lưu ổ đĩa cho "${instance.displayName}".`,
            `Created backup snapshot for "${instance.displayName}".`,
          ),
        );
      }
      setPendingAction(null);
      await onRefresh();
    } catch (e) {
      setStepUpError(e instanceof Error ? e.message : 'Action failed.');
    } finally {
      setStepUpBusy(false);
    }
  };

  return (
    <div className="sm-page">
      <button
        type="button"
        className="dktx-btn dktx-btn-ghost dktx-btn-sm"
        style={{ alignSelf: 'flex-start' }}
        onClick={onBack}
      >
        ← {bi('Quay lại Máy của tôi', 'Back to My machines')}
      </button>

      <div className="sm-page-head">
        <div>
          <h1 className="sm-page-title">{instance.displayName}</h1>
          <p className="sm-page-desc">
            {instance.osType === 'windows' ? 'Windows' : 'Linux'} ·{' '}
            {account ? `${bi('Tài khoản:', 'Account:')} ${account.label} · ` : ''}
            {getOciRegionShortLabel(instance.region, lang)} ·{' '}
            {isRunning ? bi('● Đang chạy', '● Running') : instance.lifecycleState}
          </p>
        </div>
        <HelpButton open={helpOpen} onToggle={() => setHelpOpen((v) => !v)} />
      </div>

      <HelpBox
        open={helpOpen}
        viText='Tab "Kết nối" dùng để mở cửa sổ lệnh (Linux) hoặc màn hình Windows qua mạng riêng. Tab "Nguồn & Sao lưu" dùng để mở, tắt máy hoặc chụp snapshot ổ đĩa.'
        enText='Use "Connect" to enter the machine over Tailscale. Use "Power & Backup" for hardware start/stop/restart or volume backups.'
      />

      {outsideHome && account && (
        <div className="sm-impact-box">
          ⚠{' '}
          {bi(
            `Máy đang chạy ở ${getOciRegionShortLabel(instance.region, lang)}, khác Khu vực gốc (${getOciRegionShortLabel(account.homeRegion, lang)}).`,
            `Machine is in ${getOciRegionShortLabel(instance.region, lang)}, outside Home Region (${getOciRegionShortLabel(account.homeRegion, lang)}).`,
          )}
        </div>
      )}

      {notice && <div className="sm-safe-note">✓ {notice}</div>}
      {err ? <PlainErrorAlert error={err} onDismiss={() => setErr(null)} /> : null}

      <div className="sm-tabs" role="tablist">
        <button
          type="button"
          className={`sm-tab-btn${tab === 'connect' ? ' active' : ''}`}
          onClick={() => setTab('connect')}
        >
          {bi('Kết nối', 'Connect')}
        </button>
        <button
          type="button"
          className={`sm-tab-btn${tab === 'power' ? ' active' : ''}`}
          onClick={() => setTab('power')}
        >
          {bi('Nguồn & Sao lưu', 'Power & Backup')}
        </button>
        <button
          type="button"
          className={`sm-tab-btn${tab === 'hnmo' ? ' active' : ''}`}
          onClick={() => setTab('hnmo')}
        >
          HNMO
        </button>
      </div>

      {tab === 'connect' && connectSlot}

      {tab === 'power' && (
        <>
          <section className="sm-card">
            <strong style={{ fontSize: 15 }}>
              {bi('Tài nguyên hiện tại', 'Current resources')}
            </strong>
            <div className="sm-stat-strip">
              <div className="sm-stat-box">
                <div className="sm-stat-label">CPU</div>
                <div className="sm-stat-val">{formatPercent(instance.latestMetric?.cpuPercent ?? null)}</div>
              </div>
              <div className="sm-stat-box">
                <div className="sm-stat-label">{bi('Bộ nhớ (RAM)', 'Memory')}</div>
                <div className="sm-stat-val">{formatPercent(instance.latestMetric?.memoryPercent ?? null)}</div>
              </div>
            </div>
            <div className="dktx-hint">
              {bi('Ổ đĩa (Disk):', 'Disk used:')}{' '}
              <strong>{formatPercent(instance.latestMetric?.diskUsedPercent ?? null)}</strong> ·{' '}
              {bi('Cấu hình:', 'Shape:')} {instance.ocpus} OCPU / {instance.memoryGb} GB RAM
            </div>
          </section>

          <section className="sm-card">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <strong style={{ fontSize: 15 }}>{bi('Nút nguồn & Sao lưu Oracle', 'Oracle Power & Backups')}</strong>
              <span className={`dktx-badge ${acctOperator ? 'dktx-badge-info' : 'dktx-badge-ok'}`}>
                {acctOperator ? bi('Đã mở quyền', 'Unlocked') : bi('Chỉ xem', 'Read-only')}
              </span>
            </div>

            {acctOperator && canPower ? (
              <div className="sm-btn-grid-2">
                <button
                  type="button"
                  className="sm-btn sm-btn-primary"
                  disabled={isRunning}
                  onClick={() => openPower('START')}
                >
                  ▶ {bi('Mở máy', 'Start')}
                </button>
                <button
                  type="button"
                  className="sm-btn"
                  disabled={!isRunning}
                  onClick={() => openPower('SOFTSTOP')}
                >
                  ⏹ {bi('Tắt máy êm', 'Stop')}
                </button>
                <button
                  type="button"
                  className="sm-btn"
                  disabled={!isRunning}
                  onClick={() => openPower('SOFTRESET')}
                >
                  🔁 {bi('Khởi động lại', 'Restart')}
                </button>
                {canBackup && bootVol && (
                  <button
                    type="button"
                    className="sm-btn"
                    onClick={() => {
                      setStepUpError(null);
                      setPendingAction({
                        kind: 'snapshot',
                        volumeId: bootVol.id,
                        title: `${bi('Tạo bản sao lưu ổ đĩa', 'Create volume backup')}: ${instance.displayName}`,
                        description: bi(
                          'Chụp bản sao lưu mới trên Oracle Cloud.',
                          'Create a new boot volume snapshot in Oracle Cloud.',
                        ),
                        impactWarning: bi(
                          'Kiểm tra để tổng số bản sao lưu vẫn nằm trong Gói Miễn phí.',
                          'Verify total backup count stays within Free Tier quota.',
                        ),
                        requiredTargetName: instance.displayName,
                        confirmLabel: bi('Tạo sao lưu', 'Create backup'),
                      });
                    }}
                  >
                    💾 {bi('Sao lưu ngay', 'Backup now')}
                  </button>
                )}
              </div>
            ) : (
              <>
                <p className="sm-page-desc" style={{ marginTop: 0 }}>
                  {bi(
                    'Tài khoản Oracle chứa máy này đang ở chế độ Chỉ xem. Bật quyền điều khiển để dùng nút Mở máy / Tắt máy / Sao lưu.',
                    'The Oracle account for this server is in Read-only mode. Enable control permissions to unlock power buttons.',
                  )}
                </p>
                {onNavigate && (
                  <button
                    type="button"
                    className="sm-btn sm-btn-primary"
                    onClick={() => onNavigate('accounts', 'control')}
                  >
                    ⚡ {bi('Xem cách bật quyền điều khiển →', 'Enable Power Permissions →')}
                  </button>
                )}
              </>
            )}

            {backups.length > 0 && (
              <CollapsibleBlock
                storageKey={`detail-backups-${instance.id}`}
                summary={bi(
                  `Bản sao lưu ổ đĩa gần đây (${backups.length})`,
                  `Recent volume backups (${backups.length})`,
                )}
                defaultExpanded={false}
              >
                <ul className="sm-checklist">
                  {backups.slice(0, 5).map((b) => (
                    <li key={b.id}>
                      <strong>{b.displayName}</strong> · {formatShortTimestamp(b.timeCreated)} ({b.lifecycleState})
                    </li>
                  ))}
                </ul>
              </CollapsibleBlock>
            )}
          </section>
        </>
      )}

      {tab === 'hnmo' && (
        <section className="sm-card">
          <strong style={{ fontSize: 15.5 }}>
            ⚔ {bi('Dịch vụ HNMO trên máy này', 'HNMO Game Server on this machine')}
          </strong>
          {instance.hnmoLinked ? (
            <>
              <div className="sm-safe-note">
                ✓ {bi('Máy này đã ghép nối với khu vực điều khiển HNMO.', 'This machine is linked to HNMO control.')}
              </div>
              {onNavigate && (
                <button
                  type="button"
                  className="sm-btn sm-btn-primary"
                  onClick={() => onNavigate('hnmo')}
                >
                  {bi('Mở khu vực HNMO (S6.3, S9, Arena, Classic) →', 'Open HNMO Console (4 Realms) →')}
                </button>
              )}
            </>
          ) : (
            <>
              <p className="sm-page-desc" style={{ marginTop: 0 }}>
                {bi(
                  'Chưa gắn máy chủ HNMO nào vào VPS này. Nếu máy này có chạy HNMO, bạn có thể ghép nối bằng mã hoặc QR.',
                  'No HNMO link paired for this machine yet. Pair via one-time code or QR if HNMO runs here.',
                )}
              </p>
              {onNavigate && (
                <button
                  type="button"
                  className="sm-btn sm-btn-primary"
                  onClick={() => onNavigate('hnmo')}
                >
                  🔑 {bi('Đi tới ghép nối HNMO →', 'Go to HNMO Pairing →')}
                </button>
              )}
            </>
          )}
        </section>
      )}

      <StepUpDialog
        open={Boolean(pendingAction)}
        title={pendingAction?.title ?? ''}
        description={pendingAction?.description}
        impactWarning={pendingAction?.impactWarning}
        confirmLabel={pendingAction?.confirmLabel}
        requiredTargetName={pendingAction?.requiredTargetName}
        totpEnabled={user.totpEnabled}
        passkeyCount={user.passkeyCount}
        busy={stepUpBusy}
        error={stepUpError}
        onCancel={() => {
          setPendingAction(null);
          setStepUpError(null);
        }}
        onConfirm={handleConfirm}
      />
    </div>
  );
}
