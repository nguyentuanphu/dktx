import { useEffect, useMemo, useState } from 'react';
import {
  canPerform,
  getOciRegionShortLabel,
  isOutsideHomeRegion,
  type DashboardSummary,
  type HnmoLinkSummary,
  type OracleAccountSummary,
  type StepUpProof,
  type UserProfile,
  type VpsInstance,
  type VpsLifecycleState,
} from '@dktx/shared';
import { api, type AppTab } from '../api/client';
import { useSimpleMode } from '../context/SimpleModeContext';
import {
  buildBillableCostSummary,
  formatPercent,
  formatShortTimestamp,
} from '../utils/dashboardFilters';
import { formatHnmoConnectionState } from '../utils/hnmoHelpers';
import { HelpBox, HelpButton, PlainErrorAlert } from './HelpToggle';
import { StepUpDialog } from './StepUpDialog';

export interface SimpleDashboardViewProps {
  user: UserProfile;
  dashboard: DashboardSummary | null;
  loading: boolean;
  syncingAll: boolean;
  error: unknown;
  onRefresh: () => Promise<void>;
  onSyncAll: () => Promise<void>;
  onOpenInstance: (instanceId: string) => void;
  onNavigate: (tab: AppTab, subView?: string) => void;
}

type PendingFleetAction =
  | {
      kind: 'power';
      instance: VpsInstance;
      action: 'START' | 'STOP' | 'RESET';
      title: string;
      description: string;
      impactWarning?: string | null;
      requiredTargetName: string | null;
      confirmLabel: string;
    }
  | {
      kind: 'backup';
      instance: VpsInstance;
      title: string;
      description: string;
      impactWarning?: string | null;
      requiredTargetName: string;
      confirmLabel: string;
    };

function simpleStateBadge(state: VpsLifecycleState, vi: boolean): { text: string; cls: string } {
  switch (state) {
    case 'RUNNING':
      return { text: vi ? '● Đang chạy' : '● Running', cls: 'dktx-badge dktx-badge-ok' };
    case 'STOPPED':
      return { text: vi ? '⏸ Đang tắt' : '⏸ Stopped', cls: 'dktx-badge dktx-badge-muted' };
    case 'STARTING':
    case 'STOPPING':
    case 'PROVISIONING':
      return { text: vi ? '🟡 Đang xử lý' : '🟡 Busy', cls: 'dktx-badge dktx-badge-warn' };
    default:
      return { text: vi ? '🔴 Cần kiểm tra' : '🔴 Check state', cls: 'dktx-badge dktx-badge-danger' };
  }
}

function barColor(pct: number | null | undefined): string {
  if (pct === null || pct === undefined || !Number.isFinite(pct)) return '#475569';
  if (pct >= 90) return '#ef4444';
  if (pct >= 75) return '#f59e0b';
  return '#22c55e';
}

function SimpleMeter({
  label,
  value,
  noDataText,
}: {
  label: string;
  value: number | null | undefined;
  noDataText: string;
}) {
  const hasValue = value !== null && value !== undefined && Number.isFinite(value);
  const clamped = hasValue ? Math.min(100, Math.max(0, value)) : 0;
  return (
    <div>
      <div className="sm-meter-top">
        <span>{label}</span>
        <strong style={{ color: hasValue ? 'var(--text-primary)' : 'var(--text-muted)', fontSize: hasValue ? undefined : 11.5 }}>
          {hasValue ? formatPercent(value) : noDataText}
        </strong>
      </div>
      <div className="sm-meter-track">
        <div
          className="sm-meter-fill"
          style={{ width: `${clamped}%`, background: barColor(value) }}
        />
      </div>
    </div>
  );
}

/**
 * Simple Mode Home ("Máy của tôi" / Screen 1): plain-language machine cards across
 * all monitored Oracle accounts & regions (e.g. Singapore & Sydney), separating "Vào máy"
 * from "Nguồn & Sao lưu" and enforcing 2FA + typed name confirmations (Screen 6).
 */
export function SimpleDashboardView({
  user,
  dashboard,
  loading,
  syncingAll,
  error,
  onRefresh,
  onSyncAll,
  onOpenInstance,
  onNavigate,
}: SimpleDashboardViewProps) {
  const { lang, bi } = useSimpleMode();
  const vi = lang === 'vi';
  const [helpOpen, setHelpOpen] = useState(false);
  const [selectedAcctId, setSelectedAcctId] = useState<string>('all');
  const [actionMsg, setActionMsg] = useState<string | null>(null);
  const [actionErr, setActionErr] = useState<unknown>(null);

  const [pendingAction, setPendingAction] = useState<PendingFleetAction | null>(null);
  const [stepUpBusy, setStepUpBusy] = useState(false);
  const [stepUpErr, setStepUpErr] = useState<string | null>(null);
  const [browserOffline, setBrowserOffline] = useState(() =>
    typeof navigator !== 'undefined' && navigator.onLine === false,
  );

  useEffect(() => {
    const onOffline = () => setBrowserOffline(true);
    const onOnline = () => setBrowserOffline(false);
    window.addEventListener('offline', onOffline);
    window.addEventListener('online', onOnline);
    return () => {
      window.removeEventListener('offline', onOffline);
      window.removeEventListener('online', onOnline);
    };
  }, []);

  const canPower = canPerform(user.role, 'instance:power');
  const canBackup = canPerform(user.role, 'instance:snapshot');

  const accountsById = useMemo(() => {
    const map = new Map<string, OracleAccountSummary>();
    for (const acc of dashboard?.accounts ?? []) {
      map.set(acc.id, acc);
    }
    return map;
  }, [dashboard]);

  const hnmoLinksByInstanceId = useMemo(() => {
    const map = new Map<string, HnmoLinkSummary>();
    for (const link of dashboard?.hnmoLinks ?? []) {
      map.set(link.instanceId, link);
    }
    return map;
  }, [dashboard]);

  const visibleInstances = useMemo(() => {
    const all = dashboard?.instances ?? [];
    if (selectedAcctId === 'all') return all;
    return all.filter((i) => i.oracleAccountId === selectedAcctId);
  }, [dashboard, selectedAcctId]);

  const billableSummary = useMemo(
    () =>
      buildBillableCostSummary(
        {
          combinedMonthlyCostUsd: dashboard?.combinedMonthlyCostUsd ?? 0,
          currency: dashboard?.currency ?? 'USD',
          instances: dashboard?.instances ?? [],
          accountUsages: dashboard?.accountUsages ?? [],
        },
        lang,
      ),
    [dashboard, lang],
  );
  const alertsCount = dashboard?.activeAlertsCount ?? 0;

  const openPowerPrompt = (inst: VpsInstance, action: 'START' | 'STOP' | 'RESET') => {
    const acct = accountsById.get(inst.oracleAccountId);
    const outside = isOutsideHomeRegion(inst.region, acct?.homeRegion);
    const verb =
      action === 'START'
        ? bi('Mở máy', 'Start machine')
        : action === 'STOP'
          ? bi('Tắt máy', 'Turn off machine')
          : bi('Khởi động lại máy', 'Restart machine');

    const impactParts: string[] = [];
    if (action !== 'START' && inst.hnmoLinked) {
      impactParts.push(
        bi(
          'Người chơi HNMO đang online trên máy này sẽ bị ngắt kết nối tạm thời.',
          'HNMO players currently online on this server will be disconnected briefly.',
        ),
      );
    }
    if (outside && acct) {
      impactParts.push(
        bi(
          `Máy này ở ${getOciRegionShortLabel(inst.region, lang)} (ngoài Khu vực gốc ${getOciRegionShortLabel(acct.homeRegion, lang)}). Lưu ý gói Miễn phí gắn với Khu vực gốc.`,
          `This machine is in ${getOciRegionShortLabel(inst.region, lang)} (outside Home Region ${getOciRegionShortLabel(acct.homeRegion, lang)}).`,
        ),
      );
    }

    setStepUpErr(null);
    setPendingAction({
      kind: 'power',
      instance: inst,
      action,
      title: `${verb}: ${inst.displayName}`,
      description: bi(
        'Thao tác này bấm nút nguồn qua Oracle Cloud và yêu cầu mã bảo mật 2 lớp.',
        'This action toggles machine power through Oracle Cloud and requires 2FA.',
      ),
      impactWarning: impactParts.length > 0 ? impactParts.join(' ') : null,
      requiredTargetName: action === 'START' ? null : inst.displayName,
      confirmLabel: verb,
    });
  };

  const openBackupPrompt = (inst: VpsInstance) => {
    const bootVol = inst.volumes?.find((v) => v.isBootVolume) ?? inst.volumes?.[0];
    if (!bootVol) {
      onOpenInstance(inst.id);
      return;
    }
    setStepUpErr(null);
    setPendingAction({
      kind: 'backup',
      instance: inst,
      title: `${bi('Sao lưu ổ đĩa', 'Create backup')}: ${inst.displayName}`,
      description: bi(
        'Tạo bản sao lưu (snapshot) trên Oracle Cloud. Yêu cầu gõ đúng tên máy và nhập mã 2 lớp.',
        'Create a boot-volume snapshot in Oracle Cloud. Requires typing machine name and 2FA.',
      ),
      impactWarning: bi(
        'Đảm bảo số lượng bản sao lưu không vượt giới hạn Gói Miễn phí.',
        'Ensure your backup count stays within Free Tier quota limits.',
      ),
      requiredTargetName: inst.displayName,
      confirmLabel: bi('Tạo bản sao lưu', 'Create backup'),
    });
  };

  const handleConfirmStepUp = async (proof: StepUpProof) => {
    if (!pendingAction) return;
    setStepUpBusy(true);
    setStepUpErr(null);
    setActionErr(null);
    try {
      if (pendingAction.kind === 'power') {
        await api.powerInstance(
          pendingAction.instance.id,
          pendingAction.action,
          proof,
        );
        setActionMsg(
          bi(
            `Đã gửi lệnh cho máy "${pendingAction.instance.displayName}".`,
            `Power command sent to "${pendingAction.instance.displayName}".`,
          ),
        );
      } else {
        const vol =
          pendingAction.instance.volumes?.find((v) => v.isBootVolume) ??
          pendingAction.instance.volumes?.[0];
        if (!vol) {
          throw new Error('No volume found for snapshot.');
        }
        await api.createSnapshot(
          pendingAction.instance.id,
          {
            volumeId: vol.id,
            displayName: `hvr-snap-${new Date().toISOString().slice(0, 10)}`,
            type: 'INCREMENTAL',
          },
          proof,
        );
        setActionMsg(
          bi(
            `Đã bắt đầu sao lưu ổ đĩa cho "${pendingAction.instance.displayName}".`,
            `Backup started for "${pendingAction.instance.displayName}".`,
          ),
        );
      }
      setPendingAction(null);
      await onRefresh();
    } catch (err) {
      setStepUpErr(err instanceof Error ? err.message : 'Action failed.');
    } finally {
      setStepUpBusy(false);
    }
  };

  if (loading && !dashboard) {
    return (
      <div className="sm-page">
        <div className="sm-card">{bi('Đang tải danh sách máy của bạn…', 'Loading your servers…')}</div>
      </div>
    );
  }

  return (
    <div className="sm-page">
      <div className="sm-page-head">
        <div>
          <h1 className="sm-page-title">{bi('Máy của tôi', 'My machines')}</h1>
          <p className="sm-page-desc">
            {bi(
              'Xem tình trạng, vào cửa sổ lệnh/màn hình và bật tắt qua mạng riêng an toàn.',
              'Check machine health, open terminal/screen, and control power privately.',
            )}
          </p>
        </div>
        <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
          <button
            type="button"
            className="sm-chip-btn"
            disabled={syncingAll}
            onClick={() => void onSyncAll()}
          >
            {syncingAll ? '…' : bi('🔄 Đồng bộ', '🔄 Sync')}
          </button>
          <HelpButton open={helpOpen} onToggle={() => setHelpOpen((v) => !v)} />
        </div>
      </div>

      <HelpBox
        open={helpOpen}
        viText='Nút xanh "Vào máy" để mở màn hình Windows hoặc cửa sổ gõ lệnh. Khung "Nguồn & Sao lưu" dùng để mở máy, tắt máy hoặc chụp bản sao lưu qua Oracle (luôn cần mã 2FA).'
        enText='The blue "Enter machine" button opens SSH terminal or Windows RDP. "Power & Backup" controls hardware power or snapshots via Oracle (2FA required).'
      />

      {error ? <PlainErrorAlert error={error} onRetry={() => void onRefresh()} /> : null}
      {actionErr ? <PlainErrorAlert error={actionErr} onDismiss={() => setActionErr(null)} /> : null}
      {actionMsg && <div className="sm-safe-note">✓ {actionMsg}</div>}

      {/* Always-visible safety + alert summary */}
      <div className="sm-stat-strip sm-stat-strip-home">
        <div className="sm-stat-box">
          <div className="sm-stat-label">{billableSummary.label}</div>
          <div
            className="sm-stat-val"
            style={{ color: billableSummary.isFree ? '#6ee7b7' : '#fcd34d' }}
          >
            {billableSummary.headline}
          </div>
          {billableSummary.reason && (
            <div className="sm-stat-note">{billableSummary.reason}</div>
          )}
        </div>
        <button
          type="button"
          className="sm-stat-box"
          style={{ textAlign: 'left', cursor: 'pointer' }}
          onClick={() => onNavigate('alerts')}
        >
          <div className="sm-stat-label">{bi('Cảnh báo', 'Alerts')}</div>
          <div
            className="sm-stat-val"
            style={{ color: alertsCount > 0 ? '#fca5a5' : '#6ee7b7' }}
          >
            {alertsCount > 0
              ? bi(`🔔 ${alertsCount} cần xem`, `🔔 ${alertsCount} alert(s)`)
              : bi('✓ 0 sự cố', '✓ All clear')}
          </div>
        </button>
      </div>

      {/* Account chips when multiple accounts exist */}
      {dashboard && dashboard.accounts.length > 0 && (
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
          <button
            type="button"
            className={`sm-chip-btn${selectedAcctId === 'all' ? ' active' : ''}`}
            onClick={() => setSelectedAcctId('all')}
          >
            {bi(`Tất cả (${dashboard.instances.length})`, `All (${dashboard.instances.length})`)}
          </button>
          {dashboard.accounts.map((acc) => (
            <button
              key={acc.id}
              type="button"
              className={`sm-chip-btn${selectedAcctId === acc.id ? ' active' : ''}`}
              onClick={() => setSelectedAcctId(acc.id)}
            >
              {acc.label} · {getOciRegionShortLabel(acc.homeRegion, lang)}
            </button>
          ))}
        </div>
      )}

      {/* Empty state guiding beginners step-by-step */}
      {visibleInstances.length === 0 ? (
        <section className="sm-card">
          <h2 style={{ margin: 0, fontSize: 17, fontWeight: 800 }}>
            {bi('Chưa có máy nào', 'No machines yet')}
          </h2>
          <p className="sm-page-desc" style={{ marginTop: 0 }}>
            {bi(
              'Chọn một trong hai cách: ghép nối thẳng với máy chủ HNMO của bạn, hoặc thêm tài khoản Oracle để HVR tự tìm máy.',
              'Pick one of two ways: pair straight with your HNMO server, or add an Oracle account so HVR finds your machines.',
            )}
          </p>
          <div className="sm-btn-grid-2">
            <button
              type="button"
              className="sm-btn sm-btn-primary"
              onClick={() => onNavigate('hnmo')}
            >
              {bi('🔑 Ghép nối với HNMO', '🔑 Pair with HNMO')}
            </button>
            <button
              type="button"
              className="sm-btn sm-btn-primary"
              onClick={() => onNavigate('accounts', 'add')}
            >
              {bi('☁️ Thêm tài khoản Oracle', '☁️ Add an Oracle account')}
            </button>
          </div>
          <button
            type="button"
            className="sm-chip-btn"
            style={{ alignSelf: 'flex-start' }}
            onClick={() => onNavigate('guide')}
          >
            {bi('Xem hướng dẫn thiết lập', 'See the setup guide')}
          </button>
        </section>
      ) : (
        visibleInstances.map((inst) => {
          const acct = accountsById.get(inst.oracleAccountId);
          const hnmo = hnmoLinksByInstanceId.get(inst.id);
          const hnmoConn = hnmo ? formatHnmoConnectionState(hnmo, hnmo.lastStatus ?? null, lang, browserOffline) : null;
          const isStandaloneHnmo = inst.ociInstanceId.startsWith('hnmo-') || (!acct && inst.shape === 'HNMO');
          const badge =
            isStandaloneHnmo && hnmoConn && hnmoConn.kind !== 'ok'
              ? hnmoConn.kind === 'unreachable'
                ? { text: bi('⚠ Không kết nối được', '⚠ Cannot connect'), cls: 'dktx-badge dktx-badge-warn' }
                : hnmoConn.kind === 'stopped'
                  ? { text: bi('⏸ HNMO đang tắt', '⏸ HNMO is off'), cls: 'dktx-badge dktx-badge-muted' }
                  : { text: bi('Chưa rõ', 'Unknown'), cls: 'dktx-badge dktx-badge-muted' }
              : simpleStateBadge(inst.lifecycleState, vi);
          const outsideHome = isOutsideHomeRegion(inst.region, acct?.homeRegion);
          const canOperateAcct = acct?.privilegeMode === 'operator' && canPower;
          const isRunning = inst.lifecycleState === 'RUNNING';

          return (
            <section key={inst.id} className="sm-card">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 10 }}>
                <div style={{ minWidth: 0 }}>
                  <h2 style={{ margin: 0, fontSize: 17, fontWeight: 800 }}>{inst.displayName}</h2>
                  <div className="dktx-hint" style={{ marginTop: 3 }}>
                    {inst.osType === 'windows' ? 'Windows' : 'Linux'} ·{' '}
                    {bi('Tài khoản:', 'Account:')} {acct?.label ?? inst.accountLabel}
                  </div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginTop: 6 }}>
                    <span className="dktx-badge dktx-badge-info">
                      📍 {getOciRegionShortLabel(inst.region, lang)}
                    </span>
                    {acct && !outsideHome && (
                      <span className="dktx-badge dktx-badge-ok">
                        ★ {bi('Khu vực gốc', 'Home Region')}
                      </span>
                    )}
                    {outsideHome && (
                      <span className="dktx-badge dktx-badge-warn">
                        ⚠ {bi('Ngoài Khu vực gốc', 'Outside Home Region')}
                      </span>
                    )}
                  </div>
                </div>
                <span className={badge.cls}>{badge.text}</span>
              </div>

              <div className="sm-meter-group">
                <SimpleMeter
                  label="CPU"
                  value={inst.latestMetric?.cpuPercent}
                  noDataText={bi('Chưa có số liệu', 'No data yet')}
                />
                <SimpleMeter
                  label={bi('Bộ nhớ (RAM)', 'Memory (RAM)')}
                  value={inst.latestMetric?.memoryPercent}
                  noDataText={bi('Chưa có số liệu', 'No data yet')}
                />
                <SimpleMeter
                  label={bi('Ổ đĩa (Disk)', 'Disk')}
                  value={inst.latestMetric?.diskUsedPercent}
                  noDataText={bi('Chưa có số liệu', 'No data yet')}
                />
              </div>

              <div className="dktx-hint">
                {inst.isAlwaysFreeCandidate
                  ? bi('✓ Thuộc nhóm Gói Miễn phí (Always Free)', '✓ Always Free eligible')
                  : inst.windowsLicenseNotice
                    ? bi('ℹ Có tính phí bản quyền Windows theo giờ chạy', 'ℹ Paid Windows hourly license applies')
                    : bi('Đang theo dõi chi phí bình thường', 'Cost monitored normally')}
              </div>

              {/* Hero primary CTA: Enter Machine */}
              <button
                type="button"
                className="sm-btn sm-btn-primary"
                onClick={() => onOpenInstance(inst.id)}
              >
                {inst.osType === 'windows'
                  ? bi('🪟 Vào máy (Mở màn hình Windows)', '🪟 Enter machine (Windows screen)')
                  : bi('💻 Vào máy (Mở cửa sổ lệnh)', '💻 Enter machine (Terminal)')}
              </button>

              {/* Separated Power & Backup controls */}
              <div className="sm-power-box">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                  <span style={{ fontSize: 12.5, fontWeight: 700, color: 'var(--text-secondary)' }}>
                    {bi('Nguồn & Sao lưu (Nút nguồn Oracle)', 'Power & Backup (Oracle)')}
                  </span>
                  <span className="dktx-hint">
                    {acct?.privilegeMode === 'operator'
                      ? bi('⚡ Đã mở quyền', '⚡ Unlocked')
                      : bi('👁️ Chỉ xem', '👁️ Read-only')}
                  </span>
                </div>

                {canOperateAcct ? (
                  <div className="sm-btn-grid-2">
                    <button
                      type="button"
                      className="sm-btn"
                      style={{ minHeight: 40, fontSize: 13 }}
                      disabled={isRunning}
                      onClick={() => openPowerPrompt(inst, 'START')}
                    >
                      {bi('▶ Mở máy', '▶ Start')}
                    </button>
                    <button
                      type="button"
                      className="sm-btn"
                      style={{ minHeight: 40, fontSize: 13 }}
                      disabled={!isRunning}
                      onClick={() => openPowerPrompt(inst, 'STOP')}
                    >
                      {bi('⏹ Tắt máy', '⏹ Stop')}
                    </button>
                    <button
                      type="button"
                      className="sm-btn"
                      style={{ minHeight: 40, fontSize: 13 }}
                      disabled={!isRunning}
                      onClick={() => openPowerPrompt(inst, 'RESET')}
                    >
                      {bi('🔁 Khởi động lại', '🔁 Restart')}
                    </button>
                    {canBackup && (
                      <button
                        type="button"
                        className="sm-btn"
                        style={{ minHeight: 40, fontSize: 13 }}
                        onClick={() => openBackupPrompt(inst)}
                      >
                        {bi('💾 Sao lưu ngay', '💾 Backup')}
                      </button>
                    )}
                  </div>
                ) : (
                  <button
                    type="button"
                    className="sm-btn"
                    style={{ minHeight: 40, fontSize: 13 }}
                    onClick={() => onNavigate('accounts', 'control')}
                  >
                    {bi('⚡ Mở quyền bật/tắt máy →', '⚡ Enable remote Power →')}
                  </button>
                )}
              </div>

              {/* Embedded HNMO card if linked */}
              {(inst.hnmoLinked || hnmo) && (
                <div
                  style={{
                    background: 'rgba(15, 23, 42, 0.85)',
                    border: '1px solid rgba(56, 189, 248, 0.25)',
                    borderRadius: 12,
                    padding: 12,
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 8,
                  }}
                >
                  {(() => {
                    const hnmoConn = formatHnmoConnectionState(hnmo, hnmo?.lastStatus ?? null, lang, browserOffline);
                    return (
                      <>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                          <strong>⚔ {bi('Máy chủ game HNMO', 'HNMO Game Server')}</strong>
                          <span className={`dktx-badge ${hnmoConn.kind === 'ok' ? 'dktx-badge-ok' : 'dktx-badge-warn'}`}>
                            {hnmoConn.kind === 'ok'
                              ? bi('🟢 Đang chạy', '🟢 Online')
                              : hnmoConn.shortLabel}
                          </span>
                        </div>
                        <div className="dktx-hint">
                          {bi('Người chơi online:', 'Online players:')}{' '}
                          <strong>
                            {hnmoConn.kind === 'ok' && typeof hnmo?.lastStatus?.totalOnlinePlayers === 'number'
                              ? hnmo.lastStatus.totalOnlinePlayers
                              : hnmoConn.shortLabel}
                          </strong> ·{' '}
                          {bi('Sao lưu gần nhất:', 'Last backup:')}{' '}
                          {hnmo?.lastStatus?.lastBackupUtc
                            ? hnmoConn.kind === 'ok'
                              ? formatShortTimestamp(hnmo.lastStatus.lastBackupUtc, lang)
                              : bi(
                                  `lần cuối biết được: ${formatShortTimestamp(hnmo.lastStatus.lastBackupUtc, lang)}`,
                                  `last known: ${formatShortTimestamp(hnmo.lastStatus.lastBackupUtc, lang)}`,
                                )
                            : hnmoConn.kind === 'ok'
                              ? bi('Chưa rõ', 'Unknown')
                              : hnmoConn.shortLabel}
                        </div>
                        <button
                          type="button"
                          className="sm-btn"
                          style={{ minHeight: 40, fontSize: 13 }}
                          onClick={() => onNavigate('hnmo')}
                        >
                          {bi('Mở khu vực HNMO (4 season) →', 'Open HNMO Console →')}
                        </button>
                      </>
                    );
                  })()}
                </div>
              )}
            </section>
          );
        })
      )}

      <StepUpDialog
        open={Boolean(pendingAction)}
        title={pendingAction?.title ?? ''}
        description={pendingAction?.description}
        impactWarning={pendingAction?.impactWarning}
        confirmLabel={pendingAction?.confirmLabel}
        requiredTargetName={pendingAction?.requiredTargetName}
        busy={stepUpBusy}
        error={stepUpErr}
        onCancel={() => {
          setPendingAction(null);
          setStepUpErr(null);
        }}
        onConfirm={handleConfirmStepUp}
      />
    </div>
  );
}
