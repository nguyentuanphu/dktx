import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  canPerform,
  getOciRegionShortLabel,
  groupOciRegionsForSelect,
  isOutsideHomeRegion,
  type GeneratedOciKeySummary,
  type OciRegionDisplayEntry,
  type OracleAccountSummary,
  type StepUpProof,
  type UserProfile,
} from '@dktx/shared';
import { ApiError, api } from '../api/client';
import { useSimpleMode } from '../context/SimpleModeContext';
import { buildOciIamPolicySnippets } from '../utils/dashboardFilters';
import { CollapsibleBlock } from './CollapsibleBlock';
import { HelpBox, HelpButton, PlainErrorAlert } from './HelpToggle';
import { MonitoredRegionsPicker, OciRegionSelect } from './OciRegionSelect';
import { StepUpDialog } from './StepUpDialog';

export interface SimpleOracleWizardProps {
  user: UserProfile;
  initialSubView?: 'list' | 'add' | 'control';
  onChanged?: () => void;
  onDoneNavigateHome?: () => void;
  onBackToSetup?: () => void;
}

type PendingWizardStepUp =
  | {
      kind: 'generate_key';
      title: string;
      description: string;
      confirmLabel: string;
    }
  | {
      kind: 'create_and_connect';
      title: string;
      description: string;
      confirmLabel: string;
    }
  | {
      kind: 'discover_regions';
      account: OracleAccountSummary;
      title: string;
      description: string;
      confirmLabel: string;
    }
  | {
      kind: 'save_regions';
      account: OracleAccountSummary;
      regions: string[];
      title: string;
      description: string;
      confirmLabel: string;
    }
  | {
      kind: 'set_privilege';
      account: OracleAccountSummary;
      privilegeMode: 'read_only' | 'operator';
      title: string;
      description: string;
      impactWarning?: string;
      requiredTargetName?: string | null;
      confirmLabel: string;
    };

/**
 * Simple Mode Oracle Account setup & control experience (Screens 7 & 8 + Multi-Region manager).
 */
export function SimpleOracleWizard({
  user,
  initialSubView = 'list',
  onChanged,
  onDoneNavigateHome,
  onBackToSetup,
}: SimpleOracleWizardProps) {
  const { lang, bi } = useSimpleMode();
  const isAdmin = canPerform(user.role, 'oci:account_write');
  const canSync = canPerform(user.role, 'instance:power') || isAdmin;

  const [subView, setSubView] = useState<'list' | 'add' | 'control'>(initialSubView);
  const [helpOpen, setHelpOpen] = useState(false);

  const [accounts, setAccounts] = useState<OracleAccountSummary[]>([]);
  const [groupedRegions, setGroupedRegions] = useState<{
    asiaPacific: OciRegionDisplayEntry[];
    other: OciRegionDisplayEntry[];
  }>(() => groupOciRegionsForSelect());
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);

  // Screen 7 (3-step Add Oracle Account)
  const [addStep, setAddStep] = useState<1 | 2 | 3>(1);
  const [label, setLabel] = useState('Oracle Chính');
  const [tenancyOcid, setTenancyOcid] = useState('');
  const [userOcid, setUserOcid] = useState('');
  const [homeRegion, setHomeRegion] = useState('ap-singapore-1');
  const [generatedKey, setGeneratedKey] = useState<GeneratedOciKeySummary | null>(null);
  const [copiedPub, setCopiedPub] = useState(false);
  const [step3Result, setStep3Result] = useState<{
    ok: boolean;
    account?: OracleAccountSummary;
    discoveredRegions?: string[];
    error?: unknown;
  } | null>(null);

  // Screen 8 (Control / Extra IAM Policy)
  const [selectedControlAcctId, setSelectedControlAcctId] = useState<string>('');
  const [groupName, setGroupName] = useState('hvr-control-plane');
  const [showFullPolicy, setShowFullPolicy] = useState(false);
  const [copiedPolicy, setCopiedPolicy] = useState(false);

  // Multi-region editor state per account
  const [editingRegionsAcctId, setEditingRegionsAcctId] = useState<string | null>(null);
  const [draftRegions, setDraftRegions] = useState<string[]>([]);
  const [subscribedByAcctId, setSubscribedByAcctId] = useState<Record<string, string[]>>({});
  const [syncingAcctId, setSyncingAcctId] = useState<string | null>(null);

  // 2FA StepUp modal state
  const [pendingStepUp, setPendingStepUp] = useState<PendingWizardStepUp | null>(null);
  const [stepUpBusy, setStepUpBusy] = useState(false);
  const [stepUpError, setStepUpError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [acctList, regionData] = await Promise.all([
        api.listAccounts(),
        api.getOciRegions().catch(() => null),
      ]);
      setAccounts(acctList);
      if (acctList.length > 0 && !selectedControlAcctId) {
        setSelectedControlAcctId(acctList[0].id);
      }
      if (regionData?.asiaPacific && regionData?.other) {
        setGroupedRegions({
          asiaPacific: regionData.asiaPacific,
          other: regionData.other,
        });
      }
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }, [selectedControlAcctId]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const activeControlAccount = useMemo(
    () => accounts.find((a) => a.id === selectedControlAcctId) ?? accounts[0] ?? null,
    [accounts, selectedControlAcctId],
  );

  const safeGroupName =
    groupName.replace(/[^A-Za-z0-9._-]/g, '') || 'hvr-control-plane';

  const policySnippet = useMemo(() => {
    const snippets = buildOciIamPolicySnippets(safeGroupName);
    const fullLines = snippets.operator.split('\n');
    const extraOnlyLines = fullLines.filter((line) => line.includes(' to manage '));
    return {
      extraOnly: extraOnlyLines.join('\n'),
      full: snippets.operator,
      extraCount: extraOnlyLines.length,
      readCount: Math.max(0, fullLines.length - extraOnlyLines.length),
    };
  }, [safeGroupName]);

  const handleStep1Continue = () => {
    setError(null);
    if (!label.trim() || !tenancyOcid.trim() || !userOcid.trim()) {
      setError(
        bi(
          'Vui lòng điền đủ Tên gợi nhớ, Tenancy OCID và User OCID trước khi sang Bước 2.',
          'Please fill Friendly name, Tenancy OCID, and User OCID first.',
        ),
      );
      return;
    }
    if (generatedKey) {
      setAddStep(2);
      return;
    }
    setStepUpError(null);
    setPendingStepUp({
      kind: 'generate_key',
      title: bi('Tạo khóa kết nối Oracle an toàn', 'Create Oracle connection key'),
      description: bi(
        'Xác nhận 2FA để HVR tự tạo khóa bí mật (giữ kín bên trong app) và chỉ hiện Khóa công khai cho bạn dán lên Oracle.',
        'Verify 2FA so HVR generates and locks the private key internally and shows only the safe public key.',
      ),
      confirmLabel: bi('Tạo khóa công khai', 'Generate public key'),
    });
  };

  const handleStep3TestAndSave = () => {
    setError(null);
    setStep3Result(null);
    setStepUpError(null);
    setPendingStepUp({
      kind: 'create_and_connect',
      title: bi('Lưu tài khoản Oracle & Kiểm tra máy', 'Save Oracle account & Test connection'),
      description: bi(
        'Xác nhận 2FA để lưu tài khoản ở chế độ Chỉ xem mặc định và tự quét các máy ở Singapore, Sydney và các vùng bạn đã bật.',
        'Verify 2FA to save the account in Read-only mode and automatically scan your subscribed regions.',
      ),
      confirmLabel: bi('Kiểm tra & Lưu', 'Test & Save'),
    });
  };

  const handleConfirmStepUp = async (proof: StepUpProof) => {
    if (!pendingStepUp) return;
    setStepUpBusy(true);
    setStepUpError(null);

    try {
      if (pendingStepUp.kind === 'generate_key') {
        const key = await api.generateOciKey(proof);
        setGeneratedKey(key);
        setAddStep(2);
        setPendingStepUp(null);
        return;
      }

      if (pendingStepUp.kind === 'create_and_connect') {
        if (!generatedKey) {
          throw new Error('Missing generated key.');
        }
        const created = await api.createAccount(
          {
            label: label.trim(),
            tenancyOcid: tenancyOcid.trim(),
            userOcid: userOcid.trim(),
            homeRegion,
            regions: [homeRegion],
            keyFingerprint: generatedKey.fingerprint,
            generatedKeyId: generatedKey.keyId,
            privilegeMode: 'read_only',
            providerMode: 'oci',
          },
          proof,
        );

        let discoveredList = created.regions;
        try {
          const synced = await api.syncAccount(created.id);
          if (synced.account?.regions?.length) {
            discoveredList = synced.account.regions;
          }
          setStep3Result({
            ok: true,
            account: synced.account ?? created,
            discoveredRegions: discoveredList,
          });
        } catch (syncErr) {
          setStep3Result({
            ok: false,
            account: created,
            error: syncErr,
          });
        }

        setPendingStepUp(null);
        await loadData();
        onChanged?.();
        return;
      }

      if (pendingStepUp.kind === 'discover_regions') {
        const res = await api.discoverAccountRegions(pendingStepUp.account.id, {
          apply: true,
          stepUp: proof,
        });
        setSubscribedByAcctId((prev) => ({
          ...prev,
          [pendingStepUp.account.id]: res.subscribedRegions.map((s) => s.regionName),
        }));
        setStatusNotice(
          bi(
            `Đã quét xong các vùng đã bật của "${pendingStepUp.account.label}": ${res.monitoredRegions
              .map((r) => getOciRegionShortLabel(r, lang))
              .join(', ')}.`,
            `Updated subscribed regions for "${pendingStepUp.account.label}": ${res.monitoredRegions.join(', ')}.`,
          ),
        );
        setPendingStepUp(null);
        await loadData();
        onChanged?.();
        return;
      }

      if (pendingStepUp.kind === 'save_regions') {
        await api.updateAccount(
          pendingStepUp.account.id,
          { regions: pendingStepUp.regions },
          proof,
        );
        setEditingRegionsAcctId(null);
        setStatusNotice(
          bi(
            `Đã cập nhật danh sách khu vực theo dõi cho "${pendingStepUp.account.label}".`,
            `Updated monitored regions for "${pendingStepUp.account.label}".`,
          ),
        );
        setPendingStepUp(null);
        await loadData();
        onChanged?.();
        return;
      }

      if (pendingStepUp.kind === 'set_privilege') {
        await api.updateAccount(
          pendingStepUp.account.id,
          { privilegeMode: pendingStepUp.privilegeMode },
          proof,
        );
        setStatusNotice(
          pendingStepUp.privilegeMode === 'operator'
            ? bi(
                `Đã bật nút Nguồn & Sao lưu từ xa cho "${pendingStepUp.account.label}".`,
                `Enabled remote power & backup for "${pendingStepUp.account.label}".`,
              )
            : bi(
                `Đã đưa "${pendingStepUp.account.label}" về chế độ Chỉ xem an toàn.`,
                `Switched "${pendingStepUp.account.label}" back to Read-only mode.`,
              ),
        );
        setPendingStepUp(null);
        await loadData();
        onChanged?.();
      }
    } catch (err) {
      if (pendingStepUp.kind === 'create_and_connect' && err instanceof ApiError && err.status >= 500) {
        setStep3Result({ ok: false, error: err });
        setPendingStepUp(null);
      } else {
        setStepUpError(err instanceof Error ? err.message : 'Verification failed.');
      }
    } finally {
      setStepUpBusy(false);
    }
  };

  const handleQuickSync = async (acct: OracleAccountSummary) => {
    setSyncingAcctId(acct.id);
    setError(null);
    try {
      const res = await api.syncAccount(acct.id);
      setStatusNotice(
        bi(
          `Đã đồng bộ "${acct.label}": tìm thấy ${res.account.instanceCount ?? 0} máy.`,
          `Synced "${acct.label}": ${res.account.instanceCount ?? 0} machine(s).`,
        ),
      );
      await loadData();
      onChanged?.();
    } catch (err) {
      setError(err);
    } finally {
      setSyncingAcctId(null);
    }
  };

  const handleCopy = async (text: string, which: 'pub' | 'policy') => {
    try {
      await navigator.clipboard.writeText(text);
      if (which === 'pub') {
        setCopiedPub(true);
        window.setTimeout(() => setCopiedPub(false), 2200);
      } else {
        setCopiedPolicy(true);
        window.setTimeout(() => setCopiedPolicy(false), 2200);
      }
    } catch {
      setError(
        bi(
          'Không tự sao chép được — bạn hãy bôi đen đoạn mã và bấm Copy thủ công.',
          'Clipboard blocked — please select and copy the text manually.',
        ),
      );
    }
  };

  const pct = addStep === 1 ? '33%' : addStep === 2 ? '66%' : '100%';

  return (
    <div className="sm-page">
      {onBackToSetup && (
        <button
          type="button"
          className="dktx-btn dktx-btn-ghost dktx-btn-sm"
          style={{ alignSelf: 'flex-start' }}
          onClick={onBackToSetup}
        >
          ← {bi('Quay lại Thiết lập', 'Back to Setup')}
        </button>
      )}

      <div className="sm-page-head">
        <div>
          <h1 className="sm-page-title">
            {subView === 'add'
              ? bi('Thêm tài khoản Oracle', 'Add Oracle Account')
              : subView === 'control'
                ? bi('Cho phép bật/tắt máy từ xa', 'Allow Remote Power On/Off')
                : bi('Tài khoản & Khu vực Oracle', 'Oracle Accounts & Regions')}
          </h1>
          <p className="sm-page-desc">
            {subView === 'add'
              ? bi(
                  'Chỉ cần 4 thông tin đơn giản — khoá bí mật do HVR tự giữ kín.',
                  'Only 4 simple fields — private key stays safely locked inside HVR.',
                )
              : subView === 'control'
                ? bi(
                    'Mở khóa nút Nguồn (Mở máy, Tắt máy, Khởi động lại, Sao lưu) qua Oracle.',
                    'Unlock remote Power buttons (Start, Stop, Restart, Backup) through Oracle.',
                  )
                : bi(
                    'Quản lý tài khoản Oracle, Khu vực gốc (Home) và theo dõi cùng lúc nhiều vùng như Singapore & Sydney.',
                    'Manage accounts, Home Region, and monitor multiple regions like Singapore & Sydney.',
                  )}
          </p>
        </div>
        <HelpButton open={helpOpen} onToggle={() => setHelpOpen((v) => !v)} />
      </div>

      <HelpBox
        open={helpOpen}
        viText="Mỗi tài khoản Oracle gắn với một Khu vực gốc (Home Region) dùng gói Miễn phí, nhưng vẫn có thể theo dõi thêm nhiều vùng khác như Singapore và Sydney cùng lúc. Lúc mới thêm, HVR luôn đặt chế độ Chỉ xem cho an toàn."
        enText="Each Oracle account has one Home Region for Always Free limits, and can monitor multiple regions (e.g. Singapore & Sydney) at once. Accounts start in safe Read-only mode."
      />

      <div className="sm-tabs" role="tablist">
        <button
          type="button"
          className={`sm-tab-btn${subView === 'list' ? ' active' : ''}`}
          onClick={() => setSubView('list')}
        >
          {bi('Tài khoản & Vùng', 'Accounts & Regions')}
        </button>
        <button
          type="button"
          className={`sm-tab-btn${subView === 'add' ? ' active' : ''}`}
          onClick={() => setSubView('add')}
        >
          {bi('+ Thêm Oracle', '+ Add Oracle')}
        </button>
        <button
          type="button"
          className={`sm-tab-btn${subView === 'control' ? ' active' : ''}`}
          onClick={() => setSubView('control')}
        >
          {bi('Bật nút Nguồn', 'Power Policy')}
        </button>
      </div>

      {statusNotice && <div className="sm-safe-note">✓ {statusNotice}</div>}
      {error ? <PlainErrorAlert error={error} onDismiss={() => setError(null)} /> : null}

      {subView === 'list' && (
        <>
          {loading && accounts.length === 0 ? (
            <div className="sm-card">{bi('Đang tải tài khoản Oracle…', 'Loading Oracle accounts…')}</div>
          ) : accounts.length === 0 ? (
            <section className="sm-card">
              <h2 style={{ margin: 0, fontSize: 16 }}>
                {bi('Chưa có tài khoản Oracle nào', 'No Oracle accounts added yet')}
              </h2>
              <p className="sm-page-desc" style={{ marginTop: 0 }}>
                {bi(
                  'Thêm tài khoản để xem máy ở Singapore, Sydney và kiểm tra giới hạn Gói Miễn phí.',
                  'Add an account to watch Singapore, Sydney, and Always Free limits.',
                )}
              </p>
              <button
                type="button"
                className="sm-btn sm-btn-primary"
                onClick={() => setSubView('add')}
              >
                {bi('+ Thêm tài khoản Oracle đầu tiên', '+ Add first Oracle account')}
              </button>
            </section>
          ) : (
            accounts.map((acct) => {
              const isEditing = editingRegionsAcctId === acct.id;
              return (
                <section key={acct.id} className="sm-card">
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 10 }}>
                    <div>
                      <h2 style={{ margin: 0, fontSize: 16.5, fontWeight: 800 }}>{acct.label}</h2>
                      <div className="dktx-hint" style={{ marginTop: 3 }}>
                        ★ {bi('Khu vực gốc (Home):', 'Home Region:')}{' '}
                        <strong>{getOciRegionShortLabel(acct.homeRegion, lang)}</strong> ({acct.homeRegion})
                      </div>
                    </div>
                    <span
                      className={`dktx-badge ${
                        acct.privilegeMode === 'operator' ? 'dktx-badge-info' : 'dktx-badge-ok'
                      }`}
                    >
                      {acct.privilegeMode === 'operator'
                        ? bi('Bật/tắt từ xa', 'Power enabled')
                        : bi('Chỉ xem', 'Read-only')}
                    </span>
                  </div>

                  <div className="dktx-hint">
                    {bi('Gói Miễn phí gắn với Khu vực gốc', 'Always Free applies to Home Region')} ·{' '}
                    {bi('Đang theo dõi:', 'Watching:')} {(acct.regions.length > 0 ? acct.regions : [acct.homeRegion]).length}{' '}
                    {bi('vùng', 'region(s)')}
                  </div>
                  <CollapsibleBlock
                    storageKey={`oracle-watched-regions-${acct.id}`}
                    summary={bi('Xem danh sách khu vực đang theo dõi', 'View watched regions list')}
                    defaultExpanded={false}
                  >
                    <div className="dktx-hint" style={{ overflowWrap: 'anywhere' }}>
                      {(acct.regions.length > 0 ? acct.regions : [acct.homeRegion])
                        .map((r) => `${getOciRegionShortLabel(r, lang)} (${r})`)
                        .join(', ')}
                    </div>
                  </CollapsibleBlock>

                  {acct.regionSuggestion && (acct.regionSuggestion.missingRegions.length > 0 || acct.regionSuggestion.suggestedHomeRegion) && (
                    <div className="dktx-alert-banner dktx-alert-info" role="status">
                      <span>
                        {bi('Gợi ý khu vực Oracle mới: ', 'Suggested OCI region update: ')}
                        {acct.regionSuggestion.missingRegions.length > 0
                          ? acct.regionSuggestion.missingRegions.join(', ')
                          : acct.regionSuggestion.suggestedHomeRegion}
                        {isAdmin
                          ? bi(' — bấm "Tự quét vùng đã bật" (2FA) để áp dụng.', ' — click "Detect regions" (2FA) to apply.')
                          : ''}
                      </span>
                    </div>
                  )}

                  <div className="sm-btn-grid-2">
                    {canSync && (
                      <button
                        type="button"
                        className="sm-btn"
                        disabled={syncingAcctId === acct.id}
                        onClick={() => void handleQuickSync(acct)}
                      >
                        {syncingAcctId === acct.id
                          ? bi('Đang đồng bộ…', 'Syncing…')
                          : bi('🔄 Quét máy mới', '🔄 Sync machines')}
                      </button>
                    )}
                    {isAdmin && (
                      <button
                        type="button"
                        className="sm-btn"
                        onClick={() => {
                          setStepUpError(null);
                          setPendingStepUp({
                            kind: 'discover_regions',
                            account: acct,
                            title: bi('Tự nhận khu vực đã bật trên Oracle', 'Auto-detect subscribed regions'),
                            description: bi(
                              `Xác nhận 2FA để HVR hỏi Oracle danh sách các vùng bạn đã bật (ví dụ Singapore và Sydney) cho "${acct.label}".`,
                              `Verify 2FA to auto-detect all subscribed OCI regions (e.g. Singapore & Sydney) for "${acct.label}".`,
                            ),
                            confirmLabel: bi('Quét & Áp dụng', 'Detect & Apply'),
                          });
                        }}
                      >
                        {bi('🌏 Tự quét vùng đã bật', '🌏 Detect regions')}
                      </button>
                    )}
                  </div>

                  {isAdmin && (
                    <div className="sm-btn-grid-2">
                      <button
                        type="button"
                        className="sm-btn"
                        style={{ fontSize: 13 }}
                        onClick={() => {
                          if (isEditing) {
                            setEditingRegionsAcctId(null);
                          } else {
                            setEditingRegionsAcctId(acct.id);
                            setDraftRegions(acct.regions.length ? acct.regions : [acct.homeRegion]);
                          }
                        }}
                      >
                        {isEditing
                          ? bi('Đóng chọn vùng', 'Close region picker')
                          : bi('📍 Chọn vùng theo dõi', '📍 Choose monitored regions')}
                      </button>
                      <button
                        type="button"
                        className="sm-btn"
                        style={{ fontSize: 13 }}
                        onClick={() => {
                          setSelectedControlAcctId(acct.id);
                          setSubView('control');
                        }}
                      >
                        {acct.privilegeMode === 'operator'
                          ? bi('⚙ Quyền điều khiển', '⚙ Power settings')
                          : bi('⚡ Mở nút Nguồn →', '⚡ Enable Power →')}
                      </button>
                    </div>
                  )}

                  {isEditing && (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 10, paddingTop: 6, borderTop: '1px solid var(--border-subtle)' }}>
                      <MonitoredRegionsPicker
                        selectedRegions={draftRegions}
                        homeRegion={acct.homeRegion}
                        subscribedRegions={subscribedByAcctId[acct.id]}
                        pregrouped={groupedRegions}
                        onChange={setDraftRegions}
                      />
                      <button
                        type="button"
                        className="sm-btn sm-btn-primary"
                        onClick={() => {
                          setStepUpError(null);
                          setPendingStepUp({
                            kind: 'save_regions',
                            account: acct,
                            regions: draftRegions,
                            title: bi('Lưu khu vực theo dõi', 'Save monitored regions'),
                            description: bi(
                              'Xác nhận 2FA để cập nhật các vùng HVR sẽ quét máy cho tài khoản này.',
                              'Verify 2FA to save the regions HVR monitors for this account.',
                            ),
                            confirmLabel: bi('Lưu khu vực', 'Save regions'),
                          });
                        }}
                      >
                        {bi('Lưu danh sách vùng đã chọn', 'Save selected regions')}
                      </button>
                    </div>
                  )}
                </section>
              );
            })
          )}
        </>
      )}

      {subView === 'add' && (
        <section className="sm-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <div>
              <h2 style={{ margin: 0, fontSize: 17, fontWeight: 800 }}>
                {bi(`Bước ${addStep} / 3`, `Step ${addStep} of 3`)}
              </h2>
              <div className="dktx-hint">
                {addStep === 1
                  ? bi('Điền thông tin nhận diện tài khoản', 'Enter basic account info')
                  : addStep === 2
                    ? bi('Sao chép khóa công khai lên Oracle', 'Paste public key in Oracle')
                    : bi('Kiểm tra kết nối & tự quét vùng', 'Test connection & finish')}
              </div>
            </div>
            <span className={`dktx-badge ${addStep === 3 ? 'dktx-badge-ok' : 'dktx-badge-warn'}`}>
              {pct}
            </span>
          </div>

          <div className="sm-wizard-track">
            <div className="sm-wizard-fill" style={{ width: pct }} />
          </div>

          <div className="sm-help-box">
            <strong>{bi('Chế độ ban đầu: Chỉ xem', 'Starts in Read-only mode')}</strong> —{' '}
            {bi(
              'HVR chỉ xem tình trạng máy, CPU/RAM và chi phí miễn phí; chưa thể tắt hoặc bật máy.',
              'HVR only views health, CPU/memory, and free-tier status; it cannot turn servers off yet.',
            )}
          </div>

          {addStep === 1 && (
            <>
              <CollapsibleBlock
                storageKey="oracle-step1-svg"
                summary={bi('Minh họa vị trí bấm trên Oracle Cloud', 'Visual map: where to click on Oracle Cloud')}
                defaultExpanded={accounts.length === 0}
              >
                <div
                  style={{
                    background: 'var(--bg-input)',
                    border: '1px solid var(--border-subtle)',
                    borderRadius: 12,
                    padding: 10,
                  }}
                >
                  <svg viewBox="0 0 340 124" width="100%" height="auto" xmlns="http://www.w3.org/2000/svg">
                    <rect x="0" y="0" width="340" height="28" rx="6" fill="#18263d" stroke="#334c75" />
                    <rect x="10" y="9" width="76" height="10" rx="3" fill="#e11d48" opacity="0.85" />
                    <text x="14" y="17" fill="#fff" fontSize="7.5" fontFamily="sans-serif" fontWeight="bold">ORACLE Cloud</text>
                    <rect x="180" y="7" width="82" height="14" rx="4" fill="#1e3a8a" stroke="#60a5fa" />
                    <text x="186" y="17" fill="#dbeafe" fontSize="7.5" fontFamily="sans-serif">Khu vực (Region)</text>
                    <circle cx="322" cy="14" r="10" fill="#f59e0b" />
                    <text x="318" y="17" fill="#0b111b" fontSize="8.5" fontFamily="sans-serif" fontWeight="bold">👤</text>
                    <rect x="155" y="34" width="177" height="84" rx="8" fill="#131e31" stroke="#f59e0b" strokeWidth="1.4" />
                    <text x="166" y="51" fill="#fde68a" fontSize="9" fontFamily="sans-serif" fontWeight="bold">Menu Profile (góc phải trên)</text>
                    <rect x="164" y="59" width="159" height="22" rx="5" fill="#1d2f4d" stroke="#3b82f6" />
                    <text x="171" y="73" fill="#ffffff" fontSize="8.5" fontFamily="sans-serif">1. Tenancy: ... → Lấy Tenancy OCID</text>
                    <rect x="164" y="87" width="159" height="22" rx="5" fill="#1d2f4d" stroke="#22c55e" />
                    <text x="171" y="101" fill="#ffffff" fontSize="8.5" fontFamily="sans-serif">2. User Settings → Lấy User OCID</text>
                    <rect x="10" y="38" width="136" height="76" rx="8" fill="#0f172a" stroke="#293852" />
                    <text x="18" y="57" fill="#a6b4cb" fontSize="8.5" fontFamily="sans-serif">• Bấm biểu tượng người</text>
                    <text x="24" y="70" fill="#a6b4cb" fontSize="8.5" fontFamily="sans-serif">ở góc trên bên phải.</text>
                    <text x="18" y="88" fill="#a6b4cb" fontSize="8.5" fontFamily="sans-serif">• Vào từng mục 1 và 2</text>
                    <text x="24" y="101" fill="#a6b4cb" fontSize="8.5" fontFamily="sans-serif">rồi bấm nút Copy OCID.</text>
                  </svg>
                </div>
              </CollapsibleBlock>

              <div className="dktx-field">
                <label className="dktx-label" htmlFor="sm-oci-label">
                  {bi('Tên gợi nhớ cho tài khoản này', 'Friendly account name')}
                </label>
                <input
                  id="sm-oci-label"
                  className="dktx-input"
                  value={label}
                  onChange={(e) => setLabel(e.target.value)}
                  placeholder="Oracle Chính"
                />
              </div>

              <div className="dktx-field">
                <label className="dktx-label" htmlFor="sm-oci-tenancy">
                  {bi('Mã nhà Oracle (Tenancy OCID)', 'Tenancy OCID')}
                </label>
                <input
                  id="sm-oci-tenancy"
                  className="dktx-input dktx-mono"
                  value={tenancyOcid}
                  onChange={(e) => setTenancyOcid(e.target.value)}
                  placeholder="ocid1.tenancy.oc1..example"
                />
              </div>

              <div className="dktx-field">
                <label className="dktx-label" htmlFor="sm-oci-user">
                  {bi('Mã người dùng (User OCID)', 'User OCID')}
                </label>
                <input
                  id="sm-oci-user"
                  className="dktx-input dktx-mono"
                  value={userOcid}
                  onChange={(e) => setUserOcid(e.target.value)}
                  placeholder="ocid1.user.oc1..example"
                />
              </div>

              <div className="dktx-field">
                <label className="dktx-label" htmlFor="sm-oci-region">
                  {bi('Khu vực gốc (Home Region)', 'Home Region')}
                </label>
                <OciRegionSelect
                  id="sm-oci-region"
                  value={homeRegion}
                  onChange={setHomeRegion}
                  pregrouped={groupedRegions}
                  showFreeTierExplanation
                />
              </div>

              {isAdmin ? (
                <button
                  type="button"
                  className="sm-btn sm-btn-primary"
                  onClick={handleStep1Continue}
                >
                  {bi('Tiếp tục sang Bước 2 →', 'Continue to Step 2 →')}
                </button>
              ) : (
                <div className="sm-impact-box">
                  {bi(
                    'Chỉ tài khoản Administrator mới có quyền thêm tài khoản Oracle mới.',
                    'Only Administrators can add new Oracle accounts.',
                  )}
                </div>
              )}
            </>
          )}

          {addStep === 2 && generatedKey && (
            <>
              {/* Item 2: Unmistakable Oracle API Key label & Amber accent */}
              <div className="sm-key-oracle-card">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                  <strong style={{ fontSize: 14, color: '#fde68a' }}>
                    ☁{' '}
                    {bi(
                      'Khoá API Oracle (để HVR xem/bật/tắt máy qua Oracle). KHÔNG phải khoá SSH để vào máy.',
                      'Oracle API Key (for HVR to view/power machines via Oracle). NOT the SSH key to log into Linux.',
                    )}
                  </strong>
                </div>
                <div className="dktx-hint" style={{ color: '#fef3c7' }}>
                  ✓{' '}
                  {bi(
                    'Khoá bí mật do HVR tự giữ kín bên trong; bạn chỉ dán mã công khai lên Oracle Cloud.',
                    'Private half stays safely locked inside HVR; paste only the public half into Oracle.',
                  )}
                </div>
              </div>

              <button
                type="button"
                className="sm-btn sm-btn-primary"
                onClick={() => void handleCopy(generatedKey.publicKeyPem, 'pub')}
              >
                {copiedPub
                  ? bi('✓ Đã sao chép Khoá API Oracle!', '✓ Oracle API public key copied!')
                  : bi('📋 Sao chép Khoá API Oracle công khai', '📋 Copy Oracle API public key')}
              </button>

              <CollapsibleBlock
                storageKey="oracle-api-pubkey"
                summary={bi('Xem mã Khoá API Oracle & Fingerprint', 'View Oracle API key & Fingerprint')}
                badgeText="API Key"
                badgeClass="dktx-badge dktx-badge-warn"
                defaultExpanded={false}
              >
                <pre className="sm-code-box">{generatedKey.publicKeyPem}</pre>
                <div className="dktx-hint" style={{ overflowWrap: 'anywhere', wordBreak: 'break-word' }}>
                  Fingerprint: <span className="dktx-mono">{generatedKey.fingerprint}</span>
                </div>
              </CollapsibleBlock>

              <CollapsibleBlock
                storageKey="oracle-step2-guide"
                summary={bi('3 bước dán Khoá API trên Oracle Cloud', '3 steps to paste API key in Oracle Cloud')}
                defaultExpanded={accounts.length === 0}
              >
                <ol className="sm-checklist">
                  <li>{bi('Mở User Settings → kéo xuống mục API Keys → bấm Add API Key.', 'Open User Settings → API Keys → Add API Key.')}</li>
                  <li>{bi('Chọn dòng "Paste a public key" rồi dán đoạn mã vừa sao chép.', 'Choose "Paste a public key" and paste the copied text.')}</li>
                  <li>{bi('Bấm Add để lưu lại, rồi bấm nút Sang Bước 3 bên dưới.', 'Click Add to save, then continue below.')}</li>
                </ol>
              </CollapsibleBlock>

              <div className="sm-btn-grid-2">
                <button type="button" className="sm-btn" onClick={() => setAddStep(1)}>
                  ← {bi('Quay lại', 'Back')}
                </button>
                <button type="button" className="sm-btn sm-btn-primary" onClick={() => setAddStep(3)}>
                  {bi('Sang Bước 3 →', 'To Step 3 →')}
                </button>
              </div>
            </>
          )}

          {addStep === 3 && (
            <>
              <button
                type="button"
                className="sm-btn sm-btn-primary"
                onClick={handleStep3TestAndSave}
              >
                {bi('Kiểm tra kết nối & Hoàn tất', 'Test connection & Finish')}
              </button>

              {step3Result?.ok && step3Result.account && (
                <>
                  <div className="sm-safe-note">
                    <div style={{ fontSize: 15, fontWeight: 800, marginBottom: 4 }}>
                      🟢{' '}
                      {bi(
                        `Đã thấy ${step3Result.account.instanceCount ?? 0} máy, gói miễn phí: an toàn`,
                        `Found ${step3Result.account.instanceCount ?? 0} machine(s), free tier: safe`,
                      )}
                    </div>
                    <div>
                      {bi('Đang theo dõi khu vực:', 'Monitoring regions:')}{' '}
                      {(step3Result.discoveredRegions?.length
                        ? step3Result.discoveredRegions
                        : [homeRegion]
                      )
                        .map((r) => getOciRegionShortLabel(r, lang))
                        .join(', ')}
                    </div>
                  </div>
                  <div className="sm-btn-grid-2">
                    <button
                      type="button"
                      className="sm-btn"
                      onClick={() => {
                        setSelectedControlAcctId(step3Result.account!.id);
                        setSubView('control');
                      }}
                    >
                      {bi('Bật nút Nguồn từ xa →', 'Power permissions →')}
                    </button>
                    <button
                      type="button"
                      className="sm-btn sm-btn-primary"
                      onClick={() => (onDoneNavigateHome ? onDoneNavigateHome() : setSubView('list'))}
                    >
                      {bi('Hoàn tất & Về trang chủ', 'Finish & Go Home')}
                    </button>
                  </div>
                </>
              )}

              {step3Result && !step3Result.ok && (
                <PlainErrorAlert
                  error={step3Result.error}
                  onRetry={() => setAddStep(2)}
                />
              )}
            </>
          )}
        </section>
      )}

      {subView === 'control' && (
        <>
          <div className="sm-impact-box" style={{ fontWeight: 700 }}>
            💡{' '}
            {bi(
              'Thao tác này giống như bấm nút nguồn của máy qua Oracle, KHÔNG phải để vào trong máy.',
              'This works like pressing the physical power button via Oracle — NOT for logging inside the machine.',
            )}
          </div>

          <div className="sm-compare-grid">
            <div className={`sm-compare-card${activeControlAccount?.privilegeMode !== 'operator' ? ' active' : ''}`}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <strong>👁️ {bi('Chỉ xem (Mặc định)', 'Read-only (Default)')}</strong>
                <span className="dktx-badge dktx-badge-ok">
                  {activeControlAccount?.privilegeMode !== 'operator'
                    ? bi('Đang bật', 'Active')
                    : bi('An toàn', 'Safe')}
                </span>
              </div>
              <div className="dktx-hint">
                {bi(
                  'Xem máy đang chạy hay tắt, xem ổ đĩa/bộ nhớ và cảnh báo chi phí. Không làm gián đoạn máy chủ.',
                  'View server health, disk/memory, and free-tier cost alerts. Cannot turn off machines.',
                )}
              </div>
            </div>

            <div className={`sm-compare-card${activeControlAccount?.privilegeMode === 'operator' ? ' active' : ''}`}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <strong>⚡ {bi('Bật/tắt máy từ xa (Nút Nguồn)', 'Remote Power & Backup')}</strong>
                <span className={`dktx-badge ${activeControlAccount?.privilegeMode === 'operator' ? 'dktx-badge-info' : 'dktx-badge-warn'}`}>
                  {activeControlAccount?.privilegeMode === 'operator'
                    ? bi('Đang bật', 'Enabled')
                    : bi('Cần dán quyền', 'Needs policy')}
                </span>
              </div>
              <div className="dktx-hint">
                {bi(
                  'Mở khóa nhóm nút Nguồn (Mở máy, Tắt máy, Khởi động lại) và Tạo bản sao lưu qua Oracle.',
                  'Unlocks Start, Stop, Restart power buttons and Snapshot creation via Oracle.',
                )}
              </div>
            </div>
          </div>

          <section className="sm-card">
            {accounts.length > 0 && (
              <div className="dktx-field">
                <label className="dktx-label" htmlFor="sm-ctrl-acct">
                  {bi('Chọn tài khoản Oracle:', 'Choose Oracle account:')}
                </label>
                <select
                  id="sm-ctrl-acct"
                  className="dktx-input"
                  value={activeControlAccount?.id ?? ''}
                  onChange={(e) => setSelectedControlAcctId(e.target.value)}
                >
                  {accounts.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.label} ({getOciRegionShortLabel(a.homeRegion, lang)})
                    </option>
                  ))}
                </select>
              </div>
            )}

            <div className="sm-impact-box" style={{ fontWeight: 700 }}>
              🛡{' '}
              {bi(
                'Mỗi lần tắt/bật máy vẫn phải xác nhận 2 lớp và gõ tên máy.',
                'Every power off or start still requires 2FA plus typing the machine name.',
              )}
            </div>

            <CollapsibleBlock
              storageKey="oracle-control-step0"
              summary={bi('Bước 0: Tạo nhóm hvr-control-plane & thêm User API', 'Step 0: Create hvr-control-plane group & add API user')}
              defaultExpanded={accounts.length === 0}
            >
              <ol className="sm-checklist">
                <li>
                  {bi(
                    'Menu trái Oracle Cloud: Identity & Security → Domains → Default domain → User management → Groups.',
                    'Left menu: Identity & Security → Domains → Default domain → User management → Groups.',
                  )}
                </li>
                <li>{bi('Bấm Create group, đặt tên hvr-control-plane.', 'Click Create group and name it hvr-control-plane.')}</li>
                <li>
                  {bi(
                    'Tick chọn đúng tài khoản API của bạn (User OCID ở Bước 1) rồi bấm Create.',
                    'Tick your API user (from Step 1 User OCID) and click Create.',
                  )}
                </li>
              </ol>
              <div className="dktx-field" style={{ marginTop: 4 }}>
                <label className="dktx-hint" htmlFor="sm-ctrl-group">
                  {bi(
                    'Hoặc nhập tên nhóm sẵn có (không khuyến nghị nhóm Administrators):',
                    'Or enter an existing group name (avoid Administrators):',
                  )}
                </label>
                <input
                  id="sm-ctrl-group"
                  className="dktx-input dktx-mono"
                  value={groupName}
                  onChange={(e) => setGroupName(e.target.value)}
                />
              </div>
            </CollapsibleBlock>

            <CollapsibleBlock
              storageKey="oracle-control-step1-guide"
              summary={bi('Bước 1: Hướng dẫn dán quyền điều khiển vào Policy', 'Step 1: Where to paste policy rules')}
              defaultExpanded={accounts.length === 0}
            >
              <ol className="sm-checklist">
                <li>{bi('Menu trái: Identity & Security → Policies → Create Policy.', 'Left menu: Identity & Security → Policies → Create Policy.')}</li>
                <li>
                  {bi(
                    'Đặt tên bất kỳ, bật "Show manual editor", dán 2 dòng bổ sung (quyền Chỉ xem đã thiết lập lúc thêm tài khoản vẫn giữ nguyên) rồi bấm Create.',
                    'Name it, turn on "Show manual editor", paste the 2 extra control rules (read-only rules from account setup stay active), and click Create.',
                  )}
                </li>
              </ol>
            </CollapsibleBlock>

            <button
              type="button"
              className="sm-btn sm-btn-primary"
              onClick={() =>
                void handleCopy(showFullPolicy ? policySnippet.full : policySnippet.extraOnly, 'policy')
              }
            >
              {copiedPolicy
                ? bi('✓ Đã sao chép đoạn quyền!', '✓ Policy copied!')
                : showFullPolicy
                  ? bi('📋 Sao chép toàn bộ đoạn quyền Oracle', '📋 Copy full Oracle policy')
                  : bi('📋 Sao chép 2 dòng quyền điều khiển', '📋 Copy 2 extra control rules')}
            </button>

            <CollapsibleBlock
              storageKey="oracle-control-policy-text"
              summary={
                showFullPolicy
                  ? bi(`Nội dung toàn bộ quyền (${policySnippet.readCount} Chỉ xem + ${policySnippet.extraCount} Điều khiển)`, `Full policy (${policySnippet.readCount} Read + ${policySnippet.extraCount} Control)`)
                  : bi(`Nội dung ${policySnippet.extraCount} dòng quyền điều khiển bổ sung`, `${policySnippet.extraCount} extra control policy lines`)
              }
              defaultExpanded={false}
            >
              <pre className="sm-code-box">
                {showFullPolicy ? policySnippet.full : policySnippet.extraOnly}
              </pre>
              <button
                type="button"
                className="sm-btn"
                style={{ fontSize: 13 }}
                onClick={() => setShowFullPolicy((v) => !v)}
              >
                {showFullPolicy
                  ? bi(`🔼 Thu gọn (chỉ hiện ${policySnippet.extraCount} dòng điều khiển)`, `🔼 Show ${policySnippet.extraCount} extra rules only`)
                  : bi(`👁️ Xem toàn bộ (${policySnippet.readCount} Chỉ xem + ${policySnippet.extraCount} Điều khiển)`, `👁️ Show full policy (${policySnippet.readCount} Read + ${policySnippet.extraCount} Control)`)}
              </button>
            </CollapsibleBlock>

            {activeControlAccount && isAdmin && (
              <div className="sm-btn-grid-2">
                <button
                  type="button"
                  className="sm-btn sm-btn-primary"
                  disabled={activeControlAccount.privilegeMode === 'operator'}
                  onClick={() => {
                    setStepUpError(null);
                    setPendingStepUp({
                      kind: 'set_privilege',
                      account: activeControlAccount,
                      privilegeMode: 'operator',
                      title: bi('Mở khóa nút Nguồn từ xa trên HVR', 'Enable remote Power buttons'),
                      description: bi(
                        `Xác nhận 2FA sau khi bạn đã dán đoạn quyền trên Oracle Cloud cho "${activeControlAccount.label}".`,
                        `Verify 2FA after pasting the policy in Oracle Cloud for "${activeControlAccount.label}".`,
                      ),
                      confirmLabel: bi('Bật nút Nguồn', 'Enable Power'),
                    });
                  }}
                >
                  {bi('⚡ Tôi đã dán — Bật nút Nguồn', '⚡ Done — Enable Power')}
                </button>
                <button
                  type="button"
                  className="sm-btn"
                  disabled={activeControlAccount.privilegeMode === 'read_only'}
                  onClick={() => {
                    setStepUpError(null);
                    setPendingStepUp({
                      kind: 'set_privilege',
                      account: activeControlAccount,
                      privilegeMode: 'read_only',
                      title: bi('Đưa về chế độ Chỉ xem an toàn', 'Switch back to Read-only'),
                      description: bi(
                        `Khóa nút bật/tắt máy và sao lưu cho "${activeControlAccount.label}".`,
                        `Disable remote power & snapshot actions for "${activeControlAccount.label}".`,
                      ),
                      confirmLabel: bi('Về Chỉ xem', 'Set Read-only'),
                    });
                  }}
                >
                  {bi('↩ Quay lại chế độ Chỉ xem', '↩ Switch back to Read-only')}
                </button>
              </div>
            )}
          </section>
        </>
      )}

      <StepUpDialog
        open={Boolean(pendingStepUp)}
        title={pendingStepUp?.title ?? ''}
        description={pendingStepUp?.description}
        impactWarning={pendingStepUp && 'impactWarning' in pendingStepUp ? pendingStepUp.impactWarning : undefined}
        confirmLabel={pendingStepUp?.confirmLabel}
        requiredTargetName={pendingStepUp && 'requiredTargetName' in pendingStepUp ? pendingStepUp.requiredTargetName : null}
        totpEnabled={user.totpEnabled}
        passkeyCount={user.passkeyCount}
        busy={stepUpBusy}
        error={stepUpError}
        onCancel={() => {
          setPendingStepUp(null);
          setStepUpError(null);
        }}
        onConfirm={handleConfirmStepUp}
      />
    </div>
  );
}
