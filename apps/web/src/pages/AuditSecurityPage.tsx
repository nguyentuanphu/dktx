import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import { browserSupportsWebAuthn, startRegistration } from '@simplewebauthn/browser';
import {
  canPerform,
  type AuditLogEntry,
  type GoogleAuthConfigSummary,
  type LocalStorageSecurityStatus,
  type PairedHelperDevice,
  type Role,
  type SessionInfo,
  type StepUpProof,
  type UserProfile,
} from '@dktx/shared';
import {
  ApiError,
  api,
  createHelperBridge,
  type AuditVerifyResult,
  type HelperBridge,
  type HelperFolderSecurityReport,
  type PasskeySummary,
  type TotpSetupResponse,
} from '../api/client';
import { SafeSecretInput } from '../components/SafeSecretInput';
import { StepUpDialog } from '../components/StepUpDialog';
import { useSimpleMode } from '../context/SimpleModeContext';
import { formatShortTimestamp } from '../utils/dashboardFilters';
import { formatFriendlyUserAgent } from '../utils/hnmoHelpers';
import { qrMatrixToSvgDataUrl } from '../utils/localQr';

export interface AuditSecurityPageProps {
  user: UserProfile;
  helperBridge?: HelperBridge;
  onUserUpdated?: (updatedUser?: UserProfile) => void;
}

type PendingSecurityDialog =
  | {
      kind: 'disable_totp';
      title: string;
      description: string;
      confirmLabel: string;
    }
  | {
      kind: 'delete_passkey';
      passkey: PasskeySummary;
      title: string;
      description: string;
      confirmLabel: string;
    }
  | {
      kind: 'create_user';
      loginName: string;
      password: string;
      role: Role;
      title: string;
      description: string;
      confirmLabel: string;
    }
  | {
      kind: 'update_user';
      userId: string;
      loginName: string;
      role?: Role;
      isDisabled?: boolean;
      googleEmail?: string | null;
      clearGoogle?: boolean;
      title: string;
      description: string;
      confirmLabel: string;
    }
  | {
      kind: 'update_google_config';
      enabled: boolean;
      title: string;
      description: string;
      confirmLabel: string;
    }
  | {
      kind: 'create_user_google';
      loginName: string;
      password: string;
      role: Role;
      googleEmail?: string;
      title: string;
      description: string;
      confirmLabel: string;
    }
  | {
      kind: 'pair_device';
      deviceName: string;
      roleCap: Role;
      publicKeyPem?: string;
      publicKeyFingerprint?: string;
      title: string;
      description: string;
      confirmLabel: string;
    }
  | {
      kind: 'revoke_device';
      device: PairedHelperDevice;
      title: string;
      description: string;
      confirmLabel: string;
    }
  | {
      kind: 'erase_local_data';
      title: string;
      description: string;
      confirmLabel: string;
      requiredTargetName: string;
    };

function outcomeBadgeClass(outcome: AuditLogEntry['outcome']): string {
  switch (outcome) {
    case 'success':
      return 'dktx-badge dktx-badge-ok';
    case 'denied':
      return 'dktx-badge dktx-badge-warn';
    default:
      return 'dktx-badge dktx-badge-danger';
  }
}

/**
 * Audit & Security Console:
 * - Self-service TOTP & WebAuthn Passkey enrollment
 * - Active session management
 * - Paired Windows Helper device management & pairing token generation (Admin)
 * - RBAC User management (Admin)
 * - Tamper-evident SHA-256 hash-chained Audit Log viewer + chain verification (Admin)
 */
export function AuditSecurityPage({
  user,
  helperBridge: helperBridgeProp,
  onUserUpdated,
}: AuditSecurityPageProps) {
  const { lang, bi } = useSimpleMode();
  const isAdmin = canPerform(user.role, 'users:manage');
  const canAudit = canPerform(user.role, 'audit:read');
  const canDevices = canPerform(user.role, 'devices:manage');
  const helperBridge = useMemo(
    () => helperBridgeProp ?? createHelperBridge(),
    [helperBridgeProp],
  );

  const [banner, setBanner] = useState<{ kind: 'success' | 'info' | 'warning' | 'error'; text: string } | null>(
    null,
  );

  // TOTP enrollment state
  const [totpSetup, setTotpSetup] = useState<TotpSetupResponse | null>(null);
  const [totpVerifyCode, setTotpVerifyCode] = useState('');
  const [backupCodes, setBackupCodes] = useState<string[] | null>(null);
  const [totpBusy, setTotpBusy] = useState(false);

  // Passkey state
  const [passkeys, setPasskeys] = useState<PasskeySummary[]>([]);
  const [passkeyLabel, setPasskeyLabel] = useState('Workstation Passkey');
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  const webauthnSupported = browserSupportsWebAuthn();

  // Sessions state
  const [sessions, setSessions] = useState<SessionInfo[]>([]);
  const [loadingSessions, setLoadingSessions] = useState(true);

  // Admin: Paired helper devices
  const [devices, setDevices] = useState<PairedHelperDevice[]>([]);
  const [newDeviceName, setNewDeviceName] = useState('');
  const [newDeviceRoleCap, setNewDeviceRoleCap] = useState<Role>('Operator');
  const [newDevicePublicKeyPem, setNewDevicePublicKeyPem] = useState('');
  const [issuedPairing, setIssuedPairing] = useState<{
    device: PairedHelperDevice;
    pairingCode?: string;
  } | null>(null);
  const [showAdvancedDevices, setShowAdvancedDevices] = useState(false);
  const [showAuditLog, setShowAuditLog] = useState(false);

  // Admin: User management & Google OAuth settings
  const [usersList, setUsersList] = useState<UserProfile[]>([]);
  const [newUserName, setNewUserName] = useState('');
  const [newUserPassword, setNewUserPassword] = useState('');
  const [newUserRole, setNewUserRole] = useState<Role>('Operator');
  const [newUserGoogleEmail, setNewUserGoogleEmail] = useState('');
  const [editingGoogleUserId, setEditingGoogleUserId] = useState<string | null>(null);
  const [editingGoogleEmail, setEditingGoogleEmail] = useState('');
  const [googleConfig, setGoogleConfig] = useState<GoogleAuthConfigSummary | null>(null);
  const [googleEnabled, setGoogleEnabled] = useState(false);

  // Admin: Audit log & hash chain
  const [auditEntries, setAuditEntries] = useState<AuditLogEntry[]>([]);
  const [auditTotal, setAuditTotal] = useState(0);
  const [auditOffset, setAuditOffset] = useState(0);
  const [auditLimit] = useState(25);
  const [auditOpFilter, setAuditOpFilter] = useState('');
  const [auditActorFilter, setAuditActorFilter] = useState('');
  const [auditOutcomeFilter, setAuditOutcomeFilter] = useState<'' | 'success' | 'denied' | 'failed'>('');
  const [auditVerify, setAuditVerify] = useState<AuditVerifyResult | null>(null);
  const [verifyingChain, setVerifyingChain] = useState(false);
  const [loadingAudit, setLoadingAudit] = useState(false);

  // Step-up dialog
  const [pendingDialog, setPendingDialog] = useState<PendingSecurityDialog | null>(null);
  const [stepUpBusy, setStepUpBusy] = useState(false);
  const [stepUpError, setStepUpError] = useState<string | null>(null);

  // Local folder permissions & Erase Local Data
  const [localSecurity, setLocalSecurity] = useState<LocalStorageSecurityStatus | null>(null);
  const [helperFolderSecurity, setHelperFolderSecurity] = useState<HelperFolderSecurityReport | null>(null);
  const [loadingFolderSecurity, setLoadingFolderSecurity] = useState(false);
  const [fixingHelperAcl, setFixingHelperAcl] = useState(false);
  const [erasingHelperData, setErasingHelperData] = useState(false);

  const loadSelfSecurity = useCallback(async () => {
    setLoadingSessions(true);
    try {
      const [sessList, pkList] = await Promise.all([
        api.listSessions(),
        api.listPasskeys(),
      ]);
      setSessions(sessList);
      setPasskeys(pkList);
    } catch (err) {
      setBanner({
        kind: 'error',
        text: err instanceof ApiError ? err.message : 'Failed to load sessions or passkeys.',
      });
    } finally {
      setLoadingSessions(false);
    }
  }, []);

  const loadAdminResources = useCallback(async () => {
    if (!isAdmin && !canDevices) return;
    try {
      const [uList, dList, gCfg] = await Promise.all([
        isAdmin ? api.listUsers() : Promise.resolve([] as UserProfile[]),
        canDevices ? api.listDevices() : Promise.resolve([] as PairedHelperDevice[]),
        isAdmin ? api.getGoogleAuthConfig() : Promise.resolve(null),
      ]);
      setUsersList(uList);
      setDevices(dList);
      if (gCfg) {
        setGoogleConfig(gCfg);
        setGoogleEnabled(gCfg.enabled);
      }
    } catch (err) {
      setBanner({
        kind: 'error',
        text: err instanceof ApiError ? err.message : 'Failed to load admin security lists.',
      });
    }
  }, [isAdmin, canDevices]);

  const loadAuditLogs = useCallback(
    async (offsetOverride?: number) => {
      if (!canAudit) return;
      setLoadingAudit(true);
      try {
        const effOffset = offsetOverride ?? auditOffset;
        const res = await api.listAuditLogs({
          limit: auditLimit,
          offset: effOffset,
          operation: auditOpFilter.trim() || undefined,
          actor: auditActorFilter.trim() || undefined,
          outcome: auditOutcomeFilter || undefined,
        });
        setAuditEntries(res.entries);
        setAuditTotal(res.total ?? res.entries.length);
      } catch (err) {
        setBanner({
          kind: 'error',
          text: err instanceof ApiError ? err.message : 'Failed to load audit log.',
        });
      } finally {
        setLoadingAudit(false);
      }
    },
    [canAudit, auditLimit, auditOffset, auditOpFilter, auditActorFilter, auditOutcomeFilter],
  );

  const handleVerifyChain = useCallback(async () => {
    if (!canAudit) return;
    setVerifyingChain(true);
    try {
      const res = await api.verifyAuditChain();
      setAuditVerify(res);
    } catch (err) {
      setBanner({
        kind: 'error',
        text: err instanceof ApiError ? err.message : 'Failed to verify audit hash chain.',
      });
    } finally {
      setVerifyingChain(false);
    }
  }, [canAudit]);

  const loadLocalFolderSecurity = useCallback(async () => {
    setLoadingFolderSecurity(true);
    try {
      const [srvSec, hlpSec] = await Promise.all([
        canAudit ? api.getLocalSecurityStatus().catch(() => null) : Promise.resolve(null),
        helperBridge.getFolderSecurity().catch(() => null),
      ]);
      setLocalSecurity(srvSec);
      setHelperFolderSecurity(hlpSec);
    } finally {
      setLoadingFolderSecurity(false);
    }
  }, [canAudit, helperBridge]);

  useEffect(() => {
    void loadSelfSecurity();
    void loadAdminResources();
    void loadLocalFolderSecurity();
  }, [loadSelfSecurity, loadAdminResources, loadLocalFolderSecurity]);

  const handleFixHelperFolderPermissions = async () => {
    setFixingHelperAcl(true);
    try {
      const report = await helperBridge.fixFolderPermissions();
      setHelperFolderSecurity(report);
      setBanner({
        kind: report.userOnly ? 'success' : 'warning',
        text: report.userOnly
          ? bi(`Đã khóa quyền thư mục chỉ cho user hiện tại trên ${report.directoryPath}.`, `Applied strict user-only Windows ACL on ${report.directoryPath}.`)
          : bi(`Đã cập nhật quyền thư mục (có cảnh báo): ${report.issues.join(' | ')}`, `ACL updated with warnings: ${report.issues.join(' | ')}`),
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        text: err instanceof Error ? err.message : bi('Không thể sửa quyền thư mục qua HVR.exe.', 'Unable to apply user-only folder permissions via HVR.exe.'),
      });
    } finally {
      setFixingHelperAcl(false);
    }
  };

  const handleEraseHelperLocalData = async () => {
    setErasingHelperData(true);
    try {
      const res = await helperBridge.eraseLocalData();
      await loadLocalFolderSecurity();
      setBanner({
        kind: res.ok ? 'success' : 'error',
        text: res.message,
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        text: err instanceof Error ? err.message : 'HVR.exe cancelled or failed erasing local app data.',
      });
    } finally {
      setErasingHelperData(false);
    }
  };

  const handleRequestEraseControlPlane = () => {
    if (!isAdmin) return;
    setStepUpError(null);
    setPendingDialog({
      kind: 'erase_local_data',
      title: bi('Xóa dữ liệu HVR trên máy này', 'Erase HVR data on this computer'),
      description: bi(
        'Xóa toàn bộ tài khoản HVR cục bộ, khóa Oracle đã mã hóa, passkey, phiên đăng nhập, nhật ký, master.key và file bootstrap trên máy này. Máy chủ Oracle Cloud và HNMO vẫn giữ nguyên.',
        'Removes all local dktx accounts, encrypted Oracle API keys, Tailscale ACL audit tokens, passkeys, sessions, audit logs, master.key, and bootstrap files on this host. Oracle Cloud instances and HNMO servers are untouched.',
      ),
      confirmLabel: bi('Xóa toàn bộ dữ liệu trên máy này', 'Erase all data on this computer'),
      requiredTargetName: 'erase-local-data',
    });
  };

  useEffect(() => {
    if (!canAudit) return;
    void loadAuditLogs();
    void handleVerifyChain();
  }, [canAudit, loadAuditLogs, handleVerifyChain]);

  const handleStartTotp = async () => {
    setTotpBusy(true);
    setBanner(null);
    setBackupCodes(null);
    try {
      const setup = await api.setupTotp();
      setTotpSetup(setup);
      setTotpVerifyCode('');
    } catch (err) {
      setBanner({
        kind: 'error',
        text: err instanceof ApiError ? err.message : bi('Không bắt đầu được, hãy thử lại.', 'Could not start, please try again.'),
      });
    } finally {
      setTotpBusy(false);
    }
  };

  const handleVerifyTotp = async (event: FormEvent) => {
    event.preventDefault();
    const clean = totpVerifyCode.replace(/\D/g, '').slice(0, 6);
    if (clean.length !== 6) {
      setBanner({ kind: 'error', text: bi('Nhập mã 6 số từ ứng dụng xác thực.', 'Enter the 6-digit code from your authenticator app.') });
      return;
    }
    setTotpBusy(true);
    setBanner(null);
    try {
      const res = await api.verifyTotpSetup(clean);
      setTotpSetup(null);
      setTotpVerifyCode('');
      if (res.backupCodes && res.backupCodes.length > 0) {
        setBackupCodes(res.backupCodes);
      }
      onUserUpdated?.({ ...user, totpEnabled: true });
      setBanner({ kind: 'success', text: bi('Đã bật mã 6 số.', 'The 6-digit code is now on.') });
    } catch (err) {
      setBanner({
        kind: 'error',
        text: err instanceof ApiError ? err.message : bi('Mã 6 số chưa đúng, hãy nhập mã mới nhất.', 'That 6-digit code is not right, type the newest one.'),
      });
    } finally {
      setTotpBusy(false);
    }
  };

  const handleRegisterPasskey = async (event: FormEvent) => {
    event.preventDefault();
    if (!webauthnSupported) return;
    setPasskeyBusy(true);
    setBanner(null);
    try {
      const optionsJSON = await api.getWebAuthnRegisterOptions();
      const response = await startRegistration({ optionsJSON });
      const res = await api.verifyWebAuthnRegister(
        response,
        passkeyLabel.trim() || 'Passkey',
      );
      const nextCount = res.passkeyCount ?? user.passkeyCount + 1;
      onUserUpdated?.({ ...user, passkeyCount: nextCount });
      await loadSelfSecurity();
      setBanner({ kind: 'success', text: bi('Đã đăng ký Passkey thành công.', 'Registered WebAuthn Passkey successfully.') });
    } catch (err) {
      setBanner({
        kind: 'error',
        text: err instanceof Error ? err.message : bi('Đã hủy hoặc lỗi khi đăng ký Passkey.', 'Passkey registration cancelled or failed.'),
      });
    } finally {
      setPasskeyBusy(false);
    }
  };

  const handleRevokeSession = async (sessionId: string) => {
    setBanner(null);
    try {
      await api.revokeSession(sessionId);
      setSessions((prev) => prev.filter((s) => s.id !== sessionId));
      setBanner({ kind: 'info', text: bi('Đã thu hồi phiên đăng nhập.', 'Session revoked.') });
    } catch (err) {
      setBanner({
        kind: 'error',
        text: err instanceof ApiError ? err.message : bi('Không thể thu hồi phiên đăng nhập.', 'Failed to revoke session.'),
      });
    }
  };

  const handleRevokeOtherSessions = async () => {
    setBanner(null);
    try {
      const res = await api.revokeOtherSessions();
      await loadSelfSecurity();
      setBanner({
        kind: 'info',
        text: bi(`Đã thu hồi ${res.revokedCount ?? 0} phiên đăng nhập khác.`, `Revoked ${res.revokedCount ?? 0} other session(s).`),
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        text: err instanceof ApiError ? err.message : bi('Không thể thu hồi các phiên khác.', 'Failed to revoke other sessions.'),
      });
    }
  };

  const handleStepUpConfirm = async (proof: StepUpProof) => {
    if (!pendingDialog) return;
    setStepUpBusy(true);
    setStepUpError(null);
    try {
      if (pendingDialog.kind === 'disable_totp') {
        await api.disableTotp(proof);
        onUserUpdated?.({ ...user, totpEnabled: false });
        setBanner({ kind: 'info', text: bi('Đã tắt mã 6 số.', 'The 6-digit code is off.') });
      } else if (pendingDialog.kind === 'delete_passkey') {
        await api.deletePasskey(pendingDialog.passkey.id, proof);
        const refreshed = await api.listPasskeys();
        setPasskeys(refreshed);
        onUserUpdated?.({ ...user, passkeyCount: refreshed.length });
        setBanner({ kind: 'info', text: bi(`Đã xóa Passkey "${pendingDialog.passkey.label}".`, `Deleted passkey "${pendingDialog.passkey.label}".`) });
      } else if (pendingDialog.kind === 'create_user' || pendingDialog.kind === 'create_user_google') {
        const created = await api.createUser({
          loginName: pendingDialog.loginName,
          password: pendingDialog.password,
          role: pendingDialog.role,
          googleEmail: pendingDialog.kind === 'create_user_google' ? pendingDialog.googleEmail : undefined,
          stepUp: proof,
        });
        setUsersList((prev) => [...prev, created]);
        setNewUserName('');
        setNewUserPassword('');
        setNewUserGoogleEmail('');
        setBanner({ kind: 'success', text: bi(`Đã tạo người dùng "${created.loginName}" (${created.role}).`, `Created user "${created.loginName}" (${created.role}).`) });
      } else if (pendingDialog.kind === 'update_user') {
        const updated = await api.updateUser(pendingDialog.userId, {
          role: pendingDialog.role,
          isDisabled: pendingDialog.isDisabled,
          googleEmail: pendingDialog.googleEmail,
          clearGoogle: pendingDialog.clearGoogle,
          stepUp: proof,
        });
        setUsersList((prev) => prev.map((u) => (u.id === updated.id ? updated : u)));
        setEditingGoogleUserId(null);
        setEditingGoogleEmail('');
        if (updated.id === user.id) {
          onUserUpdated?.(updated);
        }
        setBanner({ kind: 'success', text: bi(`Đã cập nhật "${updated.loginName}".`, `Updated user "${updated.loginName}".`) });
      } else if (pendingDialog.kind === 'update_google_config') {
        const saved = await api.updateGoogleAuthConfig({
          enabled: pendingDialog.enabled,
          stepUp: proof,
        });
        setGoogleConfig(saved);
        setGoogleEnabled(saved.enabled);
        setBanner({
          kind: 'success',
          text: saved.enabled
            ? bi('Đã bật đăng nhập Google qua hnmo.au.', 'Google Sign-In via hnmo.au enabled.')
            : bi('Đã tắt đăng nhập Google (vẫn giữ đăng nhập cục bộ).', 'Google Sign-In disabled (local Break-Glass login remains active).'),
        });
      } else if (pendingDialog.kind === 'pair_device') {
        const res = await api.pairDevice({
          deviceName: pendingDialog.deviceName,
          roleCap: pendingDialog.roleCap,
          publicKeyPem: pendingDialog.publicKeyPem,
          publicKeyFingerprint: pendingDialog.publicKeyFingerprint,
          stepUp: proof,
        });
        setDevices((prev) => [res.device, ...prev]);
        setIssuedPairing(res);
        setNewDeviceName('');
        setNewDevicePublicKeyPem('');
        setBanner({
          kind: 'success',
          text: `Paired helper device "${res.device.deviceName}" (${res.device.roleCap}).`,
        });
      } else if (pendingDialog.kind === 'revoke_device') {
        await api.revokeDevice(pendingDialog.device.id, proof);
        await loadAdminResources();
        setBanner({
          kind: 'info',
          text: `Revoked helper device "${pendingDialog.device.deviceName}".`,
        });
      } else if (pendingDialog.kind === 'erase_local_data') {
        const res = await api.eraseLocalData(proof);
        setPendingDialog(null);
        const envNote =
          res.warnings && res.warnings.length > 0 ? ` Warning: ${res.warnings.join(' ')}` : '';
        setBanner({
          kind: res.masterKeyFromEnv ? 'warning' : 'success',
          text: `Erased local control-plane database & keys (${res.wipedFiles.length} local file(s) wiped).${envNote} Reloading…`,
        });
        window.setTimeout(() => {
          onUserUpdated?.();
          window.location.reload();
        }, res.masterKeyFromEnv ? 2200 : 900);
        return;
      }

      setPendingDialog(null);
      if (canAudit) {
        void loadAuditLogs();
        void handleVerifyChain();
      }
    } catch (err) {
      setStepUpError(err instanceof Error ? err.message : 'Security operation failed.');
    } finally {
      setStepUpBusy(false);
    }
  };

  return (
    <div className="dktx-grid" style={{ gap: 18, minWidth: 0, maxWidth: '100%' }}>
      {/* Header */}
      <div className="dktx-page-header" style={{ marginBottom: 0, flexWrap: 'wrap', gap: 10 }}>
        <div style={{ minWidth: 0 }}>
          <h1 className="dktx-page-title">{bi('Bảo mật & Nhật ký', 'Audit & Security')}</h1>
          <p className="dktx-page-subtitle">
            {bi(
              'Mã 6 số trong ứng dụng xác thực hoặc khóa đăng nhập (passkey), các lần đăng nhập đang mở, người dùng và nhật ký thao tác.',
              '6-digit code from an authenticator app or a passkey, open sign-ins, users, and the activity log.',
            )}
          </p>
        </div>
        <span className="dktx-badge dktx-badge-info">
          {bi('Đang đăng nhập:', 'Signed in as')} {user.loginName} ({user.role})
        </span>
      </div>

      {banner && (
        <div
          className={`dktx-alert-banner ${
            banner.kind === 'success'
              ? 'dktx-alert-success'
              : banner.kind === 'warning'
                ? 'dktx-alert-warning'
                : banner.kind === 'error'
                  ? 'dktx-alert-error'
                  : 'dktx-alert-info'
          }`}
          style={{ marginBottom: 0 }}
          role="status"
        >
          <span>{banner.text}</span>
          <button
            type="button"
            className="dktx-btn dktx-btn-ghost dktx-btn-sm"
            onClick={() => setBanner(null)}
          >
            {bi('Đóng', 'Dismiss')}
          </button>
        </div>
      )}

      {/* TOTP & Passkey 2FA Enrollment */}
      <section
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 290px), 1fr))',
          gap: 14,
          minWidth: 0,
        }}
      >
        {/* TOTP Card */}
        <article className="dktx-card" style={{ minWidth: 0, maxWidth: '100%' }} aria-label="TOTP Authenticator Enrollment">
          <div className="dktx-card-header" style={{ flexWrap: 'wrap', gap: 8 }}>
            <div style={{ minWidth: 0 }}>
              <h2 className="dktx-card-title">{bi('Mã 6 số trong ứng dụng xác thực', '6-digit code from an authenticator app')}</h2>
              <div className="dktx-hint">
                {bi(
                  'Khi đăng nhập hoặc bấm nút quan trọng, bạn nhập mã 6 số từ điện thoại.',
                  'When you sign in or press an important button, you type the 6-digit code from your phone.',
                )}
              </div>
            </div>
            <span className={user.totpEnabled ? 'dktx-badge dktx-badge-ok' : 'dktx-badge dktx-badge-warn'}>
              {user.totpEnabled ? bi('Đã bật', 'On') : bi('Chưa bật', 'Off')}
            </span>
          </div>

          {backupCodes && (
            <div className="dktx-alert-banner dktx-alert-warning" style={{ flexDirection: 'column', alignItems: 'flex-start' }}>
              <strong>{bi('Lưu ngay các mã dự phòng này (mỗi mã dùng một lần, chỉ hiện một lần):', 'Save these backup codes now (each works once, shown only once):')}</strong>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                {backupCodes.map((c) => (
                  <code key={c} className="dktx-code">
                    {c}
                  </code>
                ))}
              </div>
            </div>
          )}

          {totpSetup ? (
            <form onSubmit={(e) => void handleVerifyTotp(e)} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div style={{ display: 'flex', justifyContent: 'center' }}>
                <img
                  src={totpSetup.qrDataUrl ?? qrMatrixToSvgDataUrl(totpSetup.otpauthUrl)}
                  alt={bi('Mã QR để quét bằng ứng dụng xác thực', 'QR code to scan with your authenticator app')}
                  style={{ width: 176, height: 176, background: '#fff', padding: 8, borderRadius: 10 }}
                />
              </div>
              <div className="dktx-hint" style={{ textAlign: 'center' }}>
                {bi('Quét mã QR bằng ứng dụng xác thực trên điện thoại. Mã QR được tạo ngay trên máy này.', 'Scan the QR code with the authenticator app on your phone. It is made on this computer.')}
              </div>

              <div className="dktx-field">
                <span className="dktx-label">{bi('Mã bí mật (nhập tay nếu không quét được)', 'Secret key (type it in if you cannot scan)')}</span>
                <code className="dktx-code">{totpSetup.secret}</code>
              </div>

              <div className="dktx-field">
                <label htmlFor="totp-enroll-code" className="dktx-label">
                  {bi('Nhập mã 6 số ứng dụng đang hiện', 'Type the 6-digit code the app shows')}
                </label>
                <input
                  id="totp-enroll-code"
                  type="text"
                  inputMode="numeric"
                  maxLength={6}
                  className="dktx-input dktx-totp-input"
                  placeholder="000000"
                  value={totpVerifyCode}
                  onChange={(e) => setTotpVerifyCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                  disabled={totpBusy}
                />
              </div>

              <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
                <button
                  type="button"
                  className="dktx-btn dktx-btn-ghost dktx-btn-sm"
                  disabled={totpBusy}
                  onClick={() => setTotpSetup(null)}
                >
                  {bi('Hủy', 'Cancel')}
                </button>
                <button type="submit" className="dktx-btn dktx-btn-primary" disabled={totpBusy}>
                  {totpBusy ? bi('Đang kiểm tra…', 'Checking…') : bi('Xác nhận & bật', 'Confirm & turn on')}
                </button>
              </div>
            </form>
          ) : user.totpEnabled ? (
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10 }}>
              <span className="dktx-hint">
                {bi('Mã 6 số đang bật. Mỗi mã chỉ dùng được một lần.', 'The 6-digit code is on. Each code works only once.')}
              </span>
              <button
                type="button"
                className="dktx-btn dktx-btn-danger dktx-btn-sm"
                onClick={() => {
                  setStepUpError(null);
                  setPendingDialog({
                    kind: 'disable_totp',
                    title: bi('Tắt mã 6 số', 'Turn off the 6-digit code'),
                    description: bi('Xác nhận để tắt mã 6 số và đăng xuất các thiết bị khác.', 'Confirm to turn off the 6-digit code and sign out other devices.'),
                    confirmLabel: bi('Tắt mã 6 số', 'Turn off'),
                  });
                }}
              >
                {bi('Tắt', 'Turn off')}
              </button>
            </div>
          ) : (
            <button
              type="button"
              className="dktx-btn dktx-btn-primary"
              disabled={totpBusy}
              onClick={() => void handleStartTotp()}
            >
              {totpBusy ? bi('Đang chuẩn bị…', 'Preparing…') : bi('Bật mã 6 số', 'Turn on the 6-digit code')}
            </button>
          )}
        </article>

        {/* WebAuthn Passkeys Card */}
        <article className="dktx-card" style={{ minWidth: 0, maxWidth: '100%' }} aria-label="WebAuthn Passkeys">
          <div className="dktx-card-header" style={{ flexWrap: 'wrap', gap: 8 }}>
            <div style={{ minWidth: 0 }}>
              <h2 className="dktx-card-title">{bi('Khóa đăng nhập trên thiết bị (passkey)', 'Passkeys on your devices')}</h2>
              <div className="dktx-hint">
                {bi('Đăng nhập bằng Windows Hello, vân tay, khuôn mặt hoặc khóa USB — không cần gõ mã.', 'Sign in with Windows Hello, fingerprint, face, or a USB key — no code to type.')}
              </div>
            </div>
            <span className="dktx-badge dktx-badge-info">
              {passkeys.length} {bi('đã đăng ký', 'Registered')}
            </span>
          </div>

          <form
            onSubmit={(e) => void handleRegisterPasskey(e)}
            style={{ display: 'flex', gap: 8, marginBottom: 14, flexWrap: 'wrap' }}
          >
            <input
              type="text"
              className="dktx-input"
              style={{ flex: '1 1 190px', minWidth: 0 }}
              placeholder={bi('Tên Passkey (vd: Windows Hello)', 'Passkey label (e.g. Windows Hello)')}
              value={passkeyLabel}
              onChange={(e) => setPasskeyLabel(e.target.value)}
              disabled={!webauthnSupported || passkeyBusy}
            />
            <button
              type="submit"
              className="dktx-btn dktx-btn-primary"
              disabled={!webauthnSupported || passkeyBusy}
            >
              {passkeyBusy ? bi('Đang đăng ký…', 'Registering…') : bi('+ Thêm Passkey', '+ Register Passkey')}
            </button>
          </form>

          {!webauthnSupported && (
            <div className="dktx-alert-banner dktx-alert-warning">
              {bi(
                'Trình duyệt này không dùng được passkey. Hãy mở HVR trên máy tính hoặc qua địa chỉ https.',
                'Passkeys do not work in this browser. Open HVR on the computer or through an https address.',
              )}
            </div>
          )}

          {passkeys.length === 0 ? (
            <div className="dktx-hint">{bi('Chưa có Passkey nào được đăng ký.', 'No passkeys registered on your account yet.')}</div>
          ) : (
            <div className="dktx-table-wrap" style={{ overflowX: 'auto', maxWidth: '100%' }}>
              <table className="dktx-table">
                <thead>
                  <tr>
                    <th>{bi('Tên', 'Label')}</th>
                    <th>{bi('Tạo lúc', 'Created')}</th>
                    <th>{bi('Dùng lần cuối', 'Last Used')}</th>
                    <th>{bi('Thao tác', 'Action')}</th>
                  </tr>
                </thead>
                <tbody>
                  {passkeys.map((pk) => (
                    <tr key={pk.id}>
                      <td>
                        <strong>{pk.label}</strong>
                      </td>
                      <td>{formatShortTimestamp(pk.createdAt, lang)}</td>
                      <td>{formatShortTimestamp(pk.lastUsedAt, lang)}</td>
                      <td>
                        <button
                          type="button"
                          className="dktx-btn dktx-btn-danger dktx-btn-sm"
                          onClick={() => {
                            setStepUpError(null);
                            setPendingDialog({
                              kind: 'delete_passkey',
                              passkey: pk,
                              title: bi(`Xóa passkey "${pk.label}"`, `Remove passkey "${pk.label}"`),
                              description: bi('Xác nhận để xóa hẳn passkey này.', 'Confirm to remove this passkey for good.'),
                              confirmLabel: bi('Xóa passkey', 'Remove passkey'),
                            });
                          }}
                        >
                          Remove
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </article>
      </section>

      {/* Active Sessions */}
      <section className="dktx-card" style={{ minWidth: 0, maxWidth: '100%' }} aria-label="Active Sessions">
        <div className="dktx-card-header" style={{ flexWrap: 'wrap', gap: 8 }}>
          <div style={{ minWidth: 0 }}>
            <h2 className="dktx-card-title">{bi('Phiên đăng nhập đang hoạt động', 'Active Sessions')}</h2>
            <div className="dktx-hint">
              {bi(
                'Bạn đang đăng nhập trên các thiết bị này. Mỗi lần đăng nhập tự hết hạn sau một thời gian.',
                'These are the devices where you are signed in. Each sign-in ends by itself after a while.',
              )}
            </div>
          </div>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <button
              type="button"
              className="dktx-btn dktx-btn-secondary dktx-btn-sm"
              disabled={loadingSessions}
              onClick={() => void loadSelfSecurity()}
            >
              {bi('↻ Làm mới', '↻ Refresh')}
            </button>
            <button
              type="button"
              className="dktx-btn dktx-btn-warning dktx-btn-sm"
              disabled={sessions.filter((s) => !s.current).length === 0}
              onClick={() => void handleRevokeOtherSessions()}
            >
              {bi('Đăng xuất tất cả thiết bị khác', 'Revoke All Other Sessions')}
            </button>
          </div>
        </div>

        {sessions.length === 0 ? (
          <div className="dktx-hint">{bi('Không có phiên nào đang hoạt động.', 'No active sessions found.')}</div>
        ) : (
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 260px), 1fr))', gap: 10 }}>
            {sessions.map((s) => (
              <div
                key={s.id}
                style={{
                  padding: 12,
                  borderRadius: 10,
                  background: 'rgba(15, 23, 42, 0.55)',
                  border: '1px solid rgba(148, 163, 184, 0.18)',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 6,
                  minWidth: 0,
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', minWidth: 0 }}>
                    <strong>{s.deviceLabel}</strong>
                    {s.current && <span className="dktx-badge dktx-badge-ok">{bi('Hiện tại', 'Current')}</span>}
                  </div>
                  <button
                    type="button"
                    className="dktx-btn dktx-btn-danger dktx-btn-sm"
                    onClick={() => void handleRevokeSession(s.id)}
                  >
                    {s.current ? bi('Đăng xuất', 'Sign out') : bi('Thu hồi', 'Revoke')}
                  </button>
                </div>
                <div style={{ fontSize: 12.5 }}>
                  <span className="dktx-hint">{bi('Địa chỉ IP:', 'Source IP:')}</span>{' '}
                  <code className="dktx-code" style={{ whiteSpace: 'nowrap' }}>{s.ipAddress}</code>
                </div>
                <div className="dktx-hint" style={{ fontSize: 12 }}>
                  {bi('Hoạt động cuối:', 'Last seen:')} {formatShortTimestamp(s.lastSeenAt, lang)} ·{' '}
                  {bi('Hết hạn:', 'Expires:')} {formatShortTimestamp(s.expiresAt, lang)}
                </div>
                <div className="dktx-hint" style={{ fontSize: 11.5 }} title={s.userAgent || undefined}>
                  {formatFriendlyUserAgent(s.userAgent, lang)}
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Google Sign-In via hnmo.au Hub Relay (Admin) */}
      {isAdmin && (
        <section className="dktx-card" style={{ minWidth: 0, maxWidth: '100%' }} aria-label="Google Sign-In Settings">
          <div className="dktx-card-header" style={{ flexWrap: 'wrap', gap: 8 }}>
            <div style={{ minWidth: 0 }}>
              <h2 className="dktx-card-title">{bi('Đăng nhập Google qua hnmo.au', 'Unified Google Sign-In via hnmo.au')}</h2>
              <div className="dktx-hint">
                {bi(
                  'Dùng chung 1 tài khoản Google host với hnmo.au và HNMO Admin Panel. Chỉ những người dùng có email Google được Admin gắn sẵn mới được đăng nhập.',
                  'Uses one Hub Google host account across hnmo.au, HNMO Admin Panel, and HVR. Only users with an admin-bound Google Email can sign in.',
                )}
              </div>
            </div>
            <span
              className={
                googleConfig?.ready
                  ? 'dktx-badge dktx-badge-ok'
                  : googleConfig?.enabled
                    ? 'dktx-badge dktx-badge-warn'
                    : 'dktx-badge'
              }
            >
              {googleConfig?.ready
                ? bi('Sẵn sàng', 'Ready (Hub Key Pinned)')
                : googleConfig?.enabled
                  ? bi('Chờ khóa Hub', 'Awaiting Hub Key Pin')
                  : bi('Đang tắt', 'Disabled')}
            </span>
          </div>

          {googleConfig && (
            <div className="dktx-alert-banner dktx-alert-info" style={{ marginBottom: 12, flexDirection: 'column', alignItems: 'flex-start', gap: 4 }}>
              <div>
                <strong>{bi('Máy chủ định danh:', 'Identity Relay Hub:')}</strong> <code className="dktx-code">{googleConfig.hubOrigin}</code>{' '}
                {googleConfig.keyPinned && googleConfig.keyId ? (
                  <span className="dktx-hint">
                    ({bi('Mã khóa đã ghim:', 'Pinned Key ID:')} <code>{googleConfig.keyId}</code>)
                  </span>
                ) : (
                  <span className="dktx-hint">
                    ({bi('Chưa ghim khóa; đăng nhập Admin cục bộ vẫn hoạt động', 'Key not yet pinned; Local Break-Glass Admin Login remains active')})
                  </span>
                )}
              </div>
              <div>
                <strong>{bi('Địa chỉ quay về HVR sau khi đăng nhập Google:', 'Address Google sign-in returns to:')}</strong>{' '}
                <code className="dktx-code" style={{ wordBreak: 'break-all' }}>
                  {googleConfig.redirectUri}
                </code>
              </div>
              <div className="dktx-hint" style={{ fontSize: 12 }}>
                {bi(
                  'Khi bạn đồng ý đăng nhập, hnmo.au kiểm tra đúng địa chỉ này và ghi vào lịch sử đăng nhập của bạn.',
                  'When you approve a sign-in, hnmo.au checks this exact address and writes it into your sign-in history.',
                )}
              </div>
            </div>
          )}

          <form
            onSubmit={(e) => {
              e.preventDefault();
              setStepUpError(null);
              setPendingDialog({
                kind: 'update_google_config',
                enabled: googleEnabled,
                title: bi('Lưu cài đặt đăng nhập Google', 'Save Google sign-in settings'),
                description: googleEnabled
                  ? bi('Bật đăng nhập Google qua hnmo.au cho người dùng đã được gắn email (vẫn hỏi mã 6 số khi cần).', 'Turn on Google sign-in through hnmo.au for users with a linked email (the 6-digit code is still asked when needed).')
                  : bi('Tắt đăng nhập Google qua hnmo.au (đăng nhập bằng mật khẩu và passkey vẫn dùng được).', 'Turn off Google sign-in through hnmo.au (password and passkey sign-in keep working).'),
                confirmLabel: bi('Lưu', 'Save'),
              });
            }}
            style={{
              display: 'flex',
              flexWrap: 'wrap',
              gap: 12,
              alignItems: 'center',
              justifyContent: 'space-between',
            }}
          >
            <label style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <input
                type="checkbox"
                checked={googleEnabled}
                onChange={(e) => setGoogleEnabled(e.target.checked)}
              />
              <span>{bi('Bật đăng nhập Google qua hnmo.au', 'Enable Google Sign-In via hnmo.au')}</span>
            </label>

            <button type="submit" className="dktx-btn dktx-btn-primary">
              {bi('Lưu cài đặt Google', 'Save Google Settings')}
            </button>
          </form>
        </section>
      )}

      {/* Paired Windows Helper Devices (Admin, hidden under Advanced toggle) */}
      {canDevices && (
        <div style={{ marginTop: 8 }}>
          <button
            type="button"
            className="dktx-btn dktx-btn-secondary dktx-btn-sm"
            onClick={() => setShowAdvancedDevices((v) => !v)}
          >
            {showAdvancedDevices
              ? bi('Ẩn ghép nối thiết bị nâng cao ▴', 'Hide Advanced Device Pairing ▴')
              : bi('Hiện ghép nối thiết bị nâng cao ▾', 'Show Advanced Device Pairing ▾')}
          </button>
        </div>
      )}
      {canDevices && showAdvancedDevices && (
        <section className="dktx-card" style={{ minWidth: 0, maxWidth: '100%' }} aria-label="Paired Windows Helper Devices">
          <div className="dktx-card-header" style={{ flexWrap: 'wrap', gap: 8 }}>
            <div style={{ minWidth: 0 }}>
              <h2 className="dktx-card-title">{bi('Máy Windows đã ghép nối', 'Paired Windows computers')}</h2>
              <div className="dktx-hint">
                {bi(
                  'Tạo mã để ghép nối HVR trên máy Windows khác, và gỡ máy cũ hoặc bị mất.',
                  'Make a code to pair HVR on another Windows computer, and remove old or lost computers.',
                )}
              </div>
            </div>
          </div>

          {issuedPairing && (
            <div className="dktx-alert-banner dktx-alert-success" style={{ flexDirection: 'column', alignItems: 'flex-start' }}>
              <div>
                <strong>Device Paired:</strong> {issuedPairing.device.deviceName} (role cap:{' '}
                {issuedPairing.device.roleCap})
              </div>
              {issuedPairing.pairingCode && (
                <div>
                  One-time Pairing Code:{' '}
                  <code className="dktx-code">{issuedPairing.pairingCode}</code>
                </div>
              )}
              <div className="dktx-hint">
                Fingerprint: <code className="dktx-code">{issuedPairing.device.publicKeyFingerprint}</code>
              </div>
            </div>
          )}

          <form
            onSubmit={(e) => {
              e.preventDefault();
              const cleanName = newDeviceName.trim();
              if (!cleanName) {
                setBanner({ kind: 'error', text: bi('Hãy nhập tên máy Windows.', 'Enter a name for the Windows computer.') });
                return;
              }
              setStepUpError(null);
              setPendingDialog({
                kind: 'pair_device',
                deviceName: cleanName,
                roleCap: newDeviceRoleCap,
                publicKeyPem: newDevicePublicKeyPem.trim() || undefined,
                title: bi(`Ghép nối máy Windows "${cleanName}"`, `Pair Windows computer "${cleanName}"`),
                description: bi(`Cho phép ghép nối "${cleanName}" với quyền cao nhất "${newDeviceRoleCap}".`, `Allow pairing "${cleanName}" with highest permission "${newDeviceRoleCap}".`),
                confirmLabel: bi('Tạo mã ghép nối', 'Make pairing code'),
              });
            }}
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 220px), 1fr))',
              gap: 12,
              marginBottom: 14,
              alignItems: 'end',
            }}
          >
            <div className="dktx-field">
              <label htmlFor="pair-dev-name" className="dktx-label">
                Device Name
              </label>
              <input
                id="pair-dev-name"
                type="text"
                className="dktx-input"
                placeholder="Owner Windows Workstation"
                value={newDeviceName}
                onChange={(e) => setNewDeviceName(e.target.value)}
              />
            </div>

            <div className="dktx-field">
              <label htmlFor="pair-dev-role" className="dktx-label">
                Maximum Role Cap
              </label>
              <select
                id="pair-dev-role"
                className="dktx-select"
                value={newDeviceRoleCap}
                onChange={(e) => setNewDeviceRoleCap(e.target.value as Role)}
              >
                <option value="Viewer">Viewer</option>
                <option value="Operator">Operator</option>
                <option value="Administrator">Administrator</option>
              </select>
            </div>

            <div className="dktx-field">
              <label htmlFor="pair-dev-pubkey" className="dktx-label">
                Device Public Key PEM (Optional)
              </label>
              <input
                id="pair-dev-pubkey"
                type="text"
                className="dktx-input dktx-mono"
                placeholder="Optional Ed25519/RSA public key PEM"
                value={newDevicePublicKeyPem}
                onChange={(e) => setNewDevicePublicKeyPem(e.target.value)}
              />
            </div>

            <button type="submit" className="dktx-btn dktx-btn-primary">
              + Pair Helper Device (2FA)
            </button>
          </form>

          {devices.length === 0 ? (
            <div className="dktx-hint">No Windows Helper devices paired yet.</div>
          ) : (
            <div className="dktx-table-wrap">
              <table className="dktx-table">
                <thead>
                  <tr>
                    <th>Device</th>
                    <th>Role Cap</th>
                    <th>Fingerprint</th>
                    <th>Status</th>
                    <th>Created</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {devices.map((dev) => (
                    <tr key={dev.id}>
                      <td>
                        <strong>{dev.deviceName}</strong>
                      </td>
                      <td>
                        <span className="dktx-badge dktx-badge-info">{dev.roleCap}</span>
                      </td>
                      <td>
                        <code className="dktx-code" style={{ fontSize: 11 }}>
                          {dev.publicKeyFingerprint}
                        </code>
                      </td>
                      <td>
                        <span className={dev.revokedAt ? 'dktx-badge dktx-badge-danger' : 'dktx-badge dktx-badge-ok'}>
                          {dev.revokedAt ? `Revoked ${formatShortTimestamp(dev.revokedAt)}` : 'Active'}
                        </span>
                      </td>
                      <td>{formatShortTimestamp(dev.createdAt)}</td>
                      <td>
                        {!dev.revokedAt && (
                          <button
                            type="button"
                            className="dktx-btn dktx-btn-danger dktx-btn-sm"
                            onClick={() => {
                              setStepUpError(null);
                              setPendingDialog({
                                kind: 'revoke_device',
                                device: dev,
                                title: bi(`Gỡ máy "${dev.deviceName}"`, `Remove computer "${dev.deviceName}"`),
                                description: bi('Máy này sẽ không dùng được HVR nữa cho đến khi ghép nối lại.', 'This computer can no longer use HVR until it is paired again.'),
                                confirmLabel: bi('Gỡ máy', 'Remove computer'),
                              });
                            }}
                          >
                            {bi('Gỡ', 'Remove')}
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {/* User Management (Admin) */}
      {isAdmin && (
        <section className="dktx-card" style={{ minWidth: 0, maxWidth: '100%' }} aria-label="RBAC User Management">
          <div className="dktx-card-header" style={{ flexWrap: 'wrap', gap: 8 }}>
            <div style={{ minWidth: 0 }}>
              <h2 className="dktx-card-title">{bi('Quản lý Người dùng & Phân quyền', 'User & Role Management')}</h2>
              <div className="dktx-hint">
                {bi(
                  'Mỗi người có một mức quyền: Viewer = chỉ xem; Operator = bật/tắt máy, vào máy từ xa; Administrator = thêm người dùng, khóa và cài đặt.',
                  'Each person has one level: Viewer = view only; Operator = power on/off, remote access; Administrator = users, keys and settings.',
                )}
              </div>
            </div>
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              const cleanLogin = newUserName.trim();
              if (cleanLogin.length < 3) {
                setBanner({ kind: 'error', text: bi('Tên đăng nhập phải có ít nhất 3 ký tự.', 'Login name must be at least 3 characters.') });
                return;
              }
              if (newUserPassword.length < 12) {
                setBanner({
                  kind: 'error',
                  text: bi('Mật khẩu phải dài tối thiểu 12 ký tự và có 3 loại ký tự.', 'Password must be at least 12 characters with 3 character classes.'),
                });
                return;
              }
              setStepUpError(null);
              setPendingDialog({
                kind: 'create_user_google',
                loginName: cleanLogin,
                password: newUserPassword,
                role: newUserRole,
                googleEmail: newUserGoogleEmail.trim() || undefined,
                title: bi(`Tạo người dùng "${cleanLogin}"`, `Create User "${cleanLogin}"`),
                description: bi(`Tạo tài khoản ${newUserRole} mới "${cleanLogin}".`, `Create new ${newUserRole} account "${cleanLogin}".`),
                confirmLabel: bi('Tạo người dùng', 'Create User'),
              });
            }}
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 220px), 1fr))',
              gap: 12,
              marginBottom: 14,
              alignItems: 'start',
            }}
          >
            <div className="dktx-field">
              <label htmlFor="new-user-name" className="dktx-label">
                {bi('Tên đăng nhập', 'Login Name')}
              </label>
              <input
                id="new-user-name"
                type="text"
                className="dktx-input"
                placeholder="operator1"
                value={newUserName}
                onChange={(e) => setNewUserName(e.target.value)}
              />
            </div>

            <SafeSecretInput
              id="new-user-pass"
              label={bi('Mật khẩu ban đầu', 'Initial Password')}
              value={newUserPassword}
              onChange={setNewUserPassword}
              placeholder={bi('Tối thiểu 12 ký tự (3 loại)', 'Min 12 chars (3+ classes)')}
            />

            <div className="dktx-field">
              <label htmlFor="new-user-role" className="dktx-label">
                {bi('Quyền hạn', 'Role')}
              </label>
              <select
                id="new-user-role"
                className="dktx-select"
                value={newUserRole}
                onChange={(e) => setNewUserRole(e.target.value as Role)}
              >
                <option value="Viewer">Viewer</option>
                <option value="Operator">Operator</option>
                <option value="Administrator">Administrator</option>
              </select>
            </div>

            <div className="dktx-field">
              <label htmlFor="new-user-google" className="dktx-label">
                {bi('Email Google (tùy chọn)', 'Google Email (optional)')}
              </label>
              <input
                id="new-user-google"
                type="email"
                className="dktx-input"
                placeholder="owner@example.com"
                value={newUserGoogleEmail}
                onChange={(e) => setNewUserGoogleEmail(e.target.value)}
              />
            </div>

            <button type="submit" className="dktx-btn dktx-btn-primary" style={{ alignSelf: 'end' }}>
              {bi('+ Tạo người dùng', '+ Create User')}
            </button>
          </form>

          <div className="dktx-table-wrap" style={{ overflowX: 'auto', maxWidth: '100%' }}>
            <table className="dktx-table dktx-table-stack">
              <thead>
                <tr>
                  <th>{bi('Người dùng', 'User')}</th>
                  <th>{bi('Quyền', 'Role')}</th>
                  <th>{bi('Mã 6 số / passkey', '6-digit code / passkey')}</th>
                  <th>{bi('Google liên kết', 'Google Allowlist')}</th>
                  <th>{bi('Trạng thái', 'Status')}</th>
                  <th>{bi('Đăng nhập cuối', 'Last Login')}</th>
                  <th>{bi('Thao tác', 'Actions')}</th>
                </tr>
              </thead>
              <tbody>
                {usersList.map((u) => (
                  <tr key={u.id}>
                    <td data-label={bi('Người dùng', 'User')}>
                      <strong>{u.loginName}</strong>
                      {u.id === user.id && (
                        <span className="dktx-badge dktx-badge-info" style={{ marginLeft: 6 }}>
                          {bi('Bạn', 'You')}
                        </span>
                      )}
                    </td>
                    <td data-label={bi('Quyền', 'Role')}>
                      <select
                        className="dktx-select"
                        style={{ width: 150, padding: '4px 8px' }}
                        aria-label={`Role for ${u.loginName}`}
                        value={u.role}
                        onChange={(e) => {
                          const nextRole = e.target.value as Role;
                          if (nextRole === u.role) return;
                          setStepUpError(null);
                          setPendingDialog({
                            kind: 'update_user',
                            userId: u.id,
                            loginName: u.loginName,
                            role: nextRole,
                            title: bi(`Đổi quyền của "${u.loginName}"`, `Change permission of "${u.loginName}"`),
                            description: bi(`Đổi từ ${u.role} sang ${nextRole}. Người này sẽ phải đăng nhập lại.`, `Change from ${u.role} to ${nextRole}. This person will have to sign in again.`),
                            confirmLabel: bi(`Đổi sang ${nextRole}`, `Change to ${nextRole}`),
                          });
                        }}
                      >
                        <option value="Viewer">Viewer</option>
                        <option value="Operator">Operator</option>
                        <option value="Administrator">Administrator</option>
                      </select>
                    </td>
                    <td data-label={bi('Mã 6 số / passkey', '6-digit code / passkey')}>
                      <span className={u.totpEnabled || u.passkeyCount > 0 ? 'dktx-badge dktx-badge-ok' : 'dktx-badge dktx-badge-warn'}>
                        {u.totpEnabled ? bi('Có mã 6 số', '6-digit code on') : bi('Chưa có mã 6 số', 'No 6-digit code')} · {bi(`${u.passkeyCount} passkey`, `${u.passkeyCount} passkey${u.passkeyCount === 1 ? '' : 's'}`)}
                      </span>
                    </td>
                    <td data-label={bi('Google liên kết', 'Google')}>
                      {editingGoogleUserId === u.id ? (
                        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                          <input
                            type="email"
                            className="dktx-input"
                            style={{ width: 190, padding: '4px 8px' }}
                            placeholder="user@example.com"
                            value={editingGoogleEmail}
                            onChange={(e) => setEditingGoogleEmail(e.target.value)}
                          />
                          <button
                            type="button"
                            className="dktx-btn dktx-btn-primary dktx-btn-sm"
                            onClick={() => {
                              setStepUpError(null);
                              setPendingDialog({
                                kind: 'update_user',
                                userId: u.id,
                                loginName: u.loginName,
                                googleEmail: editingGoogleEmail.trim() || null,
                                title: `Bind Google Email for "${u.loginName}"`,
                                description: editingGoogleEmail.trim()
                                  ? `Allowlist Google account "${editingGoogleEmail.trim()}" (pins Google subject on first login).`
                                  : `Unlink Google Sign-In from "${u.loginName}".`,
                                confirmLabel: 'Update Google Binding',
                              });
                            }}
                          >
                            Save
                          </button>
                          <button
                            type="button"
                            className="dktx-btn dktx-btn-ghost dktx-btn-sm"
                            onClick={() => {
                              setEditingGoogleUserId(null);
                              setEditingGoogleEmail('');
                            }}
                          >
                            Cancel
                          </button>
                        </div>
                      ) : (
                        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                          {u.googleEmail ? (
                            <span
                              className={
                                u.hasGoogleLinked
                                  ? 'dktx-badge dktx-badge-ok'
                                  : 'dktx-badge dktx-badge-info'
                              }
                            >
                              {u.hasGoogleLinked ? 'Pinned' : 'Pre-bound'}: {u.googleEmail}
                            </span>
                          ) : (
                            <span className="dktx-hint">{bi('Chưa gắn', 'Not linked')}</span>
                          )}
                          <button
                            type="button"
                            className="dktx-btn dktx-btn-secondary dktx-btn-sm"
                            onClick={() => {
                              setEditingGoogleUserId(u.id);
                              setEditingGoogleEmail(u.googleEmail ?? '');
                            }}
                          >
                            {u.googleEmail ? bi('Sửa', 'Edit') : bi('Gắn', 'Bind')}
                          </button>
                          {(u.googleEmail || u.hasGoogleLinked) && (
                            <button
                              type="button"
                              className="dktx-btn dktx-btn-ghost dktx-btn-sm"
                              onClick={() => {
                                setStepUpError(null);
                                setPendingDialog({
                                  kind: 'update_user',
                                  userId: u.id,
                                  loginName: u.loginName,
                                  clearGoogle: true,
                                  title: `Unlink Google Sign-In for "${u.loginName}"`,
                                  description: `Remove Google allowlist binding and rotate active sessions for "${u.loginName}".`,
                                  confirmLabel: 'Unlink Google',
                                });
                              }}
                            >
                              Clear
                            </button>
                          )}
                        </div>
                      )}
                    </td>
                    <td data-label={bi('Trạng thái', 'Status')}>
                      <span className={u.isDisabled ? 'dktx-badge dktx-badge-danger' : 'dktx-badge dktx-badge-ok'}>
                        {u.isDisabled ? bi('Đã khóa', 'Disabled') : bi('Hoạt động', 'Active')}
                      </span>
                    </td>
                    <td data-label={bi('Đăng nhập cuối', 'Last sign-in')}>{formatShortTimestamp(u.lastLoginAt, lang)}</td>
                    <td data-label={bi('Thao tác', 'Actions')}>
                      <button
                        type="button"
                        className={`dktx-btn dktx-btn-sm ${
                          u.isDisabled ? 'dktx-btn-secondary' : 'dktx-btn-danger'
                        }`}
                        disabled={u.id === user.id && !u.isDisabled}
                        title={
                          u.id === user.id && !u.isDisabled
                            ? bi('Không thể tự khóa tài khoản Admin đang dùng', 'Cannot disable your own active administrator account')
                            : undefined
                        }
                        onClick={() => {
                          const nextDisabled = !u.isDisabled;
                          setStepUpError(null);
                          setPendingDialog({
                            kind: 'update_user',
                            userId: u.id,
                            loginName: u.loginName,
                            isDisabled: nextDisabled,
                            title: nextDisabled ? bi(`Khóa "${u.loginName}"`, `Disable User "${u.loginName}"`) : bi(`Mở khóa "${u.loginName}"`, `Re-enable User "${u.loginName}"`),
                            description: nextDisabled
                              ? bi(`Khóa tài khoản "${u.loginName}" và thu hồi mọi phiên đăng nhập.`, `Disable "${u.loginName}" and immediately revoke all active sessions.`)
                              : bi(`Mở lại quyền đăng nhập cho "${u.loginName}".`, `Re-enable login access for "${u.loginName}".`),
                            confirmLabel: nextDisabled ? bi('Khóa tài khoản', 'Disable User') : bi('Mở khóa', 'Enable User'),
                          });
                        }}
                      >
                        {u.isDisabled ? bi('Mở khóa', 'Enable') : bi('Khóa', 'Disable')}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* Tamper-Evident Audit Log Viewer (Admin) */}
      {canAudit ? (
        <section className="dktx-card" style={{ minWidth: 0, maxWidth: '100%' }} aria-label="Tamper-Evident Audit Log">
          <div className="dktx-card-header" style={{ flexWrap: 'wrap', gap: 8 }}>
            <div style={{ minWidth: 0 }}>
              <h2 className="dktx-card-title">{bi('Nhật ký thao tác', 'Activity log')}</h2>
              <div className="dktx-hint">
                {bi(
                  'Ghi lại ai đã làm gì và lúc nào. Các dòng được nối với nhau nên nếu ai sửa hoặc xóa bớt, HVR sẽ phát hiện.',
                  'Records who did what and when. The lines are linked together, so if anyone edits or deletes one, HVR notices.',
                )}
              </div>
            </div>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
              {auditVerify && (
                <span
                  className={auditVerify.valid ? 'dktx-badge dktx-badge-ok' : 'dktx-badge dktx-badge-danger'}
                  role="status"
                >
                  {auditVerify.valid
                    ? bi(`Nhật ký nguyên vẹn (${auditVerify.checkedEntries} dòng)`, `Log is intact (${auditVerify.checkedEntries} lines)`)
                    : bi(`LỖI CHUỖI @ dòng ${auditVerify.brokenAtSeq ?? '?'}: ${auditVerify.reason ?? 'phát hiện sửa đổi'}`, `CHAIN BROKEN @ seq ${auditVerify.brokenAtSeq ?? '?'}: ${auditVerify.reason ?? 'tamper detected'}`)}
                </span>
              )}
              <button
                type="button"
                className="dktx-btn dktx-btn-primary dktx-btn-sm"
                disabled={verifyingChain}
                onClick={() => void handleVerifyChain()}
              >
                {verifyingChain ? bi('Đang kiểm tra…', 'Checking…') : bi('Kiểm tra nhật ký', 'Check the log')}
              </button>
              <button
                type="button"
                className="dktx-btn dktx-btn-secondary dktx-btn-sm"
                onClick={() => setShowAuditLog((v) => !v)}
              >
                {showAuditLog ? bi('Thu gọn ▴', 'Collapse ▴') : bi('Hiện nhật ký ▾', 'Show Log ▾')}
              </button>
            </div>
          </div>

          {showAuditLog && (
          <>
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 170px), 1fr))',
              gap: 10,
              marginBottom: 12,
            }}
          >
            <input
              type="text"
              className="dktx-input"
              placeholder={bi('Lọc thao tác (vd: power, auth)', 'Filter operation (e.g. power, auth)')}
              value={auditOpFilter}
              onChange={(e) => {
                setAuditOpFilter(e.target.value);
                setAuditOffset(0);
              }}
            />
            <input
              type="text"
              className="dktx-input"
              placeholder={bi('Lọc tài khoản thực hiện', 'Filter actor login')}
              value={auditActorFilter}
              onChange={(e) => {
                setAuditActorFilter(e.target.value);
                setAuditOffset(0);
              }}
            />
            <select
              className="dktx-select"
              value={auditOutcomeFilter}
              onChange={(e) => {
                setAuditOutcomeFilter(e.target.value as '' | 'success' | 'denied' | 'failed');
                setAuditOffset(0);
              }}
            >
              <option value="">{bi('Tất cả kết quả', 'All outcomes')}</option>
              <option value="success">success</option>
              <option value="denied">denied</option>
              <option value="failed">failed</option>
            </select>
            <button
              type="button"
              className="dktx-btn dktx-btn-secondary"
              disabled={loadingAudit}
              onClick={() => void loadAuditLogs()}
            >
              {loadingAudit ? bi('Đang tải…', 'Loading…') : bi('↻ Tải lại nhật ký', '↻ Reload Audit')}
            </button>
          </div>

          <div className="dktx-table-wrap" style={{ overflowX: 'auto', maxWidth: '100%' }}>
            <table className="dktx-table">
              <thead>
                <tr>
                  <th>#</th>
                  <th>{bi('Thời gian (UTC)', 'Time (UTC)')}</th>
                  <th>{bi('Người thực hiện', 'Actor')}</th>
                  <th>{bi('Thao tác', 'Operation')}</th>
                  <th>{bi('Đối tượng', 'Target')}</th>
                  <th>{bi('Kết quả', 'Outcome')}</th>
                  <th>{bi('Chi tiết & Mã băm', 'Details & Hash')}</th>
                </tr>
              </thead>
              <tbody>
                {auditEntries.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="dktx-hint">
                      No audit entries match current filters.
                    </td>
                  </tr>
                ) : (
                  auditEntries.map((entry) => (
                    <tr key={entry.id}>
                      <td>{entry.seq}</td>
                      <td>{formatShortTimestamp(entry.timestampUtc, lang)}</td>
                      <td>
                        <div>
                          <strong>{entry.actorLoginName}</strong>{' '}
                          <span className="dktx-hint">({entry.actorRole})</span>
                        </div>
                        <div className="dktx-hint" style={{ fontSize: 11 }}>
                          {entry.sourceIp}
                        </div>
                      </td>
                      <td>
                        <code className="dktx-code">{entry.operation}</code>
                      </td>
                      <td>
                        {entry.targetType}: <code className="dktx-code">{entry.targetId}</code>
                      </td>
                      <td>
                        <span className={outcomeBadgeClass(entry.outcome)}>{entry.outcome}</span>
                      </td>
                      <td style={{ maxWidth: 320 }}>
                        <div className="dktx-hint" style={{ fontSize: 11, wordBreak: 'break-all' }}>
                          {entry.detailsJson}
                        </div>
                        <div className="dktx-hint" style={{ fontSize: 10 }}>
                          sha256: <code className="dktx-code" style={{ fontSize: 10 }}>{entry.entryHash.slice(0, 16)}…</code>
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              marginTop: 12,
              flexWrap: 'wrap',
              gap: 8,
            }}
          >
            <span className="dktx-hint">
              Showing {auditEntries.length} of {auditTotal} entries (offset {auditOffset})
            </span>
            <div style={{ display: 'flex', gap: 8 }}>
              <button
                type="button"
                className="dktx-btn dktx-btn-secondary dktx-btn-sm"
                disabled={auditOffset === 0 || loadingAudit}
                onClick={() => setAuditOffset((o) => Math.max(0, o - auditLimit))}
              >
                ← Previous
              </button>
              <button
                type="button"
                className="dktx-btn dktx-btn-secondary dktx-btn-sm"
                disabled={auditOffset + auditLimit >= auditTotal || loadingAudit}
                onClick={() => setAuditOffset((o) => o + auditLimit)}
              >
                Next →
              </button>
            </div>
          </div>
          </>
          )}
        </section>
      ) : (
        <section className="dktx-card" aria-label="Audit Log Access">
          <div className="dktx-hint">
            {bi(
              'Mục xem nhật ký kiểm toán, quản lý người dùng và thiết bị chỉ dành cho quyền Administrator.',
              'Tamper-evident Audit Log viewer, User Management, and Helper Device pairing require Administrator role.',
            )}
          </div>
        </section>
      )}

      {/* Settings -> Local Data & App Folder Security */}
      <section className="dktx-card" style={{ minWidth: 0, maxWidth: '100%' }} aria-label="Local Data and App Folder Security">
        <div className="dktx-card-header" style={{ flexWrap: 'wrap', gap: 8 }}>
          <div style={{ minWidth: 0 }}>
            <h2 className="dktx-card-title">{bi('Dữ liệu cục bộ & Quyền thư mục', 'Settings → Local Data & User-Only Folder Check')}</h2>
            <div className="dktx-hint">
              {bi(
                'Kiểm tra các khóa bí mật, database và token chỉ thuộc quyền sở hữu của user hiện tại trên máy.',
                'Verifies that local secrets, SSH keys, database, and pairing tokens are stored under strict current-user-only OS permissions.',
              )}
            </div>
          </div>
          <button
            type="button"
            className="dktx-btn dktx-btn-secondary dktx-btn-sm"
            disabled={loadingFolderSecurity}
            onClick={() => void loadLocalFolderSecurity()}
          >
            {loadingFolderSecurity ? bi('Đang kiểm tra…', 'Checking…') : bi('↻ Kiểm tra lại', '↻ Re-Check Folders')}
          </button>
        </div>

        <div className="dktx-grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 280px), 1fr))', gap: 14 }}>
          {/* HVR Windows App (%LOCALAPPDATA%\HVR-Remote) */}
          <div
            style={{
              padding: 14,
              borderRadius: 10,
              background: 'rgba(15, 23, 42, 0.55)',
              border: '1px solid rgba(148, 163, 184, 0.18)',
              display: 'flex',
              flexDirection: 'column',
              gap: 10,
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <strong>{bi('HVR trên máy này', 'HVR on this computer')} (<code className="dktx-code">HVR.exe</code>)</strong>
              {helperFolderSecurity ? (
                <span className={helperFolderSecurity.userOnly ? 'dktx-badge dktx-badge-ok' : 'dktx-badge dktx-badge-danger'}>
                  {helperFolderSecurity.userOnly ? bi('✓ Chỉ dành cho user', '✓ User-Only NTFS ACL') : bi('⚠ Cảnh báo quyền', '⚠ Permission Risk')}
                </span>
              ) : (
                <span className="dktx-badge dktx-badge-muted">{bi('Chưa ghép nối / Tắt', 'HVR.exe Not Paired / Offline')}</span>
              )}
            </div>

            {helperFolderSecurity ? (
              <>
                <div className="dktx-hint" style={{ fontSize: 12 }}>
                  {bi('Thư mục:', 'Folder:')} <code className="dktx-code">{helperFolderSecurity.directoryPath}</code>
                  <div style={{ marginTop: 4 }}>{helperFolderSecurity.summary}</div>
                </div>
                {helperFolderSecurity.issues.length > 0 && (
                  <div className="dktx-alert-banner dktx-alert-error" style={{ marginBottom: 0 }}>
                    {helperFolderSecurity.issues.join(' | ')}
                  </div>
                )}
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                  {!helperFolderSecurity.userOnly && (
                    <button
                      type="button"
                      className="dktx-btn dktx-btn-secondary dktx-btn-sm"
                      disabled={fixingHelperAcl}
                      onClick={() => void handleFixHelperFolderPermissions()}
                    >
                      {fixingHelperAcl ? bi('Đang sửa quyền…', 'Enforcing ACL…') : bi('Khóa quyền user hiện tại', 'Enforce User-Only ACL')}
                    </button>
                  )}
                  <button
                    type="button"
                    className="dktx-btn dktx-btn-danger dktx-btn-sm"
                    disabled={erasingHelperData}
                    onClick={() => void handleEraseHelperLocalData()}
                  >
                    {erasingHelperData ? bi('Đang xóa dữ liệu…', 'Erasing HVR Data…') : bi('Xóa dữ liệu cục bộ (HVR.exe)…', 'Erase Local Data (HVR.exe)…')}
                  </button>
                </div>
              </>
            ) : (
              <div className="dktx-hint" style={{ fontSize: 12 }}>
                {bi(
                  'Mở HVR.exe trên máy Windows này để kiểm tra quyền thư mục dữ liệu và xóa khóa cục bộ khi cần.',
                  'Pair or launch HVR.exe on this Windows PC to inspect local folder ACLs and erase local Windows vault keys.',
                )}
              </div>
            )}
          </div>

          {/* Control Plane Storage Folders & Erase Local Data */}
          <div
            style={{
              padding: 14,
              borderRadius: 10,
              background: 'rgba(15, 23, 42, 0.55)',
              border: '1px solid rgba(148, 163, 184, 0.18)',
              display: 'flex',
              flexDirection: 'column',
              gap: 10,
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <strong>{bi('Dữ liệu & khóa của HVR trên máy này', 'HVR data and keys on this computer')}</strong>
              {localSecurity ? (
                <span className={localSecurity.userOnlyOk ? 'dktx-badge dktx-badge-ok' : 'dktx-badge dktx-badge-danger'}>
                  {localSecurity.userOnlyOk ? bi('✓ Đã khóa quyền user', '✓ User-Only Checked') : bi('⚠ Cảnh báo quyền', '⚠ Permission Risk')}
                </span>
              ) : (
                <span className="dktx-badge dktx-badge-muted">{canAudit ? bi('Không khả dụng', 'Unavailable') : bi('Chỉ Admin', 'Admin Only')}</span>
              )}
            </div>

            {localSecurity && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6, fontSize: 12 }}>
                {localSecurity.folders.map((folder) => (
                  <div
                    key={`${folder.label}-${folder.path}`}
                    style={{
                      padding: '6px 8px',
                      borderRadius: 6,
                      background: 'rgba(9, 16, 27, 0.65)',
                      border: '1px solid rgba(148, 163, 184, 0.14)',
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8 }}>
                      <strong>{folder.label === 'Control Plane Data Directory' ? bi('Thư mục dữ liệu HVR', 'HVR data folder') : folder.label}</strong>
                      <span className={folder.userOnly ? 'dktx-badge dktx-badge-ok' : 'dktx-badge dktx-badge-danger'}>
                        {folder.userOnly ? bi('Chỉ user này', 'User-Only') : bi('Bị lộ quyền', 'Exposed')}
                      </span>
                    </div>
                    <div className="dktx-hint" style={{ fontSize: 11, marginTop: 2, wordBreak: 'break-all' }}>
                      <code className="dktx-code">{folder.path}</code> · {folder.summary}
                    </div>
                    {folder.issues.length > 0 && (
                      <div style={{ color: '#fca5a5', marginTop: 3 }}>
                        {folder.issues.join(' | ')}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}

            {isAdmin && (
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginTop: 'auto' }}>
                <button
                  type="button"
                  className="dktx-btn dktx-btn-danger dktx-btn-sm"
                  onClick={handleRequestEraseControlPlane}
                >
                  {bi('Xóa dữ liệu HVR trên máy này…', 'Erase HVR data on this computer…')}
                </button>
              </div>
            )}
          </div>
        </div>
      </section>

      <StepUpDialog
        open={Boolean(pendingDialog)}
        title={pendingDialog?.title ?? ''}
        description={pendingDialog?.description}
        confirmLabel={pendingDialog?.confirmLabel ?? 'Verify & Execute'}
        requiredTargetName={
          pendingDialog?.kind === 'erase_local_data'
            ? pendingDialog.requiredTargetName
            : undefined
        }
        busy={stepUpBusy}
        error={stepUpError}
        onCancel={() => {
          if (!stepUpBusy) {
            setPendingDialog(null);
            setStepUpError(null);
          }
        }}
        onConfirm={handleStepUpConfirm}
      />
    </div>
  );
}
