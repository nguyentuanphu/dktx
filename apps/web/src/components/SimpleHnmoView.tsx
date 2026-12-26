import { useEffect, useMemo, useRef, useState } from 'react';
import {
  canPerform,
  extractHnmoPairingCode,
  validatePrivateBridgeUrl,
  type AutoDiscoveryReport,
  type ControlV2BackupEntry,
  type ControlV2PlayerEntry,
  type HnmoConnectionCheckResult,
  type HnmoEncryptedBackupEntry,
  type HnmoLinkSummary,
  type StepUpProof,
  type UserProfile,
  type VpsInstance,
} from '@dktx/shared';
import {
  api,
  ApiError,
  createHelperBridge,
  type AppTab,
  type LocalHnmoDetection,
} from '../api/client';
import { useSimpleMode } from '../context/SimpleModeContext';
import { formatShortTimestamp } from '../utils/dashboardFilters';
import {
  applyThemeToDocument,
  HVR_THEMES,
  type HvrThemeId,
} from '../utils/themes';
import {
  formatHnmoConnectionState,
  formatHnmoUpdateAvailabilityLabel,
  translateEncryptedBackupError,
  formatHnmoUpdateStateLabel,
  getCrashRecoveryDisplay,
  hasHnmoUpdateTimedOut,
  isHnmoUpdateDone,
  isHnmoUpdateFailedState,
  shouldApplyUpdateCheckResponse,
  translateHnmoActionError,
  translateHnmoUpdateRefusal,
  describePairNewHnmoError,
  pickHnmoServerNameHint,
  type HnmoUpdateCheckInfo,
} from '../utils/hnmoHelpers';
import { CollapsibleBlock } from './CollapsibleBlock';
import { HelpBox, HelpButton, PlainErrorAlert } from './HelpToggle';
import { StepUpDialog } from './StepUpDialog';

export interface SimpleHnmoViewProps {
  user: UserProfile;
  instances: VpsInstance[];
  links: HnmoLinkSummary[];
  selectedInstanceId: string;
  onSelectInstance: (id: string) => void;
  discovery: AutoDiscoveryReport | null;
  localHnmo: LocalHnmoDetection | null;
  tailnetSuffix: string | null;
  prefilledBridgeUrl: string | null;
  discovering: boolean;
  onScanNetwork: () => Promise<void>;
  onRefreshLinks: () => Promise<void>;
  /** Called after pairing created a new machine, so the machine list can be reloaded. */
  onMachineAdded?: (instanceId: string) => Promise<void> | void;
  onNavigate?: (tab: AppTab, subView?: string) => void;
}

type PendingHnmoAction =
  | {
      kind: 'pair';
      /** True when HVR has no machine yet: pairing creates it. */
      newMachine?: boolean;
      bridgeBaseUrl: string;
      code: string;
      deviceName: string;
      title: string;
      description: string;
      confirmLabel: string;
    }
  | {
      kind: 'command';
      action: string;
      season?: string;
      payload?: Record<string, unknown>;
      title: string;
      description: string;
      impactWarning?: string | null;
      requiredTargetName?: string | null;
      confirmLabel: string;
    }
  | {
      kind: 'backup';
      title: string;
      description: string;
      confirmLabel: string;
    }
  | {
      kind: 'download_backup';
      fileName: string;
      title: string;
      description: string;
      confirmLabel: string;
    };

const CANONICAL_REALMS = [
  { key: 's6', label: 'Season 6.3' },
  { key: 's9', label: 'Season 9' },
  { key: 'arena', label: 'Arena' },
  { key: 'classic', label: 'Classic 0.97d' },
] as const;

function formatRelativeAge(isoUtc: string | null | undefined, lang: 'vi' | 'en'): string | null {
  if (!isoUtc) return null;
  const ms = Date.parse(isoUtc);
  if (!Number.isFinite(ms)) return null;
  const diffMin = Math.max(0, Math.floor((Date.now() - ms) / 60_000));
  if (diffMin < 1) return lang === 'vi' ? 'vừa xong' : 'just now';
  if (diffMin < 60) return lang === 'vi' ? `${diffMin} phút trước` : `${diffMin}m ago`;
  const diffHours = Math.floor(diffMin / 60);
  if (diffHours < 48) return lang === 'vi' ? `${diffHours} giờ trước` : `${diffHours}h ago`;
  const diffDays = Math.floor(diffHours / 24);
  return lang === 'vi' ? `${diffDays} ngày trước` : `${diffDays}d ago`;
}

/**
 * Simple Mode HNMO Game Fleet ("Khu vực HNMO" / Screen 3): displays all 4 canonical realms,
 * live player list, backup list/download, host-window state, and one-time Code/QR pairing.
 */
export function SimpleHnmoView({
  user,
  instances,
  links,
  selectedInstanceId,
  onSelectInstance,
  discovery,
  localHnmo,
  tailnetSuffix,
  prefilledBridgeUrl,
  discovering,
  onScanNetwork,
  onRefreshLinks,
  onMachineAdded,
  onNavigate,
}: SimpleHnmoViewProps) {
  const { bi, lang, theme, setTheme } = useSimpleMode();
  const [helpOpen, setHelpOpen] = useState(false);

  const selectedInstance = useMemo(
    () => instances.find((i) => i.id === selectedInstanceId) ?? instances[0] ?? null,
    [instances, selectedInstanceId],
  );
  const selectedLink = useMemo(
    () => links.find((l) => l.instanceId === selectedInstance?.id) ?? null,
    [links, selectedInstance],
  );

  // Pairing state (Code or QR payload)
  const [bridgeUrl, setBridgeUrl] = useState('');
  const [pairingCode, setPairingCode] = useState('');
  const [deviceName, setDeviceName] = useState('HVR App');
  const [qrStatus, setQrStatus] = useState<string | null>(null);
  const qrFileInputRef = useRef<HTMLInputElement | null>(null);

  // Live v2 players / backups inspection
  const [showPlayers, setShowPlayers] = useState(false);
  const [players, setPlayers] = useState<ControlV2PlayerEntry[] | null>(null);
  const [loadingPlayers, setLoadingPlayers] = useState(false);

  const [showBackups, setShowBackups] = useState(false);
  const [v2Backups, setV2Backups] = useState<ControlV2BackupEntry[] | null>(null);
  const [loadingBackups, setLoadingBackups] = useState(false);

  const [banner, setBanner] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [needsGoogleHost, setNeedsGoogleHost] = useState(false);

  // Connection check + launcher controls
  const [connCheck, setConnCheck] = useState<HnmoConnectionCheckResult | null>(null);
  const [connCheckBusy, setConnCheckBusy] = useState(false);
  const [themeSyncNote, setThemeSyncNote] = useState<string | null>(null);
  const [kickRealm, setKickRealm] = useState('s6');
  const [kickPlayerName, setKickPlayerName] = useState('');
  const [broadcastText, setBroadcastText] = useState('');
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
  const [encBackups, setEncBackups] = useState<HnmoEncryptedBackupEntry[] | null>(null);
  const [orphanBackups, setOrphanBackups] = useState<
    Array<HnmoEncryptedBackupEntry & { instanceName?: string | null }>
  >([]);
  const [encBackupBusy, setEncBackupBusy] = useState(false);

  const [pendingAction, setPendingAction] = useState<PendingHnmoAction | null>(null);
  const [stepUpBusy, setStepUpBusy] = useState(false);
  const [stepUpErr, setStepUpErr] = useState<string | null>(null);

  // HNMO Update check (rarely, on open / 15-min TTL) + live update progress & plain refusals
  const activeInstanceIdRef = useRef<string | null>(selectedInstance?.id ?? null);
  activeInstanceIdRef.current = selectedInstance?.id ?? null;
  const hnmoUpdateCacheRef = useRef<Record<string, { checkedAt: number; info: HnmoUpdateCheckInfo }>>({});
  const [hnmoUpdateInfo, setHnmoUpdateInfo] = useState<HnmoUpdateCheckInfo | null>(null);
  const [hnmoUpdateChecking, setHnmoUpdateChecking] = useState(false);
  const [hnmoUpdateCheckError, setHnmoUpdateCheckError] = useState<string | null>(null);
  const [hnmoUpdateRefusal, setHnmoUpdateRefusal] = useState<string | null>(null);
  const [hnmoUpdateProgress, setHnmoUpdateProgress] = useState<{
    active: boolean;
    instanceId: string;
    targetVersion: string;
    state: string;
    percent: number;
    message: string | null;
    done: boolean;
    failed: boolean;
    lastReachableAt: number;
    runningVersion: string | null;
  } | null>(null);

  const isAdmin = canPerform(user.role, 'hnmo:control_destructive');
  const canSafe = canPerform(user.role, 'hnmo:control_safe');

  useEffect(() => {
    if (prefilledBridgeUrl && !bridgeUrl) {
      setBridgeUrl(prefilledBridgeUrl);
    } else if (selectedLink?.bridgeBaseUrl && !bridgeUrl) {
      setBridgeUrl(selectedLink.bridgeBaseUrl);
    } else if (discovery?.hnmoEndpoints?.[0]?.url && !bridgeUrl) {
      setBridgeUrl(discovery.hnmoEndpoints[0].url);
    } else if (localHnmo?.bridgeUrls?.[0] && !bridgeUrl) {
      setBridgeUrl(localHnmo.bridgeUrls[0]);
    }
  }, [prefilledBridgeUrl, selectedLink, discovery, localHnmo, bridgeUrl]);

  const handleDecodeQrFile = async (file: File | undefined) => {
    if (!file) return;
    setQrStatus(null);
    setError(null);
    try {
      const DetectorCtor = (
        window as unknown as {
          BarcodeDetector?: new (opts?: { formats?: string[] }) => {
            detect: (img: ImageBitmapSource) => Promise<Array<{ rawValue?: string }>>;
          };
        }
      ).BarcodeDetector;
      if (!DetectorCtor) {
        setQrStatus(
          bi(
            'Trình duyệt này chưa hỗ trợ quét ảnh QR trực tiếp — hãy dán mã 8 ký tự vào ô Mã ghép nối.',
            'Browser does not support QR image decode — paste the pairing code directly instead.',
          ),
        );
        return;
      }
      const bitmap = await createImageBitmap(file);
      const detector = new DetectorCtor({ formats: ['qr_code'] });
      const results = await detector.detect(bitmap);
      const raw = results[0]?.rawValue ?? '';
      const extracted = extractHnmoPairingCode(raw);
      if (!extracted) {
        setQrStatus(bi('Không tìm thấy mã ghép nối hợp lệ trong ảnh.', 'No valid pairing QR found in image.'));
        return;
      }
      setPairingCode(extracted);
      setQrStatus(bi(`✓ Đã đọc mã từ ảnh QR: ${extracted}`, `✓ Decoded pairing code: ${extracted}`));
    } catch (err) {
      setQrStatus(err instanceof Error ? err.message : 'QR scan failed.');
    }
  };

  const startPairPrompt = () => {
    setError(null);
    const newMachine = !selectedInstance;
    const cleanUrl = bridgeUrl.trim();
    const check = validatePrivateBridgeUrl(cleanUrl, {
      allowLoopback: true,
      allowedTailnetSuffix: tailnetSuffix,
    });
    if (!check.valid) {
      setError(
        newMachine
          ? bi(
              'Địa chỉ này không thuộc mạng riêng. Hãy dùng địa chỉ Tailscale hoặc mạng nội bộ của máy chủ HNMO (ví dụ http://100.64.0.10:8080).',
              'This address is not on your private network. Use the Tailscale or home-network address of the HNMO server (for example http://100.64.0.10:8080).',
            )
          : check.reason || 'Bridge URL must be a private Tailscale or WireGuard address.',
      );
      return;
    }
    const cleanCode = extractHnmoPairingCode(pairingCode);
    if (!cleanCode) {
      setError(
        bi(
          'Vui lòng nhập mã ghép nối lấy từ Trang quản trị HNMO → Thiết bị quản lý.',
          'Please enter the pairing code from HNMO Admin Panel → Management devices.',
        ),
      );
      return;
    }
    setStepUpErr(null);
    setPendingAction({
      kind: 'pair',
      newMachine,
      bridgeBaseUrl: cleanUrl,
      code: cleanCode,
      deviceName: deviceName.trim() || 'HVR App',
      title: newMachine
        ? bi('Ghép nối với máy chủ HNMO', 'Pair with the HNMO server')
        : bi('Ghép nối máy chủ HNMO an toàn', 'Pair with HNMO Server'),
      description: newMachine
        ? bi(
            'HVR sẽ thêm máy chủ này vào danh sách máy với đúng tên của nó trên HNMO. Mã ghép nối chỉ dùng một lần; bạn có thể gỡ HVR khỏi HNMO bất cứ lúc nào.',
            'HVR adds this server to your machines under its own HNMO name. The pairing code works once; you can remove HVR from HNMO at any time.',
          )
        : bi(
            'Mã ghép nối dùng một lần sẽ đổi sang khóa thiết bị riêng và có thể thu hồi bất cứ lúc nào trên HNMO.',
            'Your one-time code exchanges for a revocable per-device Bearer token.',
          ),
      confirmLabel: bi('Xác nhận ghép nối', 'Confirm pairing'),
    });
  };

  const handleLoadPlayers = async () => {
    if (!selectedInstance) return;
    setShowPlayers((prev) => !prev);
    if (showPlayers) return;
    setLoadingPlayers(true);
    setError(null);
    try {
      const res = await api.listHnmoPlayers(selectedInstance.id);
      setPlayers(res.players);
    } catch (err) {
      const apiErr = err instanceof ApiError ? err : null;
      setError(
        translateHnmoActionError(
          {
            status: apiErr?.status ?? null,
            code: apiErr?.code ?? null,
            bridgeErrorCode: apiErr?.bridgeErrorCode ?? null,
            message: err instanceof Error ? err.message : null,
            messageVi:
              apiErr?.details && typeof apiErr.details === 'object' && typeof (apiErr.details as { messageVi?: unknown }).messageVi === 'string'
                ? ((apiErr.details as { messageVi: string }).messageVi)
                : null,
          },
          lang,
        ),
      );
    } finally {
      setLoadingPlayers(false);
    }
  };

  const handleLoadBackups = async () => {
    if (!selectedInstance) return;
    setShowBackups((prev) => !prev);
    if (showBackups) return;
    setLoadingBackups(true);
    setError(null);
    try {
      const res = await api.listHnmoBackups(selectedInstance.id);
      setV2Backups(res.backups);
    } catch (err) {
      const apiErr = err instanceof ApiError ? err : null;
      setError(
        translateHnmoActionError(
          {
            status: apiErr?.status ?? null,
            code: apiErr?.code ?? null,
            bridgeErrorCode: apiErr?.bridgeErrorCode ?? null,
            message: err instanceof Error ? err.message : null,
            messageVi:
              apiErr?.details && typeof apiErr.details === 'object' && typeof (apiErr.details as { messageVi?: unknown }).messageVi === 'string'
                ? ((apiErr.details as { messageVi: string }).messageVi)
                : null,
          },
          lang,
        ),
      );
    } finally {
      setLoadingBackups(false);
    }
  };

  const handleConfirmStepUp = async (proof: StepUpProof) => {
    if (pendingAction?.kind === 'pair' && pendingAction.newMachine) {
      setStepUpBusy(true);
      setStepUpErr(null);
      setError(null);
      setNeedsGoogleHost(false);
      try {
        const res = await api.pairNewHnmo(
          {
            bridgeBaseUrl: pendingAction.bridgeBaseUrl,
            pairingCode: pendingAction.code,
            deviceName: pendingAction.deviceName,
            serverNameHint: pickHnmoServerNameHint(
              pendingAction.bridgeBaseUrl,
              discovery?.hnmoEndpoints ?? null,
            ),
          },
          proof,
        );
        setPairingCode('');
        setPendingAction(null);
        setBanner(
          bi(
            `Đã ghép nối với "${res.serverName}". Máy này đã có trong danh sách máy của bạn.`,
            `Paired with "${res.serverName}". It is now in your list of machines.`,
          ),
        );
        if (res.instance?.id) {
          await api.pollHnmo(res.instance.id).catch(() => {});
          await onRefreshLinks();
          onSelectInstance(res.instance.id);
          await onMachineAdded?.(res.instance.id);
        } else {
          await onRefreshLinks();
        }
      } catch (err) {
        const apiErr = err instanceof ApiError ? err : null;
        if (apiErr?.bridgeErrorCode === 'needs_google' || apiErr?.code === 'NEEDS_GOOGLE') {
          setNeedsGoogleHost(true);
          setPendingAction(null);
        } else {
          setStepUpErr(
            describePairNewHnmoError(
              {
                message: err instanceof Error ? err.message : null,
                messageVi: apiErr?.messageVi ?? null,
                status: apiErr ? apiErr.status : 0,
              },
              lang,
            ),
          );
        }
      } finally {
        setStepUpBusy(false);
      }
      return;
    }
    if (!pendingAction || !selectedInstance) return;
    setStepUpBusy(true);
    setStepUpErr(null);
    setError(null);

    try {
      if (pendingAction.kind === 'pair') {
        setNeedsGoogleHost(false);
        await api.pairHnmo(
          selectedInstance.id,
          {
            bridgeBaseUrl: pendingAction.bridgeBaseUrl,
            pairingCode: pendingAction.code,
            deviceName: pendingAction.deviceName,
            enabled: true,
          },
          proof,
        );
        setPairingCode('');
        setBanner(
          bi(
            'Đã ghép nối thiết bị với HNMO thành công! Thiết bị này có thể thu hồi bất kỳ lúc nào trong trang quản trị HNMO.',
            'Paired successfully with HNMO! Manage or revoke this device anytime in HNMO Admin Panel.',
          ),
        );
        await api.pollHnmo(selectedInstance.id).catch(() => {});
        await onRefreshLinks();
      } else if (pendingAction.kind === 'command') {
        const res = await api.controlHnmo(
          selectedInstance.id,
          {
            action: pendingAction.action,
            season: pendingAction.season,
            payload: {
              ...(pendingAction.payload ?? {}),
              ...(pendingAction.requiredTargetName ? { confirmText: pendingAction.requiredTargetName } : {}),
            },
          },
          proof,
        );
        setBanner(res.message ?? bi('Đã gửi lệnh cho HNMO.', 'HNMO command sent.'));
        if (pendingAction.action === 'update') {
          const targetVer =
            typeof pendingAction.payload?.targetVersion === 'string' && pendingAction.payload.targetVersion
              ? pendingAction.payload.targetVersion
              : (hnmoUpdateInfo?.targetVersion ?? '');
          setHnmoUpdateRefusal(null);
          setHnmoUpdateProgress({
            active: true,
            instanceId: selectedInstance.id,
            targetVersion: targetVer,
            state: 'starting',
            percent: 5,
            message: res.message ?? bi('Đang bắt đầu cập nhật HNMO...', 'Starting HNMO update...'),
            done: false,
            failed: false,
            lastReachableAt: Date.now(),
            runningVersion: null,
          });
        }
        await onRefreshLinks();
      } else if (pendingAction.kind === 'backup') {
        const res = await api.backupHnmo(selectedInstance.id, proof);
        setBanner(
          res.fileName
            ? bi(`Đã tạo bản sao lưu mới: ${res.fileName}`, `Backup created: ${res.fileName}`)
            : bi('Đã bắt đầu sao lưu toàn bộ HNMO.', 'HNMO backup started.'),
        );
        await onRefreshLinks();
      } else if (pendingAction.kind === 'download_backup') {
        const blob = await api.downloadHnmoBackup(
          selectedInstance.id,
          pendingAction.fileName,
          proof,
        );
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = pendingAction.fileName;
        a.click();
        URL.revokeObjectURL(url);
        setBanner(bi(`Đang tải về ${pendingAction.fileName}`, `Downloading ${pendingAction.fileName}`));
      }
      setPendingAction(null);
    } catch (err) {
      const detailsRec =
        err instanceof ApiError && err.details && typeof err.details === 'object'
          ? (err.details as { bridgeErrorCode?: unknown })
          : null;
      const isNeedsGoogle =
        err instanceof ApiError &&
        (err.bridgeErrorCode === 'needs_google' || detailsRec?.bridgeErrorCode === 'needs_google');
      if (isNeedsGoogle) {
        setNeedsGoogleHost(true);
        setError(null);
        setPendingAction(null);
        setStepUpErr(null);
      } else if (pendingAction.kind === 'command' && pendingAction.action === 'update') {
        const apiDetails =
          err instanceof ApiError && err.details && typeof err.details === 'object'
            ? (err.details as { messageVi?: unknown; bridgeErrorCode?: unknown })
            : null;
        const translated = translateHnmoUpdateRefusal(
          {
            code: err instanceof ApiError ? err.code : null,
            bridgeErrorCode:
              err instanceof ApiError
                ? err.bridgeErrorCode ?? (typeof apiDetails?.bridgeErrorCode === 'string' ? apiDetails.bridgeErrorCode : null)
                : null,
            message: err instanceof Error ? err.message : null,
            messageVi: typeof apiDetails?.messageVi === 'string' ? apiDetails.messageVi : null,
          },
          lang,
        );
        setHnmoUpdateRefusal(translated.message);
        if (translated.isAlreadyUpdating) {
          setHnmoUpdateProgress({
            active: true,
            instanceId: selectedInstance.id,
            targetVersion: hnmoUpdateInfo?.targetVersion ?? '',
            state: 'updating',
            percent: hnmoUpdateInfo?.percent ?? 15,
            message: translated.message,
            done: false,
            failed: false,
            lastReachableAt: Date.now(),
            runningVersion: null,
          });
        }
        setPendingAction(null);
        setStepUpErr(null);
      } else {
        const apiErr = err instanceof ApiError ? err : null;
        const apiDetails =
          apiErr?.details && typeof apiErr.details === 'object'
            ? (apiErr.details as { messageVi?: unknown; bridgeErrorCode?: unknown })
            : null;
        setStepUpErr(
          translateHnmoActionError(
            {
              status: apiErr?.status ?? null,
              code: apiErr?.code ?? null,
              bridgeErrorCode:
                apiErr?.bridgeErrorCode ??
                (typeof apiDetails?.bridgeErrorCode === 'string' ? apiDetails.bridgeErrorCode : null),
              message: err instanceof Error ? err.message : null,
              messageVi: typeof apiDetails?.messageVi === 'string' ? apiDetails.messageVi : null,
            },
            lang,
          ),
        );
      }
    } finally {
      setStepUpBusy(false);
    }
  };

  const status = selectedLink?.lastStatus ?? null;
  const scheduled = status?.scheduledRestart;
  const realmsByKey = new Map(
    (status?.realmStatuses ?? []).map((r) => [String(r.season).toLowerCase(), r]),
  );

  useEffect(() => {
    applyThemeToDocument(theme, status?.brand ?? null);
  }, [theme, status?.brand]);

  const runHnmoUpdateCheck = async (instanceId: string, force = false) => {
    setHnmoUpdateCheckError(null);
    const cached = hnmoUpdateCacheRef.current[instanceId];
    if (!force && cached && Date.now() - cached.checkedAt < 15 * 60_000) {
      if (shouldApplyUpdateCheckResponse(activeInstanceIdRef.current, instanceId)) {
        setHnmoUpdateInfo(cached.info);
      }
      return;
    }
    setHnmoUpdateChecking(true);
    try {
      const res = await api.controlHnmo(instanceId, {
        action: 'update-check',
        payload: { check: true },
      });
      if (!shouldApplyUpdateCheckResponse(activeInstanceIdRef.current, instanceId)) {
        return;
      }
      const info = res as unknown as HnmoUpdateCheckInfo;
      if (info && typeof info.currentVersion === 'string') {
        hnmoUpdateCacheRef.current[instanceId] = { checkedAt: Date.now(), info };
        setHnmoUpdateInfo(info);
      }
    } catch (err) {
      if (!shouldApplyUpdateCheckResponse(activeInstanceIdRef.current, instanceId)) {
        return;
      }
      if (force) {
        const apiErr = err instanceof ApiError ? err : null;
        const apiDetails =
          apiErr?.details && typeof apiErr.details === 'object'
            ? (apiErr.details as { messageVi?: unknown; bridgeErrorCode?: unknown })
            : null;
        setHnmoUpdateCheckError(
          translateHnmoActionError(
            {
              status: apiErr?.status ?? null,
              code: apiErr?.code ?? null,
              bridgeErrorCode:
                apiErr?.bridgeErrorCode ??
                (typeof apiDetails?.bridgeErrorCode === 'string' ? apiDetails.bridgeErrorCode : null),
              message: err instanceof Error ? err.message : null,
              messageVi: typeof apiDetails?.messageVi === 'string' ? apiDetails.messageVi : null,
            },
            lang,
          ),
        );
      }
    } finally {
      if (shouldApplyUpdateCheckResponse(activeInstanceIdRef.current, instanceId)) {
        setHnmoUpdateChecking(false);
      }
    }
  };

  useEffect(() => {
    let cancelled = false;
    void api
      .listOrphanEncryptedBackups()
      .then((res) => {
        if (!cancelled) setOrphanBackups(res.backups ?? []);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [instances.length]);
  useEffect(() => {
    setHnmoUpdateInfo(null);
    setHnmoUpdateRefusal(null);
    setHnmoUpdateCheckError(null);
    setHnmoUpdateChecking(false);
    if (!selectedInstance || !selectedLink || !selectedLink.enabled || selectedLink.rePairRequired || selectedLink.lastError) {
      return;
    }
    void runHnmoUpdateCheck(selectedInstance.id, false);
  }, [selectedInstance?.id, selectedLink?.enabled, selectedLink?.rePairRequired, selectedLink?.lastError]);

  // Live progress polling while an HNMO update is active
  useEffect(() => {
    if (!hnmoUpdateProgress || !hnmoUpdateProgress.active || hnmoUpdateProgress.done || hnmoUpdateProgress.failed) {
      return;
    }
    let cancelled = false;
    const tick = async () => {
      try {
        const res = await api.controlHnmo(hnmoUpdateProgress.instanceId, {
          action: 'update-check',
          payload: { check: false },
        });
        const info = res as unknown as HnmoUpdateCheckInfo;
        if (!cancelled && info && !info.unsupported) {
          if (isHnmoUpdateFailedState(info.state)) {
            const failMsg =
              (lang === 'vi' ? info.messageVi : info.message) ??
              info.message ??
              bi('Cập nhật HNMO thất bại.', 'HNMO update failed.');
            setHnmoUpdateProgress((prev) =>
              prev && !prev.done
                ? {
                    ...prev,
                    active: false,
                    failed: true,
                    state: 'failed',
                    percent: typeof info.percent === 'number' ? info.percent : prev.percent,
                    message: failMsg,
                  }
                : prev,
            );
            return;
          }
          setHnmoUpdateProgress((prev) =>
            prev && !prev.done && !prev.failed
              ? {
                  ...prev,
                  lastReachableAt: Date.now(),
                  state: info.state || prev.state,
                  percent: typeof info.percent === 'number' ? info.percent : prev.percent,
                  message:
                    (lang === 'vi' ? info.messageVi : info.message) ??
                    info.message ??
                    prev.message,
                }
              : prev,
          );
        }
      } catch {
        if (!cancelled) {
          setHnmoUpdateProgress((prev) => {
            if (!prev || prev.done || prev.failed) return prev;
            if (hasHnmoUpdateTimedOut(prev.lastReachableAt)) {
              return {
                ...prev,
                active: false,
                failed: true,
                state: 'failed',
                message: bi(
                  'HNMO không phản hồi suốt 10 phút. Hãy kiểm tra máy chủ, bật lại HNMO trực tiếp trên máy chủ hoặc kiểm tra kết nối Tailscale.',
                  'HNMO has not answered for 10 minutes. Check the server computer, start HNMO there, or verify Tailscale.',
                ),
              };
            }
            return {
              ...prev,
              state: 'restarting',
              message: bi('HNMO đang khởi động lại...', 'HNMO is restarting...'),
            };
          });
        }
      }
      if (!cancelled) {
        await onRefreshLinks().catch(() => {});
      }
    };
    const timer = window.setInterval(() => {
      void tick();
    }, 2500);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [hnmoUpdateProgress?.active, hnmoUpdateProgress?.done, hnmoUpdateProgress?.instanceId, lang]);

  // Mark "Done" ONLY when status answers with the new version and the seasons run again
  useEffect(() => {
    if (!hnmoUpdateProgress || !hnmoUpdateProgress.active || hnmoUpdateProgress.done) {
      return;
    }
    if (selectedLink?.instanceId !== hnmoUpdateProgress.instanceId) {
      return;
    }
    if (isHnmoUpdateDone(selectedLink, hnmoUpdateProgress.targetVersion)) {
      const runningVer = selectedLink.lastStatus?.version ?? hnmoUpdateProgress.targetVersion;
      setHnmoUpdateProgress((prev) =>
        prev
          ? {
              ...prev,
              done: true,
              percent: 100,
              state: 'done',
              runningVersion: runningVer,
              message: bi(
                `Hoàn tất! HNMO ${runningVer} đang chạy và các season đã hoạt động lại.`,
                `Done! HNMO ${runningVer} is running and seasons are online again.`,
              ),
            }
          : prev,
      );
      delete hnmoUpdateCacheRef.current[hnmoUpdateProgress.instanceId];
      void runHnmoUpdateCheck(hnmoUpdateProgress.instanceId, true);
    }
  }, [selectedLink, hnmoUpdateProgress]);

  // Keep Windows Helper HVR toolbar Admin Panel button synced with the active paired server
  // (after pairing, on server switch, and cleared when unlinked/unpaired).
  useEffect(() => {
    let cancelled = false;
    const syncTarget = async () => {
      try {
        let token = window.localStorage.getItem('dktx.helper.pairingToken')?.trim() || '';
        let port = 47390;
        if (!token) {
          const resp = await fetch('/api/setup/local-helper-bridge', { credentials: 'include' });
          if (resp.ok) {
            const info = (await resp.json()) as { available?: boolean; port?: number; pairingToken?: string };
            if (info.available && info.pairingToken) {
              token = info.pairingToken;
              if (typeof info.port === 'number') port = info.port;
            }
          }
        }
        if (!token || cancelled) return;
        const helper = createHelperBridge(`http://127.0.0.1:${port}`, undefined, token);
        const activeAdminUrl =
          selectedLink && !selectedLink.rePairRequired && status?.adminUrl
            ? status.adminUrl
            : null;
        await helper.setAdminPanelTarget({
          adminUrl: activeAdminUrl,
          bridgeUrl: activeAdminUrl ? selectedLink?.bridgeBaseUrl ?? null : null,
          serverName: activeAdminUrl ? selectedInstance?.displayName ?? null : null,
        });
      } catch {
        // Ignore when running outside Windows desktop helper (e.g., phone browser).
      }
    };
    void syncTarget();
    return () => {
      cancelled = true;
    };
  }, [selectedInstance?.id, selectedInstance?.displayName, selectedLink?.bridgeBaseUrl, selectedLink?.rePairRequired, status?.adminUrl]);

  const handleRunConnectionCheck = async (scope: 'local' | 'external') => {
    if (!selectedInstance) return;
    setConnCheckBusy(true);
    setError(null);
    try {
      const res = await api.checkHnmoConnection(selectedInstance.id, scope);
      setConnCheck(res);
    } catch (err) {
      setError(err);
    } finally {
      setConnCheckBusy(false);
    }
  };

  const handleThemeSync = async (nextTheme: HvrThemeId) => {
    setTheme(nextTheme);
    setThemeSyncNote(null);
    if (selectedInstance && selectedLink && canSafe) {
      try {
        await api.syncHnmoTheme(selectedInstance.id, nextTheme);
      } catch {
        setThemeSyncNote(bi('HNMO chưa nhận được màu mới', "HNMO doesn't have the colour yet"));
      }
    }
  };

  const handleTriggerEncryptedBackup = async () => {
    if (!selectedInstance) return;
    setEncBackupBusy(true);
    setError(null);
    try {
      const res = await api.triggerEncryptedHnmoBackup(selectedInstance.id);
      setBanner(
        bi(
          `Đã lưu bản sao lưu mã hóa: ${res.entry.fileName}`,
          `Stored encrypted backup: ${res.entry.fileName}`,
        ),
      );
      const listed = await api.listEncryptedHnmoBackups(selectedInstance.id);
      setEncBackups(listed.backups);
      await onRefreshLinks();
    } catch (err) {
      setError(err);
    } finally {
      setEncBackupBusy(false);
    }
  };

  const handleToggleNightlyEncryptedBackup = async () => {
    if (!selectedInstance || !selectedLink) return;
    const next = !(selectedLink.encryptedBackup?.nightlyEnabled ?? true);
    setEncBackupBusy(true);
    setError(null);
    try {
      await api.updateEncryptedHnmoBackupConfig(selectedInstance.id, {
        nightlyEnabled: next,
      });
      await onRefreshLinks();
    } catch (err) {
      setError(err);
    } finally {
      setEncBackupBusy(false);
    }
  };

  const pairFormBody = (
    <>
      <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
        <button
          type="button"
          className="sm-chip-btn"
          disabled={discovering}
          onClick={() => void onScanNetwork()}
        >
          {discovering ? '…' : bi('Quét mạng riêng', 'Scan private network')}
        </button>
      </div>
      <p className="sm-page-desc" style={{ marginTop: 0 }}>
        {bi(
          'Lấy mã ghép nối trong Trang quản trị HNMO, mục Thiết bị quản lý, rồi dán mã hoặc chọn ảnh QR tại đây.',
          'Get a pairing code from HNMO Admin Panel under Management devices, then paste or scan the QR here.',
        )}
      </p>

      <div className="dktx-field">
        <label className="dktx-label" htmlFor="sm-hnmo-devname">
          {bi('Tên thiết bị (hiển thị trên HNMO):', 'Device label (shown in HNMO):')}
        </label>
        <input
          id="sm-hnmo-devname"
          className="dktx-input"
          value={deviceName}
          onChange={(e) => setDeviceName(e.target.value)}
          placeholder="Dien thoai / PC"
        />
      </div>

      <div className="dktx-field">
        <label className="dktx-label" htmlFor="sm-hnmo-url">
          {bi('Địa chỉ máy chủ HNMO (chỉ Tailscale/mạng riêng):', 'HNMO server address (Tailscale or private network only):')}
        </label>
        <input
          id="sm-hnmo-url"
          className="dktx-input dktx-mono"
          value={bridgeUrl}
          onChange={(e) => setBridgeUrl(e.target.value)}
          placeholder="http://100.64.0.10:8080"
        />
      </div>

      <div className="dktx-field">
        <label className="dktx-label" htmlFor="sm-hnmo-code">
          {bi('Mã ghép nối hoặc chuỗi QR (hnmo-pair://...):', 'One-time pairing code or QR text:')}
        </label>
        <input
          id="sm-hnmo-code"
          className="dktx-input dktx-mono"
          value={pairingCode}
          onChange={(e) => setPairingCode(e.target.value)}
          placeholder="ABCD-2345"
          autoComplete="off"
        />
      </div>

      <input
        ref={qrFileInputRef}
        type="file"
        accept="image/*"
        capture="environment"
        style={{ display: 'none' }}
        onChange={(e) => void handleDecodeQrFile(e.target.files?.[0])}
      />

      {qrStatus && <div className="dktx-hint">{qrStatus}</div>}

      <div className="sm-btn-grid-2">
        <button
          type="button"
          className="sm-btn"
          onClick={() => qrFileInputRef.current?.click()}
        >
          📷 {bi('Quét / Chọn ảnh QR', 'Scan / Pick QR')}
        </button>
        <button
          type="button"
          className="sm-btn sm-btn-primary"
          onClick={startPairPrompt}
        >
          ✓ {bi('Kết nối HNMO an toàn', 'Pair securely')}
        </button>
      </div>
    </>
  );

  return (
    <div className="sm-page">
      <div className="sm-page-head">
        <div>
          <h1 className="sm-page-title">{bi('Khu vực HNMO', 'HNMO Game Console')}</h1>
          <p className="sm-page-desc">
            {bi(
              'Theo dõi đủ 4 season (S6.3, S9, Arena, Classic), sao lưu và ghép nối an toàn.',
              'Monitor all 4 realms (S6.3, S9, Arena, Classic), backups, and device pairing.',
            )}
          </p>
        </div>
        <HelpButton open={helpOpen} onToggle={() => setHelpOpen((v) => !v)} />
      </div>

      <HelpBox
        open={helpOpen}
        viText="HNMO giữ tài khoản đăng nhập riêng. HVR ghép nối vào máy chủ HNMO như một thiết bị riêng (bằng mã ghép 1 lần hoặc QR) qua mạng riêng Tailscale và bạn có thể thu hồi thiết bị này bất cứ lúc nào."
        enText="HNMO keeps its own Admin login. HVR pairs as an individually revocable device over Tailscale using a one-time code or QR."
      />

      {banner && <div className="sm-safe-note">✓ {banner}</div>}
      {needsGoogleHost ? (
        <section className="sm-card" role="alert">
          <div style={{ fontWeight: 700, fontSize: 15 }}>
            {bi(
              'Đăng nhập Google trên máy chủ để dùng điều khiển từ xa',
              'Sign in with Google on the host to use remote control',
            )}
          </div>
          <div>
            <a
              href={
                status?.adminUrl ||
                localHnmo?.adminUrl ||
                (bridgeUrl ? `${bridgeUrl.replace(/\/+$/, '')}/adminpanel/` : 'https://hnmo.au')
              }
              target="_blank"
              rel="noopener noreferrer"
              className="sm-btn sm-btn-primary"
            >
              🔑 {bi('Mở trang đăng nhập Google trên máy chủ', 'Open Google Sign-In on Host')}
            </a>
          </div>
        </section>
      ) : error ? (
        <PlainErrorAlert error={error} onRetry={() => void onRefreshLinks()} />
      ) : null}

      {!selectedLink && orphanBackups.length > 0 && (
        <section className="sm-card" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          <strong style={{ fontSize: 15 }}>
            🗂 {bi('Bản sao lưu mã hóa từ máy cũ đã gỡ khỏi HVR', 'Encrypted copies from removed HNMO computers')}
          </strong>
          <div className="dktx-hint">
            {bi(
              'Khóa cần dùng: khóa khôi phục mà bạn đã cất riêng khi bật sao lưu mã hóa. Không có khóa này thì không ai mở được bản sao, kể cả HVR.',
              'Key needed: the recovery key you saved separately when enabling encrypted backup. Without this key nobody can open the copy, not even HVR.',
            )}
          </div>
          {orphanBackups.map((b) => {
            const sizeText =
              b.sizeBytes < 1024 * 1024
                ? `${Math.max(1, Math.round(b.sizeBytes / 1024))} KB`
                : `${(b.sizeBytes / (1024 * 1024)).toFixed(2)} MB`;
            return (
              <div
                key={b.id}
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  gap: 8,
                  flexWrap: 'wrap',
                  padding: '6px 8px',
                  borderRadius: 8,
                  border: '1px solid var(--dktx-border)',
                }}
              >
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div className="dktx-mono" style={{ overflow: 'hidden', textOverflow: 'ellipsis', fontSize: 12 }}>
                    {b.fileName}
                  </div>
                  <div className="dktx-hint">
                    {b.instanceName ? `${b.instanceName} · ` : ''}
                    {formatShortTimestamp(b.createdUtc, lang)} · {sizeText}
                    {b.keyId ? ` · ${bi('Khóa', 'Key')}: ${b.keyId}` : ''}
                  </div>
                </div>
                {isAdmin && (
                  <a
                    href={api.getEncryptedHnmoBackupDownloadUrl(b.instanceId, b.id)}
                    download={b.fileName}
                    className="sm-chip-btn"
                  >
                    ⬇ {bi('Tải về', 'Download')}
                  </a>
                )}
              </div>
            );
          })}
        </section>
      )}

      {/* Auto-detected HNMO on This PC or Tailscale Mesh */}
      {(localHnmo?.found || (discovery?.hnmoEndpoints?.length ?? 0) > 0) && (
        <section className="sm-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
            <strong style={{ fontSize: 15 }}>
              ✨ {bi('Đã tự nhận máy chủ HNMO', 'Auto-Detected HNMO Servers')}
            </strong>
            <button
              type="button"
              className="sm-chip-btn"
              disabled={discovering}
              onClick={() => void onScanNetwork()}
            >
              {discovering ? '…' : bi('↻ Quét lại', '↻ Re-scan')}
            </button>
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
            {localHnmo?.found && (localHnmo.bridgeUrl || localHnmo.bridgeUrls?.[0]) && (
              <button
                type="button"
                className="sm-chip-btn active"
                onClick={() => {
                  const u = localHnmo.bridgeUrl ?? localHnmo.bridgeUrls?.[0] ?? '';
                  if (u) setBridgeUrl(u);
                }}
              >
                🖥 {bi('Máy này (Local HNMO)', 'This PC (Local HNMO)')}
              </button>
            )}
            {discovery?.hnmoEndpoints?.map((ep) => (
              <button
                key={ep.url}
                type="button"
                className="sm-chip-btn"
                onClick={() => setBridgeUrl(ep.url)}
              >
                🌐 {ep.peerName || ep.host || ep.url}
              </button>
            ))}
          </div>
          {localHnmo?.found && localHnmo.adminUrl && (
            <div>
              <a
                href={localHnmo.adminUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="sm-btn sm-btn-primary"
              >
                🌐 {bi('Mở Trang Quản Trị HNMO trên Máy này', 'Open Local HNMO Admin Panel')}
              </a>
            </div>
          )}
        </section>
      )}

      {instances.length === 0 ? (
        <section className="sm-card">
          <h2 style={{ margin: 0, fontSize: 16 }}>
            {bi('🔑 Ghép nối với máy chủ HNMO', '🔑 Pair with your HNMO server')}
          </h2>
          <p className="sm-page-desc" style={{ marginTop: 0 }}>
            {bi(
              'Chưa cần thêm máy nào trước. Nhập địa chỉ và mã ghép nối, HVR sẽ tự thêm máy chủ này với đúng tên của nó.',
              'No machine needed first. Enter the address and the pairing code and HVR adds this server under its own name.',
            )}
          </p>
          {pairFormBody}
          {onNavigate && (
            <div className="dktx-hint" style={{ display: 'flex', flexWrap: 'wrap', gap: 6, alignItems: 'center' }}>
              <span>{bi('Máy chủ nằm trên Oracle?', 'Server runs on Oracle?')}</span>
              <button
                type="button"
                className="sm-chip-btn"
                onClick={() => onNavigate('accounts', 'add')}
              >
                {bi('Thêm tài khoản Oracle', 'Add an Oracle account')}
              </button>
            </div>
          )}
        </section>
      ) : (
        <>
          {instances.length > 1 && (
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
              {instances.map((inst) => (
                <button
                  key={inst.id}
                  type="button"
                  className={`sm-chip-btn${inst.id === selectedInstance?.id ? ' active' : ''}`}
                  onClick={() => onSelectInstance(inst.id)}
                >
                  {inst.displayName}
                </button>
              ))}
            </div>
          )}

          {/* Status Summary + 4 Realms when paired/linked */}
          {selectedLink && selectedInstance && (
            <>
              <section className="sm-card">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                  <div>
                    <strong style={{ fontSize: 16.5 }}>{selectedInstance.displayName}</strong>
                    <div className="dktx-hint">
                      🔐 {bi('Thiết bị ghép:', 'Paired device:')}{' '}
                      <strong>{selectedLink.pairedDeviceName ?? 'HVR'}</strong> (
                      {selectedLink.pairedRole ?? 'Operator'})
                    </div>
                  </div>
                  {(() => {
                    const connState = formatHnmoConnectionState(selectedLink, status, lang, browserOffline);
                    return (
                      <span className={`dktx-badge ${connState.kind === 'ok' ? 'dktx-badge-ok' : 'dktx-badge-warn'}`}>
                        {connState.kind === 'ok'
                          ? bi('🟢 Bình thường', '🟢 Online')
                          : connState.kind === 'stopped'
                            ? bi('⏸ HNMO đang tắt', '⏸ HNMO is off')
                            : connState.kind === 'unreachable'
                              ? bi('⚠ Không kết nối được', '⚠ Cannot connect')
                              : bi('Chờ đồng bộ', 'Not synced')}
                      </span>
                    );
                  })()}
                </div>
                {(() => {
                  const connState = formatHnmoConnectionState(selectedLink, status, lang, browserOffline);
                  if (connState.kind !== 'stopped' && connState.kind !== 'unreachable') return null;
                  return <div className="dktx-hint">{connState.detailReason}</div>;
                })()}

                {selectedLink.rePairRequired && (
                  <div className="dktx-alert-banner dktx-alert-warning" role="alert">
                    <div>
                      <strong>{bi('Cần ghép nối lại thiết bị HNMO:', 'HNMO Re-pair Needed:')}</strong>{' '}
                      <span>
                        {selectedLink.rePairReason ||
                          bi(
                            'Liên kết cũ hoặc địa chỉ Bridge đã thay đổi. Vui lòng tạo mã ghép nối 1 lần mới ở mục bên dưới.',
                            'Legacy link or Bridge URL changed. Generate a new one-time pairing code below.',
                          )}
                      </span>
                    </div>
                  </div>
                )}

                {(() => {
                  const crashDisplay = getCrashRecoveryDisplay(selectedLink);
                  const connState = formatHnmoConnectionState(selectedLink, status, lang, browserOffline);
                  if (crashDisplay.bridgeOffline) {
                    return (
                      <div className="dktx-alert-banner dktx-alert-danger" role="alert">
                        <div>
                          <strong>
                            ⚠{' '}
                            {connState.kind === 'stopped'
                              ? bi('HNMO đang tắt trên máy chủ', 'HNMO is off on the host')
                              : bi('Không kết nối được tới HNMO', 'Cannot connect to HNMO')}
                          </strong>
                          <div style={{ marginTop: 4 }}>
                            {connState.kind === 'stopped'
                              ? bi(
                                  'HVR vẫn kết nối được tới máy chủ nhưng cổng HNMO chưa mở. Hãy mở HNMO trực tiếp trên máy chủ.',
                                  'HVR reached the host, but the HNMO port is closed. Start HNMO directly on the host machine.',
                                )
                              : connState.detailReason}
                          </div>
                        </div>
                      </div>
                    );
                  }
                  if (!status?.crashState?.crashed) return null;
                  return (
                    <div className="dktx-alert-banner dktx-alert-danger" role="alert" style={{ flexDirection: 'column', alignItems: 'stretch', gap: 8 }}>
                      <div>
                        <strong>💥 {bi('HNMO vừa bị dừng đột ngột', 'HNMO Stopped Unexpectedly')}</strong>
                        <div style={{ marginTop: 4 }}>
                          {bi(
                            'Máy chủ game vừa tắt bất ngờ — bấm "Bật lại HNMO ngay" để chạy lại.',
                            'The game server stopped unexpectedly — click "Start HNMO" to bring it back up.',
                          )}
                        </div>
                        {(status.crashState.reasonCode || crashDisplay.messageEn || crashDisplay.messageVi || status.crashState.stoppedAtUtc) && (
                          <details style={{ marginTop: 6 }}>
                            <summary className="dktx-hint" style={{ cursor: 'pointer' }}>
                              {bi('Chi tiết', 'Details')}
                            </summary>
                            <div className="dktx-hint" style={{ marginTop: 4 }}>
                              {lang === 'vi' ? crashDisplay.messageVi : crashDisplay.messageEn}
                              {status.crashState.reasonCode ? ` (${status.crashState.reasonCode})` : ''}
                              {status.crashState.stoppedAtUtc ? ` · ${formatShortTimestamp(status.crashState.stoppedAtUtc, lang)}` : ''}
                            </div>
                          </details>
                        )}
                      </div>
                      {canSafe && crashDisplay.showStartButton && (
                        <button
                          type="button"
                          className="sm-btn sm-btn-primary"
                          onClick={() => {
                            setStepUpErr(null);
                            setPendingAction({
                              kind: 'command',
                              action: 'host:start',
                              payload: { confirm: true },
                              title: bi('Khởi động lại HNMO ngay', 'Start HNMO Now'),
                              description: bi(
                                'Bật lại các tiến trình HNMO sau sự cố.',
                                'Start HNMO processes back up after the crash.',
                              ),
                              confirmLabel: bi('Bật HNMO', 'Start HNMO'),
                            });
                          }}
                        >
                          ▶ {bi('Bật lại HNMO ngay', 'Start HNMO')}
                        </button>
                      )}
                    </div>
                  );
                })()}

                {status?.faults && status.faults.length > 0 && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                    <strong style={{ fontSize: 13.5 }}>
                      ⚠ {bi('Chẩn đoán lỗi trên máy chủ HNMO:', 'HNMO Host Diagnostics:')}
                    </strong>
                    {status.faults.map((fault, idx) => (
                      <div
                        key={`${fault.code}-${idx}`}
                        className={`dktx-alert-banner ${fault.severity === 'error' ? 'dktx-alert-danger' : 'dktx-alert-warning'}`}
                        style={{ flexDirection: 'column', alignItems: 'flex-start', gap: 4 }}
                      >
                        <div>
                          {lang === 'vi'
                            ? (fault.fixVi || fault.messageVi)
                            : (fault.fixEn || fault.messageEn)}
                        </div>
                        <details>
                          <summary className="dktx-hint" style={{ cursor: 'pointer' }}>
                            {bi('Chi tiết', 'Details')}
                          </summary>
                          <div className="dktx-hint" style={{ marginTop: 2 }}>
                            {lang === 'vi' ? fault.messageVi : fault.messageEn}{' '}
                            <span className="dktx-mono">
                              ({fault.reasonCode || fault.code}{fault.target ? ` · ${fault.target}` : ''})
                            </span>
                          </div>
                        </details>
                      </div>
                    ))}
                  </div>
                )}

                {/* Host Window Pills */}
                {(status?.maintenance || status?.weekendBoost || scheduled?.active) && (
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                    {status?.maintenance && (
                      <span className="dktx-badge dktx-badge-warn">🛡 {bi('Đang bảo trì', 'Maintenance ON')}</span>
                    )}
                    {status?.weekendBoost && (
                      <span className="dktx-badge dktx-badge-info">⚡ {bi('Đang bật x2 Cuối tuần', 'Weekend Boost ON')}</span>
                    )}
                    {scheduled?.active && (
                      <span className="dktx-badge dktx-badge-danger">
                        ⏳ {bi('Sắp khởi động lại:', 'Restart countdown:')} {scheduled.minutes ?? '?'}m
                      </span>
                    )}
                  </div>
                )}

                {(() => {
                  const connState = formatHnmoConnectionState(selectedLink, status, lang, browserOffline);
                  return (
                      <div className="sm-stat-strip">
                        <div className="sm-stat-box">
                          <div className="sm-stat-label">{bi('Người chơi online', 'Players online')}</div>
                          <div
                            className="sm-stat-val"
                            style={connState.kind === 'ok' && typeof status?.totalOnlinePlayers === 'number' ? undefined : { fontSize: 13.5 }}
                          >
                            {connState.kind === 'ok' && typeof status?.totalOnlinePlayers === 'number'
                              ? status.totalOnlinePlayers
                              : connState.shortLabel}
                          </div>
                        </div>
                        <div className="sm-stat-box">
                          <div className="sm-stat-label">{bi('Phiên bản & Sao lưu', 'Version & Backup')}</div>
                          <div className="sm-stat-val" style={{ fontSize: 13.5 }}>
                            {status?.version || status?.lastBackupUtc
                              ? (() => {
                                  const ver = status?.version ? `v${status.version}` : bi('Chưa rõ bản', 'Version unknown');
                                  const ts = status?.lastBackupUtc
                                    ? formatShortTimestamp(status.lastBackupUtc, lang)
                                    : bi('Chưa có sao lưu', 'No backup yet');
                                  return connState.kind === 'ok'
                                    ? `${ver} · ${ts}`
                                    : bi(`lần cuối biết được: ${ver} · ${ts}`, `last known: ${ver} · ${ts}`);
                                })()
                              : connState.shortLabel}
                          </div>
                        </div>
                      </div>
                  );
                })()}

                {/* 4 Canonical Realms */}
                <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  <strong style={{ fontSize: 13.5 }}>
                    {bi('4 season của HNMO:', '4 HNMO Seasons:')}
                  </strong>
                  {CANONICAL_REALMS.map((realm) => {
                    const info = realmsByKey.get(realm.key);
                    const connState = formatHnmoConnectionState(selectedLink, status, lang, browserOffline);
                    const isUnknown = connState.kind === 'unknown' && !info;
                    const isOfflineOrStopped = connState.kind === 'stopped' || connState.kind === 'unreachable';
                    const running = !isOfflineOrStopped && !isUnknown && Boolean(info?.running);
                    const enabled = info ? info.enabled : true;
                    return (
                      <div
                        key={realm.key}
                        className="sm-realm-row"
                      >
                        <div className="sm-realm-info">
                          <div style={{ fontWeight: 700, fontSize: 14 }}>{info?.name ?? realm.label}</div>
                          <div className="dktx-hint">
                            {isUnknown
                              ? bi('Chưa biết', 'Unknown')
                              : connState.kind === 'unreachable'
                                ? bi('⚠ Không kết nối được', '⚠ Cannot connect')
                                : connState.kind === 'stopped'
                                  ? bi('⏸ HNMO đang tắt', '⏸ HNMO is off')
                                  : enabled
                                    ? running
                                      ? bi(`🟢 Đang chạy · ${info?.onlinePlayers ?? 0} người chơi`, `🟢 Running · ${info?.onlinePlayers ?? 0} online`)
                                      : bi('⏸ Đang tắt', '⏸ Stopped')
                                    : bi('Đang tắt cấu hình', 'Disabled')}
                          </div>
                        </div>
                        {canSafe && !isOfflineOrStopped && !isUnknown && (
                          <div className="sm-realm-actions">
                            {typeof info?.visible === 'boolean' && (
                            <button
                              type="button"
                              role="switch"
                              aria-checked={info.visible}
                              className={`sm-switch-btn${info.visible ? ' is-on' : ''}`}
                              onClick={() => {
                                const nextVisible = !info.visible;
                                setStepUpErr(null);
                                setPendingAction({
                                  kind: 'command',
                                  action: 'set-season-visibility',
                                  season: realm.key,
                                  payload: { visible: nextVisible },
                                  title: nextVisible
                                    ? `${bi('Hiện season', 'Show season')} ${realm.label}`
                                    : `${bi('Ẩn season', 'Hide season')} ${realm.label}`,
                                  description: bi(
                                    'Thay đổi hiển thị season này trên launcher HNMO.',
                                    'Toggle whether this season appears in the HNMO launcher.',
                                  ),
                                  confirmLabel: nextVisible ? bi('Hiện season', 'Show') : bi('Ẩn season', 'Hide'),
                                });
                              }}
                            >
                              <span className="sm-switch-track" aria-hidden="true">
                                <span className="sm-switch-thumb" />
                              </span>
                              <span>{info.visible ? bi('Đang hiện', 'Shown') : bi('Đang ẩn', 'Hidden')}</span>
                            </button>
                            )}
                            {enabled && (
                              <button
                                type="button"
                                className="sm-chip-btn"
                                onClick={() => {
                                  setStepUpErr(null);
                                  setPendingAction({
                                    kind: 'command',
                                    action: running ? 'restart' : 'start',
                                    season: realm.key,
                                    title: `${running ? bi('Khởi động lại season', 'Restart season') : bi('Mở season', 'Start season')} ${realm.label}`,
                                    description: bi(
                                      'Xác nhận để điều khiển riêng season này.',
                                      'Confirm to control this game season.',
                                    ),
                                    impactWarning: running
                                      ? bi(`Người chơi đang trong ${realm.label} sẽ bị ngắt kết nối tạm thời.`, `Players in ${realm.label} will reconnect briefly.`)
                                      : null,
                                    confirmLabel: running ? bi('Khởi động lại season', 'Restart') : bi('Mở season', 'Start'),
                                  });
                                }}
                              >
                                {running ? bi('🔄 Khởi động lại', '🔄 Restart') : bi('▶ Mở season', '▶ Start')}
                              </button>
                            )}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>

                {/* Primary HNMO Actions */}
                {(() => {
                  const hnmoConn = formatHnmoConnectionState(selectedLink, status, lang, browserOffline);
                  const actionsDisabled = hnmoConn.kind === 'stopped' || hnmoConn.kind === 'unreachable';
                  if (!actionsDisabled) return null;
                  return (
                    <div className="dktx-hint" style={{ fontSize: 12.5 }}>
                      {hnmoConn.kind === 'stopped'
                        ? bi(
                            'Các nút điều khiển đang tạm khóa vì HNMO đang tắt.',
                            'Controls are disabled while HNMO is off.',
                          )
                        : bi(
                            'Các nút điều khiển đang tạm khóa vì không kết nối được tới HNMO.',
                            'Controls are disabled while HNMO is unreachable.',
                          )}
                    </div>
                  );
                })()}
                <div className="sm-btn-grid-2">
                  {status?.adminUrl && (
                    <a
                      href={status.adminUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="sm-btn sm-btn-primary"
                    >
                      🌐 {bi('Mở Trang Quản Trị HNMO (Đăng nhập riêng)', 'Open HNMO Admin Panel (Own Login)')}
                    </a>
                  )}
                  {canSafe && (
                    <button
                      type="button"
                      className="sm-btn"
                      disabled={(() => {
                        const c = formatHnmoConnectionState(selectedLink, status, lang, browserOffline);
                        return c.kind === 'stopped' || c.kind === 'unreachable';
                      })()}
                      onClick={() => {
                        setStepUpErr(null);
                        setPendingAction({
                          kind: 'backup',
                          title: bi('Sao lưu toàn bộ HNMO', 'Backup HNMO Now'),
                          description: bi(
                            'Tạo ngay 1 bản sao lưu đầy đủ dữ liệu và database HNMO.',
                            'Create a fresh full HNMO files + database backup.',
                          ),
                          confirmLabel: bi('Sao lưu ngay', 'Backup now'),
                        });
                      }}
                    >
                      💾 {bi('Sao lưu ngay', 'Backup now')}
                    </button>
                  )}
                </div>

                <div className="sm-btn-grid-2">
                  <button
                    type="button"
                    className="sm-btn"
                    disabled={(() => {
                      const c = formatHnmoConnectionState(selectedLink, status, lang, browserOffline);
                      return c.kind === 'stopped' || c.kind === 'unreachable';
                    })()}
                    onClick={() => void handleLoadPlayers()}
                  >
                    👥 {showPlayers ? bi('Ẩn người chơi', 'Hide players') : bi('Xem người chơi', 'View players')}
                  </button>
                  <button
                    type="button"
                    className="sm-btn"
                    disabled={(() => {
                      const c = formatHnmoConnectionState(selectedLink, status, lang, browserOffline);
                      return c.kind === 'stopped' || c.kind === 'unreachable';
                    })()}
                    onClick={() => void handleLoadBackups()}
                  >
                    📦 {showBackups ? bi('Ẩn danh sách sao lưu', 'Hide backups') : bi('Danh sách sao lưu', 'Backups list')}
                  </button>
                </div>

                {showPlayers && (
                  <div className="sm-power-box">
                    <strong style={{ fontSize: 13 }}>
                      {bi('Người chơi đang online:', 'Currently online:')}
                    </strong>
                    {loadingPlayers ? (
                      <div className="dktx-hint">{bi('Đang tải…', 'Loading…')}</div>
                    ) : !players || players.length === 0 ? (
                      <div className="dktx-hint">{bi('Hiện không có ai đang online.', 'No players online.')}</div>
                    ) : (
                      <ul className="sm-checklist">
                        {players.slice(0, 30).map((p, idx) => (
                          <li key={`${p.realm ?? 'realm'}-${p.name}-${idx}`}>
                            <strong>{p.name}</strong> ({(p.realm ?? (p as { season?: string }).season ?? '—').toUpperCase()} · {p.map || '—'})
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                )}

                {showBackups && (
                  <div className="sm-power-box">
                    <strong style={{ fontSize: 13 }}>
                      {bi('Các bản sao lưu HNMO:', 'HNMO Backups:')}
                    </strong>
                    {loadingBackups ? (
                      <div className="dktx-hint">{bi('Đang tải…', 'Loading…')}</div>
                    ) : !v2Backups || v2Backups.length === 0 ? (
                      <div className="dktx-hint">{bi('Chưa có file sao lưu nào.', 'No backups yet.')}</div>
                    ) : (
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                        {v2Backups.slice(0, 8).map((b) => (
                          <div
                            key={b.fileName}
                            style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}
                          >
                            <div style={{ minWidth: 0 }}>
                              <div className="dktx-mono" style={{ fontSize: 12, overflow: 'hidden', textOverflow: 'ellipsis' }}>
                                {b.fileName}
                              </div>
                              <div className="dktx-hint">{formatShortTimestamp(b.createdUtc, lang)}</div>
                            </div>
                            {isAdmin && (
                              <button
                                type="button"
                                className="sm-chip-btn"
                                onClick={() => {
                                  setStepUpErr(null);
                                  setPendingAction({
                                    kind: 'download_backup',
                                    fileName: b.fileName,
                                    title: bi('Tải bản sao lưu về máy', 'Download backup'),
                                    description: `File: ${b.fileName}`,
                                    confirmLabel: bi('Tải về', 'Download'),
                                  });
                                }}
                              >
                                ⬇ {bi('Tải', 'Save')}
                              </button>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}

                {isAdmin && (
                  <div className="sm-power-box" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                    <div className="sm-btn-grid-2">
                      <button
                        type="button"
                        className="sm-btn"
                        disabled={
                          Boolean(hnmoUpdateInfo?.unsupported) ||
                          Boolean(hnmoUpdateInfo && !hnmoUpdateInfo.available) ||
                          Boolean(hnmoUpdateProgress?.active && !hnmoUpdateProgress.done && !hnmoUpdateProgress.failed) ||
                          (() => {
                            const c = formatHnmoConnectionState(selectedLink, status, lang, browserOffline);
                            return c.kind === 'stopped' || c.kind === 'unreachable';
                          })()
                        }
                        style={
                          hnmoUpdateInfo?.available && !hnmoUpdateInfo.unsupported
                            ? {
                                borderColor: 'var(--accent)',
                                color: 'var(--accent)',
                                background: 'var(--accent-soft, rgba(158, 214, 174, 0.14))',
                              }
                            : hnmoUpdateInfo?.unsupported || (hnmoUpdateInfo && !hnmoUpdateInfo.available)
                              ? { opacity: 0.72, cursor: 'default' }
                              : undefined
                        }
                        onClick={() => {
                          if (!hnmoUpdateInfo?.available || !hnmoUpdateInfo.targetVersion) {
                            void runHnmoUpdateCheck(selectedInstance.id, true);
                            return;
                          }
                          setStepUpErr(null);
                          setHnmoUpdateRefusal(null);
                          const notes =
                            lang === 'vi'
                              ? hnmoUpdateInfo.notesVi || hnmoUpdateInfo.notesEn
                              : hnmoUpdateInfo.notesEn || hnmoUpdateInfo.notesVi;
                          setPendingAction({
                            kind: 'command',
                            action: 'update',
                            payload: {
                              confirm: true,
                              targetVersion: hnmoUpdateInfo.targetVersion,
                            },
                            title: bi(
                              `Cập nhật HNMO từ ${hnmoUpdateInfo.currentVersion} lên ${hnmoUpdateInfo.targetVersion}`,
                              `Update HNMO from ${hnmoUpdateInfo.currentVersion} to ${hnmoUpdateInfo.targetVersion}`,
                            ),
                            description:
                              notes ||
                              bi(
                                'Áp dụng bản phát hành HNMO đã ký Ed25519.',
                                'Apply signed HNMO release update safely.',
                              ),
                            impactWarning: bi(
                              'Tất cả người chơi sẽ bị ngắt kết nối khoảng 2 phút trong lúc HNMO cập nhật và khởi động lại.',
                              'All players will be disconnected for about two minutes while HNMO updates and restarts.',
                            ),
                            requiredTargetName: selectedInstance.displayName,
                            confirmLabel: bi(
                              `Cập nhật lên ${hnmoUpdateInfo.targetVersion}`,
                              `Update to ${hnmoUpdateInfo.targetVersion}`,
                            ),
                          });
                        }}
                      >
                        {hnmoUpdateInfo?.available && !hnmoUpdateInfo.unsupported
                          ? bi(
                              `⬆ Cập nhật HNMO (${hnmoUpdateInfo.targetVersion})`,
                              `⬆ Update HNMO (${hnmoUpdateInfo.targetVersion})`,
                            )
                          : hnmoUpdateInfo && !hnmoUpdateInfo.available && !hnmoUpdateInfo.unsupported
                            ? bi('✓ HNMO đã mới nhất', '✓ HNMO is up to date')
                            : bi('⬆ Cập nhật HNMO', '⬆ Update HNMO')}
                      </button>

                      <button
                        type="button"
                        className="sm-btn"
                        disabled={(() => {
                          const c = formatHnmoConnectionState(selectedLink, status, lang, browserOffline);
                          return c.kind === 'stopped' || c.kind === 'unreachable';
                        })()}
                        onClick={() => {
                          setStepUpErr(null);
                          setPendingAction({
                            kind: 'command',
                            action: 'host:restart',
                            title: bi('Khởi động lại toàn bộ HNMO', 'Restart whole HNMO'),
                            description: bi(
                              'Khởi động lại cả 4 season và dịch vụ HNMO. Cần gõ đúng tên máy để xác nhận.',
                              'Restarts all HNMO processes cleanly. Requires typing the machine name.',
                            ),
                            impactWarning: bi(
                              'Tất cả người chơi ở cả 4 season sẽ bị ngắt kết nối tạm thời!',
                              'All online players across all 4 realms will be disconnected temporarily!',
                            ),
                            requiredTargetName: selectedInstance.displayName,
                            confirmLabel: bi('Khởi động lại toàn bộ', 'Restart HNMO'),
                          });
                        }}
                      >
                        🔄 {bi('Khởi động lại HNMO', 'Restart all HNMO')}
                      </button>
                    </div>

                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <span className="dktx-hint" style={{ fontSize: 12.5 }}>
                        {hnmoUpdateChecking
                          ? bi('Đang kiểm tra bản mới...', 'Checking for updates...')
                          : formatHnmoUpdateAvailabilityLabel(hnmoUpdateInfo, lang)}
                      </span>
                      <button
                        type="button"
                        className="dktx-btn dktx-btn-ghost dktx-btn-sm"
                        disabled={
                          hnmoUpdateChecking ||
                          (() => {
                            const c = formatHnmoConnectionState(selectedLink, status, lang, browserOffline);
                            return c.kind === 'stopped' || c.kind === 'unreachable';
                          })()
                        }
                        onClick={() => void runHnmoUpdateCheck(selectedInstance.id, true)}
                      >
                        ↻ {bi('Kiểm tra', 'Check')}
                      </button>
                    </div>

                    {hnmoUpdateCheckError && (
                      <div className="dktx-alert dktx-alert-warn" role="alert" style={{ fontSize: 13 }}>
                        {hnmoUpdateCheckError}
                      </div>
                    )}

                    {hnmoUpdateRefusal && (
                      <div className="dktx-alert dktx-alert-warn" role="alert" style={{ fontSize: 13 }}>
                        {hnmoUpdateRefusal}
                      </div>
                    )}

                    {hnmoUpdateProgress && hnmoUpdateProgress.instanceId === selectedInstance.id && (
                      <div
                        style={{
                          padding: '10px 12px',
                          borderRadius: 10,
                          background: 'var(--bg-surface-elevated)',
                          border: `1px solid ${hnmoUpdateProgress.failed ? 'var(--danger)' : 'var(--border-subtle)'}`,
                          display: 'flex',
                          flexDirection: 'column',
                          gap: 6,
                        }}
                      >
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: 13 }}>
                          <strong style={hnmoUpdateProgress.failed ? { color: 'var(--danger)' } : undefined}>
                            {hnmoUpdateProgress.done
                              ? bi(
                                  `✓ Hoàn tất — Đang chạy HNMO ${hnmoUpdateProgress.runningVersion ?? hnmoUpdateProgress.targetVersion}`,
                                  `✓ Done — Running HNMO ${hnmoUpdateProgress.runningVersion ?? hnmoUpdateProgress.targetVersion}`,
                                )
                              : hnmoUpdateProgress.failed
                                ? bi('✕ Cập nhật HNMO thất bại', '✕ HNMO update failed')
                                : `${bi('Đang cập nhật', 'Updating')} (${formatHnmoUpdateStateLabel(hnmoUpdateProgress.state, lang)})`}
                          </strong>
                          <span>{hnmoUpdateProgress.percent}%</span>
                        </div>
                        <div
                          style={{
                            height: 6,
                            borderRadius: 999,
                            background: 'var(--border-subtle)',
                            overflow: 'hidden',
                          }}
                        >
                          <div
                            style={{
                              height: '100%',
                              width: `${Math.max(0, Math.min(100, hnmoUpdateProgress.percent))}%`,
                              background: hnmoUpdateProgress.failed ? 'var(--danger)' : 'var(--accent)',
                              transition: 'width 0.25s ease',
                            }}
                          />
                        </div>
                        {hnmoUpdateProgress.message && (
                          <div className="dktx-hint" style={{ fontSize: 12.5 }}>
                            {hnmoUpdateProgress.message}
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                )}

                {isAdmin && (
                  <button
                    type="button"
                    className="sm-btn sm-btn-danger"
                    disabled={(() => {
                      const c = formatHnmoConnectionState(selectedLink, status, lang, browserOffline);
                      return c.kind === 'stopped' || c.kind === 'unreachable';
                    })()}
                    onClick={() => {
                      setStepUpErr(null);
                      setPendingAction({
                        kind: 'command',
                        action: 'emergency-lock',
                        title: bi('Khóa khẩn cấp HNMO', 'Emergency Lock HNMO'),
                        description: bi(
                          'Bật chế độ bảo trì và dừng toàn bộ season ngay (giữ database an toàn).',
                          'Turns on maintenance mode and stops all game realms while keeping the database safe.',
                        ),
                        impactWarning: bi(
                          'Thao tác khẩn cấp: ngắt toàn bộ người chơi ngay lập tức!',
                          'Emergency action: stops game traffic immediately!',
                        ),
                        requiredTargetName: selectedInstance.displayName,
                        confirmLabel: bi('Xác nhận Khóa khẩn cấp', 'Confirm Emergency Lock'),
                      });
                    }}
                  >
                    🔒 {bi('Khóa khẩn cấp (dừng tất cả season)', 'Emergency Lock')}
                  </button>
                )}

                {/* Nightly Encrypted Backup to Paired Machine (Keep Last 7) */}
                <CollapsibleBlock
                  storageKey={`hnmo-enc-backup-${selectedInstance.id}`}
                  summary={`🔐 ${bi('Sao lưu mã hóa hằng đêm (giữ 7 bản)', 'Nightly Encrypted Backup (keep 7)')}`}
                >
                  <div className="sm-power-box" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                    {(() => {
                      const c = formatHnmoConnectionState(selectedLink, status, lang, browserOffline);
                      if (c.kind === 'ok' && !selectedLink.encryptedBackup?.recoveryKeyConfirmedAt) {
                        return (
                          <div className="dktx-alert-banner dktx-alert-warning" style={{ marginBottom: 0 }}>
                            ⚠{' '}
                            {bi(
                              'Hãy lưu khóa khôi phục trong HNMO trên máy chủ đó trước khi cần dùng.',
                              'Save the recovery key in HNMO on that host before you ever need it.',
                            )}
                          </div>
                        );
                      }
                      return null;
                    })()}
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                      <strong style={{ fontSize: 13.5 }}>
                        {bi('Trạng thái mỗi đêm', 'Nightly status')}
                      </strong>
                      {isAdmin && (
                        <button
                          type="button"
                          role="switch"
                          aria-checked={selectedLink.encryptedBackup?.nightlyEnabled !== false}
                          className={`sm-switch-btn${selectedLink.encryptedBackup?.nightlyEnabled !== false ? ' is-on' : ''}`}
                          disabled={encBackupBusy}
                          onClick={() => void handleToggleNightlyEncryptedBackup()}
                        >
                          <span className="sm-switch-track" aria-hidden="true">
                            <span className="sm-switch-thumb" />
                          </span>
                          <span>
                            {selectedLink.encryptedBackup?.nightlyEnabled !== false
                              ? bi('Mỗi đêm: Bật', 'Nightly: On')
                              : bi('Mỗi đêm: Tắt', 'Nightly: Off')}
                          </span>
                        </button>
                      )}
                    </div>
                  <div className="dktx-hint">
                    {bi('Bản mã hóa gần nhất:', 'Last encrypted copy:')}{' '}
                    <strong>
                      {selectedLink.encryptedBackup?.lastBackupAt
                        ? `${formatShortTimestamp(selectedLink.encryptedBackup.lastBackupAt, lang)} (${formatRelativeAge(selectedLink.encryptedBackup.lastBackupAt, lang) ?? ''})`
                        : bi('Chưa có', 'None yet')}
                    </strong>{' '}
                    · {selectedLink.encryptedBackup?.retainedCount ?? 0}/7 ·{' '}
                    {selectedLink.encryptedBackup?.recoveryKeyConfirmedAt
                      ? bi('✓ HNMO báo đã lưu khóa khôi phục', '✓ HNMO reports recovery key saved')
                      : bi('⚠ Hãy lưu khóa khôi phục trong HNMO trên máy chủ đó', '⚠ Save the recovery key in HNMO on that computer')}
                  </div>
                  <div className="dktx-hint">
                    🔒 {bi('HVR không giữ khóa giải mã — khóa chỉ nằm trên máy chủ HNMO.', 'HVR never holds the decryption key — it stays on the HNMO server only.')}
                  </div>
                  {selectedLink.encryptedBackup?.lastError && (
                    <div className="dktx-alert-banner dktx-alert-warning" style={{ flexDirection: 'column', alignItems: 'flex-start', gap: 4 }}>
                      <div>{translateEncryptedBackupError(selectedLink.encryptedBackup.lastError, lang)}</div>
                      {selectedLink.encryptedBackup?.lastBackupAt && (
                        <div className="dktx-hint">
                          {bi(
                            `Chưa có bản mới từ: ${formatShortTimestamp(selectedLink.encryptedBackup.lastBackupAt, lang)}`,
                            `No new copy since: ${formatShortTimestamp(selectedLink.encryptedBackup.lastBackupAt, lang)}`,
                          )}
                        </div>
                      )}
                      <details style={{ fontSize: 11.5 }}>
                        <summary className="dktx-hint" style={{ cursor: 'pointer' }}>
                          {bi('Chi tiết', 'Details')}
                        </summary>
                        <div className="dktx-hint dktx-mono" style={{ marginTop: 2, wordBreak: 'break-word' }}>
                          {selectedLink.encryptedBackup.lastError}
                        </div>
                      </details>
                    </div>
                  )}
                  <div className="sm-btn-grid-2">
                    {canSafe && (
                      <button
                        type="button"
                        className="sm-btn"
                        disabled={
                          encBackupBusy ||
                          (() => {
                            const c = formatHnmoConnectionState(selectedLink, status, lang, browserOffline);
                            return c.kind === 'stopped' || c.kind === 'unreachable';
                          })()
                        }
                        onClick={() => void handleTriggerEncryptedBackup()}
                      >
                        🔐 {encBackupBusy ? '…' : bi('Sao lưu mã hóa ngay', 'Encrypted backup now')}
                      </button>
                    )}
                    <button
                      type="button"
                      className="sm-btn"
                      onClick={() => {
                        if (encBackups) {
                          setEncBackups(null);
                        } else if (selectedInstance) {
                          void api.listEncryptedHnmoBackups(selectedInstance.id).then((r) => setEncBackups(r.backups));
                        }
                      }}
                    >
                      🗂 {encBackups ? bi('Ẩn 7 bản mã hóa', 'Hide encrypted copies') : bi('Xem các bản mã hóa', 'View encrypted copies')}
                    </button>
                  </div>
                  {encBackups && (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 8, fontSize: 12 }}>
                      <div
                        style={{
                          padding: '8px 10px',
                          borderRadius: 8,
                          border: '1px solid var(--dktx-border)',
                          background: 'rgba(15, 23, 42, 0.35)',
                          display: 'flex',
                          flexDirection: 'column',
                          gap: 4,
                        }}
                      >
                        <strong style={{ fontSize: 12.5 }}>
                          🔑 {bi('Khôi phục khi mất máy HNMO', 'Restore if the HNMO computer is lost')}
                        </strong>
                        <div className="dktx-hint">
                          {bi('Khóa cần dùng:', 'Key needed:')}{' '}
                          <span className="dktx-mono">
                            {selectedLink.encryptedBackup?.keyId ||
                              encBackups[0]?.keyId ||
                              bi('Khóa khôi phục HNMO', 'HNMO recovery key')}
                          </span>{' '}
                          —{' '}
                          {bi(
                            'Khóa khôi phục mà bạn đã cất riêng khi bật sao lưu mã hóa. Không có khóa này thì không ai mở được bản sao, kể cả HVR.',
                            'The recovery key you saved separately when enabling encrypted backup. Without this key nobody can open the copy, not even HVR.',
                          )}
                        </div>
                        <div className="dktx-hint">
                          {bi(
                            'Cách làm: tải file .enc bên dưới về máy mới → cài HNMO → chọn "Khôi phục từ bản sao lưu mã hóa" và nhập khóa.',
                            'Steps: download an .enc file below to your new PC → install HNMO → choose "Restore from encrypted backup" and enter the key.',
                          )}
                        </div>
                      </div>
                      {encBackups.length === 0 ? (
                        <div className="dktx-hint">{bi('Chưa có bản sao lưu mã hóa nào.', 'No encrypted copies yet.')}</div>
                      ) : (
                        encBackups.map((b) => {
                          const sizeText =
                            b.sizeBytes < 1024 * 1024
                              ? `${Math.max(1, Math.round(b.sizeBytes / 1024))} KB`
                              : `${(b.sizeBytes / (1024 * 1024)).toFixed(2)} MB`;
                          return (
                            <div
                              key={b.id}
                              style={{
                                display: 'flex',
                                justifyContent: 'space-between',
                                alignItems: 'center',
                                gap: 8,
                                flexWrap: 'wrap',
                                padding: '6px 8px',
                                borderRadius: 8,
                                border: '1px solid var(--dktx-border)',
                              }}
                            >
                              <div style={{ minWidth: 0, flex: 1 }}>
                                <div className="dktx-mono" style={{ overflow: 'hidden', textOverflow: 'ellipsis' }}>
                                  {b.fileName}
                                </div>
                                <div className="dktx-hint">
                                  {formatShortTimestamp(b.createdUtc, lang)} · {sizeText}
                                  {b.keyId ? ` · ${bi('Khóa', 'Key')}: ${b.keyId}` : ''}
                                </div>
                              </div>
                              {isAdmin && (
                                <a
                                  href={api.getEncryptedHnmoBackupDownloadUrl(selectedInstance.id, b.id)}
                                  download={b.fileName}
                                  className="sm-chip-btn"
                                >
                                  ⬇ {bi('Tải về', 'Download')}
                                </a>
                              )}
                            </div>
                          );
                        })
                      )}
                      {orphanBackups.length > 0 && (
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginTop: 4 }}>
                          <strong style={{ fontSize: 12.5 }}>
                            🗂 {bi('Bản sao lưu từ máy cũ đã gỡ khỏi HVR', 'Copies from removed HNMO computers')}
                          </strong>
                          {orphanBackups.map((b) => {
                            const sizeText =
                              b.sizeBytes < 1024 * 1024
                                ? `${Math.max(1, Math.round(b.sizeBytes / 1024))} KB`
                                : `${(b.sizeBytes / (1024 * 1024)).toFixed(2)} MB`;
                            return (
                              <div
                                key={b.id}
                                style={{
                                  display: 'flex',
                                  justifyContent: 'space-between',
                                  alignItems: 'center',
                                  gap: 8,
                                  flexWrap: 'wrap',
                                  padding: '6px 8px',
                                  borderRadius: 8,
                                  border: '1px solid var(--dktx-border)',
                                }}
                              >
                                <div style={{ minWidth: 0, flex: 1 }}>
                                  <div className="dktx-mono" style={{ overflow: 'hidden', textOverflow: 'ellipsis' }}>
                                    {b.fileName}
                                  </div>
                                  <div className="dktx-hint">
                                    {b.instanceName ? `${b.instanceName} · ` : ''}
                                    {formatShortTimestamp(b.createdUtc, lang)} · {sizeText}
                                    {b.keyId ? ` · ${bi('Khóa', 'Key')}: ${b.keyId}` : ''}
                                  </div>
                                </div>
                                {isAdmin && (
                                  <a
                                    href={api.getEncryptedHnmoBackupDownloadUrl(b.instanceId, b.id)}
                                    download={b.fileName}
                                    className="sm-chip-btn"
                                  >
                                    ⬇ {bi('Tải về', 'Download')}
                                  </a>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  )}
                  </div>
                </CollapsibleBlock>

                {/* Connection Check & Test from Outside */}
                <CollapsibleBlock
                  storageKey={`hnmo-conn-check-${selectedInstance.id}`}
                  summary={`🌐 ${bi('Kiểm tra cổng kết nối HNMO', 'Connection & Port Check')}`}
                >
                  <div className="sm-power-box" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  <div className="sm-btn-grid-2">
                    <button
                      type="button"
                      className="sm-btn"
                      disabled={
                        connCheckBusy ||
                        (() => {
                          const c = formatHnmoConnectionState(selectedLink, status, lang, browserOffline);
                          return c.kind === 'stopped' || c.kind === 'unreachable';
                        })()
                      }
                      onClick={() => void handleRunConnectionCheck('local')}
                    >
                      🔍 {connCheckBusy ? '…' : bi('Kiểm tra trên máy chủ', 'Check local ports')}
                    </button>
                    <button
                      type="button"
                      className="sm-btn"
                      disabled={
                        connCheckBusy ||
                        (() => {
                          const c = formatHnmoConnectionState(selectedLink, status, lang, browserOffline);
                          return c.kind === 'stopped' || c.kind === 'unreachable';
                        })()
                      }
                      onClick={() => void handleRunConnectionCheck('external')}
                    >
                      🌍 {connCheckBusy ? '…' : bi('Kiểm tra từ bên ngoài', 'Test from outside')}
                    </button>
                  </div>
                  {connCheck && (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12.5 }}>
                      {connCheck.tested === false ? (
                        <div className="dktx-alert-banner dktx-alert-warning">
                          {lang === 'vi'
                            ? connCheck.notTestedReasonVi || connCheck.notTestedReason || 'Chưa kiểm tra từ bên ngoài.'
                            : connCheck.notTestedReason || 'Not tested from outside.'}
                        </div>
                      ) : (
                        <>
                          {connCheck.testedFrom && (
                            <div className="dktx-hint">
                              {bi('Kiểm tra từ:', 'Tested from:')} {connCheck.testedFrom}
                              {connCheck.targetHost ? ` (${connCheck.targetHost})` : ''}
                            </div>
                          )}
                          {[connCheck.website, connCheck.webGame, ...(connCheck.clientPorts ?? [])].map((p, idx) => (
                            <div key={`${p.name}-${p.port}-${idx}`} style={{ display: 'flex', justifyContent: 'space-between', gap: 8 }}>
                              <span>{p.name} (:{p.port})</span>
                              <span className={p.ok ? 'dktx-badge dktx-badge-ok' : 'dktx-badge dktx-badge-danger'}>
                                {p.ok ? 'OK' : bi('Không kết nối được', 'Not reachable')}
                              </span>
                            </div>
                          ))}
                        </>
                      )}
                    </div>
                  )}
                  </div>
                </CollapsibleBlock>

                {/* Launcher Controls: Autostart & Theme Sync */}
                <CollapsibleBlock
                  storageKey={`hnmo-appearance-${selectedInstance.id}`}
                  summary={`🎨 ${bi('Giao diện & Tự bật cùng Windows', 'Appearance & Start with Windows')}`}
                >
                  <div className="sm-power-box" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                    <span style={{ fontSize: 13.5, fontWeight: 600 }}>
                      🚀 {bi('Tự bật HNMO cùng Windows', 'Start HNMO with Windows')}
                    </span>
                    {canSafe && (
                      <button
                        type="button"
                        role="switch"
                        aria-checked={Boolean(status?.autostartEnabled)}
                        disabled={(() => {
                          const c = formatHnmoConnectionState(selectedLink, status, lang, browserOffline);
                          return c.kind === 'stopped' || c.kind === 'unreachable';
                        })()}
                        className={`sm-switch-btn${status?.autostartEnabled ? ' is-on' : ''}`}
                        onClick={() => {
                          const nextEnabled = !(status?.autostartEnabled ?? true);
                          setStepUpErr(null);
                          setPendingAction({
                            kind: 'command',
                            action: 'set-autostart',
                            payload: { enabled: nextEnabled },
                            title: bi('Tự động khởi động cùng Windows', 'Start with Windows'),
                            description: nextEnabled
                              ? bi('Bật tự động chạy HNMO khi Windows khởi động.', 'Enable starting HNMO when Windows boots.')
                              : bi('Tắt tự động chạy HNMO khi Windows khởi động.', 'Disable starting HNMO when Windows boots.'),
                            confirmLabel: nextEnabled ? bi('Bật tự động', 'Enable') : bi('Tắt tự động', 'Disable'),
                          });
                        }}
                      >
                        <span className="sm-switch-track" aria-hidden="true">
                          <span className="sm-switch-thumb" />
                        </span>
                        <span>
                          {status?.autostartEnabled
                            ? bi('Tự bật: Bật', 'Autostart: On')
                            : bi('Tự bật: Tắt', 'Autostart: Off')}
                        </span>
                      </button>
                    )}
                  </div>

                  <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                      <span style={{ fontSize: 13, fontWeight: 600 }}>🎨 {bi('Màu giao diện', 'Theme Preset')}</span>
                      {status?.brand && (status.brand.accent || status.brand.background || status.brand.surface || status.brand.text) && (
                        <span className="dktx-hint">{bi('Đang ưu tiên màu thương hiệu HNMO', 'Host brand colors active')}</span>
                      )}
                    </div>
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                      {(Object.keys(HVR_THEMES) as HvrThemeId[]).map((tid) => (
                        <button
                          key={tid}
                          type="button"
                          className={`sm-chip-btn${theme === tid ? ' active' : ''}`}
                          onClick={() => void handleThemeSync(tid)}
                        >
                          <span style={{ display: 'inline-block', width: 10, height: 10, borderRadius: 99, background: HVR_THEMES[tid].swatchHex, marginRight: 6 }} />
                          {lang === 'vi' ? HVR_THEMES[tid].labelVi : HVR_THEMES[tid].labelEn}
                        </button>
                      ))}
                    </div>
                    {themeSyncNote && (
                      <div className="dktx-hint" role="status">{themeSyncNote}</div>
                    )}
                  </div>
                  </div>
                </CollapsibleBlock>

                  {isAdmin && (
                    <CollapsibleBlock
                      storageKey={`hnmo-kick-broadcast-${selectedInstance.id}`}
                      summary={`📢 ${bi('Ngắt kết nối nhân vật & Thông báo trong game', 'Disconnect Player & In-Game Message')}`}
                    >
                      <div className="sm-power-box" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                        <select
                          aria-label={bi('Chọn season để ngắt kết nối', 'Season to disconnect from')}
                          className="dktx-input"
                          style={{ width: 130 }}
                          value={kickRealm}
                          onChange={(e) => setKickRealm(e.target.value)}
                        >
                          {CANONICAL_REALMS.map((r) => (
                            <option key={r.key} value={r.key}>{r.label}</option>
                          ))}
                        </select>
                        <input
                          className="dktx-input"
                          style={{ flex: 1, minWidth: 140 }}
                          value={kickPlayerName}
                          onChange={(e) => setKickPlayerName(e.target.value)}
                          placeholder={bi('Tên nhân vật cần ngắt kết nối…', 'Character name to disconnect…')}
                        />
                        <button
                          type="button"
                          className="sm-btn sm-btn-danger"
                          disabled={
                            !kickPlayerName.trim() ||
                            (() => {
                              const c = formatHnmoConnectionState(selectedLink, status, lang, browserOffline);
                              return c.kind === 'stopped' || c.kind === 'unreachable';
                            })()
                          }
                          onClick={() => {
                            const charName = kickPlayerName.trim();
                            setStepUpErr(null);
                            setPendingAction({
                              kind: 'command',
                              action: 'kick-player',
                              season: kickRealm,
                              payload: { realm: kickRealm, playerName: charName },
                              title: bi(`Ngắt kết nối nhân vật "${charName}"?`, `Disconnect character "${charName}"?`),
                              description: bi(
                                `Ngắt kết nối nhân vật ${charName} khỏi season ${kickRealm}.`,
                                `Disconnect character ${charName} from ${kickRealm}.`,
                              ),
                              confirmLabel: bi('Ngắt kết nối', 'Disconnect'),
                            });
                          }}
                        >
                          👢 {bi('Ngắt kết nối', 'Disconnect')}
                        </button>
                      </div>

                      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                        <input
                          className="dktx-input"
                          style={{ flex: 1, minWidth: 180 }}
                          maxLength={160}
                          value={broadcastText}
                          onChange={(e) => setBroadcastText(e.target.value.slice(0, 160))}
                          placeholder={bi('Thông báo toàn server trong game (tối đa 160 ký tự)…', 'In-game broadcast notice (max 160 chars)…')}
                        />
                        <span className="dktx-hint" style={{ fontSize: 11 }}>{broadcastText.length}/160</span>
                        <button
                          type="button"
                          className="sm-btn sm-btn-primary"
                          disabled={
                            !broadcastText.trim() ||
                            broadcastText.trim().length > 160 ||
                            (() => {
                              const c = formatHnmoConnectionState(selectedLink, status, lang, browserOffline);
                              return c.kind === 'stopped' || c.kind === 'unreachable';
                            })()
                          }
                          onClick={() => {
                            const msg = broadcastText.trim();
                            setError(null);
                            void api
                              .controlHnmo(selectedInstance.id, {
                                action: 'broadcast',
                                payload: { message: msg },
                              })
                              .then(async () => {
                                setBroadcastText('');
                                setBanner(bi('Đã gửi thông báo trong game.', 'In-game broadcast sent.'));
                                await onRefreshLinks();
                              })
                              .catch((err) => {
                                const apiErr = err instanceof ApiError ? err : null;
                                const details = apiErr?.details as Record<string, unknown> | undefined;
                                setError(
                                  translateHnmoActionError(
                                    {
                                      status: apiErr?.status ?? null,
                                      code: apiErr?.code ?? null,
                                      bridgeErrorCode:
                                        apiErr?.bridgeErrorCode ??
                                        (typeof details?.bridgeErrorCode === 'string' ? details.bridgeErrorCode : null),
                                      message: err instanceof Error ? err.message : null,
                                      messageVi: typeof details?.messageVi === 'string' ? details.messageVi : null,
                                    },
                                    lang,
                                  ),
                                );
                              });
                          }}
                        >
                          📢 {bi('Gửi', 'Send')}
                        </button>
                      </div>
                      </div>
                    </CollapsibleBlock>
                  )}
              </section>
            </>
          )}

          {/* Pairing with One-Time Code or QR — collapsed by default when already paired */}
          <CollapsibleBlock
            storageKey={`hnmo-pair-panel-${selectedInstance.id}`}
            summary={
              selectedLink
                ? bi('🔑 Ghép nối lại / Đổi thiết bị HNMO', '🔑 Re-pair HNMO Device')
                : bi('🔑 Ghép nối với HNMO (Mã 1 lần hoặc QR)', '🔑 Pair with HNMO (Code or QR)')
            }
            defaultExpanded={!selectedLink || Boolean(selectedLink.rePairRequired)}
          >
            {pairFormBody}
          </CollapsibleBlock>
        </>
      )}

      <StepUpDialog
        open={Boolean(pendingAction)}
        title={pendingAction?.title ?? ''}
        description={pendingAction?.description}
        impactWarning={
          pendingAction && 'impactWarning' in pendingAction ? pendingAction.impactWarning : undefined
        }
        confirmLabel={pendingAction?.confirmLabel}
        requiredTargetName={
          pendingAction && 'requiredTargetName' in pendingAction
            ? pendingAction.requiredTargetName
            : null
        }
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
