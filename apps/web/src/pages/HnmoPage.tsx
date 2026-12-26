import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  canPerform,
  extractTailnetSuffix,
  validatePrivateBridgeUrl,
  type AutoDiscoveryReport,
  type HnmoBackupEntry,
  type HnmoControlStatus,
  type HnmoLinkSummary,
  type HnmoRealmStatus,
  type StepUpProof,
  type UserProfile,
  type VpsInstance,
} from '@dktx/shared';
import {
  ApiError,
  api,
  type AppTab,
  type HelperBridge,
  type LocalHnmoDetection,
} from '../api/client';
import { SafeSecretInput } from '../components/SafeSecretInput';
import { SimpleHnmoView } from '../components/SimpleHnmoView';
import { StepUpDialog } from '../components/StepUpDialog';
import { useSimpleMode } from '../context/SimpleModeContext';
import { formatShortTimestamp } from '../utils/dashboardFilters';

export interface HnmoPageProps {
  user: UserProfile;
  instances: VpsInstance[];
  helperBridge?: HelperBridge;
  onNavigate?: (tab: AppTab, subView?: string) => void;
  /** Reloads the machine list after pairing added a new machine. */
  onFleetChanged?: () => Promise<void> | void;
}

type PendingHnmoDialog =
  | {
      kind: 'link';
      instanceId: string;
      bridgeBaseUrl: string;
      pairingCode?: string;
      enabled: boolean;
      title: string;
      description: string;
      confirmLabel: string;
      requiredTargetName: string;
    }
  | {
      kind: 'unlink';
      instanceId: string;
      title: string;
      description: string;
      confirmLabel: string;
      requiredTargetName: string;
    }
  | {
      kind: 'action';
      instanceId: string;
      action: string;
      season?: string;
      payload?: Record<string, unknown>;
      title: string;
      description: string;
      confirmLabel: string;
      requiredTargetName: string;
    }
  | {
      kind: 'admin_tunnel';
      instanceId: string;
      displayName: string;
      remoteAdminPort: number;
      title: string;
      description: string;
      confirmLabel: string;
    };

function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes) || bytes < 0) {
    return '—';
  }
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatCountdown(seconds: number): string {
  const safe = Math.max(0, Math.floor(seconds));
  const mins = Math.floor(safe / 60);
  const secs = safe % 60;
  return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
}

function realmBadgeClass(state: HnmoRealmStatus['state']): string {
  switch (state) {
    case 'ready':
      return 'dktx-badge dktx-badge-ok';
    case 'starting':
    case 'restarting':
      return 'dktx-badge dktx-badge-warn';
    case 'stopped':
      return 'dktx-badge dktx-badge-danger';
    default:
      return 'dktx-badge dktx-badge-muted';
  }
}

function ServicePill({
  label,
  ok,
  detail,
}: {
  label: string;
  ok: boolean | null;
  detail?: string | null;
}) {
  return (
    <div
      style={{
        padding: '10px 12px',
        borderRadius: 10,
        background: 'rgba(9, 16, 27, 0.72)',
        border: '1px solid var(--border-subtle)',
        display: 'flex',
        flexDirection: 'column',
        gap: 4,
      }}
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6 }}>
        <span className="dktx-hint" style={{ fontSize: 12 }}>
          {label}
        </span>
        <span
          className={
            ok === null
              ? 'dktx-badge dktx-badge-muted'
              : ok
                ? 'dktx-badge dktx-badge-ok'
                : 'dktx-badge dktx-badge-danger'
          }
        >
          {ok === null ? 'Unknown' : ok ? 'Healthy' : 'Down'}
        </span>
      </div>
      {detail && (
        <div className="dktx-hint" style={{ fontSize: 11, color: ok === false ? '#fca5a5' : undefined }}>
          {detail}
        </div>
      )}
    </div>
  );
}

/**
 * HNMO Phase 3 Private Game Fleet Console aligned with Bridge `/api/control/*` endpoints.
 */
export function HnmoPage({ user, instances, helperBridge, onNavigate, onFleetChanged }: HnmoPageProps) {
  const { simpleMode } = useSimpleMode();
  const [links, setLinks] = useState<HnmoLinkSummary[]>([]);
  const [selectedInstanceId, setSelectedInstanceId] = useState<string>('');
  const [loading, setLoading] = useState(true);
  const [polling, setPolling] = useState(false);
  const [discovering, setDiscovering] = useState(false);
  const [discovery, setDiscovery] = useState<AutoDiscoveryReport | null>(null);
  const [localHnmo, setLocalHnmo] = useState<LocalHnmoDetection | null>(null);
  const [tailnetSuffix, setTailnetSuffix] = useState<string | null>(() =>
    typeof window !== 'undefined' ? extractTailnetSuffix(window.location.hostname) : null,
  );
  const [tunnelBusy, setTunnelBusy] = useState(false);
  const [prefilledBridgeUrl, setPrefilledBridgeUrl] = useState<string | null>(() => {
    try {
      const value = sessionStorage.getItem('hvr_prefill_bridge_url');
      if (value) {
        sessionStorage.removeItem('hvr_prefill_bridge_url');
        return value;
      }
    } catch {
      // Ignore storage access restrictions.
    }
    return null;
  });
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [banner, setBanner] = useState<{ kind: 'success' | 'info' | 'warning' | 'error'; text: string } | null>(null);

  // Bridge Link / Pairing form
  const [bridgeBaseUrl, setBridgeBaseUrl] = useState('');
  const [pairingCode, setPairingCode] = useState('');
  const [bridgeEnabled, setBridgeEnabled] = useState(true);
  const [urlValidationError, setUrlValidationError] = useState<string | null>(null);

  // Host-window operational toggles & countdown
  const [maintenanceEnabled, setMaintenanceEnabled] = useState(false);
  const [maintenanceMessage, setMaintenanceMessage] = useState('');
  const [weekendBoostEnabled, setWeekendBoostEnabled] = useState(false);
  const [weekendBoostMultiplier, setWeekendBoostMultiplier] = useState(1.5);
  const [restartReason, setRestartReason] = useState('Scheduled maintenance');
  const [nowMs, setNowMs] = useState<number>(() => Date.now());

  // Restore backup filename verification panel
  const [restoreTarget, setRestoreTarget] = useState<HnmoBackupEntry | null>(null);
  const [typedRestoreFileName, setTypedRestoreFileName] = useState('');
  const [restoreDatabase, setRestoreDatabase] = useState(true);

  // Logs Viewer
  const [logLinesCount, setLogLinesCount] = useState(100);
  const [logSource, setLogSource] = useState('');
  const [logSeason, setLogSeason] = useState('');
  const [logLines, setLogLines] = useState<string[]>([]);
  const [loadingLogs, setLoadingLogs] = useState(false);

  // Step-Up 2FA Dialog
  const [pendingDialog, setPendingDialog] = useState<PendingHnmoDialog | null>(null);
  const [stepUpBusy, setStepUpBusy] = useState(false);
  const [stepUpError, setStepUpError] = useState<string | null>(null);

  const isAdmin = canPerform(user.role, 'hnmo:control_destructive');
  const canSafeControl = canPerform(user.role, 'hnmo:control_safe');

  const loadLinks = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [list, setup] = await Promise.all([
        api.listHnmoLinks(),
        api.getSetupStatus().catch(() => null),
      ]);
      setLinks(list);
      if (setup) {
        const discoveredSuffix =
          setup.tailnetSuffix ?? extractTailnetSuffix(setup.tailscale.dnsName);
        if (discoveredSuffix) {
          setTailnetSuffix(discoveredSuffix);
        }
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load HNMO bridge links.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadLinks();
  }, [loadLinks]);

  useEffect(() => {
    if (instances.length === 0) {
      setSelectedInstanceId('');
      return;
    }
    const stillExists = instances.some((i) => i.id === selectedInstanceId);
    if (stillExists) return;
    const preferred =
      instances.find((i) => i.hnmoLinked) ??
      instances.find((i) => i.osType === 'windows') ??
      instances[0];
    setSelectedInstanceId(preferred.id);
  }, [instances, selectedInstanceId]);

  const selectedInstance = useMemo(
    () => instances.find((i) => i.id === selectedInstanceId) ?? null,
    [instances, selectedInstanceId],
  );

  const selectedLink = useMemo(
    () => links.find((l) => l.instanceId === selectedInstanceId) ?? null,
    [links, selectedInstanceId],
  );

  useEffect(() => {
    if (selectedLink) {
      setBridgeBaseUrl(selectedLink.bridgeBaseUrl);
      setBridgeEnabled(selectedLink.enabled);
      setPairingCode('');
    } else if (prefilledBridgeUrl) {
      setBridgeBaseUrl(prefilledBridgeUrl);
      setBridgeEnabled(true);
      setPairingCode('');
      setPrefilledBridgeUrl(null);
    } else if (selectedInstance) {
      const candidateHost =
        selectedInstance.tailscaleIp ||
        selectedInstance.tailscaleHostname ||
        selectedInstance.privateIp ||
        '';
      setBridgeBaseUrl(candidateHost ? `http://${candidateHost}:8080` : '');
      setBridgeEnabled(true);
      setPairingCode('');
    } else {
      setBridgeBaseUrl('');
      setPairingCode('');
    }
    setUrlValidationError(null);
    setRestoreTarget(null);
    setTypedRestoreFileName('');
    setLogLines([]);
  }, [selectedInstance, selectedLink, prefilledBridgeUrl]);

  const status: HnmoControlStatus | null = selectedLink?.lastStatus ?? null;

  const scheduledTargetMs = status?.scheduledRestart?.targetUtc
    ? Date.parse(status.scheduledRestart.targetUtc)
    : Number.NaN;
  const restartActive = Boolean(status?.scheduledRestart?.active);

  useEffect(() => {
    if (!restartActive) return;
    setNowMs(Date.now());
    const timer = window.setInterval(() => setNowMs(Date.now()), 500);
    return () => window.clearInterval(timer);
  }, [restartActive]);

  const remainingRestartSeconds = useMemo(() => {
    if (!restartActive) return 0;
    if (Number.isFinite(scheduledTargetMs)) {
      return Math.max(0, Math.ceil((scheduledTargetMs - nowMs) / 1000));
    }
    return Math.max(0, status?.scheduledRestart?.remainingSeconds ?? 0);
  }, [restartActive, scheduledTargetMs, nowMs, status?.scheduledRestart?.remainingSeconds]);

  const syncHostWindowSummary = useCallback(async (instId: string) => {
    try {
      const summary = (await api.controlHnmo(instId, { action: 'summary' })) as {
        maintenance?: { enabled?: boolean; message?: string | null };
        weekendBoost?: { enabled?: boolean; multiplier?: number };
      };
      if (summary.maintenance) {
        setMaintenanceEnabled(Boolean(summary.maintenance.enabled));
        setMaintenanceMessage(summary.maintenance.message ?? '');
      }
      if (summary.weekendBoost) {
        setWeekendBoostEnabled(Boolean(summary.weekendBoost.enabled));
        if (typeof summary.weekendBoost.multiplier === 'number') {
          setWeekendBoostMultiplier(summary.weekendBoost.multiplier);
        }
      }
    } catch {
      // Optional summary endpoint; main status poll still succeeds.
    }
  }, []);

  const selectedRePairNeeded = Boolean(
    selectedLink && (selectedLink.rePairRequired || !selectedLink.hasPairedDevice),
  );
  const bridgeUrlModified = Boolean(
    selectedLink &&
      bridgeBaseUrl.trim().replace(/\/+$/, '').toLowerCase() !==
        selectedLink.bridgeBaseUrl.trim().replace(/\/+$/, '').toLowerCase(),
  );

  const handleLinkSubmit = (event: FormEvent) => {
    event.preventDefault();
    if (!selectedInstance || !isAdmin) return;

    setUrlValidationError(null);
    const trimmedUrl = bridgeBaseUrl.trim();
    const validation = validatePrivateBridgeUrl(trimmedUrl, {
      allowLoopback: true,
      allowedTailnetSuffix: tailnetSuffix,
    });
    if (!validation.valid) {
      setUrlValidationError(
        validation.reason ?? 'Bridge URL must point to Tailscale, private mesh, or loopback.',
      );
      return;
    }

    const cleanCode = pairingCode.trim();
    if ((!selectedLink || selectedRePairNeeded) && !cleanCode) {
      setUrlValidationError(
        'A one-time HNMO pairing code (or hnmo-pair:// QR payload) is required to pair this host.',
      );
      return;
    }

    setStepUpError(null);
    setPendingDialog({
      kind: 'link',
      instanceId: selectedInstance.id,
      bridgeBaseUrl: trimmedUrl,
      pairingCode: cleanCode || undefined,
      enabled: bridgeEnabled,
      title: cleanCode
        ? `Pair HNMO Device to "${selectedInstance.displayName}"`
        : bridgeUrlModified
          ? `Change Bridge URL & Clear Token for "${selectedInstance.displayName}"`
          : `Update HNMO Link on "${selectedInstance.displayName}"`,
      description: cleanCode
        ? `Redeem one-time pairing code against ${trimmedUrl} and store an encrypted per-device bearer token for "${selectedInstance.displayName}".`
        : bridgeUrlModified
          ? `Changing Bridge URL to ${trimmedUrl} will clear the existing paired token and require re-pairing.`
          : `Update Bridge settings for "${selectedInstance.displayName}".`,
      confirmLabel: cleanCode ? 'Pair HNMO Device' : 'Save HNMO Link',
      requiredTargetName: selectedInstance.displayName,
    });
  };

  const handleAutoDetect = async () => {
    setDiscovering(true);
    setBanner(null);
    try {
      const [report, local] = await Promise.all([
        api.autoDiscover(),
        helperBridge ? helperBridge.detectLocalHnmo().catch(() => null) : Promise.resolve(null),
      ]);
      setDiscovery(report);
      if (local) {
        setLocalHnmo(local);
      }

      const detectedBridge =
        report.hnmoEndpoints.find((ep) => ep.kind === 'bridge')?.url ??
        local?.bridgeUrl ??
        null;
      if (detectedBridge && !selectedLink) {
        setBridgeBaseUrl(detectedBridge);
      }

      const totalFound = report.hnmoEndpoints.length + (local?.found ? 1 : 0);
      setBanner({
        kind: totalFound > 0 ? 'success' : 'info',
        text:
          totalFound > 0
            ? `Auto-detected ${report.hnmoEndpoints.length} mesh HNMO endpoint(s)${local?.found ? ' + local HNMO on this PC' : ''}.`
            : 'No running HNMO Bridge or AdminPanel responded on localhost or Tailscale peers.',
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        text: err instanceof ApiError ? err.message : 'Auto-detect failed.',
      });
    } finally {
      setDiscovering(false);
    }
  };

  const handleOpenTunnelAdminPanel = (opts: {
    host: string;
    remoteAdminPort?: number;
    displayName: string;
    instanceId?: string;
    sshPort?: number;
    sshUsername?: string;
  }) => {
    if (!helperBridge) {
      setBanner({
        kind: 'warning',
        text: 'Windows Helper (HVR.exe) bridge is unavailable in this view. Open HVR.exe on your PC first.',
      });
      return;
    }

    if (!opts.instanceId) {
      setBanner({
        kind: 'warning',
        text: 'Select a paired VPS instance first so HVR Control Plane can issue a target-bound admin tunnel ticket.',
      });
      return;
    }

    const remoteAdminPort = opts.remoteAdminPort ?? 8095;
    setStepUpError(null);
    setPendingDialog({
      kind: 'admin_tunnel',
      instanceId: opts.instanceId,
      displayName: opts.displayName,
      remoteAdminPort,
      title: `Open HNMO Admin Panel Tunnel (${opts.displayName})`,
      description: `Verify 2FA to issue a server-signed SSH port-forward ticket to remote 127.0.0.1:${remoteAdminPort}.`,
      confirmLabel: 'Authorize & Open Tunnel',
    });
  };

  const handlePollNow = async () => {
    if (!selectedInstance || !canSafeControl) return;
    setPolling(true);
    setBanner(null);
    try {
      const updated = await api.pollHnmo(selectedInstance.id);
      setLinks((prev) =>
        prev.some((l) => l.instanceId === updated.instanceId)
          ? prev.map((l) => (l.instanceId === updated.instanceId ? updated : l))
          : [...prev, updated],
      );
      await syncHostWindowSummary(selectedInstance.id);
      setBanner({
        kind: 'success',
        text: `Polled HNMO Bridge on "${selectedInstance.displayName}" at ${formatShortTimestamp(updated.lastPolledAt)}.`,
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        text: err instanceof ApiError ? err.message : 'HNMO Bridge poll failed.',
      });
      await loadLinks();
    } finally {
      setPolling(false);
    }
  };

  const runSafeAction = async (
    label: string,
    input: { action: string; season?: string; payload?: Record<string, unknown> },
  ) => {
    if (!selectedInstance || !canSafeControl) return;
    setBusyAction(label);
    setBanner(null);
    try {
      const res = await api.controlHnmo(selectedInstance.id, input);
      if (res.status) {
        setLinks((prev) =>
          prev.map((l) =>
            l.instanceId === selectedInstance.id
              ? { ...l, lastStatus: res.status!, lastError: null, lastPolledAt: new Date().toISOString() }
              : l,
          ),
        );
      } else {
        await loadLinks();
      }
      setBanner({
        kind: 'success',
        text: res.message ?? `Executed HNMO action "${input.action}" successfully.`,
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        text: err instanceof ApiError ? err.message : `Failed to execute "${input.action}".`,
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleCreateBackup = async () => {
    if (!selectedInstance || !canSafeControl) return;
    setBusyAction('backup');
    setBanner(null);
    try {
      const res = await api.backupHnmo(selectedInstance.id);
      await api.pollHnmo(selectedInstance.id).then((updated) => {
        setLinks((prev) => prev.map((l) => (l.instanceId === updated.instanceId ? updated : l)));
      }).catch(() => undefined);
      setBanner({
        kind: 'success',
        text: res.fileName
          ? `Created HNMO backup "${res.fileName}".`
          : res.message ?? 'Created HNMO backup.',
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        text: err instanceof ApiError ? err.message : 'Failed to create HNMO backup.',
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleAckCrash = async (incidentId?: string) => {
    if (!selectedInstance || !canSafeControl) return;
    setBusyAction(incidentId ?? 'ack-all');
    setBanner(null);
    try {
      await api.ackHnmoCrash(selectedInstance.id, incidentId);
      setBanner({ kind: 'success', text: 'Acknowledged HNMO crash watch alerts.' });
      await handlePollNow();
    } catch (err) {
      setBanner({
        kind: 'error',
        text: err instanceof ApiError ? err.message : 'Failed to acknowledge crash watch alert.',
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleFetchLogs = async () => {
    if (!selectedInstance || !canSafeControl) return;
    setLoadingLogs(true);
    setBanner(null);
    try {
      const res = (await api.controlHnmo(selectedInstance.id, {
        action: 'logs',
        ...(logSeason ? { season: logSeason } : {}),
        payload: {
          lines: logLinesCount,
          ...(logSource ? { source: logSource } : {}),
        },
      })) as { ok: boolean; lines?: string[] };
      setLogLines(Array.isArray(res.lines) ? res.lines : []);
    } catch (err) {
      setBanner({
        kind: 'error',
        text: err instanceof ApiError ? err.message : 'Failed to fetch HNMO logs.',
      });
    } finally {
      setLoadingLogs(false);
    }
  };

  const handleStepUpConfirm = async (proof: StepUpProof) => {
    if (!pendingDialog) return;
    setStepUpBusy(true);
    setStepUpError(null);

    try {
      if (pendingDialog.kind === 'link') {
        const saved = pendingDialog.pairingCode
          ? (
              await api.pairHnmo(
                pendingDialog.instanceId,
                {
                  bridgeBaseUrl: pendingDialog.bridgeBaseUrl,
                  pairingCode: pendingDialog.pairingCode,
                  enabled: pendingDialog.enabled,
                },
                proof,
              )
            ).link
          : await api.linkHnmo(
              pendingDialog.instanceId,
              {
                bridgeBaseUrl: pendingDialog.bridgeBaseUrl,
                enabled: pendingDialog.enabled,
              },
              proof,
            );
        setLinks((prev) =>
          prev.some((l) => l.instanceId === saved.instanceId)
            ? prev.map((l) => (l.instanceId === saved.instanceId ? saved : l))
            : [...prev, saved],
        );
        setPairingCode('');
        setBanner({
          kind: saved.rePairRequired ? 'warning' : 'success',
          text: saved.rePairRequired
            ? `Updated Bridge URL (${saved.bridgeBaseUrl}) and cleared previous token — re-pair with a one-time pairing code to resume control.`
            : `Paired HNMO Bridge (${saved.bridgeBaseUrl}). Click "Poll Status Now" to fetch live status.`,
        });
      } else if (pendingDialog.kind === 'unlink') {
        const res = await fetch(`/api/hnmo/${encodeURIComponent(pendingDialog.instanceId)}/link`, {
          method: 'DELETE',
          credentials: 'include',
          headers: {
            'Content-Type': 'application/json',
            Accept: 'application/json',
            'X-DKTX-CSRF': '1',
          },
          body: JSON.stringify({ stepUp: proof }),
        });
        const data = (await res.json()) as { error?: string };
        if (!res.ok) {
          throw new Error(data.error || `Failed to unlink HNMO Bridge (HTTP ${res.status}).`);
        }
        setLinks((prev) => prev.filter((l) => l.instanceId !== pendingDialog.instanceId));
        setBanner({ kind: 'info', text: 'Removed HNMO Bridge link from instance.' });
      } else if (pendingDialog.kind === 'admin_tunnel') {
        if (!helperBridge) {
          throw new Error('Windows Helper (HVR.exe) bridge is unavailable.');
        }
        setTunnelBusy(true);
        try {
          const ticketRes = await api.createHelperAdminTunnelTicket(
            pendingDialog.instanceId,
            { remoteAdminPort: pendingDialog.remoteAdminPort },
            proof,
          );
          const helperStatus = await helperBridge.getStatus().catch(() => null);
          const res = await helperBridge.openAdminTunnel({
            ticket: ticketRes.ticket,
            keyId: helperStatus?.keys?.[0]?.id,
          });
          window.open(res.localUrl, '_blank', 'noopener,noreferrer');
          setBanner({
            kind: 'success',
            text: `Opened HNMO Admin Panel via HVR SSH Tunnel at ${res.localUrl}.`,
          });
        } finally {
          setTunnelBusy(false);
        }
      } else {
        const res = await api.controlHnmo(
          pendingDialog.instanceId,
          {
            action: pendingDialog.action,
            season: pendingDialog.season,
            payload: pendingDialog.payload,
          },
          proof,
        );
        if (pendingDialog.action === 'maintenance') {
          setMaintenanceEnabled(Boolean(pendingDialog.payload?.enabled));
        }
        if (pendingDialog.action === 'restore') {
          setRestoreTarget(null);
          setTypedRestoreFileName('');
        }
        if (res.status) {
          setLinks((prev) =>
            prev.map((l) =>
              l.instanceId === pendingDialog.instanceId
                ? { ...l, lastStatus: res.status!, lastError: null, lastPolledAt: new Date().toISOString() }
                : l,
            ),
          );
        } else {
          await loadLinks();
        }
        setBanner({
          kind: 'success',
          text: res.message ?? `Executed HNMO action "${pendingDialog.action}".`,
        });
      }
      setPendingDialog(null);
    } catch (err) {
      setStepUpError(err instanceof Error ? err.message : 'HNMO action failed.');
    } finally {
      setStepUpBusy(false);
    }
  };

  if (simpleMode) {
    return (
      <SimpleHnmoView
        user={user}
        instances={instances}
        links={links}
        selectedInstanceId={selectedInstanceId}
        onSelectInstance={setSelectedInstanceId}
        discovery={discovery}
        localHnmo={localHnmo}
        tailnetSuffix={tailnetSuffix}
        prefilledBridgeUrl={prefilledBridgeUrl}
        discovering={discovering}
        onScanNetwork={handleAutoDetect}
        onRefreshLinks={loadLinks}
        onMachineAdded={async () => {
          await onFleetChanged?.();
        }}
        onNavigate={onNavigate}
      />
    );
  }

  return (
    <div className="dktx-grid" style={{ gap: 18 }}>
      {/* Header */}
      <div className="dktx-page-header" style={{ marginBottom: 0 }}>
        <div>
          <h1 className="dktx-page-title">HNMO Phase 3 Game Fleet</h1>
          <p className="dktx-page-subtitle">
            Private-mesh control plane for HNMO Bridge (<code className="dktx-code">/api/control/*</code>) —
            realms, backups/restore, crash watch, scheduled restarts, and live logs.
          </p>
        </div>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
          <button
            type="button"
            className="dktx-btn dktx-btn-secondary"
            disabled={discovering}
            onClick={() => void handleAutoDetect()}
          >
            {discovering ? 'Auto-Detecting…' : '⚡ Auto-Detect HNMO'}
          </button>
          {onNavigate && (
            <button
              type="button"
              className="dktx-btn dktx-btn-ghost"
              onClick={() => onNavigate('guide')}
            >
              Setup &amp; Auto-Discovery →
            </button>
          )}
          <button
            type="button"
            className="dktx-btn dktx-btn-secondary"
            disabled={loading}
            onClick={() => void loadLinks()}
          >
            {loading ? 'Loading…' : '↻ Refresh Links'}
          </button>
          {selectedLink && canSafeControl && (
            <button
              type="button"
              className="dktx-btn dktx-btn-primary"
              disabled={polling || selectedRePairNeeded}
              title={selectedRePairNeeded ? 'Re-pair required before polling' : undefined}
              onClick={() => void handlePollNow()}
            >
              {polling ? 'Polling Bridge…' : selectedRePairNeeded ? '⚠ Re-pair Needed' : '⟳ Poll Status Now'}
            </button>
          )}
        </div>
      </div>

      {(localHnmo?.found || (discovery && discovery.hnmoEndpoints.length > 0)) && (
        <section className="dktx-card" aria-label="Auto-Detected HNMO Endpoints">
          <div className="dktx-card-header">
            <div>
              <h2 className="dktx-card-title">Auto-Detected HNMO Endpoints</h2>
              <div className="dktx-hint">
                Click a detected Bridge to pre-fill the form below, or connect directly to Admin Panel (or via HVR SSH Tunnel if bound to 127.0.0.1).
              </div>
            </div>
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
            {localHnmo?.adminUrl && (
              <a
                href={localHnmo.adminUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="dktx-btn dktx-btn-primary dktx-btn-sm"
              >
                Open Local Admin Panel ({localHnmo.adminUrl}) ↗
              </a>
            )}
            {localHnmo?.bridgeUrl && (
              <button
                type="button"
                className="dktx-btn dktx-btn-secondary dktx-btn-sm"
                onClick={() => {
                  setBridgeBaseUrl(localHnmo.bridgeUrl!);
                  setUrlValidationError(null);
                }}
              >
                Fill Local Bridge ({localHnmo.bridgeUrl})
              </button>
            )}
            {discovery?.hnmoEndpoints.map((ep) => {
              const matchingInst = instances.find(
                (i) => i.tailscaleIp === ep.host || i.tailscaleHostname === ep.host || i.privateIp === ep.host,
              );
              if (ep.kind === 'bridge') {
                return (
                  <button
                    key={`${ep.kind}:${ep.host}:${ep.port}`}
                    type="button"
                    className="dktx-btn dktx-btn-secondary dktx-btn-sm"
                    onClick={() => {
                      if (matchingInst) setSelectedInstanceId(matchingInst.id);
                      setBridgeBaseUrl(ep.url);
                      setUrlValidationError(null);
                    }}
                  >
                    Fill Bridge: {ep.peerName} ({ep.url})
                  </button>
                );
              }
              return ep.reachable && !ep.requiresTunnel ? (
                <a
                  key={`${ep.kind}:${ep.host}:${ep.port}`}
                  href={ep.url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="dktx-btn dktx-btn-primary dktx-btn-sm"
                >
                  Open {ep.peerName} Admin Panel ↗
                </a>
              ) : (
                <button
                  key={`${ep.kind}:${ep.host}:${ep.port}`}
                  type="button"
                  className="dktx-btn dktx-btn-primary dktx-btn-sm"
                  disabled={tunnelBusy}
                  onClick={() =>
                    void handleOpenTunnelAdminPanel({
                      host: ep.host,
                      remoteAdminPort: ep.port,
                      displayName: matchingInst?.displayName ?? ep.peerName,
                      instanceId: matchingInst?.id,
                      sshPort: matchingInst?.sshPort,
                      sshUsername: matchingInst?.sshUsername,
                    })
                  }
                >
                  {tunnelBusy ? 'Tunneling…' : `⚡ SSH Tunnel Admin Panel: ${ep.peerName}`}
                </button>
              );
            })}
          </div>
        </section>
      )}

      {error && (
        <div className="dktx-alert-banner dktx-alert-error" role="alert">
          <span>{error}</span>
        </div>
      )}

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
            Dismiss
          </button>
        </div>
      )}

      {/* Instance Selector + Private Bridge Link Form */}
      <section className="dktx-card" aria-label="HNMO Host Selection and Bridge Link">
        <div className="dktx-card-header">
          <div>
            <h2 className="dktx-card-title">Select VPS Instance &amp; Pair HNMO Bridge</h2>
            <div className="dktx-hint">
              Bridge URL must satisfy <code className="dktx-code">validatePrivateBridgeUrl</code>{' '}
              (Tailscale <code className="dktx-code">100.64.0.0/10</code>,{' '}
              configured <code className="dktx-code">*.ts.net</code>, RFC1918, or loopback). Per-device bearer tokens are encrypted at rest and cleared automatically if Bridge URL changes.
            </div>
          </div>
          {selectedLink && (
            <span
              className={
                selectedRePairNeeded
                  ? 'dktx-badge dktx-badge-warn'
                  : selectedLink.enabled
                    ? 'dktx-badge dktx-badge-ok'
                    : 'dktx-badge dktx-badge-muted'
              }
            >
              {selectedRePairNeeded
                ? '⚠ Re-pair Needed'
                : selectedLink.enabled
                  ? 'Device Paired & Enabled'
                  : 'Device Paired (Disabled)'}
            </span>
          )}
        </div>

        {instances.length === 0 ? (
          <div className="dktx-hint">
            No VPS instances available yet. Connect and sync an Oracle Cloud account first.
          </div>
        ) : (
          <form onSubmit={handleLinkSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(230px, 1fr))',
                gap: 12,
              }}
            >
              <div className="dktx-field">
                <label htmlFor="hnmo-instance-select" className="dktx-label">
                  Target VPS Instance
                </label>
                <select
                  id="hnmo-instance-select"
                  className="dktx-select"
                  value={selectedInstanceId}
                  onChange={(e) => setSelectedInstanceId(e.target.value)}
                >
                  {instances.map((inst) => {
                    const linked = links.some((l) => l.instanceId === inst.id);
                    return (
                      <option key={inst.id} value={inst.id}>
                        {inst.displayName} ({inst.accountLabel} · {inst.osType})
                        {linked ? ' [HNMO Linked]' : ''}
                      </option>
                    );
                  })}
                </select>
              </div>

              <div className="dktx-field">
                <label htmlFor="hnmo-bridge-url" className="dktx-label">
                  Private HNMO Bridge Base URL
                </label>
                <input
                  id="hnmo-bridge-url"
                  type="url"
                  className="dktx-input dktx-mono"
                  placeholder="https://100.64.0.x:8081"
                  disabled={!isAdmin}
                  value={bridgeBaseUrl}
                  onChange={(e) => {
                    setBridgeBaseUrl(e.target.value);
                    setUrlValidationError(null);
                  }}
                />
              </div>

              <div className="dktx-field" style={{ justifyContent: 'flex-end' }}>
                <label
                  style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: 8,
                    padding: '9px 12px',
                    borderRadius: 6,
                    border: '1px solid var(--border-subtle)',
                    background: 'var(--bg-input)',
                  }}
                >
                  <input
                    type="checkbox"
                    disabled={!isAdmin}
                    checked={bridgeEnabled}
                    onChange={(e) => setBridgeEnabled(e.target.checked)}
                  />
                  <span>Enable Bridge Polling &amp; Controls</span>
                </label>
              </div>
            </div>

            <SafeSecretInput
              id="hnmo-pairing-code"
              label="HNMO One-Time Pairing Code (or hnmo-pair:// QR payload)"
              value={pairingCode}
              onChange={setPairingCode}
              hasExistingSecret={Boolean(selectedLink?.hasPairedDevice) && !bridgeUrlModified}
              required={!selectedLink || selectedRePairNeeded}
              disabled={!isAdmin}
              placeholder="Paste one-time pairing code from HNMO AdminPanel -> Remote Management"
            />

            {selectedRePairNeeded && (
              <div className="dktx-alert-banner dktx-alert-warning" style={{ marginBottom: 0 }} role="alert">
                <span>
                  <strong>Re-pair needed:</strong>{' '}
                  {selectedLink?.rePairReason ??
                    'Legacy link without a paired device (or Bridge URL changed). Generate a one-time pairing code in HNMO AdminPanel and re-pair below.'}
                </span>
              </div>
            )}

            {bridgeUrlModified && !pairingCode.trim() && (
              <div className="dktx-alert-banner dktx-alert-warning" style={{ marginBottom: 0 }}>
                <span>
                  Changing the Bridge URL clears the stored device token automatically and requires re-pairing.
                </span>
              </div>
            )}

            {urlValidationError && (
              <div className="dktx-alert-banner dktx-alert-error" style={{ marginBottom: 0 }} role="alert">
                <span>{urlValidationError}</span>
              </div>
            )}

            {selectedLink?.lastError && (
              <div className="dktx-alert-banner dktx-alert-error" style={{ marginBottom: 0 }}>
                <span>
                  <strong>Last Bridge Poll Error:</strong> {selectedLink.lastError}
                </span>
              </div>
            )}

            <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'center', gap: 10 }}>
              <span className="dktx-hint">
                Last polled: <strong>{formatShortTimestamp(selectedLink?.lastPolledAt)}</strong>
              </span>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                {selectedLink && isAdmin && selectedInstance && (
                  <button
                    type="button"
                    className="dktx-btn dktx-btn-danger dktx-btn-sm"
                    onClick={() => {
                      setStepUpError(null);
                      setPendingDialog({
                        kind: 'unlink',
                        instanceId: selectedInstance.id,
                        title: `Unlink HNMO Bridge from "${selectedInstance.displayName}"`,
                        description: 'Remove the stored HNMO Bridge URL and encrypted Host Token from HVR.',
                        confirmLabel: 'Unlink Bridge',
                        requiredTargetName: selectedInstance.displayName,
                      });
                    }}
                  >
                    Unlink Bridge
                  </button>
                )}
                {isAdmin ? (
                  <button type="submit" className="dktx-btn dktx-btn-primary">
                    {selectedRePairNeeded || pairingCode.trim() || !selectedLink
                      ? selectedRePairNeeded
                        ? 'Re-pair HNMO Device (2FA)'
                        : 'Pair HNMO Device (2FA)'
                      : bridgeUrlModified
                        ? 'Change URL & Require Re-pair (2FA)'
                        : 'Update HNMO Link (2FA)'}
                  </button>
                ) : (
                  <span className="dktx-hint">Administrator role required to modify Bridge links.</span>
                )}
              </div>
            </div>
          </form>
        )}
      </section>

      {/* HNMO Live Status & Controls */}
      {selectedLink && status && selectedInstance ? (
        <>
          {/* Core Host Services & Disk */}
          <section className="dktx-card" aria-label="HNMO Host Status">
            <div className="dktx-card-header">
              <div>
                <h2 className="dktx-card-title">
                  Host Services — {selectedInstance.displayName}
                </h2>
                <div className="dktx-hint">
                  {status.version ? `Version ${status.version}` : 'HNMO Host'}{' '}
                  {status.os ? `· ${status.os}` : ''}{' '}
                  {status.totalOnlinePlayers !== undefined
                    ? `· ${status.totalOnlinePlayers} total online players`
                    : ''}
                  {status.ports
                    ? ` · Ports: Web :${status.ports.web}, Admin :${status.ports.admin}, CS :${status.ports.connectServer}, DB :${status.ports.database}`
                    : ''}
                </div>
              </div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
                {status.totalOnlinePlayers !== undefined && (
                  <span className="dktx-badge dktx-badge-info">
                    {status.totalOnlinePlayers} Players Online
                  </span>
                )}
                {(() => {
                  const candidateAdmin =
                    status.adminUrl ||
                    (status.ports?.admin && selectedInstance
                      ? (() => {
                          const h =
                            selectedInstance.tailscaleIp ||
                            selectedInstance.tailscaleHostname ||
                            selectedInstance.privateIp;
                          return h ? `http://${h}:${status.ports.admin}/` : null;
                        })()
                      : null);
                  const safeAdmin =
                    candidateAdmin &&
                    validatePrivateBridgeUrl(candidateAdmin, {
                      allowLoopback: true,
                      allowedTailnetSuffix: tailnetSuffix,
                    }).valid
                      ? candidateAdmin
                      : null;
                  return (
                    <>
                      {safeAdmin && (
                        <a
                          href={safeAdmin}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="dktx-btn dktx-btn-primary dktx-btn-sm"
                        >
                          Open HNMO Admin Panel ↗
                        </a>
                      )}
                      {helperBridge &&
                        selectedInstance &&
                        (selectedInstance.tailscaleIp ||
                          selectedInstance.tailscaleHostname ||
                          selectedInstance.privateIp) && (
                          <button
                            type="button"
                            className="dktx-btn dktx-btn-secondary dktx-btn-sm"
                            disabled={tunnelBusy}
                            onClick={() =>
                              void handleOpenTunnelAdminPanel({
                                host:
                                  selectedInstance.tailscaleIp ||
                                  selectedInstance.tailscaleHostname ||
                                  selectedInstance.privateIp!,
                                remoteAdminPort: status.ports?.admin ?? 8095,
                                displayName: selectedInstance.displayName,
                                instanceId: selectedInstance.id,
                                sshPort: selectedInstance.sshPort,
                                sshUsername: selectedInstance.sshUsername,
                              })
                            }
                          >
                            {tunnelBusy ? 'Opening Tunnel…' : '⚡ SSH Tunnel Admin Panel'}
                          </button>
                        )}
                    </>
                  );
                })()}
                <button
                  type="button"
                  className="dktx-btn dktx-btn-secondary dktx-btn-sm"
                  disabled={!canSafeControl || Boolean(busyAction)}
                  onClick={() =>
                    void runSafeAction('update-check', {
                      action: 'update-check',
                    })
                  }
                >
                  Check Updates
                </button>
                <button
                  type="button"
                  className="dktx-btn dktx-btn-danger dktx-btn-sm"
                  disabled={!isAdmin || Boolean(busyAction)}
                  title={!isAdmin ? 'Administrator role required for Emergency Lock' : undefined}
                  onClick={() => {
                    setStepUpError(null);
                    setPendingDialog({
                      kind: 'action',
                      instanceId: selectedInstance.id,
                      action: 'emergency-lock',
                      title: `Emergency Lock HNMO on "${selectedInstance.displayName}"`,
                      description: `Locks new player logins (maintenance mode) and stops all game servers on "${selectedInstance.displayName}" while keeping DB and Bridge online.`,
                      confirmLabel: 'Engage Emergency Lock',
                      requiredTargetName: selectedInstance.displayName,
                    });
                  }}
                >
                  Emergency Lock (2FA)
                </button>
              </div>
            </div>

            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))',
                gap: 10,
                marginBottom: 14,
              }}
            >
              <ServicePill label="Database" ok={status.database} />
              <ServicePill
                label="WebGame"
                ok={status.webGame}
                detail={status.webGameReason || status.webGameState}
              />
              <ServicePill
                label="GameServer"
                ok={status.gameServer}
                detail={status.gameServerDownReason}
              />
              <ServicePill label="AdminPanel" ok={status.adminPanel} />
              <ServicePill label="DesktopReady" ok={status.desktopReady} />
            </div>

            {status.disk && (
              <div
                style={{
                  padding: 12,
                  borderRadius: 10,
                  background: status.disk.lowDiskWarning
                    ? 'rgba(239, 68, 68, 0.1)'
                    : 'rgba(9, 16, 27, 0.72)',
                  border: status.disk.lowDiskWarning
                    ? '1px solid rgba(239, 68, 68, 0.45)'
                    : '1px solid var(--border-subtle)',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 6,
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
                  <strong>
                    Host Disk: {status.disk.freeMb.toLocaleString()} MB free /{' '}
                    {status.disk.totalMb.toLocaleString()} MB total ({status.disk.usedPercent.toFixed(1)}% used)
                  </strong>
                  {status.disk.lowDiskWarning && (
                    <span className="dktx-badge dktx-badge-danger">LOW DISK WARNING</span>
                  )}
                </div>
                <div className="dktx-countdown-track" style={{ borderColor: 'var(--border-subtle)' }}>
                  <div
                    style={{
                      width: `${Math.min(100, Math.max(0, status.disk.usedPercent))}%`,
                      height: '100%',
                      background: status.disk.lowDiskWarning
                        ? '#ef4444'
                        : status.disk.usedPercent >= 80
                          ? '#f59e0b'
                          : '#10b981',
                    }}
                  />
                </div>
              </div>
            )}
          </section>

          {/* Realms Management (s6, s9, arena, etc.) */}
          <section className="dktx-card" aria-label="HNMO Realms">
            <div className="dktx-card-header">
              <div>
                <h2 className="dktx-card-title">Game Realms</h2>
                <div className="dktx-hint">
                  Start / Restart realms (Operator+); Stop realm requires Administrator + 2FA confirmation.
                </div>
              </div>
            </div>

            {status.realmStatuses.length === 0 ? (
              <div className="dktx-hint">No realms reported by HNMO Bridge.</div>
            ) : (
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))',
                  gap: 12,
                }}
              >
                {status.realmStatuses.map((realm) => (
                  <article
                    key={realm.season}
                    style={{
                      padding: 14,
                      borderRadius: 10,
                      background: 'rgba(9, 16, 27, 0.72)',
                      border: '1px solid var(--border-subtle)',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 10,
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 8 }}>
                      <div>
                        <strong style={{ fontSize: 15 }}>{realm.name}</strong>
                        <div className="dktx-hint">
                          Season: <code className="dktx-code">{realm.season}</code> ·{' '}
                          {realm.enabled ? 'Enabled' : 'Disabled'} ·{' '}
                          {realm.webReady ? 'Web Ready' : 'Web Not Ready'}
                        </div>
                      </div>
                      <span className={realmBadgeClass(realm.state)}>{realm.state.toUpperCase()}</span>
                    </div>

                    {realm.onlinePlayers !== undefined && (
                      <div className="dktx-hint">
                        Online players: <strong style={{ color: '#f8fafc' }}>{realm.onlinePlayers}</strong>
                      </div>
                    )}

                    {realm.downReason && (
                      <div className="dktx-hint" style={{ color: '#fca5a5' }}>
                        Reason: {realm.downReason}
                      </div>
                    )}

                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                      <button
                        type="button"
                        className="dktx-btn dktx-btn-primary dktx-btn-sm"
                        disabled={!canSafeControl || Boolean(busyAction)}
                        onClick={() =>
                          void runSafeAction(`start-${realm.season}`, {
                            action: 'realm:start',
                            season: realm.season,
                          })
                        }
                      >
                        Start
                      </button>
                      <button
                        type="button"
                        className="dktx-btn dktx-btn-secondary dktx-btn-sm"
                        disabled={!canSafeControl || Boolean(busyAction)}
                        onClick={() =>
                          void runSafeAction(`restart-${realm.season}`, {
                            action: 'realm:restart',
                            season: realm.season,
                          })
                        }
                      >
                        Restart
                      </button>
                      <button
                        type="button"
                        className="dktx-btn dktx-btn-danger dktx-btn-sm"
                        disabled={!isAdmin || Boolean(busyAction)}
                        title={!isAdmin ? 'Administrator role required to stop a live realm' : undefined}
                        onClick={() => {
                          setStepUpError(null);
                          setPendingDialog({
                            kind: 'action',
                            instanceId: selectedInstance.id,
                            action: 'realm:stop',
                            season: realm.season,
                            title: `Stop Realm "${realm.name}" (${realm.season})`,
                            description: `Verify 2FA to stop realm "${realm.season}" on "${selectedInstance.displayName}".`,
                            confirmLabel: `Stop ${realm.season}`,
                            requiredTargetName: selectedInstance.displayName,
                          });
                        }}
                      >
                        Stop (2FA)
                      </button>
                    </div>
                  </article>
                ))}
              </div>
            )}
          </section>

          {/* Scheduled Restart, Maintenance Mode & Weekend Boost */}
          <section
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(310px, 1fr))',
              gap: 14,
            }}
          >
            {/* Scheduled Restart Countdown */}
            <article className="dktx-card" aria-label="Scheduled Restart Countdown">
              <div className="dktx-card-header">
                <div>
                  <h2 className="dktx-card-title">Scheduled Restart Countdown</h2>
                  <div className="dktx-hint">Broadcast in-game restart notice before restarting.</div>
                </div>
                {restartActive && (
                  <span className="dktx-badge dktx-badge-warn">
                    {formatCountdown(remainingRestartSeconds)}
                  </span>
                )}
              </div>

              {restartActive ? (
                <div className="dktx-alert-banner dktx-alert-warning" style={{ marginBottom: 12 }}>
                  <span>
                    Restart scheduled in <strong>{formatCountdown(remainingRestartSeconds)}</strong>{' '}
                    ({status.scheduledRestart?.targetUtc
                      ? formatShortTimestamp(status.scheduledRestart.targetUtc)
                      : 'active'}
                    )
                  </span>
                  <button
                    type="button"
                    className="dktx-btn dktx-btn-danger dktx-btn-sm"
                    disabled={!canSafeControl || Boolean(busyAction)}
                    onClick={() =>
                      void runSafeAction('cancel-restart', {
                        action: 'restart-countdown:cancel',
                      })
                    }
                  >
                    Cancel Restart
                  </button>
                </div>
              ) : (
                <div className="dktx-hint" style={{ marginBottom: 10 }}>
                  No restart countdown active.
                </div>
              )}

              <div className="dktx-field" style={{ marginBottom: 10 }}>
                <label htmlFor="hnmo-restart-reason" className="dktx-label">
                  Broadcast Reason
                </label>
                <input
                  id="hnmo-restart-reason"
                  type="text"
                  className="dktx-input"
                  value={restartReason}
                  onChange={(e) => setRestartReason(e.target.value)}
                />
              </div>

              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                {[
                  { label: '5 min', seconds: 300 },
                  { label: '10 min', seconds: 600 },
                  { label: '30 min', seconds: 1800 },
                ].map((opt) => (
                  <button
                    key={opt.seconds}
                    type="button"
                    className="dktx-btn dktx-btn-warning dktx-btn-sm"
                    disabled={!isAdmin || Boolean(busyAction)}
                    title={!isAdmin ? 'Administrator role required' : undefined}
                    onClick={() => {
                      setStepUpError(null);
                      setPendingDialog({
                        kind: 'action',
                        instanceId: selectedInstance.id,
                        action: 'restart-countdown',
                        payload: {
                          delaySeconds: opt.seconds,
                          reason: restartReason.trim() || 'Scheduled restart',
                        },
                        title: `Schedule ${opt.label} Restart Countdown`,
                        description: `Arm ${opt.label} (${opt.seconds}s) restart countdown on "${selectedInstance.displayName}".`,
                        confirmLabel: `Schedule ${opt.label} Restart`,
                        requiredTargetName: selectedInstance.displayName,
                      });
                    }}
                  >
                    Schedule {opt.label}
                  </button>
                ))}
              </div>
            </article>

            {/* Maintenance Mode & Weekend Boost */}
            <article className="dktx-card" aria-label="Host Window Modes">
              <div className="dktx-card-header">
                <h2 className="dktx-card-title">Maintenance Mode &amp; Weekend Boost</h2>
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                <div
                  style={{
                    padding: 12,
                    borderRadius: 10,
                    background: 'rgba(9, 16, 27, 0.72)',
                    border: '1px solid var(--border-subtle)',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 8,
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <strong>Maintenance Mode</strong>
                    <span className={maintenanceEnabled ? 'dktx-badge dktx-badge-warn' : 'dktx-badge dktx-badge-muted'}>
                      {maintenanceEnabled ? 'Enabled' : 'Normal'}
                    </span>
                  </div>
                  <input
                    type="text"
                    className="dktx-input"
                    placeholder="Optional maintenance notice for players"
                    value={maintenanceMessage}
                    onChange={(e) => setMaintenanceMessage(e.target.value)}
                  />
                  <div style={{ display: 'flex', gap: 8 }}>
                    <button
                      type="button"
                      className={`dktx-btn dktx-btn-sm ${
                        maintenanceEnabled ? 'dktx-btn-secondary' : 'dktx-btn-warning'
                      }`}
                      disabled={!isAdmin || Boolean(busyAction)}
                      title={!isAdmin ? 'Administrator role required for Maintenance Mode' : undefined}
                      onClick={() => {
                        const next = !maintenanceEnabled;
                        setStepUpError(null);
                        setPendingDialog({
                          kind: 'action',
                          instanceId: selectedInstance.id,
                          action: 'maintenance',
                          payload: {
                            enabled: next,
                            message: maintenanceMessage.trim() || undefined,
                          },
                          title: `${next ? 'Enable' : 'Disable'} HNMO Maintenance Mode`,
                          description: `${next ? 'Enable' : 'Disable'} Maintenance Mode on "${selectedInstance.displayName}".`,
                          confirmLabel: next ? 'Enable Maintenance' : 'Disable Maintenance',
                          requiredTargetName: selectedInstance.displayName,
                        });
                      }}
                    >
                      {maintenanceEnabled ? 'Disable Maintenance Mode (2FA)' : 'Enable Maintenance Mode (2FA)'}
                    </button>
                  </div>
                </div>

                <div
                  style={{
                    padding: 12,
                    borderRadius: 10,
                    background: 'rgba(9, 16, 27, 0.72)',
                    border: '1px solid var(--border-subtle)',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 8,
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <strong>Weekend Boost</strong>
                    <span className={weekendBoostEnabled ? 'dktx-badge dktx-badge-ok' : 'dktx-badge dktx-badge-muted'}>
                      {weekendBoostEnabled ? `Active (${weekendBoostMultiplier}x)` : 'Off'}
                    </span>
                  </div>
                  <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                    <label htmlFor="boost-mult" className="dktx-hint">
                      Multiplier:
                    </label>
                    <input
                      id="boost-mult"
                      type="number"
                      min={1}
                      max={10}
                      step="0.25"
                      className="dktx-input"
                      style={{ width: 96 }}
                      value={weekendBoostMultiplier}
                      onChange={(e) => setWeekendBoostMultiplier(Number(e.target.value) || 1.5)}
                    />
                    <button
                      type="button"
                      className={`dktx-btn dktx-btn-sm ${
                        weekendBoostEnabled ? 'dktx-btn-secondary' : 'dktx-btn-primary'
                      }`}
                      disabled={!canSafeControl || Boolean(busyAction)}
                      onClick={() => {
                        const next = !weekendBoostEnabled;
                        setWeekendBoostEnabled(next);
                        void runSafeAction('weekend-boost', {
                          action: 'weekend-boost',
                          payload: { enabled: next, multiplier: weekendBoostMultiplier },
                        });
                      }}
                    >
                      {weekendBoostEnabled ? 'Turn Off Boost' : 'Enable Weekend Boost'}
                    </button>
                  </div>
                </div>
              </div>
            </article>
          </section>

          {/* CrashWatch Incidents */}
          <section className="dktx-card" aria-label="HNMO CrashWatch">
            <div className="dktx-card-header">
              <div>
                <h2 className="dktx-card-title">CrashWatch Incidents</h2>
                <div className="dktx-hint">
                  {status.crashWatch
                    ? `Auto-restart: ${status.crashWatch.autoRestartOnCrash ? 'On' : 'Off'} · Max ${status.crashWatch.maxRestartsPerHour}/hr · Delay ${status.crashWatch.delaySeconds}s`
                    : 'CrashWatch status unavailable'}
                </div>
              </div>
              {status.crashWatch && status.crashWatch.unacknowledgedCount > 0 && (
                <button
                  type="button"
                  className="dktx-btn dktx-btn-warning dktx-btn-sm"
                  disabled={!canSafeControl || Boolean(busyAction)}
                  onClick={() => void handleAckCrash()}
                >
                  Acknowledge All ({status.crashWatch.unacknowledgedCount})
                </button>
              )}
            </div>

            {!status.crashWatch || status.crashWatch.incidents.length === 0 ? (
              <div className="dktx-hint">No CrashWatch incidents recorded.</div>
            ) : (
              <div className="dktx-table-wrap">
                <table className="dktx-table">
                  <thead>
                    <tr>
                      <th>Time (UTC)</th>
                      <th>Reason</th>
                      <th>Status</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {status.crashWatch.incidents.map((inc) => (
                      <tr key={inc.id}>
                        <td>{formatShortTimestamp(inc.timeUtc)}</td>
                        <td>{inc.reason}</td>
                        <td>
                          <span className={inc.acknowledged ? 'dktx-badge dktx-badge-ok' : 'dktx-badge dktx-badge-danger'}>
                            {inc.acknowledged ? 'Acknowledged' : 'Unacknowledged'}
                          </span>
                        </td>
                        <td>
                          {!inc.acknowledged && (
                            <button
                              type="button"
                              className="dktx-btn dktx-btn-secondary dktx-btn-sm"
                              disabled={!canSafeControl || Boolean(busyAction)}
                              onClick={() => void handleAckCrash(inc.id)}
                            >
                              Acknowledge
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

          {/* Backups & Restore */}
          <section className="dktx-card" aria-label="HNMO Backups and Restore">
            <div className="dktx-card-header">
              <div>
                <h2 className="dktx-card-title">HNMO Backups &amp; Restore</h2>
                <div className="dktx-hint">
                  Total archive size: {formatBytes(status.backupTotalBytes)}. Restore requires{' '}
                  <strong>Administrator</strong> + typed backup filename + 2FA.
                </div>
              </div>
              <button
                type="button"
                className="dktx-btn dktx-btn-primary"
                disabled={!canSafeControl || busyAction === 'backup'}
                onClick={() => void handleCreateBackup()}
              >
                {busyAction === 'backup' ? 'Creating Backup…' : '+ Create Backup'}
              </button>
            </div>

            {restoreTarget && (
              <div
                className="dktx-target-confirm-box"
                style={{ marginBottom: 14 }}
                role="region"
                aria-label="Confirm Backup Restore"
              >
                <div style={{ fontWeight: 700, color: '#fecaca' }}>
                  Confirm Destructive Restore: <code className="dktx-code">{restoreTarget.fileName}</code>
                </div>
                <div className="dktx-hint" style={{ color: '#fca5a5' }}>
                  Type the exact backup filename <code className="dktx-code">{restoreTarget.fileName}</code>{' '}
                  below to unlock 2FA step-up verification.
                </div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10, alignItems: 'center' }}>
                  <input
                    type="text"
                    className="dktx-input dktx-mono"
                    style={{ maxWidth: 360 }}
                    placeholder={restoreTarget.fileName}
                    value={typedRestoreFileName}
                    onChange={(e) => setTypedRestoreFileName(e.target.value)}
                  />
                  {restoreTarget.hasDatabaseDump && (
                    <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12 }}>
                      <input
                        type="checkbox"
                        checked={restoreDatabase}
                        onChange={(e) => setRestoreDatabase(e.target.checked)}
                      />
                      <span>Restore SQL database dump</span>
                    </label>
                  )}
                  <button
                    type="button"
                    className="dktx-btn dktx-btn-danger dktx-btn-sm"
                    disabled={
                      !isAdmin ||
                      typedRestoreFileName.trim() !== restoreTarget.fileName.trim()
                    }
                    onClick={() => {
                      setStepUpError(null);
                      setPendingDialog({
                        kind: 'action',
                        instanceId: selectedInstance.id,
                        action: 'restore',
                        payload: {
                          fileName: restoreTarget.fileName,
                          restoreDatabase,
                        },
                        title: `Restore HNMO Backup "${restoreTarget.fileName}"`,
                        description: `Confirm restoring "${restoreTarget.fileName}" onto "${selectedInstance.displayName}".`,
                        confirmLabel: 'Execute Restore',
                        requiredTargetName: selectedInstance.displayName,
                      });
                    }}
                  >
                    Proceed to 2FA Restore
                  </button>
                  <button
                    type="button"
                    className="dktx-btn dktx-btn-ghost dktx-btn-sm"
                    onClick={() => {
                      setRestoreTarget(null);
                      setTypedRestoreFileName('');
                    }}
                  >
                    Cancel
                  </button>
                </div>
              </div>
            )}

            {status.backups.length === 0 ? (
              <div className="dktx-hint">No HNMO backups recorded yet.</div>
            ) : (
              <div className="dktx-table-wrap">
                <table className="dktx-table">
                  <thead>
                    <tr>
                      <th>Backup Archive</th>
                      <th>Size</th>
                      <th>DB Dump</th>
                      <th>Created (UTC)</th>
                      <th>Restore</th>
                    </tr>
                  </thead>
                  <tbody>
                    {status.backups.map((b) => (
                      <tr key={b.fileName}>
                        <td>
                          <code className="dktx-code">{b.fileName}</code>
                        </td>
                        <td>{formatBytes(b.sizeBytes)}</td>
                        <td>
                          <span
                            className={
                              b.hasDatabaseDump ? 'dktx-badge dktx-badge-ok' : 'dktx-badge dktx-badge-muted'
                            }
                          >
                            {b.hasDatabaseDump ? 'Included' : 'Files only'}
                          </span>
                        </td>
                        <td>{formatShortTimestamp(b.createdAtUtc)}</td>
                        <td>
                          <button
                            type="button"
                            className="dktx-btn dktx-btn-danger dktx-btn-sm"
                            disabled={!isAdmin}
                            title={!isAdmin ? 'Administrator role required to restore backups' : undefined}
                            onClick={() => {
                              setRestoreTarget(b);
                              setTypedRestoreFileName('');
                              setRestoreDatabase(Boolean(b.hasDatabaseDump));
                            }}
                          >
                            Restore…
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          {/* Logs Viewer */}
          <section className="dktx-card" aria-label="HNMO Logs Viewer">
            <div className="dktx-card-header">
              <div>
                <h2 className="dktx-card-title">HNMO Bridge Logs Viewer</h2>
                <div className="dktx-hint">Stream recent log lines via private HNMO Bridge.</div>
              </div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
                <select
                  className="dktx-select"
                  style={{ width: 150 }}
                  aria-label="Log source filter"
                  value={logSource}
                  onChange={(e) => setLogSource(e.target.value)}
                >
                  <option value="">All sources</option>
                  <option value="gameserver">GameServer</option>
                  <option value="webgame">WebGame</option>
                  <option value="bridge">Bridge</option>
                </select>
                <select
                  className="dktx-select"
                  style={{ width: 140 }}
                  aria-label="Log realm season filter"
                  value={logSeason}
                  onChange={(e) => setLogSeason(e.target.value)}
                >
                  <option value="">All realms</option>
                  {status.realmStatuses.map((r) => (
                    <option key={r.season} value={r.season}>
                      {r.season}
                    </option>
                  ))}
                </select>
                <select
                  className="dktx-select"
                  style={{ width: 110 }}
                  aria-label="Log line count"
                  value={logLinesCount}
                  onChange={(e) => setLogLinesCount(Number(e.target.value) || 100)}
                >
                  <option value={100}>100 lines</option>
                  <option value={250}>250 lines</option>
                  <option value={500}>500 lines</option>
                </select>
                <button
                  type="button"
                  className="dktx-btn dktx-btn-primary dktx-btn-sm"
                  disabled={!canSafeControl || loadingLogs}
                  onClick={() => void handleFetchLogs()}
                >
                  {loadingLogs ? 'Loading…' : 'Fetch Logs'}
                </button>
              </div>
            </div>

            <pre
              style={{
                margin: 0,
                padding: 12,
                minHeight: 160,
                maxHeight: 360,
                overflowY: 'auto',
                borderRadius: 8,
                background: '#04070d',
                border: '1px solid var(--border-strong)',
                color: '#cbd5e1',
                fontSize: 12,
                whiteSpace: 'pre-wrap',
              }}
            >
              {logLines.length > 0
                ? logLines.join('\n')
                : 'Click "Fetch Logs" to retrieve recent lines from the HNMO Bridge.'}
            </pre>
          </section>
        </>
      ) : selectedLink ? (
        <div className="dktx-card" role="status">
          <div style={{ fontWeight: 600, marginBottom: 6 }}>HNMO Bridge Linked — No Status Snapshot Yet</div>
          <div className="dktx-hint" style={{ marginBottom: 12 }}>
            Bridge URL: <code className="dktx-code">{selectedLink.bridgeBaseUrl}</code>. Click
            &ldquo;Poll Status Now&rdquo; to fetch realms, disk, crash watch, and backups.
          </div>
          {canSafeControl && (
            <button
              type="button"
              className="dktx-btn dktx-btn-primary"
              disabled={polling}
              onClick={() => void handlePollNow()}
            >
              {polling ? 'Polling…' : 'Poll Status Now'}
            </button>
          )}
        </div>
      ) : null}

      <StepUpDialog
        open={Boolean(pendingDialog)}
        title={pendingDialog?.title ?? ''}
        description={pendingDialog?.description}
        confirmLabel={pendingDialog?.confirmLabel ?? 'Verify & Execute'}
        requiredTargetName={'requiredTargetName' in (pendingDialog ?? {}) ? (pendingDialog as { requiredTargetName?: string }).requiredTargetName : undefined}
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
