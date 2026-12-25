import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  canPerform,
  isPrivateMeshHost,
  type HelperRdpLaunchRequest,
  type InstanceMetricPoint,
  type InstancePowerAction,
  type OracleAccountSummary,
  type SafetyLockKind,
  type SafetyLockRecord,
  type StepUpProof,
  type UserProfile,
  type VolumeBackupSummary,
  type VpsInstance,
  type VpsLifecycleState,
} from '@dktx/shared';
import {
  ApiError,
  api,
  createHelperBridge,
  type AppTab,
  type HelperBridge,
  type TlsCheckResult,
} from '../api/client';
import { NetworkThroughputChart, ResourceUtilizationChart } from '../components/Charts';
import { SimpleInstanceDetailView } from '../components/SimpleInstanceDetailView';
import { SimpleRemoteConnect } from '../components/SimpleRemoteConnect';
import { SshTerminal } from '../components/SshTerminal';
import { StepUpDialog } from '../components/StepUpDialog';
import { useSimpleMode } from '../context/SimpleModeContext';
import {
  formatBytesPerSec,
  formatPercent,
  formatShortTimestamp,
  getBestManagementIp,
} from '../utils/dashboardFilters';

export interface InstanceDetailPageProps {
  user: UserProfile;
  instanceId: string;
  onBack: () => void;
  onNavigate?: (tab: AppTab, subView?: string) => void;
  helperBridge?: HelperBridge;
}

const POWER_ACTIONS: ReadonlyArray<{
  action: InstancePowerAction;
  label: string;
  btnClass: string;
  description: string;
}> = [
  {
    action: 'START',
    label: 'Start',
    btnClass: 'dktx-btn-primary',
    description: 'Power on the stopped OCI compute instance.',
  },
  {
    action: 'SOFTSTOP',
    label: 'Soft Stop (ACPI)',
    btnClass: 'dktx-btn-secondary',
    description: 'Send graceful OS ACPI shutdown signal before powering off.',
  },
  {
    action: 'STOP',
    label: 'Force Stop',
    btnClass: 'dktx-btn-warning',
    description: 'Immediately power off the instance without waiting for OS shutdown.',
  },
  {
    action: 'SOFTRESET',
    label: 'Soft Reset (Reboot)',
    btnClass: 'dktx-btn-secondary',
    description: 'Send graceful ACPI reboot request to the guest OS.',
  },
  {
    action: 'RESET',
    label: 'Hard Reset',
    btnClass: 'dktx-btn-danger',
    description: 'Force immediate power cycle (equivalent to hardware reset button).',
  },
];

type PendingDialog =
  | {
      kind: 'power';
      action: InstancePowerAction;
      title: string;
      description: string;
      confirmLabel: string;
      requiredTargetName: string;
    }
  | {
      kind: 'snapshot';
      volumeId: string;
      displayName: string;
      backupType: 'FULL' | 'INCREMENTAL';
      title: string;
      description: string;
      confirmLabel: string;
      requiredTargetName: string;
    }
  | {
      kind: 'propose_lock';
      lockKind: SafetyLockKind;
      descriptionText: string;
      rollbackSummary: string;
      ttlSeconds: number;
      title: string;
      description: string;
      confirmLabel: string;
      requiredTargetName: string;
    }
  | {
      kind: 'confirm_lock' | 'revert_lock';
      lock: SafetyLockRecord;
      title: string;
      description: string;
      confirmLabel: string;
      requiredTargetName: string;
    }
  | {
      kind: 'rdp';
      title: string;
      description: string;
      confirmLabel: string;
      requiredTargetName?: string | null;
    };

function stateBadgeClass(state: VpsLifecycleState): string {
  switch (state) {
    case 'RUNNING':
      return 'dktx-badge dktx-badge-ok';
    case 'STOPPED':
      return 'dktx-badge dktx-badge-muted';
    case 'STARTING':
    case 'STOPPING':
    case 'PROVISIONING':
      return 'dktx-badge dktx-badge-warn';
    default:
      return 'dktx-badge dktx-badge-danger';
  }
}

function lockStatusBadgeClass(status: SafetyLockRecord['status']): string {
  switch (status) {
    case 'confirmed':
      return 'dktx-badge dktx-badge-ok';
    case 'pending':
      return 'dktx-badge dktx-badge-warn';
    case 'reverted':
      return 'dktx-badge dktx-badge-info';
    default:
      return 'dktx-badge dktx-badge-danger';
  }
}

function formatDurationSeconds(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || !Number.isFinite(seconds) || seconds < 0) {
    return '—';
  }
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const mins = Math.floor((seconds % 3600) / 60);
  if (days > 0) return `${days}d ${hours}h`;
  if (hours > 0) return `${hours}h ${mins}m`;
  return `${mins}m`;
}

export function InstanceDetailPage({
  user,
  instanceId,
  onBack,
  onNavigate,
  helperBridge,
}: InstanceDetailPageProps) {
  const { simpleMode } = useSimpleMode();
  const bridge = useMemo(() => helperBridge ?? createHelperBridge(), [helperBridge]);

  const [instance, setInstance] = useState<VpsInstance | null>(null);
  const [account, setAccount] = useState<OracleAccountSummary | null>(null);
  const [metrics, setMetrics] = useState<InstanceMetricPoint[]>([]);
  const [metricRange, setMetricRange] = useState<'1h' | '6h' | '24h' | '7d'>('24h');
  const [backups, setBackups] = useState<VolumeBackupSummary[]>([]);
  const [safetyLocks, setSafetyLocks] = useState<SafetyLockRecord[]>([]);
  const [nowMs, setNowMs] = useState<number>(() => Date.now());

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [banner, setBanner] = useState<{ kind: 'success' | 'info' | 'warning' | 'error'; text: string } | null>(null);

  // Shared Windows Helper connection state (browser-only token)
  const [helperPort, setHelperPort] = useState<number>(47390);
  const [helperPairingToken, setHelperPairingToken] = useState<string>('');

  // Editable Private Mesh Endpoint form
  const [netTailscaleIp, setNetTailscaleIp] = useState('');
  const [netTailscaleHostname, setNetTailscaleHostname] = useState('');
  const [netSshPort, setNetSshPort] = useState(22);
  const [netSshUser, setNetSshUser] = useState('ubuntu');
  const [netRdpPort, setNetRdpPort] = useState(3389);
  const [netRdpUser, setNetRdpUser] = useState('Administrator');
  const [netTlsUrl, setNetTlsUrl] = useState('');
  const [savingNetwork, setSavingNetwork] = useState(false);
  const [networkValidationError, setNetworkValidationError] = useState<string | null>(null);

  // TLS probe state
  const [checkingTls, setCheckingTls] = useState(false);
  const [tlsResult, setTlsResult] = useState<TlsCheckResult | null>(null);

  // RDP Launch state
  const [rdpFullScreen, setRdpFullScreen] = useState(false);
  const [launchingRdp, setLaunchingRdp] = useState(false);
  const [rdpFallback, setRdpFallback] = useState<{
    intent: HelperRdpLaunchRequest;
    dktxUri: string;
    reason: string;
  } | null>(null);
  const [copiedRdpAddr, setCopiedRdpAddr] = useState(false);

  // Snapshot creation form
  const [snapshotVolumeId, setSnapshotVolumeId] = useState('');
  const [snapshotName, setSnapshotName] = useState('');
  const [snapshotType, setSnapshotType] = useState<'FULL' | 'INCREMENTAL'>('INCREMENTAL');

  // 120s Safety Lock proposal form
  const [lockKind, setLockKind] = useState<SafetyLockKind>('firewall');
  const [lockDesc, setLockDesc] = useState('');
  const [lockRollback, setLockRollback] = useState('');
  const [lockTtlSeconds, setLockTtlSeconds] = useState(120);

  // Step-up dialog state
  const [pendingDialog, setPendingDialog] = useState<PendingDialog | null>(null);
  const [stepUpBusy, setStepUpBusy] = useState(false);
  const [stepUpError, setStepUpError] = useState<string | null>(null);

  const canOperate = canPerform(user.role, 'instance:power');
  const canSnapshot = canPerform(user.role, 'instance:snapshot');
  const canRdp = canPerform(user.role, 'instance:rdp');
  const canManageSafetyLocks = canPerform(user.role, 'safety_lock:manage');
  const isReadOnlyAccount = account?.privilegeMode === 'read_only';

  const populateNetworkForm = useCallback((inst: VpsInstance) => {
    setNetTailscaleIp(inst.tailscaleIp ?? '');
    setNetTailscaleHostname(inst.tailscaleHostname ?? '');
    setNetSshPort(inst.sshPort || 22);
    setNetSshUser(inst.sshUsername || 'ubuntu');
    setNetRdpPort(inst.rdpPort || 3389);
    setNetRdpUser(inst.rdpUsername || 'Administrator');
    setNetTlsUrl(inst.tlsCheckUrl ?? '');
    const bootVol = inst.volumes.find((v) => v.isBootVolume) ?? inst.volumes[0];
    if (bootVol) {
      setSnapshotVolumeId((prev) => prev || bootVol.id);
    }
  }, []);

  const loadSafetyLocks = useCallback(async () => {
    try {
      const allLocks = await api.listSafetyLocks();
      setSafetyLocks(allLocks.filter((l) => l.instanceId === instanceId));
    } catch {
      // Non-fatal if safety lock polling fails transiently.
    }
  }, [instanceId]);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [detail, accountsList, locksList] = await Promise.all([
        api.getInstance(instanceId),
        api.listAccounts(),
        api.listSafetyLocks().catch(() => [] as SafetyLockRecord[]),
      ]);
      setInstance(detail.instance);
      populateNetworkForm(detail.instance);

      const parentAcc =
        accountsList.find((a) => a.id === detail.instance.oracleAccountId) ?? null;
      setAccount(parentAcc);

      if (detail.metrics && detail.metrics.length > 0 && metricRange === '24h') {
        setMetrics(detail.metrics);
      } else {
        const rangeMetrics = await api.getInstanceMetrics(instanceId, metricRange);
        setMetrics(rangeMetrics);
      }

      if (detail.backups) {
        setBackups(detail.backups);
      } else {
        const loadedBackups = await api.listInstanceBackups(instanceId).catch(() => []);
        setBackups(loadedBackups);
      }

      setSafetyLocks(locksList.filter((l) => l.instanceId === instanceId));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load instance details.');
    } finally {
      setLoading(false);
    }
  }, [instanceId, metricRange, populateNetworkForm]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleRangeChange = async (nextRange: '1h' | '6h' | '24h' | '7d') => {
    setMetricRange(nextRange);
    try {
      const pts = await api.getInstanceMetrics(instanceId, nextRange);
      setMetrics(pts);
    } catch (err) {
      setBanner({
        kind: 'error',
        text: err instanceof ApiError ? err.message : 'Failed to load metrics for selected range.',
      });
    }
  };

  const hasPendingInstanceLocks = safetyLocks.some((l) => l.status === 'pending');

  useEffect(() => {
    if (!hasPendingInstanceLocks) return;
    setNowMs(Date.now());
    const tick = window.setInterval(() => setNowMs(Date.now()), 250);
    const poll = window.setInterval(() => void loadSafetyLocks(), 2000);
    return () => {
      window.clearInterval(tick);
      window.clearInterval(poll);
    };
  }, [hasPendingInstanceLocks, loadSafetyLocks]);

  const handleSaveNetworkEndpoint = async (event: FormEvent) => {
    event.preventDefault();
    if (!instance || !canOperate) return;

    setNetworkValidationError(null);
    setBanner(null);

    const cleanIp = netTailscaleIp.trim();
    const cleanHost = netTailscaleHostname.trim();
    const cleanTls = netTlsUrl.trim();

    if (cleanIp && !isPrivateMeshHost(cleanIp, false)) {
      setNetworkValidationError(
        'Private Mesh / Tailscale IP must belong to 100.64.0.0/10, *.ts.net, or RFC1918 private range.',
      );
      return;
    }
    if (cleanHost && !isPrivateMeshHost(cleanHost, false)) {
      setNetworkValidationError(
        'Tailscale Hostname must be a valid *.ts.net MagicDNS name or private mesh IP.',
      );
      return;
    }
    if (cleanTls) {
      try {
        const parsed = new URL(cleanTls);
        if (parsed.protocol !== 'https:' || parsed.username || parsed.password) {
          setNetworkValidationError('TLS Monitor URL must use https:// without embedded credentials.');
          return;
        }
      } catch {
        setNetworkValidationError('TLS Monitor URL must be a valid https:// URL.');
        return;
      }
    }

    setSavingNetwork(true);
    try {
      const response = await fetch(`/api/instances/${encodeURIComponent(instance.id)}/network`, {
        method: 'PATCH',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          'X-DKTX-CSRF': '1',
        },
        body: JSON.stringify({
          tailscaleIp: cleanIp || null,
          tailscaleHostname: cleanHost || null,
          sshPort: netSshPort,
          sshUsername: netSshUser.trim() || 'ubuntu',
          rdpPort: netRdpPort,
          rdpUsername: netRdpUser.trim() || 'Administrator',
          tlsCheckUrl: cleanTls || null,
        }),
      });
      const data = (await response.json()) as { instance?: VpsInstance; error?: string };
      if (!response.ok || !data.instance) {
        throw new Error(data.error || `HTTP ${response.status} updating network endpoint.`);
      }
      setInstance(data.instance);
      populateNetworkForm(data.instance);
      setBanner({ kind: 'success', text: 'Updated private mesh endpoint configuration.' });
    } catch (err) {
      setNetworkValidationError(
        err instanceof Error ? err.message : 'Failed to update private mesh endpoint.',
      );
    } finally {
      setSavingNetwork(false);
    }
  };

  const handleCheckTls = async () => {
    if (!instance) return;
    setCheckingTls(true);
    setBanner(null);
    try {
      const res = await api.checkInstanceTls(instance.id);
      setTlsResult(res);
      if (res.expiresAt) {
        setInstance((prev) => (prev ? { ...prev, tlsCertExpiresAt: res.expiresAt } : prev));
      }
    } catch (err) {
      setBanner({
        kind: 'error',
        text: err instanceof ApiError ? err.message : 'TLS certificate probe failed.',
      });
    } finally {
      setCheckingTls(false);
    }
  };

  const handleOpenRdp = () => {
    if (!instance || !canRdp) return;
    setStepUpError(null);
    setPendingDialog({
      kind: 'rdp',
      title: `Launch Windows RDP: ${instance.displayName}`,
      description:
        'Verify 2FA step-up before generating a private Tailscale RDP launch intent (never stores passwords).',
      confirmLabel: 'Verify 2FA & Open RDP',
      requiredTargetName: null,
    });
  };

  const executeRdpWithProof = async (proof: StepUpProof) => {
    if (!instance || !canRdp) return;
    setLaunchingRdp(true);
    setRdpFallback(null);
    setBanner(null);

    try {
      const intentData = await api.rdpLaunchIntent(
        instance.id,
        { fullScreen: rdpFullScreen },
        proof,
      );
      const { intent, dktxUri } = intentData;

      // Attempt loopback Windows Helper POST http://127.0.0.1:<helperPort>/rdp with paired token
      let launchedViaLoopback = false;
      let loopbackFailureReason = 'Windows Helper loopback bridge is not running or pairing token was not entered.';
      const token = helperPairingToken.trim();

      if (token.length >= 16) {
        try {
          const rdpRes = await fetch(`http://127.0.0.1:${helperPort}/rdp`, {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              'X-Dktx-Pairing-Token': token,
            },
            body: JSON.stringify(intent),
          });
          const rdpJson = (await rdpRes.json().catch(() => ({}))) as {
            ok?: boolean;
            message?: string;
            error?: string;
          };
          if (rdpRes.ok && rdpJson.ok !== false) {
            launchedViaLoopback = true;
            setBanner({
              kind: 'success',
              text:
                rdpJson.message ??
                `Launched mstsc.exe via Windows Helper to ${intent.host}:${intent.port} (${intent.username}).`,
            });
          } else {
            loopbackFailureReason =
              rdpJson.error || `Windows Helper returned HTTP ${rdpRes.status}.`;
          }
        } catch (err) {
          loopbackFailureReason =
            err instanceof Error
              ? `Windows Helper unreachable on 127.0.0.1:${helperPort} (${err.message}).`
              : `Windows Helper unreachable on 127.0.0.1:${helperPort}.`;
        }
      } else if (helperPort === 47390) {
        try {
          const bridgeRes = await bridge.launchRdp(intent);
          if (bridgeRes.ok && bridgeRes.mode === 'loopback') {
            launchedViaLoopback = true;
            setBanner({
              kind: 'success',
              text: bridgeRes.message ?? 'RDP launched via local helper bridge.',
            });
          }
        } catch {
          // Fall through to custom URI + manual Tailscale RDP fallback.
        }
      }

      if (!launchedViaLoopback) {
        setRdpFallback({
          intent,
          dktxUri,
          reason: loopbackFailureReason,
        });
        setBanner({
          kind: 'info',
          text: `Windows Helper loopback did not respond; prepared dktx://rdp URI and manual Tailscale RDP details for ${intent.host}:${intent.port}.`,
        });
        // Trigger custom dktx:// protocol launch without wiping SPA state
        if (typeof window !== 'undefined') {
          const anchor = document.createElement('a');
          anchor.href = dktxUri;
          anchor.style.display = 'none';
          document.body.appendChild(anchor);
          anchor.click();
          anchor.remove();
        }
      }
    } catch (err) {
      setBanner({
        kind: 'error',
        text: err instanceof Error ? err.message : 'Failed to prepare RDP session.',
      });
    } finally {
      setLaunchingRdp(false);
    }
  };

  const handleStepUpConfirm = async (proof: StepUpProof) => {
    if (!pendingDialog || !instance) return;
    setStepUpBusy(true);
    setStepUpError(null);

    try {
      if (pendingDialog.kind === 'power') {
        const res = await api.powerInstance(instance.id, pendingDialog.action, proof);
        setInstance((prev) => (prev ? { ...prev, lifecycleState: res.lifecycleState } : prev));
        setBanner({
          kind: 'success',
          text: res.message ?? `Power action ${pendingDialog.action} executed.`,
        });
      } else if (pendingDialog.kind === 'snapshot') {
        const backup = await api.createSnapshot(
          instance.id,
          {
            volumeId: pendingDialog.volumeId,
            displayName: pendingDialog.displayName || undefined,
            type: pendingDialog.backupType,
          },
          proof,
        );
        setBackups((prev) => [backup, ...prev]);
        setSnapshotName('');
        setBanner({
          kind: 'success',
          text: `Created boot volume snapshot "${backup.displayName}".`,
        });
      } else if (pendingDialog.kind === 'propose_lock') {
        const createdLock = await api.createSafetyLock(
          {
            instanceId: instance.id,
            kind: pendingDialog.lockKind,
            description: pendingDialog.descriptionText,
            rollbackSummary: pendingDialog.rollbackSummary,
            ttlSeconds: pendingDialog.ttlSeconds,
          },
          proof,
        );
        setSafetyLocks((prev) => [createdLock, ...prev]);
        setLockDesc('');
        setLockRollback('');
        setBanner({
          kind: 'warning',
          text: `120s Safety Lock armed (${createdLock.kind}). Auto-revert runs at ${formatShortTimestamp(createdLock.deadlineAt)} unless confirmed.`,
        });
      } else if (pendingDialog.kind === 'confirm_lock') {
        const updated = await api.confirmSafetyLock(pendingDialog.lock.id, proof);
        setSafetyLocks((prev) => prev.map((l) => (l.id === updated.id ? updated : l)));
        setBanner({ kind: 'success', text: `Safety lock confirmed: "${updated.description}".` });
      } else if (pendingDialog.kind === 'revert_lock') {
        const updated = await api.revertSafetyLock(pendingDialog.lock.id, proof);
        setSafetyLocks((prev) => prev.map((l) => (l.id === updated.id ? updated : l)));
        setBanner({ kind: 'info', text: `Safety lock reverted: "${updated.description}".` });
      } else if (pendingDialog.kind === 'rdp') {
        await executeRdpWithProof(proof);
      }

      setPendingDialog(null);
    } catch (err) {
      setStepUpError(err instanceof Error ? err.message : 'Action verification failed.');
    } finally {
      setStepUpBusy(false);
    }
  };

  if (loading && !instance) {
    return (
      <div className="dktx-card" role="status">
        Loading instance telemetry and controls...
      </div>
    );
  }

  if (error && !instance) {
    return (
      <div className="dktx-grid" style={{ gap: 14 }}>
        <div>
          <button type="button" className="dktx-btn dktx-btn-secondary" onClick={onBack}>
            ← Back to Fleet
          </button>
        </div>
        <div className="dktx-alert-banner dktx-alert-error" role="alert">
          <span>{error}</span>
          <button
            type="button"
            className="dktx-btn dktx-btn-sm dktx-btn-secondary"
            onClick={() => void loadAll()}
          >
            Retry
          </button>
        </div>
      </div>
    );
  }

  if (!instance) {
    return null;
  }

  const bestIp = getBestManagementIp(instance);
  const latest = instance.latestMetric;
  const bootVolumes = instance.volumes.filter((v) => v.isBootVolume);
  const powerDisabledTooltip = !canOperate
    ? 'Operator or Administrator role required for Phase 2 power actions.'
    : isReadOnlyAccount
      ? `Oracle account "${instance.accountLabel}" is in read_only privilege mode. Switch it to operator in Oracle Accounts to unlock Phase 2 power actions.`
      : undefined;
  const snapshotDisabledTooltip = !canSnapshot
    ? 'Operator or Administrator role required for volume snapshots.'
    : isReadOnlyAccount
      ? `Oracle account "${instance.accountLabel}" is in read_only privilege mode. Snapshots are disabled.`
      : bootVolumes.length === 0
        ? 'No boot volume attached to this instance.'
        : undefined;

  if (simpleMode) {
    return (
      <SimpleInstanceDetailView
        user={user}
        instance={instance}
        account={account}
        backups={backups}
        onBack={onBack}
        onRefresh={loadAll}
        onNavigate={onNavigate}
        connectSlot={
          <SimpleRemoteConnect
            instance={instance}
            user={user}
            helperBridge={bridge}
            helperPort={helperPort}
            helperPairingToken={helperPairingToken}
          />
        }
      />
    );
  }

  return (
    <div className="dktx-grid" style={{ gap: 18 }}>
      {/* Header */}
      <div className="dktx-page-header" style={{ marginBottom: 0 }}>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
          <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 10 }}>
            <button type="button" className="dktx-btn dktx-btn-secondary dktx-btn-sm" onClick={onBack}>
              ← Back to Fleet
            </button>
            <h1 className="dktx-page-title">{instance.displayName}</h1>
            <span className={stateBadgeClass(instance.lifecycleState)}>
              {instance.lifecycleState}
            </span>
            <span className={instance.osType === 'windows' ? 'dktx-badge dktx-badge-warn' : 'dktx-badge dktx-badge-info'}>
              {instance.osType === 'windows' ? 'Windows' : instance.osType === 'linux' ? 'Linux' : instance.osType}
            </span>
            <span className="dktx-badge dktx-badge-info">{instance.accountLabel}</span>
            {account && (
              <span
                className={
                  account.privilegeMode === 'read_only'
                    ? 'dktx-badge dktx-badge-ok'
                    : 'dktx-badge dktx-badge-warn'
                }
              >
                {account.privilegeMode === 'read_only' ? 'Account: Read-Only' : 'Account: Operator'}
              </span>
            )}
          </div>
          <p className="dktx-page-subtitle">
            {instance.shape} · {instance.ocpus} OCPU · {instance.memoryGb} GB RAM · {instance.region} ·
            Compartment: {instance.compartmentName || instance.compartmentId}
          </p>
        </div>

        <button
          type="button"
          className="dktx-btn dktx-btn-secondary"
          disabled={loading}
          onClick={() => void loadAll()}
        >
          {loading ? 'Refreshing…' : '↻ Refresh'}
        </button>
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
            className="dktx-btn dktx-btn-sm dktx-btn-ghost"
            onClick={() => setBanner(null)}
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Windows Licensing Notice */}
      {(instance.osType === 'windows' || instance.windowsLicenseNotice) && (
        <div className="dktx-alert-banner dktx-alert-warning" style={{ marginBottom: 0 }} role="note">
          <span>
            <strong>Windows OS Licensing Notice:</strong>{' '}
            {instance.windowsLicenseNotice ??
              'Windows Server OS licenses on Oracle Cloud are billed per OCPU independently of Always Free compute allowances.'}
          </span>
        </div>
      )}

      {/* 7-Day Idle Reclamation Risk Banner */}
      {instance.idleRisk && (
        <section
          className="dktx-card"
          style={{
            borderColor: instance.idleRisk.atRisk ? 'rgba(239, 68, 68, 0.55)' : 'rgba(16, 185, 129, 0.3)',
            background: instance.idleRisk.atRisk ? 'rgba(239, 68, 68, 0.07)' : undefined,
          }}
          aria-label="7-Day Idle Reclamation Risk"
        >
          <div className="dktx-card-header" style={{ marginBottom: 8 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <h2 className="dktx-card-title">OCI Always Free 7-Day Idle Reclamation Check</h2>
              <span
                className={
                  instance.idleRisk.atRisk ? 'dktx-badge dktx-badge-danger' : 'dktx-badge dktx-badge-ok'
                }
              >
                {instance.idleRisk.atRisk ? 'AT RECLAMATION RISK' : 'HEALTHY ACTIVITY'}
              </span>
            </div>
            <span className="dktx-hint">
              Always Free shapes with 7d P95 CPU/Mem/Net below 20% may be reclaimed by Oracle
            </span>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: 10 }}>
            <div>
              <div className="dktx-hint">CPU 7d P95</div>
              <strong>{formatPercent(instance.idleRisk.cpuP95_7d)}</strong>
            </div>
            <div>
              <div className="dktx-hint">Memory 7d P95</div>
              <strong>{formatPercent(instance.idleRisk.memoryP95_7d)}</strong>
            </div>
            <div>
              <div className="dktx-hint">Network Util 7d P95</div>
              <strong>{formatPercent(instance.idleRisk.networkUtilP95_7d)}</strong>
            </div>
            <div>
              <div className="dktx-hint">Assessment</div>
              <span>{instance.idleRisk.reason ?? 'Above reclamation activity floor.'}</span>
            </div>
          </div>
        </section>
      )}

      {/* Metadata & Live Snapshot Stats */}
      <section
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))',
          gap: 14,
        }}
      >
        <article className="dktx-card" aria-label="Instance Metadata">
          <div className="dktx-card-header">
            <h2 className="dktx-card-title">Instance Metadata &amp; Addressing</h2>
            <span className="dktx-hint">Seen {formatShortTimestamp(instance.lastSeenAt)}</span>
          </div>

          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(185px, 1fr))',
              gap: 10,
              fontSize: 13,
            }}
          >
            <div>
              <div className="dktx-hint">Oracle Account</div>
              <strong>{instance.accountLabel}</strong>
            </div>
            <div>
              <div className="dktx-hint">Region &amp; Compartment</div>
              <div>{instance.region}</div>
              <div className="dktx-hint" style={{ fontSize: 11 }}>
                {instance.compartmentName || instance.compartmentId}
              </div>
            </div>
            <div>
              <div className="dktx-hint">Compute Shape</div>
              <div>
                {instance.shape} ({instance.ocpus} OCPU · {instance.memoryGb} GB)
              </div>
              <div className="dktx-hint" style={{ fontSize: 11 }}>
                {instance.isAlwaysFreeCandidate ? 'Always Free eligible' : 'Paid / Standard shape'}
              </div>
            </div>
            <div>
              <div className="dktx-hint">Operating System</div>
              <div>{instance.osName || instance.osType}</div>
            </div>
            <div>
              <div className="dktx-hint">Preferred Private Mesh</div>
              <code className="dktx-code">{bestIp.ip ?? 'Unconfigured'}</code>
            </div>
            <div>
              <div className="dktx-hint">Tailscale IP / MagicDNS</div>
              <div>
                <code className="dktx-code">{instance.tailscaleIp ?? '—'}</code>
              </div>
              {instance.tailscaleHostname && (
                <div className="dktx-hint" style={{ fontSize: 11, marginTop: 2 }}>
                  {instance.tailscaleHostname}
                </div>
              )}
            </div>
            <div>
              <div className="dktx-hint">VCN Private / Public IP</div>
              <div>Private: <code className="dktx-code">{instance.privateIp ?? '—'}</code></div>
              <div style={{ marginTop: 3 }}>Public: <code className="dktx-code">{instance.publicIp ?? '—'}</code></div>
            </div>
            <div>
              <div className="dktx-hint">OCI Instance ID</div>
              <code className="dktx-code" style={{ fontSize: 11 }}>{instance.ociInstanceId}</code>
            </div>
          </div>

          <div
            style={{
              marginTop: 14,
              paddingTop: 12,
              borderTop: '1px solid var(--border-subtle)',
              display: 'flex',
              flexWrap: 'wrap',
              justifyContent: 'space-between',
              alignItems: 'center',
              gap: 10,
            }}
          >
            <div>
              <div className="dktx-hint">
                TLS Monitor: <code className="dktx-code">{instance.tlsCheckUrl ?? 'Not set'}</code>
              </div>
              <div className="dktx-hint" style={{ marginTop: 3 }}>
                Cert Expiry: <strong>{formatShortTimestamp(instance.tlsCertExpiresAt)}</strong>
                {tlsResult && (
                  <span>
                    {' '}
                    · {tlsResult.valid ? `Valid (${tlsResult.daysRemaining}d left)` : tlsResult.error ?? 'Invalid'}
                  </span>
                )}
              </div>
            </div>
            <button
              type="button"
              className="dktx-btn dktx-btn-secondary dktx-btn-sm"
              disabled={!canOperate || checkingTls || !instance.tlsCheckUrl}
              onClick={() => void handleCheckTls()}
            >
              {checkingTls ? 'Checking TLS…' : 'Check TLS Now'}
            </button>
          </div>
        </article>

        {/* Current Telemetry + Windows RDP Launch */}
        <article className="dktx-card" aria-label="Remote Access and Live Telemetry">
          <div className="dktx-card-header">
            <h2 className="dktx-card-title">Remote Desktop (RDP) &amp; Live Snapshot</h2>
            <span className="dktx-badge dktx-badge-muted">
              Uptime: {formatDurationSeconds(latest?.uptimeSeconds)}
            </span>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 10, marginBottom: 14 }}>
            <div className="dktx-user-card">
              <div className="dktx-hint">CPU</div>
              <strong style={{ fontSize: 18 }}>{formatPercent(latest?.cpuPercent)}</strong>
            </div>
            <div className="dktx-user-card">
              <div className="dktx-hint">Memory</div>
              <strong style={{ fontSize: 18 }}>{formatPercent(latest?.memoryPercent)}</strong>
            </div>
            <div className="dktx-user-card">
              <div className="dktx-hint">Disk Used</div>
              <strong style={{ fontSize: 18 }}>{formatPercent(latest?.diskUsedPercent)}</strong>
            </div>
          </div>

          <div className="dktx-hint" style={{ marginBottom: 12 }}>
            Network: {formatBytesPerSec(latest?.netInBytesPerSec)} ↓ /{' '}
            {formatBytesPerSec(latest?.netOutBytesPerSec)} ↑
          </div>

          {/* Open RDP Session Panel */}
          <div
            style={{
              padding: 12,
              borderRadius: 10,
              background: 'rgba(9, 16, 27, 0.72)',
              border:
                instance.osType === 'windows'
                  ? '1px solid rgba(56, 189, 248, 0.35)'
                  : '1px solid var(--border-subtle)',
              display: 'flex',
              flexDirection: 'column',
              gap: 10,
            }}
          >
            <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
              <div>
                <strong style={{ fontSize: 14 }}>
                  Windows Helper RDP Launch ({instance.rdpUsername}:{instance.rdpPort})
                </strong>
                <div className="dktx-hint">
                  Uses <code className="dktx-code">POST /api/instances/{instance.id}/rdp-launch-intent</code>{' '}
                  + local <code className="dktx-code">mstsc.exe</code> over Tailscale mesh.
                </div>
              </div>
              <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12 }}>
                <input
                  type="checkbox"
                  checked={rdpFullScreen}
                  onChange={(e) => setRdpFullScreen(e.target.checked)}
                />
                <span>Full screen</span>
              </label>
            </div>

            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
              <button
                type="button"
                className="dktx-btn dktx-btn-primary"
                disabled={!canRdp || launchingRdp}
                title={!canRdp ? 'Operator or Administrator role required for RDP launch' : 'Open sanitized RDP session'}
                onClick={() => void handleOpenRdp()}
              >
                {launchingRdp ? 'Launching RDP…' : 'Open RDP Session'}
              </button>
              <span className="dktx-hint">
                Target: <code className="dktx-code">{instance.tailscaleIp || instance.tailscaleHostname || instance.privateIp || 'Configure private mesh IP'}</code>
              </span>
            </div>

            {!instance.tailscaleIp && !instance.tailscaleHostname && instance.privateIp && (
              <div className="dktx-alert-banner dktx-alert-warning" style={{ marginBottom: 0 }}>
                <span>
                  <strong>Tailscale not linked on this Windows VPS:</strong> Only the OCI VCN private IP (
                  <code className="dktx-code">{instance.privateIp}</code>) is known. Install/sign in to Tailscale on this VPS and run Auto-Discovery so RDP works from your PC over <code className="dktx-code">100.x</code>.
                </span>
              </div>
            )}

            {rdpFallback && (
              <div className="dktx-alert-banner dktx-alert-info" style={{ marginBottom: 0 }}>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6, width: '100%' }}>
                  <div>
                    <strong>Windows Helper Fallback:</strong> {rdpFallback.reason}
                  </div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
                    <a href={rdpFallback.dktxUri} className="dktx-btn dktx-btn-secondary dktx-btn-sm">
                      Open dktx://rdp Handler
                    </a>
                    <button
                      type="button"
                      className="dktx-btn dktx-btn-ghost dktx-btn-sm"
                      onClick={() => {
                        const addr = `${rdpFallback.intent.host}:${rdpFallback.intent.port}`;
                        void navigator.clipboard.writeText(addr).then(() => {
                          setCopiedRdpAddr(true);
                          window.setTimeout(() => setCopiedRdpAddr(false), 2000);
                        });
                      }}
                    >
                      {copiedRdpAddr
                        ? '✓ Copied Tailscale RDP Address'
                        : `Copy ${rdpFallback.intent.host}:${rdpFallback.intent.port}`}
                    </button>
                  </div>
                  <div className="dktx-hint">
                    Manual Windows Remote Desktop command:{' '}
                    <code className="dktx-code">
                      mstsc /v:{rdpFallback.intent.host}:{rdpFallback.intent.port}
                    </code>{' '}
                    (user: <code className="dktx-code">{rdpFallback.intent.username}</code>)
                  </div>
                </div>
              </div>
            )}
          </div>
        </article>
      </section>

      {/* Phase 2 Power Actions */}
      <section className="dktx-card" aria-label="Phase 2 Power Actions">
        <div className="dktx-card-header">
          <div>
            <h2 className="dktx-card-title">Phase 2 OCI Power Actions</h2>
            <div className="dktx-hint">
              Requires <strong>Operator</strong>+ role, parent Oracle account in{' '}
              <code className="dktx-code">operator</code> mode, typed instance name confirmation, and 2FA step-up.
            </div>
          </div>
          {isReadOnlyAccount && (
            <span className="dktx-badge dktx-badge-warn">
              Blocked: Account is Read-Only
            </span>
          )}
        </div>

        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10 }}>
          {POWER_ACTIONS.map((item) => {
            const disabled = !canOperate || isReadOnlyAccount;
            return (
              <button
                key={item.action}
                type="button"
                className={`dktx-btn ${item.btnClass}`}
                disabled={disabled}
                title={powerDisabledTooltip ?? item.description}
                onClick={() => {
                  setStepUpError(null);
                  setPendingDialog({
                    kind: 'power',
                    action: item.action,
                    title: `${item.label} "${instance.displayName}"`,
                    description: `${item.description} Type "${instance.displayName}" and verify 2FA to execute.`,
                    confirmLabel: `Execute ${item.action}`,
                    requiredTargetName: instance.displayName,
                  });
                }}
              >
                {item.label}
              </button>
            );
          })}
        </div>
      </section>

      {/* Browser SSH Terminal */}
      <SshTerminal
        instance={instance}
        user={user}
        helperBridge={bridge}
        helperPort={helperPort}
        onHelperPortChange={setHelperPort}
        helperPairingToken={helperPairingToken}
        onHelperPairingTokenChange={setHelperPairingToken}
      />

      {/* Historical Metrics Charts */}
      <section className="dktx-card" aria-label="Historical Telemetry Charts">
        <div className="dktx-card-header">
          <div>
            <h2 className="dktx-card-title">Historical Telemetry</h2>
            <div className="dktx-hint">CPU %, Memory %, Disk %, and Network Throughput</div>
          </div>
          <div style={{ display: 'flex', gap: 6 }}>
            {(['1h', '6h', '24h', '7d'] as const).map((range) => (
              <button
                key={range}
                type="button"
                className={`dktx-btn dktx-btn-sm ${
                  metricRange === range ? 'dktx-btn-primary' : 'dktx-btn-secondary'
                }`}
                onClick={() => void handleRangeChange(range)}
              >
                {range}
              </button>
            ))}
          </div>
        </div>

        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))',
            gap: 14,
          }}
        >
          <ResourceUtilizationChart points={metrics} />
          <NetworkThroughputChart points={metrics} />
        </div>
      </section>

      {/* Editable Private Mesh Endpoint Form */}
      <section className="dktx-card" aria-label="Private Mesh Endpoint Configuration">
        <div className="dktx-card-header">
          <div>
            <h2 className="dktx-card-title">Private Mesh Endpoint Configuration</h2>
            <div className="dktx-hint">
              Validated client &amp; server-side with <code className="dktx-code">isPrivateMeshHost</code>{' '}
              (Tailscale <code className="dktx-code">100.64.0.0/10</code>,{' '}
              <code className="dktx-code">*.ts.net</code>, or WireGuard RFC1918).
            </div>
          </div>
        </div>

        {networkValidationError && (
          <div className="dktx-alert-banner dktx-alert-error" role="alert">
            <span>{networkValidationError}</span>
          </div>
        )}

        <form onSubmit={(e) => void handleSaveNetworkEndpoint(e)} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))',
              gap: 12,
            }}
          >
            <div className="dktx-field">
              <label htmlFor="net-tailscale-ip" className="dktx-label">
                Tailscale / Private Mesh IP
              </label>
              <input
                id="net-tailscale-ip"
                type="text"
                className="dktx-input dktx-mono"
                placeholder="100.64.0.10"
                disabled={!canOperate || savingNetwork}
                value={netTailscaleIp}
                onChange={(e) => setNetTailscaleIp(e.target.value)}
              />
            </div>

            <div className="dktx-field">
              <label htmlFor="net-tailscale-host" className="dktx-label">
                Tailscale MagicDNS Hostname
              </label>
              <input
                id="net-tailscale-host"
                type="text"
                className="dktx-input dktx-mono"
                placeholder="node.tailnet.ts.net"
                disabled={!canOperate || savingNetwork}
                value={netTailscaleHostname}
                onChange={(e) => setNetTailscaleHostname(e.target.value)}
              />
            </div>

            <div className="dktx-field">
              <label htmlFor="net-ssh-port" className="dktx-label">
                SSH Port
              </label>
              <input
                id="net-ssh-port"
                type="number"
                min={1}
                max={65535}
                className="dktx-input"
                disabled={!canOperate || savingNetwork}
                value={netSshPort}
                onChange={(e) => setNetSshPort(Number(e.target.value) || 22)}
              />
            </div>

            <div className="dktx-field">
              <label htmlFor="net-ssh-user" className="dktx-label">
                SSH Username
              </label>
              <input
                id="net-ssh-user"
                type="text"
                className="dktx-input"
                disabled={!canOperate || savingNetwork}
                value={netSshUser}
                onChange={(e) => setNetSshUser(e.target.value)}
              />
            </div>

            <div className="dktx-field">
              <label htmlFor="net-rdp-port" className="dktx-label">
                RDP Port
              </label>
              <input
                id="net-rdp-port"
                type="number"
                min={1}
                max={65535}
                className="dktx-input"
                disabled={!canOperate || savingNetwork}
                value={netRdpPort}
                onChange={(e) => setNetRdpPort(Number(e.target.value) || 3389)}
              />
            </div>

            <div className="dktx-field">
              <label htmlFor="net-rdp-user" className="dktx-label">
                RDP Username
              </label>
              <input
                id="net-rdp-user"
                type="text"
                className="dktx-input"
                disabled={!canOperate || savingNetwork}
                value={netRdpUser}
                onChange={(e) => setNetRdpUser(e.target.value)}
              />
            </div>

            <div className="dktx-field">
              <label htmlFor="net-tls-url" className="dktx-label">
                TLS Monitor URL (https://)
              </label>
              <input
                id="net-tls-url"
                type="url"
                className="dktx-input"
                placeholder="https://service.tailnet.ts.net"
                disabled={!canOperate || savingNetwork}
                value={netTlsUrl}
                onChange={(e) => setNetTlsUrl(e.target.value)}
              />
            </div>
          </div>

          <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
            <button
              type="submit"
              className="dktx-btn dktx-btn-primary"
              disabled={!canOperate || savingNetwork}
              title={!canOperate ? 'Operator or Administrator role required' : undefined}
            >
              {savingNetwork ? 'Saving…' : 'Save Private Mesh Endpoint'}
            </button>
          </div>
        </form>
      </section>

      {/* Volumes & Boot Volume Backups */}
      <section className="dktx-card" aria-label="Volumes and Boot Volume Backups">
        <div className="dktx-card-header">
          <div>
            <h2 className="dktx-card-title">Volumes &amp; Boot Volume Backups</h2>
            <div className="dktx-hint">
              OCI Always Free allows up to 200 GB total Boot + Block storage and 5 volume backups per account.
            </div>
          </div>
        </div>

        {/* Attached Volumes */}
        {instance.volumes.length === 0 ? (
          <div className="dktx-hint" style={{ marginBottom: 14 }}>
            No volumes synced for this instance yet.
          </div>
        ) : (
          <div className="dktx-table-wrap" style={{ marginBottom: 16 }}>
            <table className="dktx-table">
              <thead>
                <tr>
                  <th>Volume</th>
                  <th>Role</th>
                  <th>Size</th>
                  <th>State</th>
                  <th>Backups</th>
                  <th>Last Backup</th>
                </tr>
              </thead>
              <tbody>
                {instance.volumes.map((vol) => (
                  <tr key={vol.id}>
                    <td>
                      <strong>{vol.displayName}</strong>
                    </td>
                    <td>
                      <span className={vol.isBootVolume ? 'dktx-badge dktx-badge-info' : 'dktx-badge dktx-badge-muted'}>
                        {vol.isBootVolume ? 'Boot Volume' : 'Block Volume'}
                      </span>
                    </td>
                    <td>{vol.sizeGb} GB</td>
                    <td>{vol.state}</td>
                    <td>{vol.backupsCount}</td>
                    <td>{formatShortTimestamp(vol.lastBackupAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* Create Snapshot Controls */}
        <div
          style={{
            padding: 12,
            borderRadius: 10,
            background: 'rgba(9, 16, 27, 0.72)',
            border: '1px solid var(--border-subtle)',
            marginBottom: 16,
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(190px, 1fr))',
            gap: 10,
            alignItems: 'end',
          }}
        >
          <div className="dktx-field">
            <label htmlFor="snap-volume" className="dktx-label">
              Boot Volume
            </label>
            <select
              id="snap-volume"
              className="dktx-select"
              value={snapshotVolumeId}
              onChange={(e) => setSnapshotVolumeId(e.target.value)}
              disabled={bootVolumes.length === 0}
            >
              {bootVolumes.length === 0 ? (
                <option value="">No boot volume</option>
              ) : (
                bootVolumes.map((v) => (
                  <option key={v.id} value={v.id}>
                    {v.displayName} ({v.sizeGb} GB)
                  </option>
                ))
              )}
            </select>
          </div>

          <div className="dktx-field">
            <label htmlFor="snap-name" className="dktx-label">
              Snapshot Label (Optional)
            </label>
            <input
              id="snap-name"
              type="text"
              className="dktx-input"
              placeholder="pre-upgrade-snapshot"
              value={snapshotName}
              onChange={(e) => setSnapshotName(e.target.value)}
            />
          </div>

          <div className="dktx-field">
            <label htmlFor="snap-type" className="dktx-label">
              Backup Type
            </label>
            <select
              id="snap-type"
              className="dktx-select"
              value={snapshotType}
              onChange={(e) => setSnapshotType(e.target.value as 'FULL' | 'INCREMENTAL')}
            >
              <option value="INCREMENTAL">INCREMENTAL</option>
              <option value="FULL">FULL</option>
            </select>
          </div>

          <button
            type="button"
            className="dktx-btn dktx-btn-primary"
            disabled={Boolean(snapshotDisabledTooltip)}
            title={snapshotDisabledTooltip}
            onClick={() => {
              const volId = snapshotVolumeId || bootVolumes[0]?.id;
              if (!volId) return;
              setStepUpError(null);
              setPendingDialog({
                kind: 'snapshot',
                volumeId: volId,
                displayName: snapshotName.trim(),
                backupType: snapshotType,
                title: `Create Backup Snapshot for "${instance.displayName}"`,
                description: `Type "${instance.displayName}" and verify 2FA to create a ${snapshotType} OCI boot volume backup.`,
                confirmLabel: 'Create Backup Snapshot',
                requiredTargetName: instance.displayName,
              });
            }}
          >
            Create Backup Snapshot
          </button>
        </div>

        {/* Backups Table */}
        {backups.length === 0 ? (
          <div className="dktx-hint">No volume backups recorded yet.</div>
        ) : (
          <div className="dktx-table-wrap">
            <table className="dktx-table">
              <thead>
                <tr>
                  <th>Backup Name</th>
                  <th>Type</th>
                  <th>State</th>
                  <th>Size</th>
                  <th>Created</th>
                </tr>
              </thead>
              <tbody>
                {backups.map((b) => (
                  <tr key={b.id}>
                    <td>
                      <strong>{b.displayName}</strong>
                    </td>
                    <td>
                      <span className="dktx-badge dktx-badge-muted">{b.type}</span>
                    </td>
                    <td>
                      <span
                        className={
                          b.lifecycleState === 'AVAILABLE'
                            ? 'dktx-badge dktx-badge-ok'
                            : 'dktx-badge dktx-badge-warn'
                        }
                      >
                        {b.lifecycleState}
                      </span>
                    </td>
                    <td>
                      {b.sizeGb} GB{b.uniqueSizeGb !== null ? ` (${b.uniqueSizeGb} GB unique)` : ''}
                    </td>
                    <td>{formatShortTimestamp(b.timeCreated)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* 120-Second Commit-Confirmed Safety Lock Demo / Control */}
      <section className="dktx-card" aria-label="120-Second Commit-Confirmed Safety Lock">
        <div className="dktx-card-header">
          <div>
            <h2 className="dktx-card-title">120-Second Commit-Confirmed Safety Lock</h2>
            <div className="dktx-hint">
              Propose risky firewall, Tailscale, SSH, or auth policy changes with automatic
              rollback if connectivity confirmation is not submitted within 120 seconds.
            </div>
          </div>
          <button
            type="button"
            className="dktx-btn dktx-btn-secondary dktx-btn-sm"
            disabled={!canManageSafetyLocks}
            onClick={() => {
              setLockKind('firewall');
              setLockDesc(`Restrict SSH ingress on ${instance.displayName} to Tailscale 100.64.0.0/10`);
              setLockRollback('Restore prior iptables/security-list rule allowing fallback subnet');
              setLockTtlSeconds(120);
            }}
          >
            Fill 120s Demo Proposal
          </button>
        </div>

        {/* Active / Pending countdown cards for this instance */}
        {safetyLocks.filter((l) => l.status === 'pending').length > 0 && (
          <div className="dktx-safety-stack">
            {safetyLocks
              .filter((l) => l.status === 'pending')
              .map((lock) => {
                const createdMs = Date.parse(lock.createdAt);
                const deadlineMs = Date.parse(lock.deadlineAt);
                const totalMs =
                  Number.isFinite(createdMs) && Number.isFinite(deadlineMs) && deadlineMs > createdMs
                    ? deadlineMs - createdMs
                    : 120_000;
                const remainingMs = Number.isFinite(deadlineMs) ? Math.max(0, deadlineMs - nowMs) : 0;
                const remainingSec = Math.ceil(remainingMs / 1000);
                const pct = Math.min(100, Math.max(0, (remainingMs / totalMs) * 100));

                return (
                  <div key={lock.id} className="dktx-safety-banner">
                    <div className="dktx-safety-header">
                      <div>
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
                          <span className="dktx-badge dktx-badge-warn">120s WATCHDOG ACTIVE</span>
                          <span className="dktx-badge dktx-badge-muted">{lock.kind}</span>
                          <strong style={{ color: '#fde68a' }}>
                            {remainingSec > 0 ? `${remainingSec}s until auto-revert` : 'Auto-reverting…'}
                          </strong>
                        </div>
                        <div style={{ fontWeight: 600, marginTop: 4 }}>{lock.description}</div>
                        <div className="dktx-hint">Rollback plan: {lock.rollbackSummary}</div>
                      </div>
                      <div className="dktx-safety-actions">
                        <button
                          type="button"
                          className="dktx-btn dktx-btn-warning dktx-btn-sm"
                          disabled={!canManageSafetyLocks}
                          onClick={() => {
                            setStepUpError(null);
                            setPendingDialog({
                              kind: 'confirm_lock',
                              lock,
                              title: 'Confirm Safety-Locked Change',
                              description: `Permanently keep "${lock.description}" and disarm the 120s auto-rollback timer.`,
                              confirmLabel: 'Confirm Change',
                              requiredTargetName: instance.displayName,
                            });
                          }}
                        >
                          Confirm Change
                        </button>
                        <button
                          type="button"
                          className="dktx-btn dktx-btn-danger dktx-btn-sm"
                          disabled={!canManageSafetyLocks}
                          onClick={() => {
                            setStepUpError(null);
                            setPendingDialog({
                              kind: 'revert_lock',
                              lock,
                              title: 'Revert Safety-Locked Change',
                              description: `Immediately trigger rollback: ${lock.rollbackSummary}.`,
                              confirmLabel: 'Revert Immediately',
                              requiredTargetName: instance.displayName,
                            });
                          }}
                        >
                          Revert Immediately
                        </button>
                      </div>
                    </div>
                    <div className="dktx-countdown-track">
                      <div className="dktx-countdown-fill" style={{ width: `${pct.toFixed(1)}%` }} />
                    </div>
                  </div>
                );
              })}
          </div>
        )}

        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (!canManageSafetyLocks) return;
            if (!lockDesc.trim() || !lockRollback.trim()) {
              setBanner({
                kind: 'error',
                text: 'Enter both a change description and rollback summary to arm a safety lock.',
              });
              return;
            }
            setStepUpError(null);
            setPendingDialog({
              kind: 'propose_lock',
              lockKind,
              descriptionText: lockDesc.trim(),
              rollbackSummary: lockRollback.trim(),
              ttlSeconds: Math.max(10, Math.min(3600, lockTtlSeconds)),
              title: `Propose ${lockTtlSeconds}s Safety Lock on "${instance.displayName}"`,
              description: `Armed change "${lockDesc.trim()}" will auto-revert after ${lockTtlSeconds}s unless confirmed.`,
              confirmLabel: `Arm ${lockTtlSeconds}s Safety Lock`,
              requiredTargetName: instance.displayName,
            });
          }}
          style={{ display: 'flex', flexDirection: 'column', gap: 12, marginBottom: 14 }}
        >
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))',
              gap: 10,
            }}
          >
            <div className="dktx-field">
              <label htmlFor="lock-kind" className="dktx-label">
                Change Domain
              </label>
              <select
                id="lock-kind"
                className="dktx-select"
                disabled={!canManageSafetyLocks}
                value={lockKind}
                onChange={(e) => setLockKind(e.target.value as SafetyLockKind)}
              >
                <option value="firewall">firewall</option>
                <option value="tailscale">tailscale</option>
                <option value="ssh_config">ssh_config</option>
                <option value="auth_policy">auth_policy</option>
              </select>
            </div>

            <div className="dktx-field">
              <label htmlFor="lock-ttl" className="dktx-label">
                Commit Window (seconds)
              </label>
              <input
                id="lock-ttl"
                type="number"
                min={10}
                max={3600}
                className="dktx-input"
                disabled={!canManageSafetyLocks}
                value={lockTtlSeconds}
                onChange={(e) => setLockTtlSeconds(Number(e.target.value) || 120)}
              />
            </div>

            <div className="dktx-field">
              <label htmlFor="lock-desc" className="dktx-label">
                Proposed Change Description
              </label>
              <input
                id="lock-desc"
                type="text"
                className="dktx-input"
                placeholder="e.g. Lock SSH port 22 to Tailscale subnet only"
                disabled={!canManageSafetyLocks}
                value={lockDesc}
                onChange={(e) => setLockDesc(e.target.value)}
              />
            </div>

            <div className="dktx-field">
              <label htmlFor="lock-rollback" className="dktx-label">
                Automatic Rollback Plan
              </label>
              <input
                id="lock-rollback"
                type="text"
                className="dktx-input"
                placeholder="e.g. Restore prior UFW / sshd_config backup"
                disabled={!canManageSafetyLocks}
                value={lockRollback}
                onChange={(e) => setLockRollback(e.target.value)}
              />
            </div>
          </div>

          <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
            <button
              type="submit"
              className="dktx-btn dktx-btn-warning"
              disabled={!canManageSafetyLocks}
              title={!canManageSafetyLocks ? 'Administrator role required to manage safety locks' : undefined}
            >
              Propose Safety-Locked Change (2FA)
            </button>
          </div>
        </form>

        {safetyLocks.length > 0 && (
          <div className="dktx-table-wrap">
            <table className="dktx-table">
              <thead>
                <tr>
                  <th>Status</th>
                  <th>Kind</th>
                  <th>Description</th>
                  <th>Rollback Summary</th>
                  <th>Deadline</th>
                </tr>
              </thead>
              <tbody>
                {safetyLocks.slice(0, 8).map((l) => (
                  <tr key={l.id}>
                    <td>
                      <span className={lockStatusBadgeClass(l.status)}>{l.status}</span>
                    </td>
                    <td>{l.kind}</td>
                    <td>{l.description}</td>
                    <td>{l.rollbackSummary}</td>
                    <td>{formatShortTimestamp(l.deadlineAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <StepUpDialog
        open={Boolean(pendingDialog)}
        title={pendingDialog?.title ?? ''}
        description={pendingDialog?.description}
        confirmLabel={pendingDialog?.confirmLabel ?? 'Verify & Execute'}
        requiredTargetName={pendingDialog?.requiredTargetName}
        totpEnabled={user.totpEnabled}
        passkeyCount={user.passkeyCount}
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
