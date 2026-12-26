import { useCallback, useEffect, useState } from 'react';
import {
  canPerform,
  DEFAULT_HVR_LINUX_DOWNLOAD_URL,
  DEFAULT_HVR_UPDATE_FEED_URL,
  type AutoDiscoveryReport,
  type DiscoveredHnmoEndpoint,
  type HvrUpdateStatus,
  type Role,
  type SetupChecklistStatus,
  type StepUpProof,
  type TailscaleAclAuditResult,
  type TailscaleAclConfigSummary,
  type UserProfile,
  type VpsInstance,
} from '@dktx/shared';
import {
  ApiError,
  api,
  type AppTab,
  type HelperBridge,
  type HelperBridgeStatus,
  type HelperFolderSecurityReport,
  type HelperUpdateCheckResult,
  type LocalHnmoDetection,
} from '../api/client';
import { SafeSecretInput } from '../components/SafeSecretInput';
import { SimpleSetupView } from '../components/SimpleSetupView';
import { StepUpDialog } from '../components/StepUpDialog';
import { useSimpleMode } from '../context/SimpleModeContext';
import { buildOciIamPolicySnippets } from '../utils/dashboardFilters';

export interface SetupGuidePageProps {
  user: UserProfile;
  instances?: VpsInstance[];
  helperBridge: HelperBridge;
  onNavigate: (tab: AppTab, subView?: string) => void;
  onFleetChanged?: () => void;
}

type PendingWizardDialog =
  | {
      kind: 'seed_sandbox';
      title: string;
      description: string;
      confirmLabel: string;
      requiredTargetName: string;
    }
  | {
      kind: 'pair_helper';
      deviceName: string;
      roleCap: Role;
      title: string;
      description: string;
      confirmLabel: string;
    }
  | {
      kind: 'apply_linux_update';
      targetVersion: string;
      title: string;
      description: string;
      confirmLabel: string;
      requiredTargetName: string;
    }
  | {
      kind: 'apply_discovery';
      matches: Array<{
        instanceId: string;
        tailscaleIp?: string | null;
        tailscaleHostname?: string | null;
        tailscaleNodeId?: string | null;
      }>;
      title: string;
      description: string;
      confirmLabel: string;
      requiredTargetName: string;
    }
  | {
      kind: 'save_tailscale_acl';
      ownerIdentity: string | null;
      tailnet: string | null;
      apiToken?: string;
      clearApiToken?: boolean;
      gamePorts: string[];
      title: string;
      description: string;
      confirmLabel: string;
      requiredTargetName: string;
    }
  | {
      kind: 'open_admin_tunnel';
      instanceId: string;
      displayName: string;
      endpointHost: string;
      remoteAdminPort: number;
      title: string;
      description: string;
      confirmLabel: string;
    };

function statusBadge(done: boolean, doneLabel = 'Ready', pendingLabel = 'To do') {
  return (
    <span className={done ? 'dktx-badge dktx-badge-ok' : 'dktx-badge dktx-badge-warn'}>
      {done ? `✓ ${doneLabel}` : pendingLabel}
    </span>
  );
}

/**
 * Beginner-friendly Built-In Setup Wizard, Auto-Discovery, & Live Readiness Guide.
 * Automatically checks 2FA, Tailscale mesh peers, Windows Helper (HVR.exe), Oracle accounts,
 * and local/remote HNMO AdminPanel & Bridge endpoints.
 */
export function SetupGuidePage({
  user,
  instances = [],
  helperBridge,
  onNavigate,
  onFleetChanged,
}: SetupGuidePageProps) {
  const { simpleMode, bi } = useSimpleMode();
  const isAdmin = canPerform(user.role, 'oci:account_write');
  const canApplyMatches = canPerform(user.role, 'oci:account_write');
  const canPair = canPerform(user.role, 'devices:manage');

  const [setupStatus, setSetupStatus] = useState<SetupChecklistStatus | null>(null);
  const [helperStatus, setHelperStatus] = useState<HelperBridgeStatus | null>(null);
  const [helperFolderSecurity, setHelperFolderSecurity] = useState<HelperFolderSecurityReport | null>(null);
  const [aclConfig, setAclConfig] = useState<TailscaleAclConfigSummary | null>(null);
  const [showAdvancedAcl, setShowAdvancedAcl] = useState(false);
  const [aclOwnerIdentity, setAclOwnerIdentity] = useState('');
  const [aclTailnet, setAclTailnet] = useState('');
  const [aclApiToken, setAclApiToken] = useState('');
  const [aclGamePortsText, setAclGamePortsText] = useState('80, 443, 44405, 55901');
  const [aclAuditResult, setAclAuditResult] = useState<TailscaleAclAuditResult | null>(null);
  const [auditingAcl, setAuditingAcl] = useState(false);
  const [refreshingAclPreview, setRefreshingAclPreview] = useState(false);
  const [localHnmo, setLocalHnmo] = useState<LocalHnmoDetection | null>(null);
  const [discovery, setDiscovery] = useState<AutoDiscoveryReport | null>(null);
  const [selectedMatchIds, setSelectedMatchIds] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [discovering, setDiscovering] = useState(false);
  const [applyingMatches, setApplyingMatches] = useState(false);
  const [tunnelBusyKey, setTunnelBusyKey] = useState<string | null>(null);
  const [tunnelUrls, setTunnelUrls] = useState<Record<string, string>>({});
  const [updateStatus, setUpdateStatus] = useState<HvrUpdateStatus | null>(null);
  const [helperUpdate, setHelperUpdate] = useState<HelperUpdateCheckResult | null>(null);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [applyingUpdate, setApplyingUpdate] = useState(false);
  const [banner, setBanner] = useState<{ kind: 'success' | 'info' | 'error'; text: string } | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [pairingResult, setPairingResult] = useState<{ deviceName: string; pairingCode?: string } | null>(null);

  const [pendingDialog, setPendingDialog] = useState<PendingWizardDialog | null>(null);
  const [stepUpBusy, setStepUpBusy] = useState(false);
  const [stepUpError, setStepUpError] = useState<string | null>(null);

  const policySnippets = buildOciIamPolicySnippets('hvr-control-plane');
  const currentBrowserOrigin =
    typeof window !== 'undefined' ? window.location.origin : setupStatus?.origin ?? 'http://localhost:3410';

  const runDiscovery = useCallback(
    async (silent = false) => {
      setDiscovering(true);
      try {
        const [report, helperLocal] = await Promise.all([
          api.autoDiscover(),
          helperBridge.detectLocalHnmo().catch(() => null),
        ]);
        setDiscovery(report);
        setSelectedMatchIds(report.suggestedInstanceMatches.map((m) => m.instanceId));
        if (helperLocal) {
          setLocalHnmo(helperLocal);
        }
        if (!silent) {
          setBanner({
            kind: 'info',
            text: `Auto-discovery found ${report.peers.length} Tailscale peer(s), ${report.hnmoEndpoints.length} HNMO endpoint(s), and ${report.suggestedInstanceMatches.length} VPS match(es).`,
          });
        }
      } catch (err) {
        if (!silent) {
          setBanner({
            kind: 'error',
            text: err instanceof ApiError ? err.message : 'Auto-discovery failed.',
          });
        }
      } finally {
        setDiscovering(false);
      }
    },
    [helperBridge],
  );

  const runUpdateCheck = useCallback(
    async (silent = false) => {
      setCheckingUpdate(true);
      try {
        const [sysRes, helperRes] = await Promise.all([
          api.checkSystemUpdate(),
          helperBridge.checkUpdate().catch(() => null),
        ]);
        setUpdateStatus(sysRes);
        setHelperUpdate(helperRes);
        if (!silent) {
          setBanner({
            kind: sysRes.ok ? (sysRes.updateAvailable ? 'success' : 'info') : 'error',
            text: sysRes.statusMessage,
          });
        }
      } catch (err) {
        if (!silent) {
          setBanner({
            kind: 'error',
            text: err instanceof ApiError ? err.message : 'Unable to check for HVR updates.',
          });
        }
      } finally {
        setCheckingUpdate(false);
      }
    },
    [helperBridge],
  );

  const loadStatus = useCallback(async () => {
    setLoading(true);
    try {
      const [s, h, hSec, acl] = await Promise.all([
        api.getSetupStatus(),
        helperBridge.getStatus().catch(() => null),
        helperBridge.getFolderSecurity().catch(() => null),
        isAdmin ? api.getTailscaleAclConfig().catch(() => null) : Promise.resolve(null),
      ]);
      setSetupStatus(s);
      setHelperStatus(h);
      setHelperFolderSecurity(hSec);
      if (acl) {
        setAclConfig(acl);
        setAclOwnerIdentity(acl.ownerIdentity ?? '');
        setAclTailnet(acl.tailnet ?? s.tailnetSuffix ?? '');
        setAclAuditResult(acl.lastAudit);
      }
      void runDiscovery(true);
      void runUpdateCheck(true);
    } catch (err) {
      setBanner({
        kind: 'error',
        text: err instanceof ApiError ? err.message : 'Unable to check live setup status.',
      });
    } finally {
      setLoading(false);
    }
  }, [helperBridge, isAdmin, runDiscovery, runUpdateCheck]);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  const copyText = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      window.setTimeout(() => {
        setCopiedKey((prev) => (prev === key ? null : prev));
      }, 2500);
    } catch {
      setBanner({ kind: 'error', text: 'Clipboard access blocked; copy the highlighted text manually.' });
    }
  };

  const parseAclGamePorts = () =>
    aclGamePortsText
      .split(/[,\s]+/)
      .map((p) => p.trim())
      .filter(Boolean);

  const handleRefreshAclPreview = async () => {
    if (!isAdmin) return;
    setRefreshingAclPreview(true);
    try {
      const refreshed = await api.getTailscaleAclConfig(parseAclGamePorts());
      setAclConfig(refreshed);
    } catch (err) {
      setBanner({
        kind: 'error',
        text: err instanceof ApiError ? err.message : 'Unable to refresh Mode T ACL preview.',
      });
    } finally {
      setRefreshingAclPreview(false);
    }
  };

  const handleSaveTailscaleAclConfig = (clearApiToken = false) => {
    if (!isAdmin) return;
    setStepUpError(null);
    setPendingDialog({
      kind: 'save_tailscale_acl',
      ownerIdentity: aclOwnerIdentity.trim() || null,
      tailnet: aclTailnet.trim() || null,
      apiToken: clearApiToken ? undefined : aclApiToken.trim() || undefined,
      clearApiToken,
      gamePorts: parseAclGamePorts(),
      title: clearApiToken ? 'Remove Stored Tailscale ACL Audit Token' : 'Save Mode T Tailscale ACL Settings',
      description: clearApiToken
        ? 'Confirm 2FA to delete the encrypted read-only Tailscale API token from the control plane.'
        : 'Confirm 2FA to save owner identity, tailnet name, allowed game ports, and write-only encrypted read-only Tailscale API token.',
      confirmLabel: clearApiToken ? 'Remove Token' : 'Save ACL Settings',
      requiredTargetName: 'tailscale-acl',
    });
  };

  const handleRunAclAudit = async () => {
    if (!isAdmin) return;
    setAuditingAcl(true);
    try {
      const result = await api.auditTailscaleAcl({
        tailnet: aclTailnet.trim() || undefined,
        apiToken: aclApiToken.trim() || undefined,
        ownerIdentity: aclOwnerIdentity.trim() || undefined,
        gamePorts: parseAclGamePorts(),
      });
      setAclAuditResult(result);
      setSetupStatus((prev) =>
        prev
          ? {
              ...prev,
              tailscale: {
                ...prev.tailscale,
                aclAuditSafe: result.safe,
                aclLastCheckedAt: result.checkedAt,
              },
            }
          : prev,
      );
      setBanner({
        kind: result.safe ? 'success' : 'error',
        text: result.summary,
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        text: err instanceof ApiError ? err.message : 'Tailscale ACL audit failed.',
      });
    } finally {
      setAuditingAcl(false);
    }
  };

  const handleApplyMatches = () => {
    if (!discovery || discovery.suggestedInstanceMatches.length === 0 || !canApplyMatches) return;
    const chosen = discovery.suggestedInstanceMatches.filter((m) =>
      selectedMatchIds.includes(m.instanceId),
    );
    if (chosen.length === 0) {
      setBanner({
        kind: 'info',
        text: 'Select at least one verified Tailscale match to apply.',
      });
      return;
    }
    setStepUpError(null);
    setPendingDialog({
      kind: 'apply_discovery',
      matches: chosen.map((m) => ({
        instanceId: m.instanceId,
        tailscaleIp: m.tailscaleIp,
        tailscaleHostname: m.tailscaleHostname,
        tailscaleNodeId: m.peerNodeId ?? null,
      })),
      title: `Approve & Apply ${chosen.length} Tailscale Match(es)`,
      description: `Review each machine identity carefully before binding private mesh addresses: ${chosen
        .map((m) => `${m.displayName} <- ${m.peerHostName} (${m.tailscaleIp}, via ${m.matchBasis})`)
        .join('; ')}.`,
      confirmLabel: 'Verify 2FA & Apply Matches',
      requiredTargetName: 'apply-discovery',
    });
  };

  const handleOpenAdminTunnel = (ep: DiscoveredHnmoEndpoint) => {
    const matchingInst = instances.find(
      (i) => i.tailscaleIp === ep.host || i.tailscaleHostname === ep.host || i.privateIp === ep.host,
    );
    if (!matchingInst) {
      setBanner({
        kind: 'info',
        text: `Link or match "${ep.peerName}" (${ep.host}) to a VPS instance in Step 2 above before opening an authorized HVR SSH tunnel.`,
      });
      return;
    }

    setStepUpError(null);
    setPendingDialog({
      kind: 'open_admin_tunnel',
      instanceId: matchingInst.id,
      displayName: matchingInst.displayName,
      endpointHost: ep.host,
      remoteAdminPort: ep.port,
      title: `Open HNMO Admin Panel Tunnel (${matchingInst.displayName})`,
      description: `Verify 2FA to issue a single-use server-signed tunnel ticket for ${matchingInst.displayName} (remote 127.0.0.1:${ep.port}).`,
      confirmLabel: 'Authorize & Open Tunnel',
    });
  };

  const handleUseBridgeInHnmoTab = (bridgeUrl: string) => {
    try {
      sessionStorage.setItem('hvr_prefill_bridge_url', bridgeUrl);
    } catch {
      // Ignore storage errors; user can paste manually if blocked.
    }
    onNavigate('hnmo');
  };

  const waitForRestartAndReload = () => {
    window.setTimeout(() => {
      let attempts = 0;
      const timer = window.setInterval(async () => {
        attempts += 1;
        try {
          const res = await fetch('/api/health', { cache: 'no-store' });
          if (res.ok) {
            window.clearInterval(timer);
            window.location.reload();
            return;
          }
        } catch {
          // Control plane is still restarting; keep waiting cleanly.
        }
        if (attempts >= 75) {
          window.clearInterval(timer);
          window.location.reload();
        }
      }, 1200);
    }, 2000);
  };

  const handleStepUpConfirm = async (proof: StepUpProof) => {
    if (!pendingDialog) return;
    setStepUpBusy(true);
    setStepUpError(null);
    try {
      if (pendingDialog.kind === 'seed_sandbox') {
        const res = await api.seedSandboxAccounts(proof);
        onFleetChanged?.();
        await loadStatus();
        setBanner({
          kind: 'success',
          text: `Loaded ${res.accounts.length} demo Oracle accounts with Linux & Windows VMs. Open Fleet Dashboard to explore!`,
        });
      } else if (pendingDialog.kind === 'pair_helper') {
        const res = await api.pairDevice({
          deviceName: pendingDialog.deviceName,
          roleCap: pendingDialog.roleCap,
          stepUp: proof,
        });
        setPairingResult({
          deviceName: res.device.deviceName,
          pairingCode: res.pairingCode,
        });
        await loadStatus();
        setBanner({
          kind: 'success',
          text: `Created helper pairing for "${res.device.deviceName}". Paste the code below into HVR.exe -> Pairing Token & Origins.`,
        });
      } else if (pendingDialog.kind === 'apply_linux_update') {
        const res = await api.applySystemUpdate(proof);
        setBanner({
          kind: res.ok ? 'success' : 'error',
          text: res.message,
        });
        if (res.restarted) {
          waitForRestartAndReload();
        }
      } else if (pendingDialog.kind === 'apply_discovery') {
        setApplyingMatches(true);
        try {
          const res = await api.applyDiscoveryMatches(pendingDialog.matches, proof);
          onFleetChanged?.();
          setBanner({
            kind: 'success',
            text: `Updated verified Tailscale identity for ${res.updatedCount} VPS instance(s).`,
          });
          await runDiscovery(true);
        } finally {
          setApplyingMatches(false);
        }
      } else if (pendingDialog.kind === 'save_tailscale_acl') {
        const saved = await api.saveTailscaleAclConfig({
          ownerIdentity: pendingDialog.ownerIdentity,
          tailnet: pendingDialog.tailnet,
          apiToken: pendingDialog.apiToken,
          clearApiToken: pendingDialog.clearApiToken,
          gamePorts: pendingDialog.gamePorts,
          stepUp: proof,
        });
        setAclConfig(saved);
        setAclOwnerIdentity(saved.ownerIdentity ?? '');
        setAclTailnet(saved.tailnet ?? '');
        setAclAuditResult(saved.lastAudit);
        setAclApiToken('');
        await loadStatus();
        setBanner({
          kind: 'success',
          text: pendingDialog.clearApiToken
            ? 'Removed stored Tailscale read-only API token.'
            : 'Saved Mode T Tailscale ACL identity & audit configuration.',
        });
      } else if (pendingDialog.kind === 'open_admin_tunnel') {
        const key = `${pendingDialog.endpointHost}:${pendingDialog.remoteAdminPort}`;
        setTunnelBusyKey(key);
        try {
          const ticketRes = await api.createHelperAdminTunnelTicket(
            pendingDialog.instanceId,
            { remoteAdminPort: pendingDialog.remoteAdminPort },
            proof,
          );
          const res = await helperBridge.openAdminTunnel({
            ticket: ticketRes.ticket,
            keyId: helperStatus?.keys?.[0]?.id,
          });
          setTunnelUrls((prev) => ({ ...prev, [key]: res.localUrl }));
          window.open(res.localUrl, '_blank', 'noopener,noreferrer');
          setBanner({
            kind: 'success',
            text: `HNMO Admin Panel tunnel ready at ${res.localUrl} (forwarding to ${pendingDialog.displayName} 127.0.0.1:${pendingDialog.remoteAdminPort}).`,
          });
        } finally {
          setTunnelBusyKey(null);
        }
      }
      setPendingDialog(null);
    } catch (err) {
      setStepUpError(err instanceof Error ? err.message : 'Action failed.');
    } finally {
      setStepUpBusy(false);
    }
  };

  const step1Done = Boolean(setupStatus?.readiness.twoFactorEnabled);
  const step2Done = (setupStatus?.readiness.oracleAccountsCount ?? 0) > 0;
  const step3Done = Boolean(helperStatus?.available || (setupStatus?.readiness.pairedDevicesCount ?? 0) > 0);
  const step4Done = Boolean(
    setupStatus?.readiness.googleAuthEnabled ||
      (setupStatus?.readiness.hnmoLinksCount ?? 0) > 0 ||
      Boolean(localHnmo?.found),
  );
  const completedCore = [step1Done, step2Done, step3Done].filter(Boolean).length;

  const openSeedSandboxPrompt = () => {
    setStepUpError(null);
    setPendingDialog({
      kind: 'seed_sandbox',
      title: 'Load 2 Demo Mock Oracle Accounts',
      description:
        'Safely creates 2 simulated Oracle accounts (Linux in Singapore & Windows in Sydney, Always Free quotas, idle alerts). Zero connection to real Oracle Cloud.',
      confirmLabel: 'Create Demo Fleet',
      requiredTargetName: 'sandbox',
    });
  };

  const openPairHelperPrompt = () => {
    setStepUpError(null);
    setPendingDialog({
      kind: 'pair_helper',
      deviceName: helperStatus?.deviceName || 'Windows-PC',
      roleCap: 'Operator',
      title: 'Pair HVR Windows App (HVR.exe)',
      description:
        'Generates a one-time pairing code for HVR.exe tray menu -> Pairing Token & Origins.',
      confirmLabel: 'Generate Pairing Code',
    });
  };

  return (
    <>
      {simpleMode ? (
        <SimpleSetupView
          user={user}
          instances={instances}
          setupStatus={setupStatus}
          helperStatus={helperStatus}
          discovery={discovery}
          discovering={discovering}
          banner={banner}
          pairingResult={pairingResult}
          step1Done={step1Done}
          step2Done={step2Done}
          step3Done={step3Done}
          onScanNetwork={() => runDiscovery(false)}
          onApplyMatches={handleApplyMatches}
          onSeedSandbox={openSeedSandboxPrompt}
          onPairHelper={openPairHelperPrompt}
          onDismissBanner={() => setBanner(null)}
          onNavigate={onNavigate}
        />
      ) : (
        <div className="dktx-grid" style={{ gap: 18 }}>
      <div className="dktx-page-header" style={{ marginBottom: 0 }}>
        <div>
          <h1 className="dktx-page-title">HNMO VPS Remote (HVR) — Auto-Setup &amp; Beginner Guide</h1>
          <p className="dktx-page-subtitle">
            Runs cleanly from <code className="dktx-code">HVR.exe</code> (no CMD windows needed), auto-detects
            Tailscale VPS &amp; HNMO AdminPanel/Bridge endpoints, and guides you step by step.
          </p>
        </div>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <button
            type="button"
            className="dktx-btn dktx-btn-secondary"
            disabled={discovering}
            onClick={() => void runDiscovery(false)}
          >
            {discovering ? 'Scanning Mesh…' : '⚡ Scan Network & Auto-Detect'}
          </button>
          <button
            type="button"
            className="dktx-btn dktx-btn-secondary"
            disabled={loading}
            onClick={() => void loadStatus()}
          >
            {loading ? 'Checking…' : '↻ Re-check Environment'}
          </button>
          <button
            type="button"
            className="dktx-btn dktx-btn-primary"
            onClick={() => onNavigate('dashboard')}
          >
            Open Fleet Dashboard →
          </button>
        </div>
      </div>

      {banner && (
        <div className={`dktx-alert-banner dktx-alert-${banner.kind}`} role="status">
          <span>{banner.text}</span>
          <button type="button" className="dktx-btn dktx-btn-ghost dktx-btn-sm" onClick={() => setBanner(null)}>
            Dismiss
          </button>
        </div>
      )}

      {/* Live Environment Auto-Detection */}
      <section className="dktx-card" aria-label="Live Environment Summary">
        <div className="dktx-card-header">
          <div>
            <h2 className="dktx-card-title">Live Environment Auto-Check</h2>
            <div className="dktx-hint">
              Detected automatically from HVR Control Plane, Windows Helper (<code className="dktx-code">HVR.exe</code>), and Tailscale ({completedCore}/3 core steps ready).
            </div>
          </div>
          <span className={completedCore === 3 ? 'dktx-badge dktx-badge-ok' : 'dktx-badge dktx-badge-info'}>
            {completedCore}/3 Core Ready {step4Done ? '· HNMO / Extras Active' : ''}
          </span>
        </div>

        <div className="dktx-grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: 12 }}>
          <div style={{ padding: 12, borderRadius: 10, background: 'rgba(15,23,42,0.55)', border: '1px solid rgba(148,163,184,0.16)' }}>
            <div className="dktx-hint" style={{ fontSize: 11 }}>Control Plane Host</div>
            <div style={{ fontWeight: 600, marginTop: 4 }}>
              {setupStatus ? `${setupStatus.platform === 'win32' ? 'Windows' : 'Linux'} · Node ${setupStatus.nodeVersion}` : 'Checking…'}
            </div>
            <div className="dktx-hint" style={{ fontSize: 11, marginTop: 4 }}>
              URL: <code className="dktx-code">{currentBrowserOrigin}</code>
            </div>
          </div>

          <div style={{ padding: 12, borderRadius: 10, background: 'rgba(15,23,42,0.55)', border: '1px solid rgba(148,163,184,0.16)' }}>
            <div className="dktx-hint" style={{ fontSize: 11 }}>Tailscale Private Mesh</div>
            <div style={{ fontWeight: 600, marginTop: 4 }}>
              {setupStatus?.tailscale.running ? (
                <span className="dktx-badge dktx-badge-ok">Connected · {discovery?.peers.length ?? 0} peer(s)</span>
              ) : (
                <span className="dktx-badge">{setupStatus?.isLocalhost ? 'Local PC Mode' : 'Not detected'}</span>
              )}
            </div>
            <div className="dktx-hint" style={{ fontSize: 11, marginTop: 4 }}>
              {setupStatus?.tailscale.dnsName
                ? `${setupStatus.tailscale.dnsName} (${setupStatus.tailscale.tailscaleIp ?? ''})`
                : 'Install Tailscale when connecting remote Linux/Windows VPS.'}
            </div>
          </div>

          <div style={{ padding: 12, borderRadius: 10, background: 'rgba(15,23,42,0.55)', border: '1px solid rgba(148,163,184,0.16)' }}>
            <div className="dktx-hint" style={{ fontSize: 11 }}>HVR Windows App (HVR.exe)</div>
            <div style={{ fontWeight: 600, marginTop: 4 }}>
              {helperStatus?.available ? (
                <span className="dktx-badge dktx-badge-ok">Paired on 127.0.0.1:47390</span>
              ) : (
                <span className="dktx-badge dktx-badge-warn">Needs Pairing / Launch HVR.exe</span>
              )}
            </div>
            <div className="dktx-hint" style={{ fontSize: 11, marginTop: 4 }}>
              {helperStatus?.available
                ? `${helperStatus.deviceName ?? 'Desktop'} · ${helperStatus.keys.length} local SSH key(s)`
                : 'Run HVR.exe to start Control Plane silently, manage SSH keys, RDP, and AdminPanel tunnels.'}
            </div>
          </div>

          <div style={{ padding: 12, borderRadius: 10, background: 'rgba(15,23,42,0.55)', border: '1px solid rgba(148,163,184,0.16)' }}>
            <div className="dktx-hint" style={{ fontSize: 11 }}>HTTPS Context (Passkeys / Google / Push)</div>
            <div style={{ fontWeight: 600, marginTop: 4 }}>
              {setupStatus?.isHttps || setupStatus?.isLocalhost ? (
                <span className="dktx-badge dktx-badge-ok">Browser Secure Context</span>
              ) : (
                <span className="dktx-badge dktx-badge-warn">Use https://*.ts.net</span>
              )}
            </div>
            <div className="dktx-hint" style={{ fontSize: 11, marginTop: 4 }}>
              {setupStatus?.isHttps
                ? 'Tailscale *.ts.net HTTPS active'
                : 'localhost works for Passkeys; Google Sign-In/Push prefer *.ts.net HTTPS'}
            </div>
          </div>

          <div style={{ padding: 12, borderRadius: 10, background: 'rgba(15,23,42,0.55)', border: '1px solid rgba(148,163,184,0.16)' }}>
            <div className="dktx-hint" style={{ fontSize: 11 }}>Local App Data Folder Permissions</div>
            <div style={{ fontWeight: 600, marginTop: 4 }}>
              {setupStatus?.localSecurity ? (
                setupStatus.localSecurity.userOnlyOk && (helperFolderSecurity ? helperFolderSecurity.userOnly : true) ? (
                  <span className="dktx-badge dktx-badge-ok">User-Only Protected</span>
                ) : (
                  <span className="dktx-badge dktx-badge-warn">Check Permissions</span>
                )
              ) : (
                <span className="dktx-badge">Checking…</span>
              )}
            </div>
            <div className="dktx-hint" style={{ fontSize: 11, marginTop: 4 }}>
              <button
                type="button"
                className="dktx-btn dktx-btn-ghost dktx-btn-sm"
                style={{ padding: '2px 6px', marginTop: 2 }}
                onClick={() => onNavigate('security')}
              >
                Inspect / Erase Local Data →
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* Verified Auto-Update Status (Cloudflare R2 + Ed25519 Hub Signature) */}
      <section className="dktx-card" aria-label="HVR Automatic Updates">
        <div className="dktx-card-header">
          <div>
            <h2 className="dktx-card-title">HVR Software Updates (Ed25519 Verified Auto-Update)</h2>
            <div className="dktx-hint">
              Checks your Cloudflare R2 release feed (<code className="dktx-code">{DEFAULT_HVR_UPDATE_FEED_URL}</code>) and verifies Ed25519 signatures + SHA-256 checksums before updating.
            </div>
          </div>
          {updateStatus?.updateAvailable ? (
            <span className="dktx-badge dktx-badge-warn">Update Ready: v{updateStatus.latestVersion}</span>
          ) : updateStatus?.ok ? (
            <span className="dktx-badge dktx-badge-ok">Up to date · v{updateStatus.currentVersion}</span>
          ) : (
            <span className="dktx-badge">v{updateStatus?.currentVersion ?? '0.2.0'}</span>
          )}
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <div style={{ fontSize: 13 }}>
            Control Plane: <strong>v{updateStatus?.currentVersion ?? '0.2.0'}</strong>
            {helperStatus?.version ? (
              <span>
                {' '}
                · HVR.exe Tray: <strong>v{helperStatus.version}</strong>
              </span>
            ) : null}
            {updateStatus?.latestVersion ? (
              <span>
                {' '}
                · Hub Latest: <strong>v{updateStatus.latestVersion}</strong>
                {updateStatus.manifestVerified && updateStatus.keyId ? ` (Ed25519 Key ${updateStatus.keyId})` : ''}
              </span>
            ) : null}
          </div>

          {updateStatus?.notesEn && (
            <div className="dktx-hint" style={{ fontSize: 12 }}>
              <strong>Release notes:</strong> {updateStatus.notesEn}
            </div>
          )}

          {updateStatus && !updateStatus.updateAvailable && updateStatus.statusMessage && (
            <div className="dktx-hint" style={{ fontSize: 12 }}>
              {updateStatus.statusMessage}
            </div>
          )}

          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
            <button
              type="button"
              className="dktx-btn dktx-btn-secondary dktx-btn-sm"
              disabled={checkingUpdate}
              onClick={() => void runUpdateCheck(false)}
            >
              {checkingUpdate ? 'Checking…' : '↻ Check for Updates Now'}
            </button>

            <button
              type="button"
              className="dktx-btn dktx-btn-ghost dktx-btn-sm"
              onClick={() => onNavigate('whats-new')}
            >
              📋 What&apos;s new / Có gì mới
            </button>

            {helperStatus?.available && (helperUpdate?.updateAvailable || updateStatus?.updateAvailable) && (
              <button
                type="button"
                className="dktx-btn dktx-btn-primary dktx-btn-sm"
                disabled={applyingUpdate}
                onClick={async () => {
                  setApplyingUpdate(true);
                  try {
                    const res = await helperBridge.applyUpdate();
                    setBanner({
                      kind: res.ok ? 'success' : 'error',
                      text: res.message,
                    });
                    if (res.ok) {
                      waitForRestartAndReload();
                    }
                  } catch (err) {
                    setBanner({
                      kind: 'error',
                      text: err instanceof Error ? err.message : 'Failed to trigger HVR.exe update.',
                    });
                  } finally {
                    setApplyingUpdate(false);
                  }
                }}
              >
                {applyingUpdate
                  ? 'Downloading & Verifying…'
                  : `⚡ Update HVR.exe + Console to v${helperUpdate?.latestVersion ?? updateStatus?.latestVersion}`}
              </button>
            )}

            {isAdmin && updateStatus?.updateAvailable && updateStatus.latestVersion && updateStatus.canSelfUpdateServer && (
              <button
                type="button"
                className="dktx-btn dktx-btn-primary dktx-btn-sm"
                onClick={() => {
                  setStepUpError(null);
                  setPendingDialog({
                    kind: 'apply_linux_update',
                    targetVersion: updateStatus.latestVersion!,
                    title: `Update Control Plane to v${updateStatus.latestVersion}`,
                    description: `Downloads signed Linux bundle from Cloudflare R2, verifies Ed25519 + SHA-256, extracts, and restarts Control Plane.`,
                    confirmLabel: 'Install Verified Update',
                    requiredTargetName: 'update',
                  });
                }}
              >
                ⚡ Update Linux Control Plane (2FA)
              </button>
            )}
          </div>

          {updateStatus?.updateAvailable && updateStatus.platform === 'linux' && !updateStatus.canSelfUpdateServer && (
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
              <code className="dktx-code">
                curl -fsSL {DEFAULT_HVR_LINUX_DOWNLOAD_URL} -o /tmp/hvr.tar.gz &amp;&amp; sudo tar -C /opt/dktx -xzf /tmp/hvr.tar.gz &amp;&amp; sudo systemctl restart dktx
              </code>
              <button
                type="button"
                className="dktx-btn dktx-btn-ghost dktx-btn-sm"
                onClick={() =>
                  void copyText(
                    'linuxUpd',
                    `curl -fsSL ${DEFAULT_HVR_LINUX_DOWNLOAD_URL} -o /tmp/hvr.tar.gz && sudo tar -C /opt/dktx -xzf /tmp/hvr.tar.gz && sudo systemctl restart dktx`,
                  )
                }
              >
                {copiedKey === 'linuxUpd' ? '✓ Copied' : 'Copy VPS Update Command'}
              </button>
            </div>
          )}
        </div>
      </section>

      {/* Mode T — Tailscale ACL Generator & Read-Only Live Audit (Advanced) */}
      {isAdmin && (
        <div style={{ marginTop: 8 }}>
          <button
            type="button"
            className="dktx-btn dktx-btn-secondary dktx-btn-sm"
            onClick={() => setShowAdvancedAcl((v) => !v)}
          >
            {showAdvancedAcl
              ? bi('Ẩn Tailscale ACL nâng cao (Mode T) ▴', 'Hide Advanced Tailscale ACL (Mode T) ▴')
              : bi('Hiện Tailscale ACL nâng cao (Mode T) ▾', 'Show Advanced Tailscale ACL (Mode T) ▾')}
          </button>
        </div>
      )}
      {isAdmin && showAdvancedAcl && (
        <section className="dktx-card" aria-label="Mode T Tailscale ACL Generator and Audit">
          <div className="dktx-card-header">
            <div>
              <h2 className="dktx-card-title">Mode T — Tailscale ACL Policy Generator &amp; Live Audit</h2>
              <div className="dktx-hint">
                Enforces owner-only access to <code className="dktx-code">tag:mgmt</code> (dktx, SSH, RDP, Admin Panel), shares only game/web ports on <code className="dktx-code">tag:game</code> via <code className="dktx-code">autogroup:shared</code>, and warns if anyone else can reach management ports.
              </div>
            </div>
            <span
              className={
                aclAuditResult
                  ? aclAuditResult.safe
                    ? 'dktx-badge dktx-badge-ok'
                    : 'dktx-badge dktx-badge-danger'
                  : 'dktx-badge dktx-badge-info'
              }
            >
              {aclAuditResult
                ? aclAuditResult.safe
                  ? '✓ tag:mgmt Owner-Only Verified'
                  : '⚠ Management Exposure Warning'
                : 'Mode T Ready'}
            </span>
          </div>

          <div className="dktx-grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 12, marginBottom: 12 }}>
            <div className="dktx-field">
              <label htmlFor="acl-owner-identity" className="dktx-label">
                Tailscale Owner Identity
              </label>
              <input
                id="acl-owner-identity"
                type="text"
                className="dktx-input"
                placeholder="owner@example.com or github:handle"
                value={aclOwnerIdentity}
                onChange={(e) => setAclOwnerIdentity(e.target.value)}
              />
            </div>

            <div className="dktx-field">
              <label htmlFor="acl-tailnet" className="dktx-label">
                Tailnet Name
              </label>
              <input
                id="acl-tailnet"
                type="text"
                className="dktx-input dktx-mono"
                placeholder={setupStatus?.tailnetSuffix ?? 'example.ts.net or -'}
                value={aclTailnet}
                onChange={(e) => setAclTailnet(e.target.value)}
              />
            </div>

            <div className="dktx-field">
              <label htmlFor="acl-game-ports" className="dktx-label">
                Shared Game / Web Ports (tag:game)
              </label>
              <div style={{ display: 'flex', gap: 6 }}>
                <input
                  id="acl-game-ports"
                  type="text"
                  className="dktx-input dktx-mono"
                  value={aclGamePortsText}
                  onChange={(e) => setAclGamePortsText(e.target.value)}
                />
                <button
                  type="button"
                  className="dktx-btn dktx-btn-secondary dktx-btn-sm"
                  disabled={refreshingAclPreview}
                  onClick={() => void handleRefreshAclPreview()}
                >
                  {refreshingAclPreview ? '…' : 'Update'}
                </button>
              </div>
            </div>
          </div>

          <SafeSecretInput
            id="acl-api-token"
            label="Read-Only Tailscale API Token (for GET /api/v2/tailnet/{tailnet}/acl audit)"
            value={aclApiToken}
            onChange={setAclApiToken}
            hasExistingSecret={aclConfig?.hasApiToken}
            placeholder="tskey-api-... (read-only ACL scope only)"
            securityHint="Write-only — AES-256-GCM encrypted at rest; never sent back to browser"
          />

          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginTop: 10, marginBottom: 12 }}>
            <button
              type="button"
              className="dktx-btn dktx-btn-primary dktx-btn-sm"
              onClick={() => handleSaveTailscaleAclConfig(false)}
            >
              Save ACL Audit Settings (2FA)
            </button>
            <button
              type="button"
              className="dktx-btn dktx-btn-secondary dktx-btn-sm"
              disabled={auditingAcl || (!aclConfig?.hasApiToken && !aclApiToken.trim())}
              onClick={() => void handleRunAclAudit()}
            >
              {auditingAcl ? 'Auditing Tailnet ACL…' : 'Audit Live Tailscale ACL Now'}
            </button>
            {aclConfig?.hasApiToken && (
              <button
                type="button"
                className="dktx-btn dktx-btn-ghost dktx-btn-sm"
                onClick={() => handleSaveTailscaleAclConfig(true)}
              >
                Remove Stored Token
              </button>
            )}
            <button
              type="button"
              className="dktx-btn dktx-btn-secondary dktx-btn-sm"
              disabled={!aclConfig?.generatedAclJson}
              onClick={() => void copyText('tailscaleAclJson', aclConfig?.generatedAclJson ?? '')}
            >
              {copiedKey === 'tailscaleAclJson' ? '✓ Copied ACL JSON' : 'Copy Recommended ACL JSON'}
            </button>
          </div>

          {aclAuditResult && (
            <div
              className={`dktx-alert-banner ${aclAuditResult.safe ? 'dktx-alert-success' : 'dktx-alert-error'}`}
              style={{ flexDirection: 'column', alignItems: 'flex-start', gap: 6, marginBottom: 12 }}
            >
              <div>
                <strong>{aclAuditResult.safe ? 'ACL Audit Passed:' : 'ACL Exposure Warning:'}</strong>{' '}
                {aclAuditResult.summary}
              </div>
              {aclAuditResult.findings.length > 0 && (
                <ul style={{ margin: '4px 0 0 18px', padding: 0, fontSize: 12 }}>
                  {aclAuditResult.findings.map((finding, idx) => (
                    <li key={`${finding.ruleSummary}-${idx}`}>
                      <strong>[{finding.severity.toUpperCase()}]</strong> {finding.message}{' '}
                      <code className="dktx-code">{finding.ruleSummary}</code>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}

          {aclConfig?.generatedAclJson && (
            <details open={!aclAuditResult}>
              <summary style={{ cursor: 'pointer', fontWeight: 600, fontSize: 13 }}>
                Recommended Strict Mode T Tailscale ACL Policy (HuJSON — paste into Tailscale Admin → Access Controls)
              </summary>
              <pre
                style={{
                  margin: '8px 0 0',
                  padding: 12,
                  borderRadius: 8,
                  background: '#050911',
                  border: '1px solid rgba(148, 163, 184, 0.2)',
                  fontSize: 11.5,
                  overflowX: 'auto',
                  color: '#cbd5e1',
                  whiteSpace: 'pre-wrap',
                }}
              >
                {aclConfig.generatedAclJson}
              </pre>
            </details>
          )}
        </section>
      )}

      {/* Auto-Discovered HNMO AdminPanel, Bridge & Tailscale VPS Matches */}
      <section className="dktx-card" aria-label="Auto-Discovery for HNMO and Tailscale VPS">
        <div className="dktx-card-header">
          <div>
            <h2 className="dktx-card-title">Auto-Discovery — HNMO Admin Panel, Bridge &amp; Tailscale VPS</h2>
            <div className="dktx-hint">
              Automatically finds local HNMO servers (ports <code className="dktx-code">8095–8097</code> / <code className="dktx-code">8080</code>)
              and Tailscale peers running HNMO, plus suggests matching Oracle VPS instances.
            </div>
          </div>
          <button
            type="button"
            className="dktx-btn dktx-btn-secondary dktx-btn-sm"
            disabled={discovering}
            onClick={() => void runDiscovery(false)}
          >
            {discovering ? 'Scanning…' : '↻ Re-Scan'}
          </button>
        </div>

        {/* Local HNMO detected via HVR.exe */}
        {localHnmo?.found && (
          <div className="dktx-alert-banner dktx-alert-success" style={{ marginBottom: 12, flexWrap: 'wrap', gap: 10 }}>
            <div>
              <strong>Detected HNMO running directly on this PC:</strong>{' '}
              {localHnmo.adminUrl && (
                <span>
                  Admin Panel <code className="dktx-code">{localHnmo.adminUrl}</code>
                </span>
              )}
              {localHnmo.bridgeUrl && (
                <span>
                  {localHnmo.adminUrl ? ' · ' : ''}Bridge <code className="dktx-code">{localHnmo.bridgeUrl}</code>
                </span>
              )}
            </div>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              {localHnmo.adminUrl && (
                <a
                  href={localHnmo.adminUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="dktx-btn dktx-btn-primary dktx-btn-sm"
                >
                  Open Local HNMO Admin Panel ↗
                </a>
              )}
              {localHnmo.bridgeUrl && (
                <button
                  type="button"
                  className="dktx-btn dktx-btn-secondary dktx-btn-sm"
                  onClick={() => handleUseBridgeInHnmoTab(localHnmo.bridgeUrl!)}
                >
                  Use Local Bridge in HNMO Tab →
                </button>
              )}
            </div>
          </div>
        )}

        {/* Suggested VPS Tailscale matches */}
        {discovery && discovery.suggestedInstanceMatches.length > 0 && (
          <div
            style={{
              padding: 12,
              borderRadius: 10,
              background: 'rgba(15,23,42,0.55)',
              border: '1px solid rgba(56,189,248,0.28)',
              marginBottom: 12,
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
              <div>
                <div style={{ fontWeight: 600 }}>
                  Suggested Tailscale ↔ Oracle VPS Matches ({discovery.suggestedInstanceMatches.length})
                </div>
                <div className="dktx-hint" style={{ fontSize: 12 }}>
                  Matched strictly by exact Tailscale node ID, full hostname + tailnet suffix, or verified IP. Review and approve with Administrator 2FA.
                </div>
              </div>
              {canApplyMatches && (
                <button
                  type="button"
                  className="dktx-btn dktx-btn-primary dktx-btn-sm"
                  disabled={applyingMatches || selectedMatchIds.length === 0}
                  onClick={handleApplyMatches}
                >
                  {applyingMatches
                    ? 'Applying…'
                    : `✓ Approve & Apply Selected (${selectedMatchIds.length})`}
                </button>
              )}
            </div>
            <ul style={{ margin: '10px 0 0', paddingLeft: 0, listStyle: 'none', fontSize: 13, display: 'flex', flexDirection: 'column', gap: 6 }}>
              {discovery.suggestedInstanceMatches.map((m) => {
                const checked = selectedMatchIds.includes(m.instanceId);
                return (
                  <li key={m.instanceId}>
                    <label style={{ display: 'flex', alignItems: 'flex-start', gap: 8, cursor: 'pointer' }}>
                      <input
                        type="checkbox"
                        checked={checked}
                        disabled={!canApplyMatches}
                        onChange={(e) => {
                          setSelectedMatchIds((prev) =>
                            e.target.checked
                              ? prev.includes(m.instanceId)
                                ? prev
                                : [...prev, m.instanceId]
                              : prev.filter((id) => id !== m.instanceId),
                          );
                        }}
                      />
                      <span>
                        <strong>{m.displayName}</strong> ← Tailscale peer <code>{m.peerHostName}</code> (
                        <code className="dktx-code">{m.tailscaleIp}</code>
                        {m.tailscaleHostname ? ` / ${m.tailscaleHostname}` : ''}
                        {m.peerNodeId ? ` · node ${m.peerNodeId}` : ''}) ·{' '}
                        <span className="dktx-badge dktx-badge-info">{m.matchBasis}</span>
                      </span>
                    </label>
                  </li>
                );
              })}
            </ul>
          </div>
        )}

        {/* Discovered HNMO endpoints across localhost & Tailscale peers */}
        {discovery && discovery.hnmoEndpoints.length > 0 ? (
          <div className="dktx-grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: 10 }}>
            {discovery.hnmoEndpoints.map((ep) => {
              const key = `${ep.kind}:${ep.host}:${ep.port}`;
              const tunnelKey = `${ep.host}:${ep.port}`;
              const openedTunnelUrl = tunnelUrls[tunnelKey];
              return (
                <div
                  key={key}
                  style={{
                    padding: 12,
                    borderRadius: 10,
                    background: 'rgba(15,23,42,0.45)',
                    border: '1px solid rgba(148,163,184,0.18)',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 8,
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                    <strong>
                      {ep.kind === 'admin_panel' ? 'HNMO Admin Panel' : 'HNMO Bridge'} · {ep.peerName}
                    </strong>
                    <span className={ep.reachable ? 'dktx-badge dktx-badge-ok' : 'dktx-badge dktx-badge-warn'}>
                      {ep.reachable ? 'Direct' : 'Loopback Only'}
                    </span>
                  </div>
                  <div className="dktx-hint" style={{ fontSize: 12 }}>
                    {ep.note}
                  </div>
                  <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginTop: 'auto' }}>
                    {ep.kind === 'bridge' ? (
                      <button
                        type="button"
                        className="dktx-btn dktx-btn-primary dktx-btn-sm"
                        onClick={() => handleUseBridgeInHnmoTab(ep.url)}
                      >
                        Auto-Fill in HNMO Tab →
                      </button>
                    ) : ep.reachable && !ep.requiresTunnel ? (
                      <a
                        href={ep.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="dktx-btn dktx-btn-primary dktx-btn-sm"
                      >
                        Open Admin Panel ↗
                      </a>
                    ) : (
                      <>
                        <button
                          type="button"
                          className="dktx-btn dktx-btn-primary dktx-btn-sm"
                          disabled={tunnelBusyKey === tunnelKey}
                          onClick={() => void handleOpenAdminTunnel(ep)}
                        >
                          {tunnelBusyKey === tunnelKey
                            ? 'Opening SSH Tunnel…'
                            : '⚡ Connect via HVR SSH Tunnel'}
                        </button>
                        {openedTunnelUrl && (
                          <a
                            href={openedTunnelUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="dktx-btn dktx-btn-secondary dktx-btn-sm"
                          >
                            Re-open {openedTunnelUrl} ↗
                          </a>
                        )}
                      </>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        ) : (
          <div className="dktx-hint">
            No live HNMO endpoints responded during auto-scan yet. Start HNMO on your PC or Tailscale VPS and click <strong>↻ Re-Scan</strong>, or follow Step 4 below.
          </div>
        )}

        {/* Detected Tailscale peers list */}
        {discovery && discovery.peers.length > 0 && (
          <details style={{ marginTop: 12, background: 'rgba(15,23,42,0.35)', padding: 10, borderRadius: 8 }}>
            <summary style={{ cursor: 'pointer', fontWeight: 600, fontSize: 13 }}>
              Detected Tailscale Peers ({discovery.peers.length})
            </summary>
            <div style={{ marginTop: 8, display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 8, fontSize: 12 }}>
              {discovery.peers.map((peer) => (
                <div
                  key={`${peer.hostName}:${peer.tailscaleIp ?? ''}`}
                  style={{ padding: 8, borderRadius: 8, border: '1px solid rgba(148,163,184,0.14)' }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <strong>{peer.hostName}</strong>
                    <span className={peer.online ? 'dktx-badge dktx-badge-ok' : 'dktx-badge'}>
                      {peer.online ? 'Online' : 'Offline'}
                    </span>
                  </div>
                  <div className="dktx-hint" style={{ marginTop: 4 }}>
                    {peer.os} · <code className="dktx-code">{peer.tailscaleIp ?? 'no IP'}</code>
                    {peer.dnsName ? ` · ${peer.dnsName}` : ''}
                  </div>
                </div>
              ))}
            </div>
          </details>
        )}
      </section>

      {/* Step 1: Security */}
      <section className="dktx-card" aria-label="Step 1 Security and 2FA">
        <div className="dktx-card-header">
          <div>
            <h2 className="dktx-card-title">Step 1 — Lock Your Account With 2FA (Required Before Server Changes)</h2>
            <div className="dktx-hint">
              Protects VM power actions, 120-second firewall rollbacks, HNMO emergency locks, and Oracle API keys using TOTP authenticator or Passkey.
            </div>
          </div>
          {statusBadge(step1Done, '2FA Active', 'Recommended First')}
        </div>
        <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
          <button
            type="button"
            className="dktx-btn dktx-btn-primary"
            onClick={() => onNavigate('security')}
          >
            {step1Done ? 'Manage TOTP & Passkeys' : 'Enroll TOTP or Passkey Now'}
          </button>
          <span className="dktx-hint">
            Tip: Download or save your backup recovery details cleanly; localhost supports both Passkeys and Google Authenticator/1Password TOTP.
          </span>
        </div>
      </section>

      {/* Step 2: Demo Sandbox or Oracle Cloud */}
      <section className="dktx-card" aria-label="Step 2 Connect Oracle Cloud">
        <div className="dktx-card-header">
          <div>
            <h2 className="dktx-card-title">Step 2 — Try Demo Mode in 1 Click (or Connect Real Oracle Cloud)</h2>
            <div className="dktx-hint">
              {setupStatus
                ? `Currently tracking ${setupStatus.readiness.realOracleAccountsCount} real and ${setupStatus.readiness.sandboxAccountsCount} sandbox Oracle account(s).`
                : 'Start safely with Sandbox Mock data before touching your real Oracle tenancies.'}
            </div>
          </div>
          {statusBadge(
            step2Done,
            `${setupStatus?.readiness.oracleAccountsCount ?? 0} Account(s)`,
            'No Accounts Yet',
          )}
        </div>

        <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', marginBottom: 14 }}>
          {isAdmin && (
            <button
              type="button"
              className="dktx-btn dktx-btn-primary"
              onClick={() => {
                setStepUpError(null);
                setPendingDialog({
                  kind: 'seed_sandbox',
                  title: 'Load 2 Demo Mock Oracle Accounts',
                  description:
                    'Safely creates 2 simulated Oracle accounts (Linux + Windows VMs, Always Free quotas, idle alerts). Zero connection to real Oracle Cloud.',
                  confirmLabel: 'Create Demo Fleet',
                  requiredTargetName: 'sandbox',
                });
              }}
            >
              ▶ Load 2 Demo Accounts in 1 Click
            </button>
          )}
          <button
            type="button"
            className="dktx-btn dktx-btn-secondary"
            onClick={() => onNavigate('accounts')}
          >
            Open Oracle Accounts Page →
          </button>
        </div>

        <details style={{ background: 'rgba(15,23,42,0.45)', padding: 12, borderRadius: 10, border: '1px solid rgba(148,163,184,0.16)' }}>
          <summary style={{ cursor: 'pointer', fontWeight: 600 }}>
            Detailed Walkthrough: Connect Real Oracle Cloud Tenancies (Least Privilege Read-Only First)
          </summary>
          <ol style={{ marginTop: 10, paddingLeft: 20, display: 'flex', flexDirection: 'column', gap: 6, fontSize: 13 }}>
            <li>
              <strong>Sign in to Oracle Cloud Console</strong> (once per Oracle account you own — HVR supports unlimited accounts side by side).
            </li>
            <li>
              Open top-left menu → <strong>Identity &amp; Security → Groups</strong> → Click <strong>Create Group</strong> → Name: <code>hvr-control-plane</code>.
            </li>
            <li>
              Open <strong>Identity &amp; Security → Policies</strong> → Root Compartment → <strong>Create Policy</strong> → Enable <strong>Show manual editor</strong> → Paste the <strong>Phase 1 Read-Only Policy</strong> below.
            </li>
            <li>
              Open <strong>Identity &amp; Security → Users</strong> → Create dedicated service user <code>hvr-service</code> (choose IAM / local user), then add it to group <code>hvr-control-plane</code>.
            </li>
            <li>
              Inside <code>hvr-service</code> → <strong>API Keys → Add API Key → Generate API Key Pair</strong> → Click <strong>Download Private Key</strong> (<code>.pem</code>) and copy the shown <strong>Tenancy OCID</strong>, <strong>User OCID</strong>, <strong>Region</strong>, and <strong>Fingerprint</strong>.
            </li>
            <li>
              In HVR → <strong>Oracle Accounts → Add Oracle Account</strong>, fill those 4 values + upload/paste the <code>.pem</code> key locally (it is encrypted with AES-256-GCM at rest), keep Privilege Mode = <strong>Read-Only</strong> first, click <strong>Test Connection</strong>, then <strong>Sync Now</strong>.
            </li>
          </ol>

          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginTop: 10 }}>
            <button
              type="button"
              className="dktx-btn dktx-btn-secondary dktx-btn-sm"
              onClick={() => void copyText('roPolicy', policySnippets.readOnly)}
            >
              {copiedKey === 'roPolicy' ? '✓ Copied Read-Only Policy' : 'Copy Phase 1 Read-Only Policy'}
            </button>
            <button
              type="button"
              className="dktx-btn dktx-btn-ghost dktx-btn-sm"
              onClick={() => void copyText('opPolicy', policySnippets.operator)}
            >
              {copiedKey === 'opPolicy' ? '✓ Copied Operator Policy' : 'Copy Phase 2 Operator Policy'}
            </button>
          </div>
        </details>
      </section>

      {/* Step 3: HVR.exe Windows Helper & Zero-Friction VPS Setup */}
      <section className="dktx-card" aria-label="Step 3 Helper and VPS Hosting">
        <div className="dktx-card-header">
          <div>
            <h2 className="dktx-card-title">Step 3 — HVR Windows App (HVR.exe) &amp; Automated VPS Deployment</h2>
            <div className="dktx-hint">
              Run <code className="dktx-code">HVR.exe</code> on your Windows PC: it starts the Control Plane silently (no black CMD window), keeps SSH keys in Windows DPAPI, opens RDP directly, and tunnels into HNMO AdminPanel.
            </div>
          </div>
          {statusBadge(step3Done, 'HVR Helper Ready', 'Pair HVR.exe')}
        </div>

        <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center', marginBottom: 12 }}>
          {canPair && (
            <button
              type="button"
              className="dktx-btn dktx-btn-primary"
              onClick={() => {
                setStepUpError(null);
                setPendingDialog({
                  kind: 'pair_helper',
                  deviceName: helperStatus?.deviceName || 'Windows-PC',
                  roleCap: 'Operator',
                  title: 'Pair HVR Windows App (HVR.exe)',
                  description: 'Generates a one-time pairing code to paste into your HVR tray menu -> Pairing Token & Origins.',
                  confirmLabel: 'Generate Pairing Code',
                });
              }}
            >
              + Generate HVR.exe Pairing Code
            </button>
          )}
          <button
            type="button"
            className="dktx-btn dktx-btn-secondary"
            onClick={() => void copyText('allowedOrigin', currentBrowserOrigin)}
          >
            {copiedKey === 'allowedOrigin' ? '✓ Copied Origin' : `Copy Allowed Origin (${currentBrowserOrigin})`}
          </button>
        </div>

        {pairingResult && (
          <div className="dktx-alert-banner dktx-alert-success" style={{ marginBottom: 12, flexDirection: 'column', alignItems: 'flex-start' }}>
            <div>
              <strong>Pairing code ready for {pairingResult.deviceName}:</strong>{' '}
              <code className="dktx-code">{pairingResult.pairingCode}</code>
            </div>
            <div className="dktx-hint">
              Right-click the <strong>HVR</strong> icon near your Windows clock → <strong>Pairing Token &amp; Origins...</strong> → paste this code, click <strong>Use Local :3410</strong> (or add Origin <code>{currentBrowserOrigin}</code>), then click <strong>Save</strong>.
            </div>
          </div>
        )}

        <details style={{ background: 'rgba(15,23,42,0.45)', padding: 12, borderRadius: 10, border: '1px solid rgba(148,163,184,0.16)' }}>
          <summary style={{ cursor: 'pointer', fontWeight: 600 }}>
            Step-by-Step: Local Windows PC (<code className="dktx-code">HVR.exe</code>) + Optional 24/7 Linux VPS Deploy
          </summary>
          <div style={{ marginTop: 10, fontSize: 13, display: 'flex', flexDirection: 'column', gap: 10 }}>
            <div>
              <strong>A. Local PC Mode (Recommended Starting Point):</strong>
              <ol style={{ marginTop: 4, paddingLeft: 20, display: 'flex', flexDirection: 'column', gap: 4 }}>
                <li>Download or build <code>HVR.exe</code> into your HVR folder and double-click it — no terminal window needed.</li>
                <li>Right-click the <strong>HVR</strong> tray icon → <strong>Manage Local SSH Keys...</strong> → import/paste your Oracle VPS <code>.key</code>/<code>.pem</code> file once (stored encrypted via Windows DPAPI).</li>
                <li>Right-click <strong>HVR</strong> tray icon → <strong>Open Dashboard</strong> (opens <code>http://localhost:3410</code> automatically), or enable <strong>Start With Windows</strong>.</li>
              </ol>
            </div>
            <div>
              <strong>B. Windows VPS Setup (Zero HVR Download Required):</strong>
              <div className="dktx-hint" style={{ marginTop: 2 }}>
                Needs <strong>zero</strong> HVR installation. Only ensure Tailscale is signed in on the Windows VPS, Remote Desktop (RDP port 3389) allows Tailscale subnet, and HNMO is running if hosted there.
              </div>
            </div>
            <div>
              <strong>C. Optional 24/7 Linux VPS Mode (Control Plane Always Online):</strong>
              <div className="dktx-hint" style={{ marginTop: 2 }}>
                Double-click <code>Deploy-To-Linux-Vps.cmd</code> on your Windows PC (auto-installs Node 24 + Caddy + Tailscale HTTPS over SSH) or run directly on your Ubuntu Linux VPS:
              </div>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center', marginTop: 6 }}>
                <code className="dktx-code">sudo bash scripts/install-linux-vps.sh</code>
                <button
                  type="button"
                  className="dktx-btn dktx-btn-secondary dktx-btn-sm"
                  onClick={() => void copyText('linuxCmd', 'sudo bash scripts/install-linux-vps.sh')}
                >
                  {copiedKey === 'linuxCmd' ? '✓ Copied' : 'Copy Linux Command'}
                </button>
              </div>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center', marginTop: 6 }}>
                <code className="dktx-code">.\Deploy-To-Linux-Vps.cmd</code>
                <button
                  type="button"
                  className="dktx-btn dktx-btn-secondary dktx-btn-sm"
                  onClick={() => void copyText('pcDeployCmd', '.\\Deploy-To-Linux-Vps.cmd')}
                >
                  {copiedKey === 'pcDeployCmd' ? '✓ Copied' : 'Copy PC→VPS Deploy'}
                </button>
              </div>
            </div>
          </div>
        </details>
      </section>

      {/* Step 4: Optional Google Sign-In & HNMO */}
      <section className="dktx-card" aria-label="Step 4 Google Sign-In and HNMO">
        <div className="dktx-card-header">
          <div>
            <h2 className="dktx-card-title">Step 4 — Connect HNMO Admin Panel, Bridge &amp; Google Sign-In</h2>
            <div className="dktx-hint">
              HNMO 1.0.7 Admin Panel listens on <code>127.0.0.1:8095</code> and Bridge on port <code>8080</code>. Use Auto-Discovery above (or the HNMO Fleet tab) to connect automatically via SSH Tunnel or Tailscale Bridge.
            </div>
          </div>
          {statusBadge(step4Done, 'Configured', 'Optional')}
        </div>

        <div style={{ marginBottom: 12, fontSize: 13 }}>
          <div><strong>Control Plane Google Callback URI (hnmo.au Hub Relay):</strong></div>
          <div className="dktx-hint" style={{ marginTop: 4 }}>
            Unified Google Sign-In relays through <code>https://hnmo.au</code> with zero Google Cloud Console setup or local OAuth Client ID/Secret required. Pre-bind allowed <code>Google Email</code> addresses in <strong>Audit &amp; Security</strong> (or keep Local Break-Glass Admin Login active).
          </div>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center', marginTop: 6 }}>
            <code className="dktx-code">{setupStatus?.googleCallbackUri ?? `${currentBrowserOrigin}/api/auth/google/callback`}</code>
            <button
              type="button"
              className="dktx-btn dktx-btn-secondary dktx-btn-sm"
              onClick={() =>
                void copyText(
                  'googleUri',
                  setupStatus?.googleCallbackUri ?? `${currentBrowserOrigin}/api/auth/google/callback`,
                )
              }
            >
              {copiedKey === 'googleUri' ? '✓ Copied' : 'Copy URI'}
            </button>
          </div>
        </div>

        <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
          <button type="button" className="dktx-btn dktx-btn-secondary" onClick={() => onNavigate('security')}>
            Configure Google Sign-In →
          </button>
          <button type="button" className="dktx-btn dktx-btn-secondary" onClick={() => onNavigate('hnmo')}>
            Open HNMO Fleet &amp; Bridge →
          </button>
        </div>
      </section>

      {/* Built-in Quick FAQ */}
      <section className="dktx-card" aria-label="Built-In Help FAQ">
        <h2 className="dktx-card-title" style={{ marginBottom: 10 }}>Built-In Help &amp; Safety Rules</h2>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8, fontSize: 13 }}>
          <details>
            <summary style={{ cursor: 'pointer', fontWeight: 600 }}>How does HVR connect automatically to HNMO Admin Panel?</summary>
            <div className="dktx-hint" style={{ marginTop: 4 }}>
              By design, HNMO Admin Panel listens on <code>127.0.0.1:8095</code> (or <code>8096</code>/<code>8097</code>) so it is never exposed to the public internet. When HNMO runs on the same PC, <strong>HVR.exe</strong> opens it immediately; when HNMO runs on a remote Tailscale VPS, clicking <strong>⚡ Connect via HVR SSH Tunnel</strong> creates an encrypted local SSH port-forward on your PC and opens Admin Panel in your browser automatically.
            </div>
          </details>
          <details>
            <summary style={{ cursor: 'pointer', fontWeight: 600 }}>Do I install HNMO VPS Remote (HVR) on every VPS?</summary>
            <div className="dktx-hint" style={{ marginTop: 4 }}>
              No. Only <strong>one</strong> Control Plane runs (either inside <code className="dktx-code">HVR.exe</code> on your Windows PC or 24/7 on a Linux VPS). It reads inventory, CPU/RAM/costs from Oracle Cloud API across all accounts, while SSH &amp; RDP connect straight from your PC over Tailscale.
            </div>
          </details>
          <details>
            <summary style={{ cursor: 'pointer', fontWeight: 600 }}>What if I change firewall or SSH settings and lock myself out?</summary>
            <div className="dktx-hint" style={{ marginTop: 4 }}>
              Use a <strong>120-second Safety Lock</strong>. Unless you explicitly click Confirm within 120 seconds, HVR automatically marks the change for rollback. You can also reset/stop VMs out-of-band via Oracle API or OCI Serial Console.
            </div>
          </details>
          <details>
            <summary style={{ cursor: 'pointer', fontWeight: 600 }}>Why does HVR.exe run as a separate Windows tray app alongside the web dashboard?</summary>
            <div className="dktx-hint" style={{ marginTop: 4 }}>
              Web browsers cannot directly start native Windows Remote Desktop (<code>mstsc.exe</code>), hold SSH private keys in Windows DPAPI, or run background local servers/SSH port-forwards without an open terminal window. <strong>HVR.exe</strong> handles those securely on <code>127.0.0.1:47390</code> and keeps your Node server running invisibly in the background.
            </div>
          </details>
        </div>
      </section>
        </div>
      )}

      <StepUpDialog
        open={Boolean(pendingDialog)}
        title={pendingDialog?.title ?? ''}
        description={pendingDialog?.description}
        confirmLabel={pendingDialog?.confirmLabel ?? 'Verify & Continue'}
        requiredTargetName={
          pendingDialog?.kind === 'seed_sandbox' ||
          pendingDialog?.kind === 'apply_linux_update' ||
          pendingDialog?.kind === 'apply_discovery' ||
          pendingDialog?.kind === 'save_tailscale_acl'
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
    </>
  );
}
