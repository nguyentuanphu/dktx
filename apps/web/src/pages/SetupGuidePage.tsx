import { useCallback, useEffect, useState } from 'react';
import {
  canPerform,
  type Role,
  type SetupChecklistStatus,
  type StepUpProof,
  type UserProfile,
} from '@dktx/shared';
import {
  ApiError,
  api,
  type AppTab,
  type HelperBridge,
  type HelperBridgeStatus,
} from '../api/client';
import { StepUpDialog } from '../components/StepUpDialog';
import { buildOciIamPolicySnippets } from '../utils/dashboardFilters';

export interface SetupGuidePageProps {
  user: UserProfile;
  helperBridge: HelperBridge;
  onNavigate: (tab: AppTab) => void;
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
    };

function statusBadge(done: boolean, doneLabel = 'Ready', pendingLabel = 'To do') {
  return (
    <span className={done ? 'dktx-badge dktx-badge-ok' : 'dktx-badge dktx-badge-warn'}>
      {done ? `✓ ${doneLabel}` : pendingLabel}
    </span>
  );
}

/**
 * Beginner-friendly Built-In Setup Wizard & Live Readiness Guide.
 * Auto-checks 2FA, Tailscale, Windows Helper, Oracle accounts, and provides 1-click sandbox demo + copyable snippets.
 */
export function SetupGuidePage({
  user,
  helperBridge,
  onNavigate,
  onFleetChanged,
}: SetupGuidePageProps) {
  const isAdmin = canPerform(user.role, 'oci:account_write');
  const canPair = canPerform(user.role, 'devices:manage');

  const [setupStatus, setSetupStatus] = useState<SetupChecklistStatus | null>(null);
  const [helperStatus, setHelperStatus] = useState<HelperBridgeStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [banner, setBanner] = useState<{ kind: 'success' | 'info' | 'error'; text: string } | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [pairingResult, setPairingResult] = useState<{ deviceName: string; pairingCode?: string } | null>(null);

  const [pendingDialog, setPendingDialog] = useState<PendingWizardDialog | null>(null);
  const [stepUpBusy, setStepUpBusy] = useState(false);
  const [stepUpError, setStepUpError] = useState<string | null>(null);

  const policySnippets = buildOciIamPolicySnippets('dktx-control-plane');
  const currentBrowserOrigin =
    typeof window !== 'undefined' ? window.location.origin : setupStatus?.origin ?? 'http://localhost:3410';

  const loadStatus = useCallback(async () => {
    setLoading(true);
    try {
      const [s, h] = await Promise.all([
        api.getSetupStatus(),
        helperBridge.getStatus().catch(() => null),
      ]);
      setSetupStatus(s);
      if (h) setHelperStatus(h);
    } catch (err) {
      setBanner({
        kind: 'error',
        text: err instanceof ApiError ? err.message : 'Unable to check live setup status.',
      });
    } finally {
      setLoading(false);
    }
  }, [helperBridge]);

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
          text: `Created helper pairing for "${res.device.deviceName}". Paste the code below into your Windows Tray Helper.`,
        });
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
  const step4Done = Boolean(setupStatus?.readiness.googleAuthEnabled || (setupStatus?.readiness.hnmoLinksCount ?? 0) > 0);
  const completedCore = [step1Done, step2Done, step3Done].filter(Boolean).length;

  return (
    <div className="dktx-grid" style={{ gap: 18 }}>
      <div className="dktx-page-header" style={{ marginBottom: 0 }}>
        <div>
          <h1 className="dktx-page-title">Built-In Setup &amp; Beginner Guide</h1>
          <p className="dktx-page-subtitle">
            Everything needed to run, connect, and test safely is right here inside the app — zero manual file hunting.
          </p>
        </div>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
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
              Detected automatically from this server and your browser session ({completedCore}/3 core steps ready).
            </div>
          </div>
          <span className={completedCore === 3 ? 'dktx-badge dktx-badge-ok' : 'dktx-badge dktx-badge-info'}>
            {completedCore}/3 Core Ready {step4Done ? '· Optional Extras Active' : ''}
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
                <span className="dktx-badge dktx-badge-ok">Connected</span>
              ) : (
                <span className="dktx-badge">{setupStatus?.isLocalhost ? 'Local PC Mode' : 'Not detected'}</span>
              )}
            </div>
            <div className="dktx-hint" style={{ fontSize: 11, marginTop: 4 }}>
              {setupStatus?.tailscale.dnsName
                ? `${setupStatus.tailscale.dnsName} (${setupStatus.tailscale.tailscaleIp ?? ''})`
                : 'Needed only when moving from Local PC to 24/7 VPS mode.'}
            </div>
          </div>

          <div style={{ padding: 12, borderRadius: 10, background: 'rgba(15,23,42,0.55)', border: '1px solid rgba(148,163,184,0.16)' }}>
            <div className="dktx-hint" style={{ fontSize: 11 }}>Windows Helper Tray (PC)</div>
            <div style={{ fontWeight: 600, marginTop: 4 }}>
              {helperStatus?.available ? (
                <span className="dktx-badge dktx-badge-ok">Running on 127.0.0.1:47390</span>
              ) : (
                <span className="dktx-badge">Not detected locally</span>
              )}
            </div>
            <div className="dktx-hint" style={{ fontSize: 11, marginTop: 4 }}>
              {helperStatus?.available
                ? `${helperStatus.deviceName ?? 'Desktop'} · ${helperStatus.keys.length} local SSH key(s)`
                : 'Only needed on Windows PC when opening SSH/RDP.'}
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
        </div>
      </section>

      {/* Step 1: Security */}
      <section className="dktx-card" aria-label="Step 1 Security and 2FA">
        <div className="dktx-card-header">
          <div>
            <h2 className="dktx-card-title">Step 1 — Lock Your Account With 2FA</h2>
            <div className="dktx-hint">
              Protects power actions, firewall rollbacks, and Oracle credentials using TOTP authenticator or Passkey.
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
            Tip: Keep your recovery codes in a safe password manager in case you switch phones.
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
            Beginner Walkthrough: How to connect a real Oracle Cloud account (Read-Only first)
          </summary>
          <ol style={{ marginTop: 10, paddingLeft: 20, display: 'flex', flexDirection: 'column', gap: 6, fontSize: 13 }}>
            <li>Sign in to Oracle Cloud Console → <strong>Identity &amp; Security → Groups</strong> → Create group named <code>dktx-control-plane</code>.</li>
            <li>Go to <strong>Identity &amp; Security → Policies</strong> → <strong>Create Policy</strong> → enable <strong>Show manual editor</strong> → paste the Read-Only Policy below.</li>
            <li>Go to <strong>Identity &amp; Security → Users</strong> → Create dedicated user <code>dktx-service</code>, add it to <code>dktx-control-plane</code>.</li>
            <li>Inside <code>dktx-service</code> → <strong>API Keys → Add API Key → Generate API Key Pair</strong> → download private key <code>.pem</code>, then copy Tenancy OCID, User OCID, Region &amp; Fingerprint into <strong>Oracle Accounts → Add Account</strong> (leave Privilege Mode = <strong>Read-Only</strong> first).</li>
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

      {/* Step 3: Windows Helper & VPS Auto-Installer */}
      <section className="dktx-card" aria-label="Step 3 Helper and VPS Hosting">
        <div className="dktx-card-header">
          <div>
            <h2 className="dktx-card-title">Step 3 — Windows Helper (1-Click SSH/RDP) &amp; 24/7 VPS Setup</h2>
            <div className="dktx-hint">
              Your SSH keys never leave your Windows PC. RDP launches native <code>mstsc.exe</code> straight over Tailscale.
            </div>
          </div>
          {statusBadge(step3Done, 'Helper Ready', 'Optional for SSH/RDP')}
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
                  title: 'Pair This Windows PC',
                  description: 'Generates a one-time pairing code to paste into your dktx Helper tray icon.',
                  confirmLabel: 'Generate Pairing Code',
                });
              }}
            >
              + Generate Windows Helper Pairing Code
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
              Right-click the tray icon near your Windows clock -&gt; <strong>Pairing Token &amp; Origins...</strong> -&gt; paste this code + Origin <code>{currentBrowserOrigin}</code>.
            </div>
          </div>
        )}

        <details style={{ background: 'rgba(15,23,42,0.45)', padding: 12, borderRadius: 10, border: '1px solid rgba(148,163,184,0.16)' }}>
          <summary style={{ cursor: 'pointer', fontWeight: 600 }}>
            Moving from Local PC to Your VPS 24/7 (One-Click Deploy — Zero Downloads Needed on Windows VPS)
          </summary>
          <div style={{ marginTop: 10, fontSize: 13, display: 'flex', flexDirection: 'column', gap: 8 }}>
            <div>
              <strong>Windows VPS:</strong> Needs <strong>zero</strong> dktx files (only Tailscale + built-in RDP + Oracle Cloud Agent).
            </div>
            <div>
              <strong>Linux VPS (24/7 Control Plane):</strong> From your Windows PC <code>dktx</code> folder, double-click <code>Deploy-To-Linux-Vps.cmd</code> (uses your PC&apos;s OpenSSH over Tailscale to push, install Node 24 + Caddy + Tailscale HTTPS, and start automatically) — <strong>or</strong> run directly on the Linux VPS:
            </div>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
              <code className="dktx-code">sudo bash scripts/install-linux-vps.sh</code>
              <button
                type="button"
                className="dktx-btn dktx-btn-secondary dktx-btn-sm"
                onClick={() => void copyText('linuxCmd', 'sudo bash scripts/install-linux-vps.sh')}
              >
                {copiedKey === 'linuxCmd' ? '✓ Copied' : 'Copy Linux Command'}
              </button>
            </div>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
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
        </details>
      </section>

      {/* Step 4: Optional Google Sign-In & HNMO */}
      <section className="dktx-card" aria-label="Step 4 Google Sign-In and HNMO">
        <div className="dktx-card-header">
          <div>
            <h2 className="dktx-card-title">Step 4 — Optional: Google Sign-In &amp; HNMO Game Link</h2>
            <div className="dktx-hint">
              Enable 1-click Google login (locked strictly to allowlisted emails + 2FA) and connect HNMO game server cards.
            </div>
          </div>
          {statusBadge(step4Done, 'Configured', 'Optional')}
        </div>

        <div style={{ marginBottom: 12, fontSize: 13 }}>
          <div><strong>Authorized Redirect URI for Google Cloud Console:</strong></div>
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
            Connect HNMO Host →
          </button>
        </div>
      </section>

      {/* Built-in Quick FAQ */}
      <section className="dktx-card" aria-label="Built-In Help FAQ">
        <h2 className="dktx-card-title" style={{ marginBottom: 10 }}>Built-In Help &amp; Safety Rules</h2>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8, fontSize: 13 }}>
          <details>
            <summary style={{ cursor: 'pointer', fontWeight: 600 }}>Do I install dktx on every VPS?</summary>
            <div className="dktx-hint" style={{ marginTop: 4 }}>
              No. Only <strong>one</strong> Control Plane runs (on your Linux VPS or local PC). It fetches inventory, CPU/RAM/costs from Oracle Cloud API for all accounts, while SSH &amp; RDP connect straight from your PC over Tailscale.
            </div>
          </details>
          <details>
            <summary style={{ cursor: 'pointer', fontWeight: 600 }}>What if I change firewall or SSH settings and lock myself out?</summary>
            <div className="dktx-hint" style={{ marginTop: 4 }}>
              Use a <strong>120-second Safety Lock</strong>. Unless you explicitly click Confirm within 120 seconds, dktx automatically rolls back the change. You can also reset/stop VMs out-of-band via Oracle API or OCI Serial Console.
            </div>
          </details>
          <details>
            <summary style={{ cursor: 'pointer', fontWeight: 600 }}>Why is Windows Helper separate from the web app?</summary>
            <div className="dktx-hint" style={{ marginTop: 4 }}>
              Browsers cannot directly launch Windows Remote Desktop (<code>mstsc.exe</code>) or keep SSH private keys inside Windows DPAPI/<code>ssh-agent</code>. Running the tiny tray app locally on <code>127.0.0.1:47390</code> keeps SSH keys off the server.
            </div>
          </details>
        </div>
      </section>

      <StepUpDialog
        open={Boolean(pendingDialog)}
        title={pendingDialog?.title ?? ''}
        description={pendingDialog?.description}
        confirmLabel={pendingDialog?.confirmLabel ?? 'Verify & Continue'}
        requiredTargetName={pendingDialog?.kind === 'seed_sandbox' ? pendingDialog.requiredTargetName : undefined}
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
