import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  canPerform,
  DEFAULT_ALWAYS_FREE_QUOTA,
  type GeneratedOciKeySummary,
  type OracleAccountCreateInput,
  type OracleAccountSummary,
  type OracleAccountUpdateInput,
  type OracleCompartment,
  type OracleFreeTierQuota,
  type OraclePrivilegeMode,
  type OracleProviderMode,
  type StepUpProof,
} from '@dktx/shared';
import { ApiError, api, type AccountsPageProps } from '../api/client';
import { SafeSecretInput } from '../components/SafeSecretInput';
import { SimpleOracleWizard } from '../components/SimpleOracleWizard';
import { StepUpDialog } from '../components/StepUpDialog';
import { useSimpleMode } from '../context/SimpleModeContext';
import {
  buildOciIamPolicySnippets,
  COMMON_OCI_REGIONS,
  formatCurrency,
  formatShortTimestamp,
  getQuotaPreset,
} from '../utils/dashboardFilters';

interface AccountFormState {
  label: string;
  providerMode: OracleProviderMode;
  privilegeMode: OraclePrivilegeMode;
  tenancyOcid: string;
  userOcid: string;
  homeRegion: string;
  regionsText: string;
  keyFingerprint: string;
  privateKeyPem: string;
  generatedKeyId: string;
  quota: OracleFreeTierQuota;
}

type PendingStepUpAction =
  | {
      kind: 'create';
      title: string;
      description: string;
      confirmLabel: string;
      requiredTargetName?: string | null;
      fallbackTargetLabel: string;
      payload: OracleAccountCreateInput;
    }
  | {
      kind: 'update';
      accountId: string;
      title: string;
      description: string;
      confirmLabel: string;
      requiredTargetName?: string | null;
      fallbackTargetLabel: string;
      payload: OracleAccountUpdateInput;
    }
  | {
      kind: 'delete';
      accountId: string;
      title: string;
      description: string;
      confirmLabel: string;
      requiredTargetName: string;
      fallbackTargetLabel: string;
    }
  | {
      kind: 'generate_key';
      target: 'add' | 'edit';
      title: string;
      description: string;
      confirmLabel: string;
      requiredTargetName?: string | null;
      fallbackTargetLabel: string;
    };

function makeEmptyCreateForm(): AccountFormState {
  return {
    label: '',
    providerMode: 'oci',
    privilegeMode: 'read_only',
    tenancyOcid: '',
    userOcid: '',
    homeRegion: 'ap-singapore-1',
    regionsText: 'ap-singapore-1',
    keyFingerprint: '',
    privateKeyPem: '',
    generatedKeyId: '',
    quota: { ...DEFAULT_ALWAYS_FREE_QUOTA },
  };
}

function makeEditForm(account: OracleAccountSummary): AccountFormState {
  return {
    label: account.label,
    providerMode: account.providerMode,
    privilegeMode: account.privilegeMode,
    tenancyOcid: account.tenancyOcidMasked,
    userOcid: account.userOcidMasked,
    homeRegion: account.homeRegion,
    regionsText: account.regions.join(', '),
    keyFingerprint: account.keyFingerprint,
    privateKeyPem: '',
    generatedKeyId: '',
    quota: { ...account.quota },
  };
}

function parseRegionsInput(regionsText: string, homeRegion: string): string[] {
  const parts = regionsText
    .split(/[,\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  const home = homeRegion.trim();
  if (home && !parts.includes(home)) {
    parts.unshift(home);
  }
  return Array.from(new Set(parts));
}

function QuotaEditorFields({
  quota,
  onChange,
  disabled,
}: {
  quota: OracleFreeTierQuota;
  onChange: (next: OracleFreeTierQuota) => void;
  disabled?: boolean;
}) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
      <div
        style={{
          display: 'flex',
          flexWrap: 'wrap',
          justifyContent: 'space-between',
          alignItems: 'center',
          gap: 8,
        }}
      >
        <span className="dktx-label" style={{ margin: 0 }}>
          Always Free Monthly Quota Thresholds
        </span>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
          <button
            type="button"
            className="dktx-btn dktx-btn-ghost dktx-btn-sm"
            disabled={disabled}
            onClick={() => onChange(getQuotaPreset('current_oci'))}
          >
            Current OCI (1500 / 9000)
          </button>
          <button
            type="button"
            className="dktx-btn dktx-btn-ghost dktx-btn-sm"
            disabled={disabled}
            onClick={() => onChange(getQuotaPreset('legacy_oci'))}
          >
            Legacy OCI (3000 / 18000)
          </button>
        </div>
      </div>

      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(165px, 1fr))',
          gap: 10,
        }}
      >
        <div className="dktx-field">
          <label className="dktx-label">Ampere OCPU hrs / mo</label>
          <input
            type="number"
            min={0}
            className="dktx-input"
            disabled={disabled}
            value={quota.ampereOcpuHoursLimit}
            onChange={(e) =>
              onChange({ ...quota, ampereOcpuHoursLimit: Math.max(0, Number(e.target.value) || 0) })
            }
          />
        </div>
        <div className="dktx-field">
          <label className="dktx-label">Ampere GB hrs / mo</label>
          <input
            type="number"
            min={0}
            className="dktx-input"
            disabled={disabled}
            value={quota.ampereGbHoursLimit}
            onChange={(e) =>
              onChange({ ...quota, ampereGbHoursLimit: Math.max(0, Number(e.target.value) || 0) })
            }
          />
        </div>
        <div className="dktx-field">
          <label className="dktx-label">AMD E2.1.Micro VMs</label>
          <input
            type="number"
            min={0}
            className="dktx-input"
            disabled={disabled}
            value={quota.amdMicroCountLimit}
            onChange={(e) =>
              onChange({ ...quota, amdMicroCountLimit: Math.max(0, Number(e.target.value) || 0) })
            }
          />
        </div>
        <div className="dktx-field">
          <label className="dktx-label">Boot + Block Storage (GB)</label>
          <input
            type="number"
            min={0}
            className="dktx-input"
            disabled={disabled}
            value={quota.blockStorageGbLimit}
            onChange={(e) =>
              onChange({ ...quota, blockStorageGbLimit: Math.max(0, Number(e.target.value) || 0) })
            }
          />
        </div>
        <div className="dktx-field">
          <label className="dktx-label">Volume Backups Count</label>
          <input
            type="number"
            min={0}
            className="dktx-input"
            disabled={disabled}
            value={quota.volumeBackupsCountLimit}
            onChange={(e) =>
              onChange({
                ...quota,
                volumeBackupsCountLimit: Math.max(0, Number(e.target.value) || 0),
              })
            }
          />
        </div>
        <div className="dktx-field">
          <label className="dktx-label">Outbound Egress (TB)</label>
          <input
            type="number"
            min={0}
            step="0.5"
            className="dktx-input"
            disabled={disabled}
            value={quota.outboundEgressTbLimit}
            onChange={(e) =>
              onChange({
                ...quota,
                outboundEgressTbLimit: Math.max(0, Number(e.target.value) || 0),
              })
            }
          />
        </div>
      </div>
    </div>
  );
}

/**
 * Multi-account Oracle Cloud Tenancy manager with encrypted write-only key handling,
 * quota templates, minimum OCI IAM policy helper, and Step-Up 2FA protection.
 */
export function AccountsPage({ user, initialSubView = 'list', onChanged, onNavigate }: AccountsPageProps) {
  const { simpleMode } = useSimpleMode();
  const [accounts, setAccounts] = useState<OracleAccountSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [banner, setBanner] = useState<{ kind: 'success' | 'info' | 'error'; text: string } | null>(
    null,
  );

  // Add account panel
  const [showAddForm, setShowAddForm] = useState(false);
  const [addForm, setAddForm] = useState<AccountFormState>(makeEmptyCreateForm);
  const [testingAdd, setTestingAdd] = useState(false);
  const [addTestResult, setAddTestResult] = useState<{
    ok: boolean;
    message: string;
    compartments?: OracleCompartment[];
  } | null>(null);
  const [addGeneratedKey, setAddGeneratedKey] = useState<GeneratedOciKeySummary | null>(null);
  const [showManualAddKey, setShowManualAddKey] = useState(false);

  // Edit / Rotate Key panel
  const [editingAccount, setEditingAccount] = useState<OracleAccountSummary | null>(null);
  const [editForm, setEditForm] = useState<AccountFormState>(makeEmptyCreateForm);
  const [testingEdit, setTestingEdit] = useState(false);
  const [editTestResult, setEditTestResult] = useState<{
    ok: boolean;
    message: string;
    compartments?: OracleCompartment[];
  } | null>(null);
  const [editGeneratedKey, setEditGeneratedKey] = useState<GeneratedOciKeySummary | null>(null);
  const [showManualEditKey, setShowManualEditKey] = useState(false);

  const [generatingKeyFor, setGeneratingKeyFor] = useState<'add' | 'edit' | null>(null);
  const [copiedPublicKey, setCopiedPublicKey] = useState<'add' | 'edit' | null>(null);

  // Per-account test & sync tracking
  const [busyAccountIds, setBusyAccountIds] = useState<Record<string, 'sync' | 'test'>>({});
  const [accountTestResults, setAccountTestResults] = useState<
    Record<string, { ok: boolean; message: string; compartments?: OracleCompartment[] }>
  >({});

  // Collapsible Minimum OCI IAM Policy Helper
  const [iamHelperOpen, setIamHelperOpen] = useState(false);
  const [iamGroupName, setIamGroupName] = useState('dktx-control-plane');
  const [copiedPolicy, setCopiedPolicy] = useState<'readOnly' | 'operator' | null>(null);

  // Step-Up 2FA modal state
  const [pendingAction, setPendingAction] = useState<PendingStepUpAction | null>(null);
  const [stepUpBusy, setStepUpBusy] = useState(false);
  const [stepUpError, setStepUpError] = useState<string | null>(null);

  const isAdmin = canPerform(user.role, 'oci:account_write');
  const canSync = canPerform(user.role, 'instance:power') || isAdmin;

  const iamPolicies = useMemo(() => buildOciIamPolicySnippets(iamGroupName), [iamGroupName]);

  const loadAccounts = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const list = await api.listAccounts();
      setAccounts(list);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load Oracle accounts.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAccounts();
  }, [loadAccounts]);

  if (simpleMode) {
    return (
      <SimpleOracleWizard
        key={initialSubView}
        user={user}
        initialSubView={initialSubView}
        onChanged={onChanged}
        onDoneNavigateHome={() => onNavigate?.('dashboard')}
        onBackToSetup={() => onNavigate?.('guide')}
      />
    );
  }

  const handleCopyPolicy = async (kind: 'readOnly' | 'operator', text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedPolicy(kind);
      window.setTimeout(() => setCopiedPolicy(null), 2200);
    } catch {
      setBanner({
        kind: 'error',
        text: 'Clipboard access blocked. Please select and copy the policy snippet manually.',
      });
    }
  };

  const handleCopyPublicKey = async (target: 'add' | 'edit', pem: string) => {
    try {
      await navigator.clipboard.writeText(pem);
      setCopiedPublicKey(target);
      window.setTimeout(() => {
        setCopiedPublicKey((prev) => (prev === target ? null : prev));
      }, 2500);
    } catch {
      setBanner({
        kind: 'error',
        text: 'Clipboard access blocked. Please select and copy the public key PEM manually.',
      });
    }
  };

  const handleGenerateOciKey = (target: 'add' | 'edit') => {
    if (!isAdmin) return;
    setStepUpError(null);
    setPendingAction({
      kind: 'generate_key',
      target,
      title:
        target === 'add'
          ? 'Generate RSA-2048 OCI Key Pair Inside dktx'
          : 'Generate Replacement OCI Key Pair Inside dktx',
      description:
        'Verify 2FA to generate a server-side RSA-2048 OCI signing key pair encrypted at rest. Only the Public Key (PEM) and fingerprint will be shown for OCI Console ("Paste a public key").',
      confirmLabel: 'Verify 2FA & Generate Key',
      requiredTargetName: null,
      fallbackTargetLabel: 'generate-oci-key',
    });
  };

  const handleTestNewAccount = async () => {
    setTestingAdd(true);
    setAddTestResult(null);
    try {
      const res = await api.testAccount({
        label: addForm.label.trim() || 'Test Account',
        providerMode: addForm.providerMode,
        privilegeMode: addForm.privilegeMode,
        tenancyOcid: addForm.tenancyOcid.trim(),
        userOcid: addForm.userOcid.trim(),
        homeRegion: addForm.homeRegion.trim(),
        regions: parseRegionsInput(addForm.regionsText, addForm.homeRegion),
        keyFingerprint: addForm.keyFingerprint.trim(),
        ...(addForm.generatedKeyId.trim()
          ? { generatedKeyId: addForm.generatedKeyId.trim() }
          : {}),
        privateKeyPem: addForm.privateKeyPem.trim() || undefined,
      });
      setAddTestResult(res);
    } catch (err) {
      setAddTestResult({
        ok: false,
        message: err instanceof ApiError ? err.message : 'Connection test failed.',
      });
    } finally {
      setTestingAdd(false);
    }
  };

  const handleTestEditedAccount = async () => {
    if (!editingAccount) return;
    setTestingEdit(true);
    setEditTestResult(null);
    try {
      const res = await api.testAccount({
        accountId: editingAccount.id,
        homeRegion: editForm.homeRegion.trim() || editingAccount.homeRegion,
        regions: parseRegionsInput(editForm.regionsText, editForm.homeRegion),
        keyFingerprint: editForm.keyFingerprint.trim() || editingAccount.keyFingerprint,
        ...(editForm.privateKeyPem.trim() ? { privateKeyPem: editForm.privateKeyPem.trim() } : {}),
      });
      setEditTestResult(res);
    } catch (err) {
      setEditTestResult({
        ok: false,
        message: err instanceof ApiError ? err.message : 'Connection test failed.',
      });
    } finally {
      setTestingEdit(false);
    }
  };

  const handleAddSubmit = (event: FormEvent) => {
    event.preventDefault();
    if (!isAdmin) return;

    const label = addForm.label.trim();
    const homeRegion = addForm.homeRegion.trim() || 'ap-singapore-1';
    const regions = parseRegionsInput(addForm.regionsText, homeRegion);

    if (!label) {
      setBanner({ kind: 'error', text: 'Account Label is required (e.g. Personal Linux).' });
      return;
    }

    const isMock = addForm.providerMode === 'sandbox_mock';
    if (!isMock) {
      if (!addForm.tenancyOcid.trim() || !addForm.userOcid.trim() || !addForm.keyFingerprint.trim()) {
        setBanner({
          kind: 'error',
          text: 'Real OCI mode requires Tenancy OCID, User OCID, and Key Fingerprint (generate a key inside dktx or enter manually).',
        });
        return;
      }
      if (!addForm.generatedKeyId.trim() && !addForm.privateKeyPem.trim()) {
        setBanner({
          kind: 'error',
          text: 'Real OCI mode requires clicking "Generate Key Pair Inside dktx" (recommended) or pasting an existing RSA private PEM key.',
        });
        return;
      }
    }

    const payload: OracleAccountCreateInput = {
      label,
      providerMode: addForm.providerMode,
      privilegeMode: addForm.privilegeMode,
      tenancyOcid:
        addForm.tenancyOcid.trim() || (isMock ? `ocid1.tenancy.oc1.mock.${Date.now()}` : ''),
      userOcid: addForm.userOcid.trim() || (isMock ? `ocid1.user.oc1.mock.${Date.now()}` : ''),
      homeRegion,
      regions,
      keyFingerprint: addForm.keyFingerprint.trim() || (isMock ? '00:11:22:33:44:55:66:77' : ''),
      ...(addForm.generatedKeyId.trim() ? { generatedKeyId: addForm.generatedKeyId.trim() } : {}),
      ...(addForm.privateKeyPem.trim() ? { privateKeyPem: addForm.privateKeyPem.trim() } : {}),
      quota: { ...addForm.quota },
    };

    setStepUpError(null);
    setPendingAction({
      kind: 'create',
      title: `Connect Oracle Account "${label}"`,
      description: `Verify 2FA to encrypt credentials at rest and register "${label}" (${payload.providerMode === 'sandbox_mock' ? 'Sandbox Mock' : 'Real OCI'} · ${payload.privilegeMode === 'read_only' ? 'Read-Only' : 'Operator'}).`,
      confirmLabel: 'Create Account',
      requiredTargetName: label,
      fallbackTargetLabel: label,
      payload,
    });
  };

  const handleEditSubmit = (event: FormEvent) => {
    event.preventDefault();
    if (!isAdmin || !editingAccount) return;

    const label = editForm.label.trim();
    if (!label) {
      setBanner({ kind: 'error', text: 'Account Label cannot be empty.' });
      return;
    }

    const homeRegion = editForm.homeRegion.trim() || editingAccount.homeRegion;
    const regions = parseRegionsInput(editForm.regionsText, homeRegion);

    const payload: OracleAccountUpdateInput = {
      label,
      homeRegion,
      regions,
      keyFingerprint: editForm.keyFingerprint.trim() || editingAccount.keyFingerprint,
      privilegeMode: editForm.privilegeMode,
      quota: { ...editForm.quota },
      ...(editForm.generatedKeyId.trim() ? { generatedKeyId: editForm.generatedKeyId.trim() } : {}),
      ...(editForm.privateKeyPem.trim() ? { privateKeyPem: editForm.privateKeyPem.trim() } : {}),
    };

    setStepUpError(null);
    setPendingAction({
      kind: 'update',
      accountId: editingAccount.id,
      title: `Update Account "${editingAccount.label}"`,
      description: payload.privateKeyPem || payload.generatedKeyId
        ? 'Verify 2FA to update account settings and rotate the encrypted API private key.'
        : 'Verify 2FA to update account configuration and Always Free quota thresholds.',
      confirmLabel: 'Save Changes',
      requiredTargetName: editingAccount.label,
      fallbackTargetLabel: editingAccount.label,
      payload,
    });
  };

  const handleToggleEnabled = (account: OracleAccountSummary) => {
    if (!isAdmin) return;
    const nextEnabled = !account.enabled;
    setStepUpError(null);
    setPendingAction({
      kind: 'update',
      accountId: account.id,
      title: `${nextEnabled ? 'Enable' : 'Disable'} "${account.label}"`,
      description: nextEnabled
        ? 'Re-enable polling and inventory synchronization for this Oracle tenancy.'
        : 'Disable background polling for this Oracle tenancy without deleting stored settings.',
      confirmLabel: nextEnabled ? 'Enable Account' : 'Disable Account',
      requiredTargetName: account.label,
      fallbackTargetLabel: account.label,
      payload: { enabled: nextEnabled },
    });
  };

  const handleDeleteClick = (account: OracleAccountSummary) => {
    if (!isAdmin) return;
    setStepUpError(null);
    setPendingAction({
      kind: 'delete',
      accountId: account.id,
      title: `Delete Oracle Account "${account.label}"`,
      description:
        'This removes the Oracle tenancy configuration, encrypted API key, and cached inventory from dktx. Cloud resources inside Oracle Cloud are NOT modified.',
      confirmLabel: 'Delete Account',
      requiredTargetName: account.label,
      fallbackTargetLabel: account.label,
    });
  };

  const handleStepUpConfirm = async (proof: StepUpProof) => {
    if (!pendingAction) return;
    setStepUpBusy(true);
    setStepUpError(null);
    try {
      if (pendingAction.kind === 'create') {
        const created = await api.createAccount(pendingAction.payload, proof);
        setAddForm(makeEmptyCreateForm());
        setAddGeneratedKey(null);
        setShowManualAddKey(false);
        setAddTestResult(null);
        setShowAddForm(false);
        setBanner({
          kind: 'success',
          text: `Connected Oracle account "${created.label}" (${created.privilegeMode === 'read_only' ? 'Read-Only' : 'Operator'}).`,
        });
      } else if (pendingAction.kind === 'update') {
        const updated = await api.updateAccount(
          pendingAction.accountId,
          pendingAction.payload,
          proof,
        );
        setEditingAccount(null);
        setEditGeneratedKey(null);
        setShowManualEditKey(false);
        setEditForm(makeEmptyCreateForm());
        setBanner({
          kind: 'success',
          text: `Updated Oracle account "${updated.label}".`,
        });
      } else if (pendingAction.kind === 'generate_key') {
        setGeneratingKeyFor(pendingAction.target);
        try {
          const key = await api.generateOciKey(proof);
          if (pendingAction.target === 'add') {
            setAddGeneratedKey(key);
            setShowManualAddKey(false);
            setAddTestResult(null);
            setAddForm((f) => ({
              ...f,
              generatedKeyId: key.keyId,
              keyFingerprint: key.fingerprint,
              privateKeyPem: '',
            }));
          } else {
            setEditGeneratedKey(key);
            setShowManualEditKey(false);
            setEditTestResult(null);
            setEditForm((f) => ({
              ...f,
              generatedKeyId: key.keyId,
              keyFingerprint: key.fingerprint,
              privateKeyPem: '',
            }));
          }
          setBanner({
            kind: 'success',
            text: 'Generated RSA-2048 OCI key pair inside dktx (private key encrypted at rest; never downloaded). Copy the Public Key PEM and paste it into OCI Console -> Paste a public key.',
          });
        } finally {
          setGeneratingKeyFor(null);
        }
      } else {
        await api.deleteAccount(pendingAction.accountId, proof);
        if (editingAccount?.id === pendingAction.accountId) {
          setEditingAccount(null);
        }
        setBanner({
          kind: 'info',
          text: `Deleted Oracle account "${pendingAction.fallbackTargetLabel}" from control plane.`,
        });
      }

      setPendingAction(null);
      await loadAccounts();
      onChanged?.();
    } catch (err) {
      if (
        err instanceof ApiError &&
        (err.requiresTypedConfirmation || /typed|confirm/i.test(err.message)) &&
        !pendingAction.requiredTargetName
      ) {
        // Server enforces typed confirmation for oci:account_write; reveal target confirmation input dynamically.
        setPendingAction({
          ...pendingAction,
          requiredTargetName: pendingAction.fallbackTargetLabel,
        });
      }
      setStepUpError(err instanceof Error ? err.message : 'Account operation failed.');
    } finally {
      setStepUpBusy(false);
    }
  };

  const handleTestExisting = async (account: OracleAccountSummary) => {
    setBusyAccountIds((prev) => ({ ...prev, [account.id]: 'test' }));
    try {
      const res = await api.testAccount({ accountId: account.id });
      setAccountTestResults((prev) => ({ ...prev, [account.id]: res }));
    } catch (err) {
      setAccountTestResults((prev) => ({
        ...prev,
        [account.id]: {
          ok: false,
          message: err instanceof ApiError ? err.message : 'Connection test failed.',
        },
      }));
    } finally {
      setBusyAccountIds((prev) => {
        const next = { ...prev };
        delete next[account.id];
        return next;
      });
    }
  };

  const handleSyncNow = async (account: OracleAccountSummary) => {
    setBusyAccountIds((prev) => ({ ...prev, [account.id]: 'sync' }));
    setBanner(null);
    try {
      const res = await api.syncAccount(account.id);
      setAccounts((prev) => prev.map((a) => (a.id === account.id ? res.account : a)));
      setBanner({
        kind: 'success',
        text: `Synced "${res.account.label}" at ${formatShortTimestamp(res.syncedAt)} (${res.account.instanceCount} instance(s)).`,
      });
      onChanged?.();
    } catch (err) {
      setBanner({
        kind: 'error',
        text: `Sync failed for "${account.label}": ${err instanceof ApiError ? err.message : 'Unknown error'}`,
      });
    } finally {
      setBusyAccountIds((prev) => {
        const next = { ...prev };
        delete next[account.id];
        return next;
      });
    }
  };

  return (
    <div className="dktx-grid" style={{ gap: 18 }}>
      {/* Header */}
      <div className="dktx-page-header" style={{ marginBottom: 0 }}>
        <div>
          <h1 className="dktx-page-title">Oracle Cloud Accounts</h1>
          <p className="dktx-page-subtitle">
            Manage multiple Oracle tenancies (e.g. Personal Linux &amp; Work Windows) with AES-256-GCM
            write-only API keys, independent Always Free quotas, and Sandbox Mock mode.
          </p>
        </div>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
          <button
            type="button"
            className="dktx-btn dktx-btn-secondary"
            onClick={() => setIamHelperOpen((prev) => !prev)}
          >
            {iamHelperOpen ? 'Hide OCI IAM Policy Helper' : 'Minimum OCI IAM Policy Helper'}
          </button>
          <button
            type="button"
            className="dktx-btn dktx-btn-secondary"
            onClick={() => void loadAccounts()}
            disabled={loading}
          >
            ↻ Refresh
          </button>
          {isAdmin && (
            <button
              type="button"
              className="dktx-btn dktx-btn-primary"
              onClick={() => {
                setShowAddForm((prev) => !prev);
                setEditingAccount(null);
              }}
            >
              {showAddForm ? 'Close Form' : '+ Add Oracle Account'}
            </button>
          )}
        </div>
      </div>

      {!isAdmin && (
        <div className="dktx-alert-banner dktx-alert-info" role="status">
          <span>
            Signed in as <strong>{user.role}</strong>. Adding, rotating keys, enabling, or deleting
            Oracle accounts requires <strong>Administrator</strong> role and 2FA step-up verification.
          </span>
        </div>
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
              : banner.kind === 'error'
                ? 'dktx-alert-error'
                : 'dktx-alert-info'
          }`}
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

      {/* Collapsible Minimum OCI IAM Policy Helper */}
      {iamHelperOpen && (
        <section className="dktx-card" aria-label="Minimum OCI IAM Policy Helper">
          <div className="dktx-card-header">
            <div>
              <h2 className="dktx-card-title">Minimum OCI IAM Policy Helper</h2>
              <div className="dktx-hint">
                Create a dedicated IAM user + group in your Oracle tenancy and attach only the permissions you need.
              </div>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <label htmlFor="dktx-iam-group" className="dktx-hint">
                IAM Group:
              </label>
              <input
                id="dktx-iam-group"
                type="text"
                className="dktx-input"
                style={{ width: 190, padding: '5px 10px' }}
                value={iamGroupName}
                onChange={(e) => setIamGroupName(e.target.value)}
              />
            </div>
          </div>

          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))',
              gap: 14,
            }}
          >
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span className="dktx-badge dktx-badge-ok">Read-Only (Recommended Default)</span>
                <button
                  type="button"
                  className="dktx-btn dktx-btn-sm dktx-btn-secondary"
                  onClick={() => void handleCopyPolicy('readOnly', iamPolicies.readOnly)}
                >
                  {copiedPolicy === 'readOnly' ? '✓ Copied' : 'Copy Read-Only Policy'}
                </button>
              </div>
              <pre
                style={{
                  margin: 0,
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
                {iamPolicies.readOnly}
              </pre>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span className="dktx-badge dktx-badge-warn">Operator (Phase 2 Actions)</span>
                <button
                  type="button"
                  className="dktx-btn dktx-btn-sm dktx-btn-secondary"
                  onClick={() => void handleCopyPolicy('operator', iamPolicies.operator)}
                >
                  {copiedPolicy === 'operator' ? '✓ Copied' : 'Copy Operator Policy'}
                </button>
              </div>
              <pre
                style={{
                  margin: 0,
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
                {iamPolicies.operator}
              </pre>
            </div>
          </div>
        </section>
      )}

      {/* Add Oracle Account Form */}
      {isAdmin && showAddForm && (
        <section className="dktx-card" aria-label="Add Oracle Account Form">
          <div className="dktx-card-header">
            <div>
              <h2 className="dktx-card-title">Connect New Oracle Cloud Account</h2>
              <div className="dktx-hint">
                API keys are write-only and encrypted at rest. Start with Read-Only mode or try Sandbox Mock first.
              </div>
            </div>
            <button
              type="button"
              className="dktx-btn dktx-btn-sm dktx-btn-ghost"
              onClick={() => setIamHelperOpen(true)}
            >
              View IAM Policy Snippets
            </button>
          </div>

          <form onSubmit={handleAddSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
                gap: 12,
              }}
            >
              <div className="dktx-field">
                <label htmlFor="add-acc-label" className="dktx-label">
                  Account Label
                </label>
                <input
                  id="add-acc-label"
                  type="text"
                  className="dktx-input"
                  placeholder="e.g. Personal Linux or Work Windows"
                  value={addForm.label}
                  onChange={(e) => setAddForm((f) => ({ ...f, label: e.target.value }))}
                  required
                />
              </div>

              <div className="dktx-field">
                <label htmlFor="add-acc-provider" className="dktx-label">
                  Provider Mode
                </label>
                <select
                  id="add-acc-provider"
                  className="dktx-select"
                  value={addForm.providerMode}
                  onChange={(e) =>
                    setAddForm((f) => ({
                      ...f,
                      providerMode: e.target.value as OracleProviderMode,
                    }))
                  }
                >
                  <option value="oci">Real OCI (Oracle Cloud Infrastructure)</option>
                  <option value="sandbox_mock">Sandbox Mock (Disposable Test Fleet)</option>
                </select>
              </div>

              <div className="dktx-field">
                <label htmlFor="add-acc-privilege" className="dktx-label">
                  Privilege Mode
                </label>
                <select
                  id="add-acc-privilege"
                  className="dktx-select"
                  value={addForm.privilegeMode}
                  onChange={(e) =>
                    setAddForm((f) => ({
                      ...f,
                      privilegeMode: e.target.value as OraclePrivilegeMode,
                    }))
                  }
                >
                  <option value="read_only">Read-Only (Recommended Default)</option>
                  <option value="operator">Operator (Phase 2 Power &amp; Backups)</option>
                </select>
              </div>
            </div>

            {addForm.providerMode === 'sandbox_mock' && (
              <div className="dktx-alert-banner dktx-alert-info" style={{ marginBottom: 0 }}>
                <span>
                  <strong>Sandbox Mock Mode:</strong> Simulates a multi-VM OCI tenancy locally for safe
                  testing. Real OCIDs and PEM keys are optional.
                </span>
              </div>
            )}

            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))',
                gap: 12,
              }}
            >
              <div className="dktx-field">
                <label htmlFor="add-tenancy-ocid" className="dktx-label">
                  Tenancy OCID
                </label>
                <input
                  id="add-tenancy-ocid"
                  type="text"
                  className="dktx-input dktx-mono"
                  placeholder="ocid1.tenancy.oc1..example"
                  value={addForm.tenancyOcid}
                  onChange={(e) => setAddForm((f) => ({ ...f, tenancyOcid: e.target.value }))}
                  required={addForm.providerMode === 'oci'}
                />
              </div>

              <div className="dktx-field">
                <label htmlFor="add-user-ocid" className="dktx-label">
                  User OCID
                </label>
                <input
                  id="add-user-ocid"
                  type="text"
                  className="dktx-input dktx-mono"
                  placeholder="ocid1.user.oc1..example"
                  value={addForm.userOcid}
                  onChange={(e) => setAddForm((f) => ({ ...f, userOcid: e.target.value }))}
                  required={addForm.providerMode === 'oci'}
                />
              </div>

              <div className="dktx-field">
                <label htmlFor="add-home-region" className="dktx-label">
                  Home Region
                </label>
                <input
                  id="add-home-region"
                  type="text"
                  list="dktx-oci-regions"
                  className="dktx-input"
                  placeholder="ap-singapore-1"
                  value={addForm.homeRegion}
                  onChange={(e) => setAddForm((f) => ({ ...f, homeRegion: e.target.value }))}
                  required
                />
              </div>

              <div className="dktx-field">
                <label htmlFor="add-regions-list" className="dktx-label">
                  Monitored Regions (comma-separated)
                </label>
                <input
                  id="add-regions-list"
                  type="text"
                  className="dktx-input"
                  placeholder="ap-singapore-1, ap-tokyo-1"
                  value={addForm.regionsText}
                  onChange={(e) => setAddForm((f) => ({ ...f, regionsText: e.target.value }))}
                />
              </div>

              <div className="dktx-field">
                <label htmlFor="add-fingerprint" className="dktx-label">
                  API Key Fingerprint
                </label>
                <input
                  id="add-fingerprint"
                  type="text"
                  className="dktx-input dktx-mono"
                  placeholder="Generated automatically below or paste aa:bb:cc..."
                  value={addForm.keyFingerprint}
                  readOnly={Boolean(addGeneratedKey && !showManualAddKey)}
                  onChange={(e) => setAddForm((f) => ({ ...f, keyFingerprint: e.target.value }))}
                  required={addForm.providerMode === 'oci'}
                />
              </div>
            </div>

            <div
              style={{
                padding: 12,
                borderRadius: 10,
                background: 'rgba(15, 23, 42, 0.55)',
                border: '1px solid rgba(148, 163, 184, 0.2)',
                display: 'flex',
                flexDirection: 'column',
                gap: 10,
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
                <div>
                  <div style={{ fontWeight: 600, fontSize: 13 }}>
                    OCI API Key Setup (Private key stays inside dktx — never downloaded to PC)
                  </div>
                  <div className="dktx-hint" style={{ fontSize: 12 }}>
                    Generate RSA-2048 inside dktx and paste only the Public Key into Oracle Console, or switch to manual PEM paste.
                  </div>
                </div>
                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                  <button
                    type="button"
                    className="dktx-btn dktx-btn-primary dktx-btn-sm"
                    disabled={generatingKeyFor === 'add'}
                    onClick={() => void handleGenerateOciKey('add')}
                  >
                    {generatingKeyFor === 'add'
                      ? 'Generating Key…'
                      : addGeneratedKey
                        ? '↻ Regenerate Key Inside dktx'
                        : '⚡ Generate Key Pair Inside dktx'}
                  </button>
                  <button
                    type="button"
                    className="dktx-btn dktx-btn-ghost dktx-btn-sm"
                    onClick={() => setShowManualAddKey((v) => !v)}
                  >
                    {showManualAddKey ? 'Hide Manual Private Key' : 'Paste Existing Private Key Manually'}
                  </button>
                </div>
              </div>

              {addGeneratedKey && !showManualAddKey && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  <div className="dktx-alert-banner dktx-alert-success" style={{ marginBottom: 0 }}>
                    <span>
                      <strong>Encrypted private key stored inside dktx</strong> (handle{' '}
                      <code className="dktx-code">{addGeneratedKey.keyId.slice(0, 8)}…</code>). In OCI Console:{' '}
                      <strong>Identity &amp; Security → Users → your IAM user → API Keys → Add API Key → Paste a public key</strong>.
                    </span>
                  </div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                    <span className="dktx-hint">Public Key (PEM — safe to paste in OCI Console)</span>
                    <button
                      type="button"
                      className="dktx-btn dktx-btn-secondary dktx-btn-sm"
                      onClick={() => void handleCopyPublicKey('add', addGeneratedKey.publicKeyPem)}
                    >
                      {copiedPublicKey === 'add' ? '✓ Copied Public Key' : 'Copy Public Key (PEM)'}
                    </button>
                  </div>
                  <textarea
                    className="dktx-input dktx-mono"
                    rows={5}
                    readOnly
                    value={addGeneratedKey.publicKeyPem}
                    aria-label="Generated OCI Public Key PEM"
                  />
                </div>
              )}

              {(showManualAddKey || Boolean(addForm.privateKeyPem)) && (
                <SafeSecretInput
                  id="add-private-pem"
                  label="Manual Fallback: RSA Private Key (PEM)"
                  value={addForm.privateKeyPem}
                  onChange={(nextValue) => {
                    setAddGeneratedKey(null);
                    setAddForm((f) => ({ ...f, privateKeyPem: nextValue, generatedKeyId: '' }));
                  }}
                  multiline={true}
                  rows={5}
                  allowFileUpload={true}
                  accept=".pem,.key,.txt"
                  required={addForm.providerMode === 'oci' && !addForm.generatedKeyId}
                  placeholder="Paste RSA private key (PEM format) locally or click Load .pem file"
                  securityHint="Write-only — encrypted at rest on server; clear Generated Key handle if used"
                />
              )}
            </div>

            <QuotaEditorFields
              quota={addForm.quota}
              onChange={(nextQuota) => setAddForm((f) => ({ ...f, quota: nextQuota }))}
            />

            {addTestResult && (
              <div
                className={`dktx-alert-banner ${
                  addTestResult.ok ? 'dktx-alert-success' : 'dktx-alert-error'
                }`}
                style={{ marginBottom: 0 }}
                role="status"
              >
                <div>
                  <strong>{addTestResult.ok ? 'Connection OK:' : 'Connection Failed:'}</strong>{' '}
                  {addTestResult.message}
                  {addTestResult.compartments && addTestResult.compartments.length > 0 && (
                    <div className="dktx-hint" style={{ marginTop: 4 }}>
                      Discovered compartments:{' '}
                      {addTestResult.compartments.map((c) => c.name).join(', ')}
                    </div>
                  )}
                </div>
              </div>
            )}

            <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'flex-end', gap: 10 }}>
              <button
                type="button"
                className="dktx-btn dktx-btn-ghost"
                onClick={() => {
                  setShowAddForm(false);
                  setAddGeneratedKey(null);
                  setShowManualAddKey(false);
                  setAddTestResult(null);
                }}
              >
                Cancel
              </button>
              <button
                type="button"
                className="dktx-btn dktx-btn-secondary"
                disabled={testingAdd}
                onClick={() => void handleTestNewAccount()}
              >
                {testingAdd ? 'Testing Connection…' : 'Test Connection'}
              </button>
              <button type="submit" className="dktx-btn dktx-btn-primary">
                Save &amp; Verify 2FA
              </button>
            </div>
          </form>
        </section>
      )}

      {/* Edit / Rotate Key Modal or Panel */}
      {isAdmin && editingAccount && (
        <section className="dktx-card" aria-label="Edit Oracle Account">
          <div className="dktx-card-header">
            <div>
              <h2 className="dktx-card-title">
                Edit &amp; Rotate Key — {editingAccount.label}
              </h2>
              <div className="dktx-hint">
                Tenancy: <code className="dktx-code">{editingAccount.tenancyOcidMasked}</code> · User:{' '}
                <code className="dktx-code">{editingAccount.userOcidMasked}</code>
              </div>
            </div>
            <button
              type="button"
              className="dktx-btn dktx-btn-sm dktx-btn-ghost"
              onClick={() => setEditingAccount(null)}
            >
              Close
            </button>
          </div>

          <form onSubmit={handleEditSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
                gap: 12,
              }}
            >
              <div className="dktx-field">
                <label htmlFor="edit-acc-label" className="dktx-label">
                  Account Label
                </label>
                <input
                  id="edit-acc-label"
                  type="text"
                  className="dktx-input"
                  value={editForm.label}
                  onChange={(e) => setEditForm((f) => ({ ...f, label: e.target.value }))}
                  required
                />
              </div>

              <div className="dktx-field">
                <label htmlFor="edit-acc-privilege" className="dktx-label">
                  Privilege Mode
                </label>
                <select
                  id="edit-acc-privilege"
                  className="dktx-select"
                  value={editForm.privilegeMode}
                  onChange={(e) =>
                    setEditForm((f) => ({
                      ...f,
                      privilegeMode: e.target.value as OraclePrivilegeMode,
                    }))
                  }
                >
                  <option value="read_only">Read-Only (Recommended Default)</option>
                  <option value="operator">Operator (Phase 2 Actions)</option>
                </select>
              </div>

              <div className="dktx-field">
                <label htmlFor="edit-home-region" className="dktx-label">
                  Home Region
                </label>
                <input
                  id="edit-home-region"
                  type="text"
                  list="dktx-oci-regions"
                  className="dktx-input"
                  value={editForm.homeRegion}
                  onChange={(e) => setEditForm((f) => ({ ...f, homeRegion: e.target.value }))}
                  required
                />
              </div>

              <div className="dktx-field">
                <label htmlFor="edit-regions-list" className="dktx-label">
                  Monitored Regions
                </label>
                <input
                  id="edit-regions-list"
                  type="text"
                  className="dktx-input"
                  value={editForm.regionsText}
                  onChange={(e) => setEditForm((f) => ({ ...f, regionsText: e.target.value }))}
                />
              </div>

              <div className="dktx-field">
                <label htmlFor="edit-fingerprint" className="dktx-label">
                  API Key Fingerprint
                </label>
                <input
                  id="edit-fingerprint"
                  type="text"
                  className="dktx-input dktx-mono"
                  value={editForm.keyFingerprint}
                  readOnly={Boolean(editGeneratedKey && !showManualEditKey)}
                  onChange={(e) => setEditForm((f) => ({ ...f, keyFingerprint: e.target.value }))}
                />
              </div>
            </div>

            <div
              style={{
                padding: 12,
                borderRadius: 10,
                background: 'rgba(15, 23, 42, 0.55)',
                border: '1px solid rgba(148, 163, 184, 0.2)',
                display: 'flex',
                flexDirection: 'column',
                gap: 10,
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
                <div>
                  <div style={{ fontWeight: 600, fontSize: 13 }}>
                    Rotate OCI Key (Keep private key inside dktx)
                  </div>
                  <div className="dktx-hint" style={{ fontSize: 12 }}>
                    Generate a fresh RSA-2048 pair inside dktx and paste the Public Key into OCI Console, or paste a private PEM manually.
                  </div>
                </div>
                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                  <button
                    type="button"
                    className="dktx-btn dktx-btn-primary dktx-btn-sm"
                    disabled={generatingKeyFor === 'edit'}
                    onClick={() => void handleGenerateOciKey('edit')}
                  >
                    {generatingKeyFor === 'edit'
                      ? 'Generating Replacement Key…'
                      : '⚡ Generate Replacement Key Inside dktx'}
                  </button>
                  <button
                    type="button"
                    className="dktx-btn dktx-btn-ghost dktx-btn-sm"
                    onClick={() => setShowManualEditKey((v) => !v)}
                  >
                    {showManualEditKey ? 'Hide Manual Private Key' : 'Paste Replacement Private Key'}
                  </button>
                </div>
              </div>

              {editGeneratedKey && !showManualEditKey && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  <div className="dktx-alert-banner dktx-alert-success" style={{ marginBottom: 0 }}>
                    <span>
                      <strong>New private key generated &amp; encrypted inside dktx.</strong> Paste this Public Key into OCI Console{' '}
                      <strong>(API Keys → Add API Key → Paste a public key)</strong>, then click <strong>Save Changes</strong> below.
                    </span>
                  </div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                    <span className="dktx-hint">Replacement Public Key (PEM)</span>
                    <button
                      type="button"
                      className="dktx-btn dktx-btn-secondary dktx-btn-sm"
                      onClick={() => void handleCopyPublicKey('edit', editGeneratedKey.publicKeyPem)}
                    >
                      {copiedPublicKey === 'edit' ? '✓ Copied Public Key' : 'Copy Public Key (PEM)'}
                    </button>
                  </div>
                  <textarea
                    className="dktx-input dktx-mono"
                    rows={5}
                    readOnly
                    value={editGeneratedKey.publicKeyPem}
                    aria-label="Replacement OCI Public Key PEM"
                  />
                </div>
              )}

              {(showManualEditKey || Boolean(editForm.privateKeyPem)) && (
                <SafeSecretInput
                  id="edit-private-pem"
                  label="Rotate RSA Private Key (PEM)"
                  value={editForm.privateKeyPem}
                  onChange={(nextValue) => {
                    setEditGeneratedKey(null);
                    setEditForm((f) => ({ ...f, privateKeyPem: nextValue, generatedKeyId: '' }));
                  }}
                  hasExistingSecret={editingAccount.hasPrivateKey}
                  fingerprint={editingAccount.keyFingerprint}
                  multiline={true}
                  rows={5}
                  allowFileUpload={true}
                  accept=".pem,.key,.txt"
                  placeholder="Paste replacement PEM private key or click Load .pem file"
                />
              )}
            </div>

            <QuotaEditorFields
              quota={editForm.quota}
              onChange={(nextQuota) => setEditForm((f) => ({ ...f, quota: nextQuota }))}
            />

            {editTestResult && (
              <div
                className={`dktx-alert-banner ${
                  editTestResult.ok ? 'dktx-alert-success' : 'dktx-alert-error'
                }`}
                style={{ marginBottom: 0 }}
                role="status"
              >
                <span>
                  <strong>Connection Test:</strong> {editTestResult.message}
                  {editTestResult.compartments && editTestResult.compartments.length > 0
                    ? ` (${editTestResult.compartments.length} compartments reachable)`
                    : ''}
                </span>
              </div>
            )}

            <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'flex-end', gap: 10 }}>
              <button
                type="button"
                className="dktx-btn dktx-btn-ghost"
                onClick={() => {
                  setEditingAccount(null);
                  setEditTestResult(null);
                }}
              >
                Cancel
              </button>
              <button
                type="button"
                className="dktx-btn dktx-btn-secondary"
                disabled={testingEdit}
                onClick={() => void handleTestEditedAccount()}
              >
                {testingEdit ? 'Testing Connection…' : 'Test Connection'}
              </button>
              <button type="submit" className="dktx-btn dktx-btn-primary">
                Save Changes &amp; Verify 2FA
              </button>
            </div>
          </form>
        </section>
      )}

      {/* Connected Accounts List */}
      {loading && accounts.length === 0 ? (
        <div className="dktx-card" role="status">
          Loading connected Oracle Cloud accounts...
        </div>
      ) : accounts.length === 0 ? (
        <div className="dktx-card" style={{ textAlign: 'center', padding: '30px 18px' }}>
          <div style={{ fontWeight: 600, fontSize: 16, marginBottom: 6 }}>
            No Oracle Accounts Connected
          </div>
          <p className="dktx-hint" style={{ maxWidth: 520, margin: '0 auto 14px' }}>
            Add your Oracle Cloud accounts here — for example, a Read-Only Personal Linux tenancy
            and a Work Windows tenancy, or a Sandbox Mock tenancy to test workflows safely.
          </p>
          {isAdmin && (
            <button
              type="button"
              className="dktx-btn dktx-btn-primary"
              onClick={() => setShowAddForm(true)}
            >
              + Add Your First Oracle Account
            </button>
          )}
        </div>
      ) : (
        <div className="dktx-grid" style={{ gap: 14 }}>
          {accounts.map((acc) => {
            const busyKind = busyAccountIds[acc.id];
            const testRes = accountTestResults[acc.id];

            return (
              <article key={acc.id} className="dktx-card" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                <div
                  style={{
                    display: 'flex',
                    flexWrap: 'wrap',
                    justifyContent: 'space-between',
                    alignItems: 'flex-start',
                    gap: 12,
                  }}
                >
                  <div>
                    <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 8 }}>
                      <h2 style={{ margin: 0, fontSize: 17, fontWeight: 700, color: '#f8fafc' }}>
                        {acc.label}
                      </h2>
                      <span
                        className={
                          acc.enabled ? 'dktx-badge dktx-badge-ok' : 'dktx-badge dktx-badge-muted'
                        }
                      >
                        {acc.enabled ? 'Enabled' : 'Disabled'}
                      </span>
                      <span
                        className={
                          acc.privilegeMode === 'read_only'
                            ? 'dktx-badge dktx-badge-ok'
                            : 'dktx-badge dktx-badge-warn'
                        }
                      >
                        {acc.privilegeMode === 'read_only' ? 'Read-Only' : 'Operator'}
                      </span>
                      <span className="dktx-badge dktx-badge-info">
                        {acc.providerMode === 'sandbox_mock' ? 'Sandbox Mock' : 'Real OCI'}
                      </span>
                      <span
                        className={
                          acc.lastSyncStatus === 'ok'
                            ? 'dktx-badge dktx-badge-ok'
                            : acc.lastSyncStatus === 'error'
                              ? 'dktx-badge dktx-badge-danger'
                              : 'dktx-badge dktx-badge-muted'
                        }
                      >
                        {acc.lastSyncStatus === 'ok'
                          ? `Synced ${formatShortTimestamp(acc.lastSyncAt)}`
                          : acc.lastSyncStatus === 'error'
                            ? 'Sync Error'
                            : 'Never Synced'}
                      </span>
                    </div>

                    <div className="dktx-hint" style={{ marginTop: 6 }}>
                      Home Region: <strong>{acc.homeRegion}</strong> · Regions:{' '}
                      {acc.regions.join(', ')} · Instances:{' '}
                      <strong>
                        {acc.runningCount}/{acc.instanceCount} running
                      </strong>{' '}
                      · Monthly Cost:{' '}
                      <strong style={{ color: '#e2e8f0' }}>
                        {formatCurrency(acc.monthlyCostUsd, acc.currency)}
                      </strong>
                    </div>
                  </div>

                  {/* Per-Account Action Buttons */}
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                    <button
                      type="button"
                      className="dktx-btn dktx-btn-sm dktx-btn-secondary"
                      disabled={Boolean(busyKind)}
                      onClick={() => void handleTestExisting(acc)}
                    >
                      {busyKind === 'test' ? 'Testing…' : 'Test Connection'}
                    </button>

                    {canSync && (
                      <button
                        type="button"
                        className="dktx-btn dktx-btn-sm dktx-btn-secondary"
                        disabled={Boolean(busyKind) || !acc.enabled}
                        onClick={() => void handleSyncNow(acc)}
                      >
                        {busyKind === 'sync' ? 'Syncing…' : 'Sync Now'}
                      </button>
                    )}

                    {isAdmin && (
                      <>
                        <button
                          type="button"
                          className="dktx-btn dktx-btn-sm dktx-btn-secondary"
                          onClick={() => {
                            setEditingAccount(acc);
                            setEditForm(makeEditForm(acc));
                            setEditGeneratedKey(null);
                            setShowManualEditKey(false);
                            setEditTestResult(null);
                            setShowAddForm(false);
                          }}
                        >
                          Edit / Rotate Key
                        </button>
                        <button
                          type="button"
                          className="dktx-btn dktx-btn-sm dktx-btn-warning"
                          onClick={() => handleToggleEnabled(acc)}
                        >
                          {acc.enabled ? 'Disable' : 'Enable'}
                        </button>
                        <button
                          type="button"
                          className="dktx-btn dktx-btn-sm dktx-btn-danger"
                          onClick={() => handleDeleteClick(acc)}
                        >
                          Delete
                        </button>
                      </>
                    )}
                  </div>
                </div>

                {/* Masked Identifiers & Write-only Key Status */}
                <div
                  style={{
                    display: 'grid',
                    gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
                    gap: 10,
                    padding: '10px 12px',
                    borderRadius: 10,
                    background: 'rgba(9, 16, 27, 0.72)',
                    border: '1px solid rgba(148, 163, 184, 0.14)',
                    fontSize: 12,
                  }}
                >
                  <div>
                    <div className="dktx-hint" style={{ fontSize: 11 }}>
                      Tenancy OCID (masked)
                    </div>
                    <code className="dktx-code">{acc.tenancyOcidMasked}</code>
                  </div>
                  <div>
                    <div className="dktx-hint" style={{ fontSize: 11 }}>
                      User OCID (masked)
                    </div>
                    <code className="dktx-code">{acc.userOcidMasked}</code>
                  </div>
                  <div>
                    <div className="dktx-hint" style={{ fontSize: 11 }}>
                      Key Fingerprint &amp; Secret Status
                    </div>
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, alignItems: 'center', marginTop: 2 }}>
                      <code className="dktx-code">{acc.keyFingerprint || '—'}</code>
                      <span
                        className={
                          acc.hasPrivateKey ? 'dktx-badge dktx-badge-ok' : 'dktx-badge dktx-badge-warn'
                        }
                      >
                        {acc.hasPrivateKey ? 'Key Encrypted at Rest' : 'No Key Stored'}
                      </span>
                    </div>
                  </div>
                  <div>
                    <div className="dktx-hint" style={{ fontSize: 11 }}>
                      Always Free Quota Profile
                    </div>
                    <div style={{ color: '#cbd5e1', marginTop: 2 }}>
                      {acc.quota.ampereOcpuHoursLimit} OCPU hrs · {acc.quota.ampereGbHoursLimit} GB hrs ·{' '}
                      {acc.quota.blockStorageGbLimit} GB · {acc.quota.outboundEgressTbLimit} TB
                    </div>
                  </div>
                </div>

                {/* Compartments List */}
                <div>
                  <div className="dktx-hint" style={{ fontSize: 11, marginBottom: 6 }}>
                    Compartments ({acc.compartments.length})
                  </div>
                  {acc.compartments.length === 0 ? (
                    <span className="dktx-hint">No compartments cached yet — run Sync Now or Test Connection.</span>
                  ) : (
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                      {acc.compartments.map((c) => (
                        <span key={c.id} className="dktx-badge dktx-badge-muted" title={c.description ?? c.id}>
                          {c.name} ({c.lifecycleState})
                        </span>
                      ))}
                    </div>
                  )}
                </div>

                {acc.lastSyncStatus === 'error' && acc.lastError && (
                  <div className="dktx-alert-banner dktx-alert-error" style={{ marginBottom: 0 }}>
                    <span>
                      <strong>Last Sync Error:</strong> {acc.lastError}
                    </span>
                  </div>
                )}

                {testRes && (
                  <div
                    className={`dktx-alert-banner ${
                      testRes.ok ? 'dktx-alert-success' : 'dktx-alert-error'
                    }`}
                    style={{ marginBottom: 0 }}
                    role="status"
                  >
                    <span>
                      <strong>Connection Test:</strong> {testRes.message}
                      {testRes.compartments && testRes.compartments.length > 0
                        ? ` (${testRes.compartments.length} compartments reachable)`
                        : ''}
                    </span>
                  </div>
                )}
              </article>
            );
          })}
        </div>
      )}

      <datalist id="dktx-oci-regions">
        {COMMON_OCI_REGIONS.map((r) => (
          <option key={r} value={r} />
        ))}
      </datalist>

      {/* Step-Up 2FA Dialog */}
      <StepUpDialog
        open={Boolean(pendingAction)}
        title={pendingAction?.title ?? ''}
        description={pendingAction?.description}
        confirmLabel={pendingAction?.confirmLabel ?? 'Verify & Execute'}
        requiredTargetName={pendingAction?.requiredTargetName}
        totpEnabled={user.totpEnabled}
        passkeyCount={user.passkeyCount}
        busy={stepUpBusy}
        error={stepUpError}
        onCancel={() => {
          if (!stepUpBusy) {
            setPendingAction(null);
            setStepUpError(null);
          }
        }}
        onConfirm={handleStepUpConfirm}
      />
    </div>
  );
}
