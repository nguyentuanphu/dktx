import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  canPerform,
  extractTailnetSuffix,
  validatePrivateBridgeUrl,
  type AccountUsageReport,
  type DashboardSummary,
  type HnmoLinkSummary,
  type OracleAccountSummary,
  type VpsInstance,
  type VpsLifecycleState,
} from '@dktx/shared';
import { ApiError, api, type AppTab, type DashboardPageProps } from '../api/client';
import { AccountCostBarChart } from '../components/Charts';
import { SimpleDashboardView } from '../components/SimpleDashboardView';
import { useSimpleMode } from '../context/SimpleModeContext';
import {
  buildAccountQuotaMetrics,
  computeFleetTotals,
  filterInstances,
  formatBytesPerSec,
  formatCurrency,
  formatPercent,
  formatShortTimestamp,
  getBestManagementIp,
  sortInstances,
  type InstanceHnmoFilter,
  type InstanceOsFilter,
  type InstanceSortKey,
  type InstanceStateFilter,
  type QuotaSeverity,
} from '../utils/dashboardFilters';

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

function quotaBarColor(severity: QuotaSeverity): string {
  switch (severity) {
    case 'exceeded':
    case 'critical':
      return '#ef4444';
    case 'warning':
      return '#f59e0b';
    default:
      return '#38bdf8';
  }
}

function metricBarColor(percent: number | null): string {
  if (percent === null || !Number.isFinite(percent)) return '#475569';
  if (percent >= 90) return '#ef4444';
  if (percent >= 75) return '#f59e0b';
  return '#10b981';
}

function usageSourceLabel(source: AccountUsageReport['usageSource']): string {
  switch (source) {
    case 'oci_usage_api':
      return 'OCI Usage API';
    case 'sandbox_mock':
      return 'Sandbox Mock';
    default:
      return 'Inventory Estimate';
  }
}

function fallbackUsageForAccount(account: OracleAccountSummary): AccountUsageReport {
  const now = new Date();
  const start = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1)).toISOString();
  return {
    accountId: account.id,
    accountLabel: account.label,
    periodStart: start,
    periodEnd: now.toISOString(),
    totalCostUsd: account.monthlyCostUsd ?? 0,
    forecastMonthEndUsd: account.monthlyCostUsd ?? 0,
    currency: account.currency || 'USD',
    ampereOcpuHoursUsed: 0,
    ampereGbHoursUsed: 0,
    amdMicroCountUsed: 0,
    blockStorageGbUsed: 0,
    volumeBackupsCountUsed: 0,
    outboundEgressGbUsed: 0,
    quota: account.quota,
    usageSource: account.providerMode === 'sandbox_mock' ? 'sandbox_mock' : 'estimated_from_inventory',
  };
}

function MetricProgressBar({
  label,
  value,
}: {
  label: string;
  value: number | null;
}) {
  const clamped = value !== null && Number.isFinite(value) ? Math.min(100, Math.max(0, value)) : 0;
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11, color: '#94a3b8' }}>
        <span>{label}</span>
        <strong style={{ color: '#e2e8f0' }}>{formatPercent(value)}</strong>
      </div>
      <div
        style={{
          height: 6,
          borderRadius: 999,
          background: 'rgba(15, 23, 42, 0.85)',
          border: '1px solid rgba(148, 163, 184, 0.14)',
          overflow: 'hidden',
        }}
      >
        <div
          style={{
            width: `${clamped}%`,
            height: '100%',
            background: metricBarColor(value),
            transition: 'width 0.25s ease',
          }}
        />
      </div>
    </div>
  );
}

/**
 * Unified Multi-Account OCI Dashboard showing KPIs, per-account Always Free quotas & cost,
 * and cross-account Linux/Windows VPS fleet filtering.
 */
export function DashboardPage({ user, onOpenInstance, onNavigate }: DashboardPageProps) {
  const { simpleMode } = useSimpleMode();
  const [dashboard, setDashboard] = useState<DashboardSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [syncingAll, setSyncingAll] = useState(false);
  const [syncStatusMsg, setSyncStatusMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [lastRefreshedAt, setLastRefreshedAt] = useState<string | null>(null);
  const [tailnetSuffix, setTailnetSuffix] = useState<string | null>(() =>
    typeof window !== 'undefined' ? extractTailnetSuffix(window.location.hostname) : null,
  );

  // Fleet filters
  const [search, setSearch] = useState('');
  const [selectedAccountId, setSelectedAccountId] = useState<string>('all');
  const [osFilter, setOsFilter] = useState<InstanceOsFilter>('all');
  const [stateFilter, setStateFilter] = useState<InstanceStateFilter>('all');
  const [hnmoFilter, setHnmoFilter] = useState<InstanceHnmoFilter>('all');
  const [atIdleRiskOnly, setAtIdleRiskOnly] = useState(false);
  const [sortBy, setSortBy] = useState<InstanceSortKey>('state');

  const isAdmin = canPerform(user.role, 'oci:account_write');
  const canOperate = canPerform(user.role, 'instance:power');

  const loadDashboard = useCallback(async (isInitial = false) => {
    if (isInitial) {
      setLoading(true);
    } else {
      setRefreshing(true);
    }
    setError(null);
    try {
      const [data, setup] = await Promise.all([
        api.getDashboard(),
        api.getSetupStatus().catch(() => null),
      ]);
      setDashboard(data);
      if (setup) {
        const discoveredSuffix =
          setup.tailnetSuffix ?? extractTailnetSuffix(setup.tailscale.dnsName);
        if (discoveredSuffix) {
          setTailnetSuffix(discoveredSuffix);
        }
      }
      setLastRefreshedAt(new Date().toISOString());
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load dashboard summary.');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void loadDashboard(true);
    const timer = window.setInterval(() => {
      void loadDashboard(false);
    }, 60_000);
    return () => window.clearInterval(timer);
  }, [loadDashboard]);

  const handleSyncAll = async () => {
    if (!dashboard || syncingAll) return;
    const enabledAccounts = dashboard.accounts.filter((a) => a.enabled);
    if (enabledAccounts.length === 0) {
      setSyncStatusMsg('No enabled Oracle accounts to sync.');
      return;
    }

    setSyncingAll(true);
    setSyncStatusMsg(null);
    setError(null);
    try {
      const results = await Promise.allSettled(
        enabledAccounts.map((account) => api.syncAccount(account.id)),
      );
      const okCount = results.filter((r) => r.status === 'fulfilled').length;
      const failResults = results.filter((r): r is PromiseRejectedResult => r.status === 'rejected');
      if (failResults.length > 0) {
        const firstErr =
          failResults[0].reason instanceof Error
            ? failResults[0].reason.message
            : 'Sync failed on one or more accounts.';
        setSyncStatusMsg(
          `Synced ${okCount}/${enabledAccounts.length} accounts. ${failResults.length} failed (${firstErr}).`,
        );
      } else {
        setSyncStatusMsg(`Synced all ${okCount} enabled Oracle account(s) successfully.`);
      }
      await loadDashboard(false);
    } finally {
      setSyncingAll(false);
    }
  };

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

  const mergedUsages = useMemo(() => {
    if (!dashboard) return [];
    const usageById = new Map(dashboard.accountUsages.map((u) => [u.accountId, u]));
    const rows: AccountUsageReport[] = [];
    for (const acc of dashboard.accounts) {
      rows.push(usageById.get(acc.id) ?? fallbackUsageForAccount(acc));
    }
    for (const usage of dashboard.accountUsages) {
      if (!accountsById.has(usage.accountId)) {
        rows.push(usage);
      }
    }
    return rows;
  }, [dashboard, accountsById]);

  const filteredInstances = useMemo(() => {
    const list = filterInstances(dashboard?.instances ?? [], {
      search,
      oracleAccountId: selectedAccountId,
      osType: osFilter,
      lifecycleState: stateFilter,
      hnmo: hnmoFilter,
      atIdleRiskOnly,
    });
    return sortInstances(list, sortBy);
  }, [
    dashboard,
    search,
    selectedAccountId,
    osFilter,
    stateFilter,
    hnmoFilter,
    atIdleRiskOnly,
    sortBy,
  ]);

  const fleetTotals = useMemo(
    () => computeFleetTotals(dashboard?.instances ?? []),
    [dashboard],
  );

  const hasActiveFilters =
    search.trim().length > 0 ||
    selectedAccountId !== 'all' ||
    osFilter !== 'all' ||
    stateFilter !== 'all' ||
    hnmoFilter !== 'all' ||
    atIdleRiskOnly;

  const resetFilters = () => {
    setSearch('');
    setSelectedAccountId('all');
    setOsFilter('all');
    setStateFilter('all');
    setHnmoFilter('all');
    setAtIdleRiskOnly(false);
  };

  const navigateTab = (tab: AppTab, subView?: string) => {
    onNavigate(tab, subView);
  };

  if (simpleMode) {
    return (
      <SimpleDashboardView
        user={user}
        dashboard={dashboard}
        loading={loading}
        syncingAll={syncingAll}
        error={error}
        onRefresh={() => loadDashboard(false)}
        onSyncAll={handleSyncAll}
        onOpenInstance={onOpenInstance}
        onNavigate={navigateTab}
      />
    );
  }

  if (loading && !dashboard) {
    return (
      <div className="dktx-card" role="status">
        <div style={{ fontWeight: 600, marginBottom: 6 }}>Loading Multi-Account Fleet...</div>
        <div className="dktx-hint">
          Gathering Oracle Cloud accounts, Always Free quotas, instance telemetry, and alerts.
        </div>
      </div>
    );
  }

  return (
    <div className="dktx-grid" style={{ gap: 18 }}>
      {/* Header */}
      <div className="dktx-page-header" style={{ marginBottom: 0 }}>
        <div>
          <h1 className="dktx-page-title">Unified Fleet Dashboard</h1>
          <p className="dktx-page-subtitle">
            Multi-account Oracle Cloud VPS fleet, Always Free quota meters, cost guardrails &amp; HNMO status
            {lastRefreshedAt ? ` · Updated ${formatShortTimestamp(lastRefreshedAt)}` : ''}
          </p>
        </div>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
          <button
            type="button"
            className="dktx-btn dktx-btn-secondary"
            onClick={() => void loadDashboard(false)}
            disabled={refreshing || syncingAll}
          >
            {refreshing ? 'Refreshing…' : '↻ Refresh'}
          </button>
          {canOperate && (
            <button
              type="button"
              className="dktx-btn dktx-btn-secondary"
              onClick={() => void handleSyncAll()}
              disabled={syncingAll || !dashboard || dashboard.enabledAccounts === 0}
            >
              {syncingAll ? 'Syncing Accounts…' : '⟳ Sync All Accounts'}
            </button>
          )}
          <button
            type="button"
            className="dktx-btn dktx-btn-secondary"
            onClick={() => navigateTab('security')}
          >
            Audit Log &amp; Security
          </button>
          <button
            type="button"
            className="dktx-btn dktx-btn-primary"
            onClick={() => navigateTab('accounts')}
          >
            {isAdmin ? '+ Add Oracle Account' : 'View Oracle Accounts'}
          </button>
        </div>
      </div>

      {error && (
        <div className="dktx-alert-banner dktx-alert-error" role="alert">
          <span>{error}</span>
          <button
            type="button"
            className="dktx-btn dktx-btn-sm dktx-btn-secondary"
            onClick={() => void loadDashboard(false)}
          >
            Retry
          </button>
        </div>
      )}

      {syncStatusMsg && (
        <div className="dktx-alert-banner dktx-alert-info" role="status">
          <span>{syncStatusMsg}</span>
          <button
            type="button"
            className="dktx-btn dktx-btn-sm dktx-btn-ghost"
            onClick={() => setSyncStatusMsg(null)}
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Top KPI Bar */}
      {dashboard && (
        <section className="dktx-stat-grid" aria-label="Fleet Key Performance Indicators">
          <button
            type="button"
            className="dktx-card"
            onClick={() => navigateTab('accounts')}
            style={{
              textAlign: 'left',
              cursor: 'pointer',
              display: 'flex',
              flexDirection: 'column',
              gap: 6,
            }}
          >
            <span className="dktx-hint">Connected Oracle Accounts</span>
            <strong style={{ fontSize: 24, color: '#f8fafc' }}>
              {dashboard.enabledAccounts}{' '}
              <span style={{ fontSize: 14, color: '#94a3b8', fontWeight: 500 }}>
                / {dashboard.totalAccounts}
              </span>
            </strong>
            <span className="dktx-hint">
              {dashboard.accounts.filter((a) => a.lastSyncStatus === 'error').length > 0
                ? `${dashboard.accounts.filter((a) => a.lastSyncStatus === 'error').length} sync issue(s)`
                : 'Enabled / Total tenancies'}
            </span>
          </button>

          <div className="dktx-card" style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            <span className="dktx-hint">Total VPS Instances</span>
            <strong style={{ fontSize: 24, color: '#f8fafc' }}>{dashboard.totalInstances}</strong>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
              <span className="dktx-badge dktx-badge-ok">{dashboard.runningInstances} Running</span>
              <span className="dktx-badge dktx-badge-muted">{dashboard.stoppedInstances} Stopped</span>
              {dashboard.unhealthyInstances > 0 && (
                <span className="dktx-badge dktx-badge-danger">
                  {dashboard.unhealthyInstances} Unhealthy
                </span>
              )}
            </div>
          </div>

          <button
            type="button"
            className="dktx-card"
            onClick={() => navigateTab('alerts')}
            style={{
              textAlign: 'left',
              cursor: 'pointer',
              display: 'flex',
              flexDirection: 'column',
              gap: 6,
            }}
          >
            <span className="dktx-hint">Active / Critical Alerts</span>
            <strong
              style={{
                fontSize: 24,
                color: dashboard.criticalAlertsCount > 0 ? '#fca5a5' : '#f8fafc',
              }}
            >
              {dashboard.activeAlertsCount}
            </strong>
            <div style={{ display: 'flex', gap: 6 }}>
              {dashboard.criticalAlertsCount > 0 ? (
                <span className="dktx-badge dktx-badge-danger">
                  {dashboard.criticalAlertsCount} Critical
                </span>
              ) : (
                <span className="dktx-badge dktx-badge-ok">0 Critical</span>
              )}
            </div>
          </button>

          <div className="dktx-card" style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            <span className="dktx-hint">Combined Monthly Cost</span>
            <strong
              style={{
                fontSize: 24,
                color: dashboard.combinedMonthlyCostUsd > 0 ? '#fde68a' : '#6ee7b7',
              }}
            >
              {formatCurrency(dashboard.combinedMonthlyCostUsd, dashboard.currency)}
            </strong>
            <span className="dktx-hint">
              {dashboard.combinedMonthlyCostUsd === 0
                ? 'Within Always Free caps'
                : 'Across all connected accounts'}
            </span>
          </div>

          <button
            type="button"
            className="dktx-card"
            onClick={() => navigateTab('security')}
            style={{
              textAlign: 'left',
              cursor: 'pointer',
              display: 'flex',
              flexDirection: 'column',
              gap: 6,
            }}
          >
            <span className="dktx-hint">Pending Safety Locks</span>
            <strong
              style={{
                fontSize: 24,
                color: dashboard.pendingSafetyLocksCount > 0 ? '#fcd34d' : '#f8fafc',
              }}
            >
              {dashboard.pendingSafetyLocksCount}
            </strong>
            <span className="dktx-hint">
              {dashboard.pendingSafetyLocksCount > 0
                ? 'Action needed before rollback'
                : 'Auto-rollback armed'}
            </span>
          </button>
        </section>
      )}

      {/* Per-Account Free Tier & Cost Panel */}
      {dashboard && (
        <section className="dktx-grid" style={{ gap: 12 }} aria-label="Per-Account Free Tier and Cost">
          <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
            <div>
              <h2 style={{ margin: 0, fontSize: 17, fontWeight: 600 }}>
                Per-Account Free Tier Quotas &amp; Cost
              </h2>
              <p className="dktx-hint" style={{ margin: '2px 0 0' }}>
                Always Free resources are tracked independently per Oracle Cloud tenancy.
              </p>
            </div>
            <button
              type="button"
              className="dktx-btn dktx-btn-sm dktx-btn-secondary"
              onClick={() => navigateTab('accounts')}
            >
              Manage Accounts
            </button>
          </div>

          {mergedUsages.length === 0 ? (
            <div className="dktx-card" style={{ textAlign: 'center', padding: '28px 18px' }}>
              <div style={{ fontWeight: 600, fontSize: 16, marginBottom: 6 }}>
                No Oracle Cloud Accounts Connected Yet
              </div>
              <p className="dktx-hint" style={{ maxWidth: 520, margin: '0 auto 14px' }}>
                Connect one or more Oracle Cloud tenancies (e.g. Personal Linux + Work Windows, or a
                disposable Sandbox Mock account) to monitor Always Free quotas, idle reclamation risk, and spend.
              </p>
              <div style={{ display: 'flex', gap: 10, justifyContent: 'center', flexWrap: 'wrap' }}>
                <button
                  type="button"
                  className="dktx-btn dktx-btn-primary"
                  onClick={() => navigateTab('guide')}
                >
                  ✨ Open Built-In Setup Wizard (1-Click Demo &amp; Guide)
                </button>
                <button
                  type="button"
                  className="dktx-btn dktx-btn-secondary"
                  onClick={() => navigateTab('accounts')}
                >
                  + Add Oracle Account
                </button>
              </div>
            </div>
          ) : (
            <>
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))',
                  gap: 14,
                }}
              >
                {mergedUsages.map((usage) => {
                  const account = accountsById.get(usage.accountId);
                  const quotaMetrics = buildAccountQuotaMetrics(usage);
                  const isFilteredToThis = selectedAccountId === usage.accountId;

                  return (
                    <article
                      key={usage.accountId}
                      className="dktx-card"
                      style={{
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 12,
                        borderColor: isFilteredToThis ? 'rgba(56, 189, 248, 0.55)' : undefined,
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 10 }}>
                        <div>
                          <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 6 }}>
                            <strong style={{ fontSize: 15, color: '#f8fafc' }}>
                              {usage.accountLabel}
                            </strong>
                            {account?.privilegeMode === 'operator' ? (
                              <span className="dktx-badge dktx-badge-warn">Operator</span>
                            ) : (
                              <span className="dktx-badge dktx-badge-ok">Read-Only</span>
                            )}
                            {account?.providerMode === 'sandbox_mock' && (
                              <span className="dktx-badge dktx-badge-info">Sandbox Mock</span>
                            )}
                            {account && !account.enabled && (
                              <span className="dktx-badge dktx-badge-muted">Disabled</span>
                            )}
                          </div>
                          <div className="dktx-hint" style={{ marginTop: 3 }}>
                            {account ? `${account.homeRegion} · ${account.runningCount}/${account.instanceCount} VMs running` : 'Usage report'}
                            {' · '}
                            {usageSourceLabel(usage.usageSource)}
                          </div>
                        </div>

                        <div style={{ textAlign: 'right' }}>
                          <div
                            style={{
                              fontWeight: 700,
                              fontSize: 16,
                              color: usage.totalCostUsd > 0 ? '#fde68a' : '#6ee7b7',
                            }}
                          >
                            {formatCurrency(usage.totalCostUsd, usage.currency)}
                          </div>
                          <div className="dktx-hint" style={{ fontSize: 11 }}>
                            Forecast: {formatCurrency(usage.forecastMonthEndUsd, usage.currency)}
                          </div>
                        </div>
                      </div>

                      {account?.lastSyncStatus === 'error' && account.lastError && (
                        <div className="dktx-alert-banner dktx-alert-error" style={{ marginBottom: 0, padding: '6px 10px', fontSize: 12 }}>
                          Sync error: {account.lastError}
                        </div>
                      )}

                      <div style={{ display: 'grid', gap: 9 }}>
                        {quotaMetrics.map((m) => (
                          <div key={m.key} style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
                            <div
                              style={{
                                display: 'flex',
                                justifyContent: 'space-between',
                                alignItems: 'baseline',
                                fontSize: 12,
                              }}
                            >
                              <span style={{ color: '#cbd5e1' }}>{m.label}</span>
                              <span style={{ color: '#94a3b8' }}>
                                <strong style={{ color: '#f1f5f9' }}>{m.used}</strong> / {m.limit} {m.unit}{' '}
                                <span
                                  style={{
                                    color:
                                      m.severity === 'normal'
                                        ? '#7dd3fc'
                                        : m.severity === 'warning'
                                          ? '#fcd34d'
                                          : '#fca5a5',
                                    fontWeight: 600,
                                  }}
                                >
                                  ({m.percent}%)
                                </span>
                              </span>
                            </div>
                            <div
                              style={{
                                height: 7,
                                borderRadius: 999,
                                background: 'rgba(15, 23, 42, 0.9)',
                                border: '1px solid rgba(148, 163, 184, 0.14)',
                                overflow: 'hidden',
                              }}
                            >
                              <div
                                style={{
                                  width: `${m.barPercent}%`,
                                  height: '100%',
                                  background: quotaBarColor(m.severity),
                                  borderRadius: 999,
                                }}
                              />
                            </div>
                          </div>
                        ))}
                      </div>

                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', paddingTop: 4, borderTop: '1px solid rgba(148, 163, 184, 0.12)' }}>
                        <span className="dktx-hint" style={{ fontSize: 11 }}>
                          {account ? `Synced: ${formatShortTimestamp(account.lastSyncAt)}` : ''}
                        </span>
                        <button
                          type="button"
                          className="dktx-btn dktx-btn-ghost dktx-btn-sm"
                          onClick={() =>
                            setSelectedAccountId((prev) =>
                              prev === usage.accountId ? 'all' : usage.accountId,
                            )
                          }
                        >
                          {isFilteredToThis ? 'Show All Accounts' : 'Filter Fleet to Account'}
                        </button>
                      </div>
                    </article>
                  );
                })}
              </div>

              <AccountCostBarChart usages={mergedUsages} />
            </>
          )}
        </section>
      )}

      {/* Unified Multi-Account Instances Fleet View */}
      {dashboard && (
        <section className="dktx-card" aria-label="Unified Multi-Account Instances Fleet">
          <div className="dktx-card-header">
            <div>
              <h2 className="dktx-card-title">Unified VPS Fleet</h2>
              <div className="dktx-hint">
                Showing {filteredInstances.length} of {fleetTotals.total} instances ({fleetTotals.linux} Linux ·{' '}
                {fleetTotals.windows} Windows · {fleetTotals.hnmoLinked} HNMO linked
                {fleetTotals.atIdleRisk > 0 ? ` · ${fleetTotals.atIdleRisk} idle risk` : ''})
              </div>
            </div>
            {hasActiveFilters && (
              <button
                type="button"
                className="dktx-btn dktx-btn-ghost dktx-btn-sm"
                onClick={resetFilters}
              >
                Clear Filters
              </button>
            )}
          </div>

          {/* Filters Bar */}
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(155px, 1fr))',
              gap: 10,
              marginBottom: 16,
            }}
          >
            <input
              type="search"
              className="dktx-input"
              aria-label="Search instances by name, IP, shape, or account"
              placeholder="Search name, IP, shape, region..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />

            <select
              className="dktx-select"
              aria-label="Filter by Oracle Account"
              value={selectedAccountId}
              onChange={(e) => setSelectedAccountId(e.target.value)}
            >
              <option value="all">All Oracle Accounts ({dashboard.accounts.length})</option>
              {dashboard.accounts.map((acc) => (
                <option key={acc.id} value={acc.id}>
                  {acc.label} ({acc.instanceCount})
                </option>
              ))}
            </select>

            <select
              className="dktx-select"
              aria-label="Filter by Operating System"
              value={osFilter}
              onChange={(e) => setOsFilter(e.target.value as InstanceOsFilter)}
            >
              <option value="all">All OS (Linux &amp; Windows)</option>
              <option value="linux">Linux ({fleetTotals.linux})</option>
              <option value="windows">Windows ({fleetTotals.windows})</option>
              <option value="unknown">Unknown</option>
            </select>

            <select
              className="dktx-select"
              aria-label="Filter by Lifecycle State"
              value={stateFilter}
              onChange={(e) => setStateFilter(e.target.value as InstanceStateFilter)}
            >
              <option value="all">All States</option>
              <option value="RUNNING">RUNNING</option>
              <option value="STOPPED">STOPPED</option>
              <option value="STARTING">STARTING</option>
              <option value="STOPPING">STOPPING</option>
              <option value="PROVISIONING">PROVISIONING</option>
              <option value="TERMINATED">TERMINATED</option>
              <option value="UNKNOWN">UNKNOWN</option>
            </select>

            <select
              className="dktx-select"
              aria-label="Filter by HNMO Host Link"
              value={hnmoFilter}
              onChange={(e) => setHnmoFilter(e.target.value as InstanceHnmoFilter)}
            >
              <option value="all">All Hosts</option>
              <option value="hnmo_linked">HNMO Linked ({fleetTotals.hnmoLinked})</option>
              <option value="non_hnmo">Standard VPS</option>
            </select>

            <select
              className="dktx-select"
              aria-label="Sort instances"
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value as InstanceSortKey)}
            >
              <option value="state">Sort: State</option>
              <option value="account">Sort: Oracle Account</option>
              <option value="cpu">Sort: CPU % (High → Low)</option>
              <option value="memory">Sort: Memory % (High → Low)</option>
              <option value="name">Sort: Name (A → Z)</option>
            </select>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 14 }}>
            <label
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: 7,
                fontSize: 12,
                color: '#cbd5e1',
                cursor: 'pointer',
              }}
            >
              <input
                type="checkbox"
                checked={atIdleRiskOnly}
                onChange={(e) => setAtIdleRiskOnly(e.target.checked)}
              />
              <span>Only show instances with 7-Day Always Free Idle Reclamation Risk</span>
            </label>
          </div>

          {filteredInstances.length === 0 ? (
            <div
              style={{
                padding: '26px 14px',
                textAlign: 'center',
                border: '1px dashed rgba(148, 163, 184, 0.25)',
                borderRadius: 10,
                color: '#94a3b8',
              }}
            >
              {dashboard.instances.length === 0
                ? 'No VPS instances discovered yet. Sync an enabled Oracle account or add a Sandbox Mock account.'
                : 'No instances match the active filter criteria.'}
            </div>
          ) : (
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fill, minmax(330px, 1fr))',
                gap: 14,
              }}
            >
              {filteredInstances.map((inst: VpsInstance) => {
                const bestIp = getBestManagementIp(inst);
                const m = inst.latestMetric;

                return (
                  <article
                    key={inst.id}
                    style={{
                      background: 'rgba(20, 32, 51, 0.85)',
                      border: inst.idleRisk?.atRisk
                        ? '1px solid rgba(245, 158, 11, 0.5)'
                        : '1px solid rgba(148, 163, 184, 0.18)',
                      borderRadius: 12,
                      padding: 14,
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 10,
                    }}
                  >
                    {/* Top row: name + state */}
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 8 }}>
                      <div style={{ minWidth: 0 }}>
                        <button
                          type="button"
                          onClick={() => onOpenInstance(inst.id)}
                          style={{
                            background: 'none',
                            border: 'none',
                            padding: 0,
                            margin: 0,
                            textAlign: 'left',
                            cursor: 'pointer',
                            color: '#f8fafc',
                            fontWeight: 700,
                            fontSize: 15,
                          }}
                        >
                          {inst.displayName}
                        </button>
                        <div className="dktx-hint" style={{ fontSize: 12, marginTop: 2 }}>
                          {inst.shape} · {inst.ocpus} OCPU · {inst.memoryGb} GB RAM · {inst.region}
                        </div>
                      </div>
                      <span className={stateBadgeClass(inst.lifecycleState)}>
                        {inst.lifecycleState}
                      </span>
                    </div>

                    {/* Badges row */}
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                      <span className="dktx-badge dktx-badge-info">{inst.accountLabel}</span>

                      {inst.osType === 'windows' ? (
                        <span className="dktx-badge dktx-badge-warn">
                          <span aria-hidden="true">&#129695;</span> Windows
                        </span>
                      ) : inst.osType === 'linux' ? (
                        <span className="dktx-badge dktx-badge-info">
                          <span aria-hidden="true">&#128039;</span> Linux
                        </span>
                      ) : (
                        <span className="dktx-badge dktx-badge-muted">OS: {inst.osName}</span>
                      )}

                      {inst.hnmoLinked && (
                        <span className="dktx-badge dktx-badge-ok">HNMO Host</span>
                      )}

                      {inst.isAlwaysFreeCandidate && (
                        <span className="dktx-badge dktx-badge-muted">Always Free</span>
                      )}

                      {(inst.osType === 'windows' || inst.windowsLicenseNotice) && (
                        <span
                          className="dktx-badge dktx-badge-warn"
                          title={
                            inst.windowsLicenseNotice ??
                            'Windows Server OS licenses are billed per OCPU outside OCI Always Free.'
                          }
                        >
                          Windows License Billing
                        </span>
                      )}

                      {inst.idleRisk?.atRisk && (
                        <span
                          className="dktx-badge dktx-badge-danger"
                          title={
                            inst.idleRisk.reason ??
                            '7-day CPU/Memory/Network P95 below Oracle Always Free idle reclamation threshold.'
                          }
                        >
                          ⚠ 7d Idle Reclamation Risk
                        </span>
                      )}
                    </div>

                    {inst.windowsLicenseNotice && (
                      <div className="dktx-hint" style={{ color: '#fde68a', fontSize: 11 }}>
                        {inst.windowsLicenseNotice}
                      </div>
                    )}

                    {inst.idleRisk?.atRisk && (
                      <div
                        style={{
                          fontSize: 11,
                          color: '#fecaca',
                          background: 'rgba(239, 68, 68, 0.12)',
                          border: '1px solid rgba(239, 68, 68, 0.3)',
                          borderRadius: 6,
                          padding: '6px 8px',
                        }}
                      >
                        <strong>Idle Risk:</strong>{' '}
                        {inst.idleRisk.reason ??
                          `CPU P95 ${formatPercent(inst.idleRisk.cpuP95_7d)} · Mem P95 ${formatPercent(inst.idleRisk.memoryP95_7d)}`}
                      </div>
                    )}

                    {/* Management IP & Access */}
                    <div
                      style={{
                        display: 'flex',
                        flexWrap: 'wrap',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        gap: 8,
                        padding: '7px 10px',
                        borderRadius: 8,
                        background: 'rgba(9, 16, 27, 0.72)',
                        border: '1px solid rgba(148, 163, 184, 0.12)',
                        fontSize: 12,
                      }}
                    >
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                        <span className="dktx-hint" style={{ fontSize: 11 }}>
                          {bestIp.kind === 'tailscale'
                            ? 'Tailscale Mesh IP'
                            : bestIp.kind === 'private'
                              ? 'Private Mesh / VCN IP'
                              : bestIp.kind === 'public'
                                ? 'Public IP'
                                : 'No IP assigned'}
                        </span>
                        <code className="dktx-code" style={{ fontSize: 12 }}>
                          {bestIp.ip ?? '—'}
                        </code>
                      </div>
                      <div style={{ textAlign: 'right', fontSize: 11, color: '#94a3b8' }}>
                        <div>{inst.osName}</div>
                        <div>
                          {inst.osType === 'windows'
                            ? `RDP :${inst.rdpPort} (${inst.rdpUsername})`
                            : `SSH :${inst.sshPort} (${inst.sshUsername})`}
                        </div>
                      </div>
                    </div>

                    {/* CPU / Memory / Disk Bars */}
                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 8 }}>
                      <MetricProgressBar label="CPU" value={m?.cpuPercent ?? null} />
                      <MetricProgressBar label="Mem" value={m?.memoryPercent ?? null} />
                      <MetricProgressBar label="Disk" value={m?.diskUsedPercent ?? null} />
                    </div>

                    {/* Quick Machine Actions (Approved Dashboard Direction) */}
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                      <button
                        type="button"
                        className="dktx-btn dktx-btn-ghost dktx-btn-sm"
                        onClick={() => onOpenInstance(inst.id)}
                      >
                        SSH Terminal
                      </button>
                      {inst.osType === 'windows' && (
                        <button
                          type="button"
                          className="dktx-btn dktx-btn-ghost dktx-btn-sm"
                          onClick={() => onOpenInstance(inst.id)}
                        >
                          RDP
                        </button>
                      )}
                      <button
                        type="button"
                        className="dktx-btn dktx-btn-ghost dktx-btn-sm"
                        onClick={() => onOpenInstance(inst.id)}
                      >
                        Snapshot
                      </button>
                      <button
                        type="button"
                        className="dktx-btn dktx-btn-ghost dktx-btn-sm"
                        onClick={() => onOpenInstance(inst.id)}
                      >
                        Restart
                      </button>
                      <button
                        type="button"
                        className="dktx-btn dktx-btn-ghost dktx-btn-sm"
                        onClick={() => onOpenInstance(inst.id)}
                      >
                        Logs
                      </button>
                    </div>

                    {/* Embedded HNMO Game Server Card on HNMO Hosts */}
                    {(inst.hnmoLinked || hnmoLinksByInstanceId.has(inst.id)) && (() => {
                      const hnmoLink = hnmoLinksByInstanceId.get(inst.id);
                      const st = hnmoLink?.lastStatus;
                      const lastBackup = st?.backups?.[0];
                      const crashCount = st?.crashWatch?.unacknowledgedCount ?? 0;
                      const lowDisk = Boolean(st?.disk?.lowDiskWarning);
                      const adminCandidate =
                        st?.adminUrl ||
                        (bestIp.kind !== 'public' && bestIp.ip && st?.ports?.admin
                          ? `http://${bestIp.ip}:${st.ports.admin}/`
                          : null);
                      const adminUrlSafe =
                        adminCandidate &&
                        validatePrivateBridgeUrl(adminCandidate, {
                          allowLoopback: true,
                          allowedTailnetSuffix: tailnetSuffix,
                        }).valid
                          ? adminCandidate
                          : null;
                      const hnmoRePairNeeded = Boolean(
                        hnmoLink && (hnmoLink.rePairRequired || !hnmoLink.hasPairedDevice),
                      );
                      return (
                        <div
                          style={{
                            padding: 10,
                            borderRadius: 10,
                            background: 'rgba(9, 16, 27, 0.78)',
                            border: '1px solid rgba(56, 189, 248, 0.25)',
                            display: 'flex',
                            flexDirection: 'column',
                            gap: 8,
                          }}
                        >
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                            <strong style={{ fontSize: 12, color: '#7dd3fc' }}>
                              HNMO Game Server {st?.version ? `(${st.version})` : ''}
                            </strong>
                            <span
                              className={
                                hnmoRePairNeeded
                                  ? 'dktx-badge dktx-badge-warn'
                                  : st?.emergencyLocked
                                  ? 'dktx-badge dktx-badge-danger'
                                  : st?.gameServer
                                    ? 'dktx-badge dktx-badge-ok'
                                    : st
                                      ? 'dktx-badge dktx-badge-warn'
                                      : 'dktx-badge dktx-badge-muted'
                              }
                            >
                              {hnmoRePairNeeded
                                ? 'Re-pair Needed'
                                : st?.emergencyLocked
                                ? 'Emergency Locked'
                                : st?.gameServer
                                  ? 'Online'
                                  : st
                                    ? 'Stopped'
                                    : 'Pending Poll'}
                            </span>
                          </div>
                          {hnmoRePairNeeded && (
                            <div className="dktx-hint" style={{ fontSize: 11, color: '#fde68a' }}>
                              Re-pair required in HNMO tab (legacy link or Bridge URL changed).
                            </div>
                          )}
                          <div className="dktx-hint" style={{ fontSize: 11 }}>
                            Players: <strong style={{ color: '#e2e8f0' }}>{st?.totalOnlinePlayers ?? '—'}</strong>
                            {' · '}Last backup:{' '}
                            <strong style={{ color: '#e2e8f0' }}>
                              {lastBackup ? formatShortTimestamp(lastBackup.createdAtUtc) : '—'}
                            </strong>
                            {(crashCount > 0 || lowDisk) && (
                              <span style={{ color: '#fca5a5' }}>
                                {' · '}Alerts: {crashCount} crash / {lowDisk ? 'Low Disk' : 'Disk OK'}
                              </span>
                            )}
                          </div>
                          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                            {adminUrlSafe ? (
                              <a
                                href={adminUrlSafe}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="dktx-btn dktx-btn-primary dktx-btn-sm"
                              >
                                Open Admin Panel ↗
                              </a>
                            ) : (
                              <button
                                type="button"
                                className="dktx-btn dktx-btn-secondary dktx-btn-sm"
                                onClick={() => navigateTab('hnmo')}
                              >
                                Open Admin Panel
                              </button>
                            )}
                            <button
                              type="button"
                              className="dktx-btn dktx-btn-ghost dktx-btn-sm"
                              onClick={() => navigateTab('hnmo')}
                            >
                              Backups
                            </button>
                            <button
                              type="button"
                              className="dktx-btn dktx-btn-ghost dktx-btn-sm"
                              onClick={() => navigateTab('hnmo')}
                            >
                              Players
                            </button>
                            <button
                              type="button"
                              className="dktx-btn dktx-btn-ghost dktx-btn-sm"
                              onClick={() => navigateTab('hnmo')}
                            >
                              Update
                            </button>
                            <button
                              type="button"
                              className="dktx-btn dktx-btn-danger dktx-btn-sm"
                              onClick={() => navigateTab('hnmo')}
                            >
                              Emergency Lock
                            </button>
                          </div>
                        </div>
                      );
                    })()}

                    {/* Footer */}
                    <div
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        gap: 8,
                        paddingTop: 6,
                        borderTop: '1px solid rgba(148, 163, 184, 0.12)',
                        fontSize: 11,
                        color: '#94a3b8',
                      }}
                    >
                      <span>
                        Net: {formatBytesPerSec(m?.netInBytesPerSec ?? null)} ↓ /{' '}
                        {formatBytesPerSec(m?.netOutBytesPerSec ?? null)} ↑
                      </span>
                      <button
                        type="button"
                        className="dktx-btn dktx-btn-sm dktx-btn-primary"
                        onClick={() => onOpenInstance(inst.id)}
                      >
                        Inspect &amp; Control →
                      </button>
                    </div>
                  </article>
                );
              })}
            </div>
          )}
        </section>
      )}

      {/* Recent Alerts Preview */}
      {dashboard && dashboard.recentAlerts.length > 0 && (
        <section className="dktx-card" aria-label="Recent Alerts">
          <div className="dktx-card-header">
            <h2 className="dktx-card-title">Recent Fleet Alerts</h2>
            <button
              type="button"
              className="dktx-btn dktx-btn-sm dktx-btn-secondary"
              onClick={() => navigateTab('alerts')}
            >
              Open Alerts Center →
            </button>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            {dashboard.recentAlerts.slice(0, 4).map((alert) => (
              <div
                key={alert.id}
                style={{
                  display: 'flex',
                  flexWrap: 'wrap',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  gap: 8,
                  padding: '8px 12px',
                  borderRadius: 8,
                  background: 'rgba(15, 23, 42, 0.68)',
                  border: '1px solid rgba(148, 163, 184, 0.14)',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <span
                    className={
                      alert.severity === 'critical'
                        ? 'dktx-badge dktx-badge-danger'
                        : alert.severity === 'warning'
                          ? 'dktx-badge dktx-badge-warn'
                          : 'dktx-badge dktx-badge-info'
                    }
                  >
                    {alert.severity.toUpperCase()}
                  </span>
                  <strong style={{ fontSize: 13 }}>{alert.title}</strong>
                  {alert.instanceName && (
                    <span className="dktx-badge dktx-badge-muted">{alert.instanceName}</span>
                  )}
                  <span className="dktx-hint">{alert.message}</span>
                </div>
                <span className="dktx-hint" style={{ fontSize: 11 }}>
                  {formatShortTimestamp(alert.createdAt)}
                </span>
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}
