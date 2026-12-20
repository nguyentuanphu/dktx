import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  canPerform,
  DEFAULT_ALERT_RULES,
  type AlertItem,
  type AlertRuleConfig,
  type AlertSeverity,
  type StepUpProof,
  type UserProfile,
} from '@dktx/shared';
import { ApiError, api, type AlertsPageProps } from '../api/client';
import { SimpleAlertsView } from '../components/SimpleAlertsView';
import { StepUpDialog } from '../components/StepUpDialog';
import { useSimpleMode } from '../context/SimpleModeContext';
import { formatShortTimestamp } from '../utils/dashboardFilters';

function urlBase64ToUint8Array(base64String: string): Uint8Array<ArrayBuffer> {
  const padding = '='.repeat((4 - (base64String.length % 4)) % 4);
  const base64 = (base64String + padding).replace(/-/g, '+').replace(/_/g, '/');
  const rawData = window.atob(base64);
  const buffer = new ArrayBuffer(rawData.length);
  const outputArray = new Uint8Array(buffer);
  for (let i = 0; i < rawData.length; i += 1) {
    outputArray[i] = rawData.charCodeAt(i);
  }
  return outputArray;
}

function severityBadgeClass(severity: AlertSeverity): string {
  switch (severity) {
    case 'critical':
      return 'dktx-badge dktx-badge-danger';
    case 'warning':
      return 'dktx-badge dktx-badge-warn';
    default:
      return 'dktx-badge dktx-badge-info';
  }
}

/**
 * Alerts center, threshold rule editor, and PWA Web Push (VAPID) notification controls.
 */
export function AlertsPage({ user, onNavigate }: AlertsPageProps) {
  const { simpleMode } = useSimpleMode();
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [includeAcknowledged, setIncludeAcknowledged] = useState(true);
  const [severityFilter, setSeverityFilter] = useState<'all' | AlertSeverity>('all');
  const [loadingAlerts, setLoadingAlerts] = useState(true);
  const [ackingId, setAckingId] = useState<string | null>(null);

  const [rules, setRules] = useState<AlertRuleConfig>({ ...DEFAULT_ALERT_RULES });
  const [savingRules, setSavingRules] = useState(false);

  const [pushSupported] = useState<boolean>(
    () =>
      typeof window !== 'undefined' &&
      'Notification' in window &&
      'serviceWorker' in navigator &&
      'PushManager' in window,
  );
  const [notifPermission, setNotifPermission] = useState<string>(() =>
    typeof window !== 'undefined' && 'Notification' in window ? Notification.permission : 'unsupported',
  );
  const [pushEndpoint, setPushEndpoint] = useState<string | null>(null);
  const [pushBusy, setPushBusy] = useState(false);

  const [banner, setBanner] = useState<{ kind: 'success' | 'info' | 'warning' | 'error'; text: string } | null>(
    null,
  );
  const [error, setError] = useState<string | null>(null);

  const [stepUpOpen, setStepUpOpen] = useState(false);
  const [stepUpBusy, setStepUpBusy] = useState(false);
  const [stepUpError, setStepUpError] = useState<string | null>(null);

  const canAck = canPerform(user.role, 'alerts:ack');
  const isAdmin = canPerform(user.role, 'oci:account_write');

  const loadData = useCallback(async () => {
    setLoadingAlerts(true);
    setError(null);
    try {
      const [alertList, loadedRules] = await Promise.all([
        api.listAlerts(includeAcknowledged),
        api.getAlertRules(),
      ]);
      setAlerts(alertList);
      setRules(loadedRules);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load alerts and rules.');
    } finally {
      setLoadingAlerts(false);
    }
  }, [includeAcknowledged]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  useEffect(() => {
    if (!pushSupported) return;
    let cancelled = false;
    void navigator.serviceWorker
      .getRegistration('/')
      .then((reg) => reg?.pushManager.getSubscription())
      .then((sub) => {
        if (!cancelled) {
          setPushEndpoint(sub?.endpoint ?? null);
        }
      })
      .catch(() => {
        // Ignore non-secure or restricted SW inspection errors.
      });
    return () => {
      cancelled = true;
    };
  }, [pushSupported]);

  const filteredAlerts = useMemo(() => {
    if (severityFilter === 'all') return alerts;
    return alerts.filter((a) => a.severity === severityFilter);
  }, [alerts, severityFilter]);

  const activeCount = useMemo(
    () => alerts.filter((a) => a.acknowledgedAt === null).length,
    [alerts],
  );

  const handleAcknowledge = async (alert: AlertItem) => {
    if (!canAck) return;
    setAckingId(alert.id);
    setBanner(null);
    try {
      const updated = await api.ackAlert(alert.id);
      setAlerts((prev) => prev.map((a) => (a.id === updated.id ? updated : a)));
      setBanner({ kind: 'success', text: `Acknowledged alert "${updated.title}".` });
    } catch (err) {
      setBanner({
        kind: 'error',
        text: err instanceof ApiError ? err.message : 'Failed to acknowledge alert.',
      });
    } finally {
      setAckingId(null);
    }
  };

  const handleSaveRules = async (event: FormEvent) => {
    event.preventDefault();
    if (!isAdmin) return;
    setSavingRules(true);
    setBanner(null);
    try {
      const updated = await api.updateAlertRules(rules);
      setRules(updated);
      setBanner({ kind: 'success', text: 'Updated alert threshold rules.' });
    } catch (err) {
      if (err instanceof ApiError && err.requiresStepUp) {
        setStepUpError(null);
        setStepUpOpen(true);
      } else {
        setBanner({
          kind: 'error',
          text: err instanceof ApiError ? err.message : 'Failed to update alert rules.',
        });
      }
    } finally {
      setSavingRules(false);
    }
  };

  const handleStepUpSaveRules = async (proof: StepUpProof) => {
    setStepUpBusy(true);
    setStepUpError(null);
    try {
      const updated = await api.updateAlertRules(rules, proof);
      setRules(updated);
      setStepUpOpen(false);
      setBanner({ kind: 'success', text: 'Updated alert threshold rules.' });
    } catch (err) {
      setStepUpError(err instanceof Error ? err.message : 'Failed to update alert rules.');
    } finally {
      setStepUpBusy(false);
    }
  };

  const handleEnablePush = async () => {
    if (!pushSupported) return;
    setPushBusy(true);
    setBanner(null);
    try {
      const permission = await Notification.requestPermission();
      setNotifPermission(permission);
      if (permission !== 'granted') {
        setBanner({
          kind: 'warning',
          text: `Browser notification permission is "${permission}". Allow notifications in browser settings to receive Web Push alerts.`,
        });
        return;
      }

      const vapid = await api.getVapidPublicKey();
      if (!vapid.enabled || !vapid.publicKey) {
        throw new Error('Server Web Push VAPID key is not enabled.');
      }

      await navigator.serviceWorker.register('/sw.js', { scope: '/' });
      const registration = await navigator.serviceWorker.ready;
      let subscription = await registration.pushManager.getSubscription();
      if (!subscription) {
        subscription = await registration.pushManager.subscribe({
          userVisibleOnly: true,
          applicationServerKey: urlBase64ToUint8Array(vapid.publicKey),
        });
      }

      await api.subscribePush(
        subscription.toJSON(),
        typeof navigator !== 'undefined' ? navigator.platform || 'Web PWA' : 'Web PWA',
      );
      setPushEndpoint(subscription.endpoint);
      setBanner({
        kind: 'success',
        text: 'Web Push alerts enabled on this browser/device.',
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        text: err instanceof Error ? err.message : 'Failed to enable Web Push alerts.',
      });
    } finally {
      setPushBusy(false);
    }
  };

  const handleDisablePush = async () => {
    if (!pushSupported) return;
    setPushBusy(true);
    setBanner(null);
    try {
      const reg = await navigator.serviceWorker.getRegistration('/');
      const sub = await reg?.pushManager.getSubscription();
      const endpoint = sub?.endpoint ?? pushEndpoint;
      if (sub) {
        await sub.unsubscribe();
      }
      if (endpoint) {
        await api.unsubscribePush(endpoint);
      }
      setPushEndpoint(null);
      setBanner({ kind: 'info', text: 'Web Push alerts disabled for this browser.' });
    } catch (err) {
      setBanner({
        kind: 'error',
        text: err instanceof Error ? err.message : 'Failed to unsubscribe Web Push.',
      });
    } finally {
      setPushBusy(false);
    }
  };

  const handleSendTestPush = async () => {
    setPushBusy(true);
    setBanner(null);
    try {
      const res = await api.sendTestPush();
      setBanner({
        kind: 'success',
        text: `Test Web Push dispatched to ${res.sentCount ?? 0} subscribed device(s).`,
      });
    } catch (err) {
      setBanner({
        kind: 'error',
        text: err instanceof ApiError ? err.message : 'Failed to dispatch test Web Push.',
      });
    } finally {
      setPushBusy(false);
    }
  };

  if (simpleMode) {
    return (
      <SimpleAlertsView
        alerts={alerts}
        loading={loadingAlerts}
        error={error}
        pushSupported={pushSupported}
        pushEnabled={Boolean(pushEndpoint) && notifPermission === 'granted'}
        pushBusy={pushBusy}
        canAck={canAck}
        ackingId={ackingId}
        banner={banner}
        onRefresh={loadData}
        onAck={handleAcknowledge}
        onEnablePush={handleEnablePush}
        onDisablePush={handleDisablePush}
        onSendTestPush={handleSendTestPush}
        onDismissBanner={() => setBanner(null)}
        onNavigate={onNavigate}
      />
    );
  }

  return (
    <div className="dktx-grid" style={{ gap: 18 }}>
      {/* Header */}
      <div className="dktx-page-header" style={{ marginBottom: 0 }}>
        <div>
          <h1 className="dktx-page-title">Alerts &amp; Web Push Notifications</h1>
          <p className="dktx-page-subtitle">
            Fleet health alerts, OCI Always Free / billing thresholds, TLS expiry warnings, and PWA Web Push delivery.
          </p>
        </div>
        <button
          type="button"
          className="dktx-btn dktx-btn-secondary"
          disabled={loadingAlerts}
          onClick={() => void loadData()}
        >
          {loadingAlerts ? 'Refreshing…' : '↻ Refresh'}
        </button>
      </div>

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

      {/* Web Push Controls */}
      <section className="dktx-card" aria-label="Web Push Notifications">
        <div className="dktx-card-header">
          <div>
            <h2 className="dktx-card-title">PWA Web Push Notifications (VAPID)</h2>
            <div className="dktx-hint">
              Receive critical down/crash/quota alerts on desktop or installed mobile PWA without third-party SaaS brokers.
            </div>
          </div>
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
            <span className="dktx-badge dktx-badge-muted">Permission: {notifPermission}</span>
            <span className={pushEndpoint ? 'dktx-badge dktx-badge-ok' : 'dktx-badge dktx-badge-muted'}>
              {pushEndpoint ? 'Subscribed' : 'Not Subscribed'}
            </span>
          </div>
        </div>

        {!pushSupported ? (
          <div className="dktx-alert-banner dktx-alert-warning" style={{ marginBottom: 0 }}>
            <span>
              Web Push requires a secure context (<code className="dktx-code">https://</code> or{' '}
              <code className="dktx-code">localhost</code>) with Service Worker &amp; PushManager support.
            </span>
          </div>
        ) : (
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10, alignItems: 'center' }}>
            {!pushEndpoint ? (
              <button
                type="button"
                className="dktx-btn dktx-btn-primary"
                disabled={pushBusy}
                onClick={() => void handleEnablePush()}
              >
                {pushBusy ? 'Enabling…' : 'Enable Push Alerts'}
              </button>
            ) : (
              <button
                type="button"
                className="dktx-btn dktx-btn-secondary"
                disabled={pushBusy}
                onClick={() => void handleDisablePush()}
              >
                {pushBusy ? 'Updating…' : 'Disable Push Alerts'}
              </button>
            )}

            <button
              type="button"
              className="dktx-btn dktx-btn-secondary"
              disabled={pushBusy || !canAck}
              title={!canAck ? 'Operator or Administrator role required to dispatch test push' : undefined}
              onClick={() => void handleSendTestPush()}
            >
              Send Test Push
            </button>

            {pushEndpoint && (
              <span className="dktx-hint">
                Endpoint: <code className="dktx-code">{pushEndpoint.slice(0, 48)}…</code>
              </span>
            )}
          </div>
        )}
      </section>

      {/* Alerts List */}
      <section className="dktx-card" aria-label="Fleet Alerts List">
        <div className="dktx-card-header">
          <div>
            <h2 className="dktx-card-title">Fleet &amp; HNMO Alerts</h2>
            <div className="dktx-hint">
              {activeCount} active unacknowledged alert(s) · {filteredAlerts.length} shown
            </div>
          </div>

          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10, alignItems: 'center' }}>
            <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12 }}>
              <input
                type="checkbox"
                checked={includeAcknowledged}
                onChange={(e) => setIncludeAcknowledged(e.target.checked)}
              />
              <span>Show acknowledged</span>
            </label>

            <select
              className="dktx-select"
              style={{ width: 150 }}
              aria-label="Filter alerts by severity"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value as 'all' | AlertSeverity)}
            >
              <option value="all">All severities</option>
              <option value="critical">Critical</option>
              <option value="warning">Warning</option>
              <option value="info">Info</option>
            </select>
          </div>
        </div>

        {filteredAlerts.length === 0 ? (
          <div className="dktx-hint" style={{ padding: '16px 0' }}>
            No alerts matching current filter criteria.
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            {filteredAlerts.map((alert) => (
              <article
                key={alert.id}
                style={{
                  padding: 12,
                  borderRadius: 10,
                  background: 'rgba(9, 16, 27, 0.72)',
                  border:
                    alert.acknowledgedAt === null && alert.severity === 'critical'
                      ? '1px solid rgba(239, 68, 68, 0.48)'
                      : '1px solid var(--border-subtle)',
                  display: 'flex',
                  flexWrap: 'wrap',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  gap: 12,
                }}
              >
                <div style={{ display: 'flex', flexDirection: 'column', gap: 4, minWidth: 0, flex: '1 1 320px' }}>
                  <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 8 }}>
                    <span className={severityBadgeClass(alert.severity)}>
                      {alert.severity.toUpperCase()}
                    </span>
                    <span className="dktx-badge dktx-badge-muted">{alert.category}</span>
                    {alert.instanceName && (
                      <span className="dktx-badge dktx-badge-info">{alert.instanceName}</span>
                    )}
                    {alert.acknowledgedAt ? (
                      <span className="dktx-badge dktx-badge-ok">
                        Acked by {alert.acknowledgedBy ?? 'operator'} ·{' '}
                        {formatShortTimestamp(alert.acknowledgedAt)}
                      </span>
                    ) : (
                      <span className="dktx-badge dktx-badge-warn">Active</span>
                    )}
                  </div>

                  <strong style={{ fontSize: 14, color: '#f8fafc' }}>{alert.title}</strong>
                  <div className="dktx-hint">{alert.message}</div>
                  <div className="dktx-hint" style={{ fontSize: 11 }}>
                    Raised: {formatShortTimestamp(alert.createdAt)}
                    {alert.metricValue !== null && ` · Measured: ${alert.metricValue}`}
                    {alert.thresholdValue !== null && ` · Threshold: ${alert.thresholdValue}`}
                  </div>
                </div>

                {alert.acknowledgedAt === null && (
                  <button
                    type="button"
                    className="dktx-btn dktx-btn-secondary dktx-btn-sm"
                    disabled={!canAck || ackingId === alert.id}
                    title={!canAck ? 'Operator or Administrator role required to acknowledge alerts' : undefined}
                    onClick={() => void handleAcknowledge(alert)}
                  >
                    {ackingId === alert.id ? 'Acknowledging…' : 'Acknowledge'}
                  </button>
                )}
              </article>
            ))}
          </div>
        )}
      </section>

      {/* Alert Threshold Rules Editor */}
      <section className="dktx-card" aria-label="Alert Threshold Rules">
        <div className="dktx-card-header">
          <div>
            <h2 className="dktx-card-title">Alert Threshold Rules</h2>
            <div className="dktx-hint">
              {isAdmin
                ? 'Configure automatic fleet, billing, TLS, and Always Free quota warning thresholds.'
                : 'Read-only view — Administrator role required to modify threshold rules.'}
            </div>
          </div>
          {isAdmin && (
            <button
              type="button"
              className="dktx-btn dktx-btn-ghost dktx-btn-sm"
              onClick={() => setRules({ ...DEFAULT_ALERT_RULES })}
            >
              Reset Defaults
            </button>
          )}
        </div>

        <form onSubmit={(e) => void handleSaveRules(e)} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))',
              gap: 12,
            }}
          >
            <div className="dktx-field">
              <label htmlFor="rule-cpu" className="dktx-label">
                High CPU Threshold (%)
              </label>
              <input
                id="rule-cpu"
                type="number"
                min={1}
                max={100}
                className="dktx-input"
                disabled={!isAdmin || savingRules}
                value={rules.cpuHighPercent}
                onChange={(e) => setRules((r) => ({ ...r, cpuHighPercent: Number(e.target.value) || 0 }))}
              />
            </div>

            <div className="dktx-field">
              <label htmlFor="rule-mem" className="dktx-label">
                High Memory Threshold (%)
              </label>
              <input
                id="rule-mem"
                type="number"
                min={1}
                max={100}
                className="dktx-input"
                disabled={!isAdmin || savingRules}
                value={rules.memoryHighPercent}
                onChange={(e) =>
                  setRules((r) => ({ ...r, memoryHighPercent: Number(e.target.value) || 0 }))
                }
              />
            </div>

            <div className="dktx-field">
              <label htmlFor="rule-disk" className="dktx-label">
                Disk Almost Full (%)
              </label>
              <input
                id="rule-disk"
                type="number"
                min={1}
                max={100}
                className="dktx-input"
                disabled={!isAdmin || savingRules}
                value={rules.diskAlmostFullPercent}
                onChange={(e) =>
                  setRules((r) => ({ ...r, diskAlmostFullPercent: Number(e.target.value) || 0 }))
                }
              />
            </div>

            <div className="dktx-field">
              <label htmlFor="rule-cost" className="dktx-label">
                Unusual Daily Cost ($ USD/day)
              </label>
              <input
                id="rule-cost"
                type="number"
                min={0}
                step="0.5"
                className="dktx-input"
                disabled={!isAdmin || savingRules}
                value={rules.unusualDailyCostUsd}
                onChange={(e) =>
                  setRules((r) => ({ ...r, unusualDailyCostUsd: Number(e.target.value) || 0 }))
                }
              />
            </div>

            <div className="dktx-field">
              <label htmlFor="rule-freetier" className="dktx-label">
                Always Free Quota Warning (%)
              </label>
              <input
                id="rule-freetier"
                type="number"
                min={1}
                max={100}
                className="dktx-input"
                disabled={!isAdmin || savingRules}
                value={rules.freeTierWarningPercent}
                onChange={(e) =>
                  setRules((r) => ({ ...r, freeTierWarningPercent: Number(e.target.value) || 0 }))
                }
              />
            </div>

            <div className="dktx-field">
              <label htmlFor="rule-cert" className="dktx-label">
                TLS Cert Expiry Warning (days)
              </label>
              <input
                id="rule-cert"
                type="number"
                min={1}
                max={365}
                className="dktx-input"
                disabled={!isAdmin || savingRules}
                value={rules.certExpiryWarningDays}
                onChange={(e) =>
                  setRules((r) => ({ ...r, certExpiryWarningDays: Number(e.target.value) || 0 }))
                }
              />
            </div>

            <div className="dktx-field">
              <label htmlFor="rule-stale" className="dktx-label">
                Heartbeat Stale Warning (seconds)
              </label>
              <input
                id="rule-stale"
                type="number"
                min={30}
                max={86400}
                className="dktx-input"
                disabled={!isAdmin || savingRules}
                value={rules.heartbeatStaleSeconds}
                onChange={(e) =>
                  setRules((r) => ({ ...r, heartbeatStaleSeconds: Number(e.target.value) || 30 }))
                }
              />
            </div>
          </div>

          {isAdmin && (
            <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
              <button type="submit" className="dktx-btn dktx-btn-primary" disabled={savingRules}>
                {savingRules ? 'Saving Rules…' : 'Save Threshold Rules'}
              </button>
            </div>
          )}
        </form>
      </section>

      <StepUpDialog
        open={stepUpOpen}
        title="Verify 2FA to Update Alert Rules"
        description="Saving global alert threshold rules requires step-up authentication."
        confirmLabel="Save Alert Rules"
        totpEnabled={user.totpEnabled}
        passkeyCount={user.passkeyCount}
        busy={stepUpBusy}
        error={stepUpError}
        onCancel={() => {
          if (!stepUpBusy) {
            setStepUpOpen(false);
            setStepUpError(null);
          }
        }}
        onConfirm={handleStepUpSaveRules}
      />
    </div>
  );
}
