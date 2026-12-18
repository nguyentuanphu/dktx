import { useCallback, useEffect, useMemo, useState } from 'react';
import type { HvrUpdateStatus, UserProfile, VpsInstance } from '@dktx/shared';
import {
  api,
  createHelperBridge,
  type AppTab,
} from './api/client';
import { SafetyLockBanner } from './components/SafetyLockBanner';
import { AccountsPage } from './pages/AccountsPage';
import { AlertsPage } from './pages/AlertsPage';
import { AuditSecurityPage } from './pages/AuditSecurityPage';
import { DashboardPage } from './pages/DashboardPage';
import { HnmoPage } from './pages/HnmoPage';
import { InstanceDetailPage } from './pages/InstanceDetailPage';
import { LoginPage } from './pages/LoginPage';
import { SetupGuidePage } from './pages/SetupGuidePage';

interface RouteState {
  tab: AppTab;
  instanceId: string | null;
}

const VALID_TABS: readonly AppTab[] = ['dashboard', 'accounts', 'hnmo', 'alerts', 'security', 'guide'];

function parseRouteFromHash(rawHash: string): RouteState {
  const cleaned = rawHash.replace(/^#\/?/, '').trim();
  if (!cleaned) {
    return { tab: 'dashboard', instanceId: null };
  }
  const instanceMatch = /^instances\/([^/?#]+)$/.exec(cleaned);
  if (instanceMatch) {
    return { tab: 'dashboard', instanceId: decodeURIComponent(instanceMatch[1]) };
  }
  const candidate = cleaned.split('/')[0] as AppTab;
  if (VALID_TABS.includes(candidate)) {
    return { tab: candidate, instanceId: null };
  }
  return { tab: 'dashboard', instanceId: null };
}

function buildHashForRoute(route: RouteState): string {
  if (route.instanceId) {
    return `#/instances/${encodeURIComponent(route.instanceId)}`;
  }
  return `#/${route.tab}`;
}

interface NavItem {
  id: AppTab;
  label: string;
  shortLabel: string;
  icon: string;
}

const NAV_ITEMS: readonly NavItem[] = [
  { id: 'dashboard', label: 'Fleet Dashboard', shortLabel: 'Fleet', icon: '◈' },
  { id: 'accounts', label: 'Oracle Accounts', shortLabel: 'Accounts', icon: '☁' },
  { id: 'hnmo', label: 'HNMO Game Fleet', shortLabel: 'HNMO', icon: '⚔' },
  { id: 'alerts', label: 'Alerts & Push', shortLabel: 'Alerts', icon: '🔔' },
  { id: 'security', label: 'Audit & Security', shortLabel: 'Security', icon: '🛡' },
  { id: 'guide', label: 'Setup & Guide', shortLabel: 'Setup', icon: '✨' },
];

export function App() {
  const [authChecked, setAuthChecked] = useState(false);
  const [bootstrapRequired, setBootstrapRequired] = useState(false);
  const [user, setUser] = useState<UserProfile | null>(null);
  const [authError, setAuthError] = useState<string | null>(null);

  const [route, setRoute] = useState<RouteState>(() =>
    typeof window !== 'undefined'
      ? parseRouteFromHash(window.location.hash)
      : { tab: 'dashboard', instanceId: null },
  );
  const [drawerOpen, setDrawerOpen] = useState(false);

  const [instances, setInstances] = useState<VpsInstance[]>([]);
  const [activeAlertsCount, setActiveAlertsCount] = useState(0);
  const [criticalAlertsCount, setCriticalAlertsCount] = useState(0);
  const [updateBanner, setUpdateBanner] = useState<HvrUpdateStatus | null>(null);
  const [signingOut, setSigningOut] = useState(false);

  const helperBridge = useMemo(() => createHelperBridge(), []);

  const refreshAuth = useCallback(async () => {
    try {
      const status = await api.getAuthStatus();
      setUser(status.authenticated ? status.user : null);
      setBootstrapRequired(status.bootstrapRequired);
      setAuthError(null);
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'Unable to reach HNMO VPS Remote (HVR) control plane.');
    } finally {
      setAuthChecked(true);
    }
  }, []);

  const refreshFleet = useCallback(async () => {
    if (!user) return;
    try {
      const summary = await api.getDashboard();
      setInstances(summary.instances ?? []);
      setActiveAlertsCount(summary.activeAlertsCount ?? 0);
      setCriticalAlertsCount(summary.criticalAlertsCount ?? 0);
    } catch {
      // Page-level views display explicit errors if needed.
    }
  }, [user]);

  useEffect(() => {
    void refreshAuth();
  }, [refreshAuth]);

  useEffect(() => {
    if (!user) {
      setInstances([]);
      setActiveAlertsCount(0);
      setCriticalAlertsCount(0);
      setUpdateBanner(null);
      return;
    }
    void refreshFleet();
    void api
      .checkSystemUpdate()
      .then((res) => {
        if (res.ok && res.manifestVerified && res.updateAvailable) {
          setUpdateBanner(res);
        }
      })
      .catch(() => undefined);
    const timer = window.setInterval(() => {
      void refreshFleet();
    }, 30_000);
    return () => window.clearInterval(timer);
  }, [user, refreshFleet]);

  useEffect(() => {
    const onHashChange = () => {
      setRoute(parseRouteFromHash(window.location.hash));
    };
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  useEffect(() => {
    if (typeof navigator === 'undefined' || !('serviceWorker' in navigator)) return;
    const onSwMessage = (event: MessageEvent) => {
      const payload = event.data as { type?: string; url?: string } | null;
      if (payload?.type === 'dktx:navigate' && typeof payload.url === 'string') {
        const hashIdx = payload.url.indexOf('#');
        const nextHash = hashIdx >= 0 ? payload.url.slice(hashIdx) : `#${payload.url}`;
        window.location.hash = nextHash;
        setRoute(parseRouteFromHash(nextHash));
      }
    };
    navigator.serviceWorker.addEventListener('message', onSwMessage);
    return () => navigator.serviceWorker.removeEventListener('message', onSwMessage);
  }, []);

  const navigateToTab = useCallback((tab: AppTab) => {
    const next: RouteState = { tab, instanceId: null };
    setRoute(next);
    setDrawerOpen(false);
    if (typeof window !== 'undefined') {
      window.location.hash = buildHashForRoute(next);
    }
  }, []);

  const openInstance = useCallback(
    (instanceId: string) => {
      const next: RouteState = { tab: route.tab, instanceId };
      setRoute(next);
      setDrawerOpen(false);
      if (typeof window !== 'undefined') {
        window.location.hash = buildHashForRoute(next);
      }
    },
    [route.tab],
  );

  const handleAuthenticated = useCallback((authenticatedUser: UserProfile) => {
    setUser(authenticatedUser);
    setBootstrapRequired(false);
    setAuthError(null);
  }, []);

  const handleUserUpdated = useCallback(
    (updatedUser?: UserProfile) => {
      if (updatedUser) {
        setUser(updatedUser);
      } else {
        void refreshAuth();
      }
    },
    [refreshAuth],
  );

  const handleLogout = async () => {
    setSigningOut(true);
    try {
      await api.logout();
    } catch {
      // Clear local auth view even if session already expired.
    } finally {
      setSigningOut(false);
      setUser(null);
      setDrawerOpen(false);
    }
  };

  const instanceNamesById = useMemo(() => {
    const map: Record<string, string> = {};
    for (const inst of instances) {
      map[inst.id] = inst.displayName;
    }
    return map;
  }, [instances]);

  if (!authChecked) {
    return (
      <main className="dktx-login-wrap">
        <div className="dktx-card" style={{ maxWidth: 360, width: '100%', textAlign: 'center' }}>
          <div style={{ fontWeight: 600, fontSize: 15 }}>Connecting to dktx Control Plane…</div>
          <div className="dktx-hint" style={{ marginTop: 6 }}>
            Verifying private session and security state
          </div>
        </div>
      </main>
    );
  }

  if (authError && !user) {
    return (
      <main className="dktx-login-wrap">
        <div className="dktx-card" style={{ maxWidth: 420, width: '100%' }}>
          <div className="dktx-alert-banner dktx-alert-error">{authError}</div>
          <button
            type="button"
            className="dktx-btn dktx-btn-primary"
            onClick={() => void refreshAuth()}
          >
            Retry Connection
          </button>
        </div>
      </main>
    );
  }

  if (!user) {
    return (
      <LoginPage
        bootstrapRequired={bootstrapRequired}
        onAuthenticated={handleAuthenticated}
      />
    );
  }

  const twoFactorMissing = !user.totpEnabled && user.passkeyCount === 0;
  const hnmoCount = instances.filter((i) => i.hnmoLinked).length;

  const renderBadge = (tabId: AppTab) => {
    if (tabId === 'alerts' && activeAlertsCount > 0) {
      return (
        <span className={`dktx-badge ${criticalAlertsCount > 0 ? 'dktx-badge-danger' : 'dktx-badge-warn'}`}>
          {activeAlertsCount}
        </span>
      );
    }
    if (tabId === 'hnmo' && hnmoCount > 0) {
      return <span className="dktx-badge dktx-badge-info">{hnmoCount}</span>;
    }
    return null;
  };

  return (
    <div className="dktx-shell">
      <div
        className={`dktx-drawer-backdrop${drawerOpen ? ' open' : ''}`}
        onClick={() => setDrawerOpen(false)}
        aria-hidden="true"
      />

      <aside className={`dktx-sidebar${drawerOpen ? ' open' : ''}`} aria-label="Primary navigation">
        <div>
          <div className="dktx-brand">
            <img src="/icon.svg" alt="HNMO VPS Remote (HVR)" />
            <div>
              <div className="dktx-brand-title">HNMO VPS Remote</div>
              <div className="dktx-brand-sub">HVR · OCI &amp; HNMO Console</div>
            </div>
          </div>

          <nav className="dktx-nav-list">
            {NAV_ITEMS.map((item) => {
              const isActive = !route.instanceId && route.tab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  className={`dktx-nav-btn${isActive ? ' active' : ''}`}
                  onClick={() => navigateToTab(item.id)}
                >
                  <span className="dktx-nav-btn-left">
                    <span className="dktx-nav-icon" aria-hidden="true">
                      {item.icon}
                    </span>
                    <span>{item.label}</span>
                  </span>
                  {renderBadge(item.id)}
                </button>
              );
            })}
          </nav>
        </div>

        <div className="dktx-sidebar-footer">
          <div className="dktx-user-card">
            <div className="dktx-user-name">{user.loginName}</div>
            <div className="dktx-user-meta">
              <span className="dktx-badge dktx-badge-info">{user.role}</span>
              <span style={{ color: twoFactorMissing ? '#fbbf24' : '#6ee7b7' }}>
                {twoFactorMissing ? '2FA needed' : '2FA active'}
              </span>
            </div>
          </div>

          <button
            type="button"
            className="dktx-btn dktx-btn-secondary"
            disabled={signingOut}
            onClick={() => void handleLogout()}
          >
            {signingOut ? 'Signing out…' : 'Sign out'}
          </button>
        </div>
      </aside>

      <div className="dktx-main-wrap">
        <header className="dktx-mobile-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <button
              type="button"
              className="dktx-btn dktx-btn-ghost dktx-btn-sm"
              aria-label="Toggle navigation menu"
              onClick={() => setDrawerOpen((prev) => !prev)}
            >
              ☰
            </button>
            <img src="/icon.svg" alt="HNMO VPS Remote (HVR)" style={{ width: 26, height: 26, borderRadius: 6 }} />
            <strong style={{ fontSize: 15 }}>HNMO VPS Remote (HVR)</strong>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <span className="dktx-badge dktx-badge-info">{user.role}</span>
            <button
              type="button"
              className="dktx-btn dktx-btn-ghost dktx-btn-sm"
              disabled={signingOut}
              onClick={() => void handleLogout()}
            >
              Sign out
            </button>
          </div>
        </header>

        <main className="dktx-main">
          {updateBanner?.updateAvailable && route.tab !== 'guide' && (
            <div className="dktx-alert-banner dktx-alert-info" role="status">
              <span>
                <strong>HNMO VPS Remote (HVR) v{updateBanner.latestVersion}</strong> is ready (Ed25519 verified, current v{updateBanner.currentVersion}).
              </span>
              <div style={{ display: 'flex', gap: 8 }}>
                <button
                  type="button"
                  className="dktx-btn dktx-btn-primary dktx-btn-sm"
                  onClick={() => navigateToTab('guide')}
                >
                  Open Auto-Update →
                </button>
                <button
                  type="button"
                  className="dktx-btn dktx-btn-ghost dktx-btn-sm"
                  onClick={() => setUpdateBanner(null)}
                >
                  Dismiss
                </button>
              </div>
            </div>
          )}

          {twoFactorMissing && route.tab !== 'security' && (
            <div className="dktx-alert-banner dktx-alert-warning" role="status">
              <span>
                Step-up 2FA is not enrolled on this account yet. Enroll TOTP or a Passkey to authorize
                power, snapshot, SSH, and safety-lock changes.
              </span>
              <button
                type="button"
                className="dktx-btn dktx-btn-warning dktx-btn-sm"
                onClick={() => navigateToTab('security')}
              >
                Enroll 2FA now
              </button>
            </div>
          )}

          <SafetyLockBanner
            user={user}
            instanceNamesById={instanceNamesById}
            onLockResolved={() => void refreshFleet()}
          />

          {route.instanceId ? (
            <InstanceDetailPage
              user={user}
              instanceId={route.instanceId}
              onBack={() => navigateToTab(route.tab)}
              helperBridge={helperBridge}
            />
          ) : route.tab === 'dashboard' ? (
            <DashboardPage
              user={user}
              onOpenInstance={openInstance}
              onNavigate={navigateToTab}
            />
          ) : route.tab === 'accounts' ? (
            <AccountsPage user={user} onChanged={() => void refreshFleet()} />
          ) : route.tab === 'hnmo' ? (
            <HnmoPage
              user={user}
              instances={instances}
              helperBridge={helperBridge}
              onNavigate={navigateToTab}
            />
          ) : route.tab === 'alerts' ? (
            <AlertsPage user={user} />
          ) : route.tab === 'guide' ? (
            <SetupGuidePage
              user={user}
              instances={instances}
              helperBridge={helperBridge}
              onNavigate={navigateToTab}
              onFleetChanged={() => void refreshFleet()}
            />
          ) : (
            <AuditSecurityPage
              user={user}
              helperBridge={helperBridge}
              onUserUpdated={handleUserUpdated}
            />
          )}
        </main>

        <nav className="dktx-bottom-nav" aria-label="Mobile navigation">
          {NAV_ITEMS.map((item) => {
            const isActive = !route.instanceId && route.tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                className={`dktx-bottom-nav-btn${isActive ? ' active' : ''}`}
                onClick={() => navigateToTab(item.id)}
              >
                <span aria-hidden="true" style={{ fontSize: 16 }}>
                  {item.icon}
                </span>
                <span>{item.shortLabel}</span>
                {item.id === 'alerts' && activeAlertsCount > 0 && (
                  <span className="dktx-bottom-badge">
                    {activeAlertsCount > 99 ? '99+' : activeAlertsCount}
                  </span>
                )}
              </button>
            );
          })}
        </nav>
      </div>
    </div>
  );
}

export default App;
