import { useCallback, useEffect, useMemo, useState } from 'react';
import type { HvrUpdateStatus, UserProfile, VpsInstance } from '@dktx/shared';
import {
  api,
  createHelperBridge,
  type AppTab,
} from './api/client';
import { SimpleModeProvider, useSimpleMode } from './context/SimpleModeContext';
import { HVR_THEME_LIST, type HvrThemeId } from './utils/themes';
import { SafetyLockBanner } from './components/SafetyLockBanner';
import { AccountsPage } from './pages/AccountsPage';
import { AlertsPage } from './pages/AlertsPage';
import { AuditSecurityPage } from './pages/AuditSecurityPage';
import { DashboardPage } from './pages/DashboardPage';
import { HnmoPage } from './pages/HnmoPage';
import { InstanceDetailPage } from './pages/InstanceDetailPage';
import { LoginPage } from './pages/LoginPage';
import { SetupGuidePage } from './pages/SetupGuidePage';
import { WhatsNewPage } from './pages/WhatsNewPage';

interface RouteState {
  tab: AppTab;
  instanceId: string | null;
  subView?: string;
}

const VALID_TABS: readonly AppTab[] = ['dashboard', 'accounts', 'hnmo', 'alerts', 'security', 'guide', 'whats-new'];

function parseRouteFromHash(rawHash: string): RouteState {
  const cleaned = rawHash.replace(/^#\/?/, '').trim();
  if (!cleaned) {
    return { tab: 'dashboard', instanceId: null };
  }
  const instanceMatch = /^instances\/([^/?#]+)$/.exec(cleaned);
  if (instanceMatch) {
    return { tab: 'dashboard', instanceId: decodeURIComponent(instanceMatch[1]) };
  }
  const [rawTab, rawSub] = cleaned.split('/');
  const candidate = rawTab as AppTab;
  if (VALID_TABS.includes(candidate)) {
    return { tab: candidate, instanceId: null, subView: rawSub };
  }
  return { tab: 'dashboard', instanceId: null };
}

function buildHashForRoute(route: RouteState): string {
  if (route.instanceId) {
    return `#/instances/${encodeURIComponent(route.instanceId)}`;
  }
  if (route.subView) {
    return `#/${route.tab}/${encodeURIComponent(route.subView)}`;
  }
  return `#/${route.tab}`;
}

interface NavItem {
  id: AppTab;
  labelVi: string;
  labelEn: string;
  shortVi: string;
  shortEn: string;
  icon: string;
}

const SIMPLE_NAV_ITEMS: readonly NavItem[] = [
  { id: 'dashboard', labelVi: 'Máy của tôi', labelEn: 'My machines', shortVi: 'Máy của tôi', shortEn: 'Machines', icon: '🖥' },
  { id: 'hnmo', labelVi: 'HNMO', labelEn: 'HNMO', shortVi: 'HNMO', shortEn: 'HNMO', icon: '⚔' },
  { id: 'guide', labelVi: 'Thiết lập', labelEn: 'Setup', shortVi: 'Thiết lập', shortEn: 'Setup', icon: '✨' },
  { id: 'alerts', labelVi: 'Kiểm tra lỗi', labelEn: 'Troubleshooting', shortVi: 'Kiểm tra lỗi', shortEn: 'Check', icon: '🔔' },
];

const ADVANCED_NAV_ITEMS: readonly NavItem[] = [
  { id: 'dashboard', labelVi: 'Tổng quan Máy chủ', labelEn: 'Fleet Dashboard', shortVi: 'Máy chủ', shortEn: 'Fleet', icon: '◈' },
  { id: 'accounts', labelVi: 'Tài khoản Oracle', labelEn: 'Oracle Accounts', shortVi: 'Oracle', shortEn: 'Accounts', icon: '☁' },
  { id: 'hnmo', labelVi: 'Cụm Game HNMO', labelEn: 'HNMO Game Fleet', shortVi: 'HNMO', shortEn: 'HNMO', icon: '⚔' },
  { id: 'alerts', labelVi: 'Cảnh báo & Push', labelEn: 'Alerts & Push', shortVi: 'Cảnh báo', shortEn: 'Alerts', icon: '🔔' },
  { id: 'security', labelVi: 'Bảo mật & Nhật ký', labelEn: 'Audit & Security', shortVi: 'Bảo mật', shortEn: 'Security', icon: '🛡' },
  { id: 'guide', labelVi: 'Thiết lập & Hướng dẫn', labelEn: 'Setup & Guide', shortVi: 'Thiết lập', shortEn: 'Setup', icon: '✨' },
];

export function App() {
  return (
    <SimpleModeProvider>
      <AppShell />
    </SimpleModeProvider>
  );
}

function AppShell() {
  const { lang, toggleLang, simpleMode, toggleSimpleMode, theme, setTheme, setThemeUserScope, bi } = useSimpleMode();
  const [authChecked, setAuthChecked] = useState(false);
  const [bootstrapRequired, setBootstrapRequired] = useState(false);
  const [user, setUser] = useState<UserProfile | null>(null);
  const [authError, setAuthError] = useState<string | null>(null);
  const [sessionExpired, setSessionExpired] = useState(false);

  const [route, setRoute] = useState<RouteState>(() =>
    typeof window !== 'undefined'
      ? parseRouteFromHash(window.location.hash)
      : { tab: 'dashboard', instanceId: null },
  );
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [mobileNoticesOpen, setMobileNoticesOpen] = useState(false);

  const [instances, setInstances] = useState<VpsInstance[]>([]);
  const [activeAlertsCount, setActiveAlertsCount] = useState(0);
  const [criticalAlertsCount, setCriticalAlertsCount] = useState(0);
  const [updateBanner, setUpdateBanner] = useState<HvrUpdateStatus | null>(null);
  const [signingOut, setSigningOut] = useState(false);
  const [helperBridgeConfig, setHelperBridgeConfig] = useState<{ port: number; pairingToken?: string }>({
    port: 47390,
  });

  const helperBridge = useMemo(
    () => createHelperBridge(`http://127.0.0.1:${helperBridgeConfig.port}`, undefined, helperBridgeConfig.pairingToken),
    [helperBridgeConfig],
  );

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
    setThemeUserScope(user?.id ?? null);
    if (!user) {
      setInstances([]);
      setActiveAlertsCount(0);
      setCriticalAlertsCount(0);
      setUpdateBanner(null);
      setHelperBridgeConfig({ port: 47390 });
      return;
    }
    void api
      .getLocalHelperBridge()
      .then((res) => {
        if (res.available && res.pairingToken) {
          setHelperBridgeConfig({ port: res.port ?? 47390, pairingToken: res.pairingToken });
        }
      })
      .catch(() => undefined);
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
    const onSessionExpired = () => {
      setUser(null);
      setSessionExpired(true);
    };
    window.addEventListener('dktx:session-expired', onSessionExpired);
    return () => window.removeEventListener('dktx:session-expired', onSessionExpired);
  }, []);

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

  const navigateToTab = useCallback((tab: AppTab, subView?: string) => {
    const next: RouteState = { tab, instanceId: null, subView };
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
    setSessionExpired(false);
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
      setSessionExpired(false);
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
          <div style={{ fontWeight: 700, fontSize: 15 }}>
            {bi('Đang kết nối với HVR…', 'Connecting to HVR Control Plane…')}
          </div>
          <div className="dktx-hint" style={{ marginTop: 6 }}>
            {bi('Đang kiểm tra phiên đăng nhập an toàn', 'Verifying private session and security state')}
          </div>
        </div>
      </main>
    );
  }

  if (authError && !user) {
    return (
      <main className="dktx-login-wrap">
        <div className="dktx-card" style={{ maxWidth: 420, width: '100%' }}>
          <div className="dktx-alert-banner dktx-alert-error">
            {simpleMode
              ? bi(
                  'Chưa chạm tới máy điều khiển HVR. Hãy kiểm tra HVR đang chạy hoặc bật mạng riêng Tailscale.',
                  'Could not reach HVR control plane. Check HVR is running or turn on Tailscale.',
                )
              : authError}
          </div>
          <button
            type="button"
            className="sm-btn sm-btn-primary"
            onClick={() => void refreshAuth()}
          >
            {bi('Thử kết nối lại', 'Retry Connection')}
          </button>
        </div>
      </main>
    );
  }

  if (!user) {
    return (
      <LoginPage
        bootstrapRequired={bootstrapRequired}
        sessionExpired={sessionExpired}
        onAuthenticated={handleAuthenticated}
      />
    );
  }

  const twoFactorMissing = !user.totpEnabled && user.passkeyCount === 0;
  const hnmoCount = instances.filter((i) => i.hnmoLinked).length;
  const navItems = simpleMode ? SIMPLE_NAV_ITEMS : ADVANCED_NAV_ITEMS;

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
              <div className="dktx-brand-title">{bi('Quản lý Máy chủ', 'HNMO VPS Remote')}</div>
              <div className="dktx-brand-sub">
                {simpleMode
                  ? bi('Chế độ Dễ dùng · HVR', 'Simple Mode · HVR')
                  : bi('Đang bật Nâng cao · HVR', 'Advanced Mode · HVR')}
              </div>
            </div>
          </div>

          <nav className="dktx-nav-list">
            {navItems.map((item) => {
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
                    <span>{lang === 'vi' ? item.labelVi : item.labelEn}</span>
                  </span>
                  {renderBadge(item.id)}
                </button>
              );
            })}
          </nav>
        </div>

        <div className="dktx-sidebar-footer">
          <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
            <span style={{ fontSize: 12, color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>
              {bi('Màu:', 'Theme:')}
            </span>
            <select
              className="dktx-select"
              style={{ flex: 1, padding: '4px 8px', fontSize: 12.5 }}
              aria-label={bi('Chọn màu giao diện', 'Select theme')}
              value={theme}
              onChange={(e) => setTheme(e.target.value as HvrThemeId)}
            >
              {HVR_THEME_LIST.map((preset) => (
                <option key={preset.id} value={preset.id}>
                  {lang === 'vi' ? preset.labelVi : preset.labelEn}
                </option>
              ))}
            </select>
          </div>
          <div style={{ display: 'flex', gap: 6 }}>
            <button
              type="button"
              className="sm-chip-btn"
              style={{ flex: 1 }}
              onClick={toggleLang}
              aria-label={bi('Đổi ngôn ngữ', 'Switch language')}
            >
              {lang === 'vi' ? '🌐 VI' : '🌐 EN'}
            </button>
            <button
              type="button"
              className={`sm-chip-btn${!simpleMode ? ' active' : ''}`}
              style={{ flex: 2 }}
              onClick={toggleSimpleMode}
            >
              {simpleMode
                ? bi('Nâng cao', 'Advanced')
                : bi('Về Dễ dùng', 'Simple Mode')}
            </button>
          </div>
          <div className="dktx-user-card">
            <div className="dktx-user-name">{user.loginName}</div>
            <div className="dktx-user-meta">
              <span className="dktx-badge dktx-badge-info">{user.role}</span>
              <span style={{ color: twoFactorMissing ? '#fbbf24' : '#6ee7b7' }}>
                {twoFactorMissing ? bi('Cần bật 2FA', '2FA needed') : bi('2FA đã bật', '2FA active')}
              </span>
            </div>
          </div>

          <button
            type="button"
            className="dktx-btn dktx-btn-secondary"
            disabled={signingOut}
            onClick={() => void handleLogout()}
          >
            {signingOut ? bi('Đang đăng xuất…', 'Signing out…') : bi('Đăng xuất', 'Sign out')}
          </button>
        </div>
      </aside>

      <div className="dktx-main-wrap">
        <header className="dktx-mobile-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
            <img src="/icon.svg" alt="HNMO VPS Remote (HVR)" style={{ width: 28, height: 28, borderRadius: 8 }} />
            <div style={{ minWidth: 0 }}>
              <div style={{ fontSize: 14, fontWeight: 800, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                {bi('Quản lý Máy chủ', 'Server Manager')}
              </div>
              <div style={{ fontSize: 11, color: 'var(--text-secondary)' }}>
                {simpleMode ? bi('Chế độ Dễ dùng', 'Simple Mode') : bi('Đang bật Nâng cao', 'Advanced')}
              </div>
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexShrink: 0 }}>
            <button
              type="button"
              className="sm-chip-btn"
              onClick={toggleLang}
              aria-label={bi('Đổi ngôn ngữ', 'Switch language')}
            >
              {lang.toUpperCase()}
            </button>
            <button
              type="button"
              className={`sm-chip-btn${!simpleMode ? ' active' : ''}`}
              onClick={toggleSimpleMode}
            >
              {simpleMode ? bi('Nâng cao', 'Adv') : bi('Dễ dùng', 'Simple')}
            </button>
            <button
              type="button"
              className="sm-chip-btn"
              aria-label={bi('Mở menu', 'Menu')}
              onClick={() => setDrawerOpen((prev) => !prev)}
            >
              ☰
            </button>
          </div>
        </header>

        <main className="dktx-main">
          {((updateBanner?.updateAvailable && route.tab !== 'guide') ||
            (twoFactorMissing && route.tab !== 'security')) && (
            <div className="sm-mobile-notices-bar">
              <button
                type="button"
                className="sm-mobile-notices-trigger"
                aria-expanded={mobileNoticesOpen}
                onClick={() => setMobileNoticesOpen((prev) => !prev)}
              >
                <span>
                  🔔{' '}
                  {[
                    twoFactorMissing && route.tab !== 'security' ? bi('Cần bật 2FA', 'Enable 2FA') : null,
                    updateBanner?.updateAvailable && route.tab !== 'guide'
                      ? bi(`Có bản HVR v${updateBanner.latestVersion}`, `HVR v${updateBanner.latestVersion} ready`)
                      : null,
                  ]
                    .filter(Boolean)
                    .join(' · ')}
                </span>
                <span>{mobileNoticesOpen ? '▲' : '▼'}</span>
              </button>
            </div>
          )}

          <div className={`sm-top-notices${mobileNoticesOpen ? ' is-open' : ''}`}>
            {updateBanner?.updateAvailable && route.tab !== 'guide' && (
              <div className="dktx-alert-banner dktx-alert-info" role="status">
                <span>
                  <strong>HVR v{updateBanner.latestVersion}</strong>{' '}
                  {bi(
                    `đã sẵn sàng (bản hiện tại v${updateBanner.currentVersion}).`,
                    `is ready (current v${updateBanner.currentVersion}).`,
                  )}
                </span>
                <div style={{ display: 'flex', gap: 8 }}>
                  <button
                    type="button"
                    className="dktx-btn dktx-btn-primary dktx-btn-sm"
                    onClick={() => navigateToTab('guide')}
                  >
                    {bi('Cập nhật ngay →', 'Update now →')}
                  </button>
                  <button
                    type="button"
                    className="dktx-btn dktx-btn-ghost dktx-btn-sm"
                    onClick={() => setUpdateBanner(null)}
                  >
                    {bi('Ẩn', 'Dismiss')}
                  </button>
                </div>
              </div>
            )}

            {twoFactorMissing && route.tab !== 'security' && (
              <div className="dktx-alert-banner dktx-alert-warning" role="status">
                <span>
                  {bi(
                    'Bước bảo mật: bật mã 2 lớp (2FA) để dùng các nút bật/tắt máy, sao lưu và vào máy từ xa.',
                    'Security step: enable 2FA (TOTP or Passkey) to unlock power, backup, and remote connect.',
                  )}
                </span>
                <button
                  type="button"
                  className="dktx-btn dktx-btn-warning dktx-btn-sm"
                  onClick={() => navigateToTab('security')}
                >
                  {bi('Bật 2FA ngay', 'Enable 2FA')}
                </button>
              </div>
            )}
          </div>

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
              onNavigate={navigateToTab}
              helperBridge={helperBridge}
            />
          ) : route.tab === 'dashboard' ? (
            <DashboardPage
              user={user}
              onOpenInstance={openInstance}
              onNavigate={navigateToTab}
            />
          ) : route.tab === 'accounts' ? (
            <AccountsPage
              user={user}
              initialSubView={
                route.subView === 'add' || route.subView === 'control' ? route.subView : 'list'
              }
              onChanged={() => void refreshFleet()}
              onNavigate={navigateToTab}
            />
          ) : route.tab === 'hnmo' ? (
            <HnmoPage
              user={user}
              instances={instances}
              helperBridge={helperBridge}
              onNavigate={navigateToTab}
              onFleetChanged={refreshFleet}
            />
          ) : route.tab === 'alerts' ? (
            <AlertsPage user={user} onNavigate={navigateToTab} />
          ) : route.tab === 'guide' ? (
            <SetupGuidePage
              user={user}
              instances={instances}
              helperBridge={helperBridge}
              onNavigate={navigateToTab}
              onFleetChanged={() => void refreshFleet()}
            />
          ) : route.tab === 'whats-new' ? (
            <WhatsNewPage
              updateStatus={updateBanner}
              onBack={() => navigateToTab('guide')}
            />
          ) : (
            <AuditSecurityPage
              user={user}
              helperBridge={helperBridge}
              onUserUpdated={handleUserUpdated}
            />
          )}
        </main>

        <nav
          className={`dktx-bottom-nav ${simpleMode ? 'sm-nav-4' : 'sm-nav-6'}`}
          aria-label="Mobile navigation"
        >
          {navItems.map((item) => {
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
                <span>{lang === 'vi' ? item.shortVi : item.shortEn}</span>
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
