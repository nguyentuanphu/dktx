import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { browserSupportsWebAuthn, startAuthentication } from '@simplewebauthn/browser';
import type { GoogleAuthConfigSummary, UserProfile } from '@dktx/shared';
import { ApiError, api, type TotpSetupResponse } from '../api/client';
import { useSimpleMode } from '../context/SimpleModeContext';
import { qrMatrixToSvgDataUrl } from '../utils/localQr';

const GOOGLE_ERROR_MESSAGES: Record<string, string> = {
  oauth_denied: 'Google Sign-In was cancelled or rejected by hnmo.au.',
  signin_refused:
    'Sign-in via hnmo.au was refused. Confirm your hnmo.au account and this receiving HVR origin, or use Local Break-Glass Admin Login below.',
  auth_failed:
    'Sign-in with hnmo.au could not be completed. Confirm this HVR callback origin on hnmo.au or use Local Break-Glass Admin Login below.',
  not_configured: 'Google Sign-In is disabled on this Control Plane.',
  approval_failed:
    'Desktop confirmation code failed or expired. Restart Google Sign-In inside HVR or use Local Break-Glass Login.',
  hub_key_not_pinned:
    'Google Sign-In via hnmo.au is waiting for the live Hub public key pin. Use Local Break-Glass Admin Login below.',
  hub_unreachable:
    'Could not reach hnmo.au to complete Google Sign-In. Use Local Break-Glass Admin Login below.',
  account_disabled: 'Your hnmo.au host account is disabled.',
  bad_origin:
    'hnmo.au rejected this Control Plane callback origin. Confirm or register this HVR origin under your hnmo.au host account, or use Local Break-Glass Admin Login below.',
  rate_limited: 'Too many Google Sign-In attempts. Please wait a moment and retry.',
  invalid_state: 'Google Sign-In state validation failed. Please retry.',
  state_expired: 'Google Sign-In session expired. Please try again.',
  token_invalid: 'Could not verify the signed hnmo.au Google identity assertion.',
  remote_2fa_required:
    'Signing in from another device requires TOTP or a Passkey on your account. Set one up on your main PC first.',
  remote_passkey_required:
    'This account uses a Passkey only. Sign in with Passkey below when connecting from another device.',
  not_allowlisted:
    'Your Google account is not linked to a user on this HVR Control Plane. Ask an Administrator to bind your Google email.',
  sub_mismatch:
    'Google account ID mismatch detected against the pinned allowlist entry.',
  account_locked: 'Account is temporarily locked due to repeated failed attempts.',
  user_disabled: 'Your dktx user account is disabled.',
};

export interface LoginPageProps {
  bootstrapRequired?: boolean;
  sessionExpired?: boolean;
  onAuthenticated: (user: UserProfile) => void;
}

function defaultDeviceLabel(): string {
  if (typeof navigator === 'undefined') return 'Browser';
  const ua = navigator.userAgent;
  if (/Android|iPhone|iPad/i.test(ua)) return 'Mobile PWA';
  if (/Windows/i.test(ua)) return 'Windows Browser';
  if (/Mac/i.test(ua)) return 'macOS Browser';
  if (/Linux/i.test(ua)) return 'Linux Browser';
  return 'Web Browser';
}

/**
 * Authentication entry page supporting first-run admin bootstrap, password + TOTP login,
 * and passwordless / 2FA WebAuthn Passkey login.
 */
export function LoginPage({ bootstrapRequired = false, sessionExpired = false, onAuthenticated }: LoginPageProps) {
  const { lang, toggleLang, bi } = useSimpleMode();
  const [setupToken, setSetupToken] = useState('');
  const [setupCodeFilled, setSetupCodeFilled] = useState(false);
  const [loginName, setLoginName] = useState(bootstrapRequired ? 'admin' : '');
  const [bootstrapGoogleEmail, setBootstrapGoogleEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [deviceLabel, setDeviceLabel] = useState(defaultDeviceLabel);
  const [totpCode, setTotpCode] = useState('');
  const [needsTotp, setNeedsTotp] = useState(false);
  const [showTotpOptional, setShowTotpOptional] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [pendingBootstrapUser, setPendingBootstrapUser] = useState<UserProfile | null>(null);
  const [bootstrapTotp, setBootstrapTotp] = useState<TotpSetupResponse | null>(null);
  const [bootstrapVerifyCode, setBootstrapVerifyCode] = useState('');

  const [googleConfig, setGoogleConfig] = useState<GoogleAuthConfigSummary | null>(null);
  const [googleMfaPending, setGoogleMfaPending] = useState(false);
  const [googleMfaTotp, setGoogleMfaTotp] = useState('');
  const [desktopGoogleWaiting, setDesktopGoogleWaiting] = useState(false);
  const [desktopGoogleConfirm, setDesktopGoogleConfirm] = useState<{
    userCode: string;
    deviceLabel: string;
  } | null>(null);
  const desktopPollTimerRef = useRef<number | null>(null);
  const desktopPollRunRef = useRef(0);
  const activeDesktopTxRef = useRef<{ state: string; pollToken: string } | null>(null);
  const mountedRef = useRef(true);

  const passkeySupported = browserSupportsWebAuthn();

  const stopDesktopGooglePolling = (releaseServerTx = false) => {
    desktopPollRunRef.current += 1;
    if (desktopPollTimerRef.current !== null && typeof window !== 'undefined') {
      window.clearTimeout(desktopPollTimerRef.current);
      desktopPollTimerRef.current = null;
    }
    const activeTx = activeDesktopTxRef.current;
    activeDesktopTxRef.current = null;
    if (releaseServerTx && activeTx) {
      void api.cancelDesktopGoogleSignIn(activeTx).catch(() => {
        // Best-effort cleanup so retries do not consume the per-IP active cap.
      });
    }
    if (mountedRef.current) {
      setDesktopGoogleWaiting(false);
      setDesktopGoogleConfirm(null);
    }
  };

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      desktopPollRunRef.current += 1;
      if (desktopPollTimerRef.current !== null && typeof window !== 'undefined') {
        window.clearTimeout(desktopPollTimerRef.current);
        desktopPollTimerRef.current = null;
      }
      const leftoverTx = activeDesktopTxRef.current;
      activeDesktopTxRef.current = null;
      if (leftoverTx) {
        void api.cancelDesktopGoogleSignIn(leftoverTx).catch(() => {});
      }
    };
  }, []);

  useEffect(() => {
    if (bootstrapRequired) return;
    let active = true;

    if (typeof window !== 'undefined' && window.location.search) {
      const qs = new URLSearchParams(window.location.search);
      const errCode = qs.get('google_error');
      const mfaFlag = qs.get('google_mfa');
      if (errCode) {
        setError(
          GOOGLE_ERROR_MESSAGES[errCode] ??
            'Google Sign-In failed. Please use your password + 2FA or retry.',
        );
      } else if (mfaFlag === 'required') {
        setGoogleMfaPending(true);
      }
      if (errCode || mfaFlag) {
        window.history.replaceState({}, '', window.location.pathname);
      }
    }

    void api
      .getGoogleAuthConfig()
      .then((cfg) => {
        if (active) setGoogleConfig(cfg);
      })
      .catch(() => {
        // Non-fatal: login form works normally without Google config
      });

    return () => {
      active = false;
    };
  }, [bootstrapRequired]);

  useEffect(() => {
    if (!bootstrapRequired || typeof window === 'undefined') return undefined;
    // The HVR window on this computer hands over the one-time code from its own data folder.
    const takeCode = () => {
      try {
        const code = window.sessionStorage.getItem('hvr.setupCode');
        if (code) {
          window.sessionStorage.removeItem('hvr.setupCode');
          setSetupToken(code);
          setSetupCodeFilled(true);
        }
      } catch {
        // Storage blocked: the user can still paste the code.
      }
    };
    takeCode();
    window.addEventListener('hvr-setup-code', takeCode);
    return () => window.removeEventListener('hvr-setup-code', takeCode);
  }, [bootstrapRequired]);

  const handleBootstrap = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);

    const trimmedToken = setupToken.trim();
    if (!trimmedToken) {
      setError(bi(
        'Cần mã cài đặt một lần. Trong cửa sổ HVR trên máy tính mã được điền sẵn; nếu ô trống, bấm Tải lại.',
        'The one-time setup code is needed. In the HVR window on your computer it is filled in for you; if the box is empty, press Reload.',
      ));
      return;
    }
    const trimmedName = loginName.trim();
    if (trimmedName.length < 3) {
      setError(bi('Tên đăng nhập cần ít nhất 3 ký tự.', 'The login name needs at least 3 characters.'));
      return;
    }
    if (password.length < 12) {
      setError(bi('Mật khẩu cần ít nhất 12 ký tự.', 'The password needs at least 12 characters.'));
      return;
    }
    let classes = 0;
    if (/[a-z]/.test(password)) classes += 1;
    if (/[A-Z]/.test(password)) classes += 1;
    if (/[0-9]/.test(password)) classes += 1;
    if (/[^A-Za-z0-9]/.test(password)) classes += 1;
    if (classes < 3) {
      setError(bi(
        'Mật khẩu cần có ít nhất 3 trong 4 loại: chữ thường, chữ hoa, số, ký tự đặc biệt.',
        'The password needs at least 3 of: lowercase, uppercase, numbers, symbols.',
      ));
      return;
    }
    if (password !== confirmPassword) {
      setError(bi('Hai mật khẩu chưa giống nhau.', 'The two passwords are not the same.'));
      return;
    }

    setBusy(true);
    try {
      const trimmedEmail = bootstrapGoogleEmail.trim().toLowerCase();
      const result = await api.bootstrapAdmin({
        setupToken: trimmedToken,
        loginName: trimmedName,
        password,
        ...(trimmedEmail ? { googleEmail: trimmedEmail } : {}),
        deviceLabel: deviceLabel.trim() || defaultDeviceLabel(),
      });
      if (result.totpSetup) {
        setPendingBootstrapUser(result.user);
        setBootstrapTotp(result.totpSetup);
      } else {
        onAuthenticated(result.user);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : bi('Không tạo được tài khoản quản trị.', 'Could not create the administrator account.'));
    } finally {
      setBusy(false);
    }
  };

  const handleFinishBootstrapTotp = async (event: FormEvent) => {
    event.preventDefault();
    if (!pendingBootstrapUser) return;
    const code = bootstrapVerifyCode.replace(/\D/g, '').slice(0, 6);
    if (code.length !== 6) {
      setError(bi(
        'Nhập mã 6 số từ ứng dụng xác thực, hoặc bấm "Để sau".',
        'Enter the 6-digit code from your authenticator app, or press "Later".',
      ));
      return;
    }

    setBusy(true);
    setError(null);
    try {
      await api.verifyTotpSetup(code);
      onAuthenticated({ ...pendingBootstrapUser, totpEnabled: true });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Invalid TOTP verification code.');
    } finally {
      setBusy(false);
    }
  };

  const handlePasswordLogin = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);

    const trimmedName = loginName.trim();
    if (!trimmedName || !password) {
      setError('Enter both login name and password.');
      return;
    }

    const sanitizedTotp = totpCode.replace(/\D/g, '').slice(0, 6);
    setBusy(true);
    try {
      const res = await api.login({
        loginName: trimmedName,
        password,
        ...(sanitizedTotp.length === 6 ? { totpCode: sanitizedTotp } : {}),
        deviceLabel: deviceLabel.trim() || defaultDeviceLabel(),
      });

      if (res.requiresTwoFactor && !res.user) {
        setNeedsTotp(true);
        setShowTotpOptional(true);
        setError('Enter your 6-digit TOTP code or verify with a Passkey.');
        return;
      }

      if (res.user) {
        onAuthenticated(res.user);
      } else {
        setError('Authentication did not return a user session.');
      }
    } catch (err) {
      if (err instanceof ApiError && /totp|2fa|two.?factor/i.test(err.message)) {
        setNeedsTotp(true);
        setShowTotpOptional(true);
      }
      setError(err instanceof Error ? err.message : 'Sign-in failed.');
    } finally {
      setBusy(false);
    }
  };

  const handlePasskeyLogin = async () => {
    if (!passkeySupported) return;
    setError(null);
    setBusy(true);
    try {
      const trimmedName = loginName.trim() || undefined;
      const optionsJSON = await api.getWebAuthnLoginOptions(trimmedName);
      const response = await startAuthentication({ optionsJSON });
      const user = await api.verifyWebAuthnLogin({
        loginName: trimmedName,
        response,
        deviceLabel: deviceLabel.trim() || defaultDeviceLabel(),
      });
      onAuthenticated(user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Passkey authentication cancelled or failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleGoogleMfaSubmit = async (event: FormEvent) => {
    event.preventDefault();
    const clean = googleMfaTotp.replace(/\D/g, '').slice(0, 6);
    if (clean.length !== 6) {
      setError('Enter the 6-digit TOTP code to finish Google Sign-In.');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const user = await api.completeGoogleMfa({
        totpCode: clean,
        deviceLabel: deviceLabel.trim() || defaultDeviceLabel(),
      });
      setGoogleMfaPending(false);
      onAuthenticated(user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Invalid TOTP verification code.');
    } finally {
      setBusy(false);
    }
  };

  const localTotpQrDataUrl = useMemo(() => {
    if (!bootstrapTotp) return null;
    if (bootstrapTotp.qrDataUrl) return bootstrapTotp.qrDataUrl;
    if (!bootstrapTotp.otpauthUrl) return null;
    try {
      return qrMatrixToSvgDataUrl(bootstrapTotp.otpauthUrl);
    } catch {
      return null;
    }
  }, [bootstrapTotp]);

  if (pendingBootstrapUser && bootstrapTotp) {
    return (
      <main className="dktx-login-wrap">
        <section className="dktx-login-card" aria-label={bi('Bật bảo mật 2 lớp (2FA)', 'Enable 2FA')}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 8 }}>
            <div className="dktx-login-brand">
              <img src="/icon.svg" alt="HVR" />
              <div>
                <div className="dktx-brand-title">{bi('Bật mã bảo mật 2 lớp (2FA)', 'Set up 2-step verification (2FA)')}</div>
                <div className="dktx-brand-sub">
                  {bi('Quét mã QR bằng ứng dụng xác thực trên điện thoại', 'Scan the QR code with your authenticator app')}
                </div>
              </div>
            </div>
            <button
              type="button"
              className="dktx-btn dktx-btn-ghost dktx-btn-sm"
              onClick={toggleLang}
              aria-label="Switch language"
            >
              {lang === 'vi' ? 'VI' : 'EN'}
            </button>
          </div>

          {error && (
            <div className="dktx-alert-banner dktx-alert-error" role="alert">
              {error}
            </div>
          )}

          {localTotpQrDataUrl && (
            <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 6 }}>
              <img
                src={localTotpQrDataUrl}
                alt={bi('Mã QR 2FA tạo tại máy', 'Locally generated 2FA QR code')}
                style={{ width: 180, height: 180, borderRadius: 10, background: '#fff', padding: 8 }}
              />
              <span className="dktx-hint" style={{ fontSize: 11.5 }}>
                {bi('Mã QR được tạo trực tiếp trên máy bạn (không gửi ra ngoài).', 'QR code generated locally on your computer.')}
              </span>
            </div>
          )}

          <div className="dktx-field">
            <span className="dktx-label">{bi('Mã bí mật (nhập tay nếu không quét được QR)', 'Secret key (to type manually)')}</span>
            <code className="dktx-code">{bootstrapTotp.secret}</code>
          </div>

          <form onSubmit={(e) => void handleFinishBootstrapTotp(e)} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div className="dktx-field">
              <label htmlFor="bootstrap-totp-code" className="dktx-label">
                {bi('Nhập mã 6 số từ ứng dụng xác thực', '6-digit verification code')}
              </label>
              <input
                id="bootstrap-totp-code"
                type="text"
                inputMode="numeric"
                maxLength={6}
                className="dktx-input dktx-totp-input"
                placeholder="000000"
                value={bootstrapVerifyCode}
                onChange={(e) => setBootstrapVerifyCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                disabled={busy}
              />
            </div>
            <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
              <button
                type="button"
                className="dktx-btn dktx-btn-ghost"
                disabled={busy}
                onClick={() => onAuthenticated(pendingBootstrapUser)}
              >
                {bi('Để sau', 'Skip for now')}
              </button>
              <button type="submit" className="dktx-btn dktx-btn-primary" disabled={busy}>
                {busy ? bi('Đang xác nhận…', 'Verifying…') : bi('Xác nhận & Vào trang chủ', 'Verify & Enter')}
              </button>
            </div>
          </form>
        </section>
      </main>
    );
  }

  return (
    <main className="dktx-login-wrap">
      <section className="dktx-login-card" aria-label={bootstrapRequired ? bi('Thiết lập HVR lần đầu', 'First-time HVR setup') : bi('Đăng nhập HVR', 'Sign in to HVR')}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 8 }}>
          <div className="dktx-login-brand">
            <img src="/icon.svg" alt="HNMO VPS Remote (HVR)" />
            <div>
              <div className="dktx-brand-title">HNMO VPS Remote (HVR)</div>
              <div className="dktx-brand-sub">
                {bootstrapRequired
                  ? bi('Thiết lập tài khoản quản trị lần đầu', 'First-time administrator setup')
                  : bi('Bảng điều khiển HNMO & Máy chủ riêng', 'Private Oracle Cloud & HNMO Console')}
              </div>
            </div>
          </div>
          <button
            type="button"
            className="dktx-btn dktx-btn-ghost dktx-btn-sm"
            onClick={toggleLang}
            aria-label="Switch language"
          >
            {lang === 'vi' ? 'VI' : 'EN'}
          </button>
        </div>

        {sessionExpired && !bootstrapRequired && !error && (
          <div className="dktx-alert-banner dktx-alert-warn" style={{ marginBottom: 0 }}>
            {bi(
              'Phiên đăng nhập đã hết hạn. Vui lòng đăng nhập lại.',
              'Your sign-in session expired. Please sign in again.',
            )}
          </div>
        )}

        {bootstrapRequired && (
          <div className="dktx-alert-banner dktx-alert-info" style={{ marginBottom: 0 }}>
            {bi(
              'Tạo tài khoản quản trị đầu tiên cho HVR. Hãy lưu lại tên đăng nhập và mật khẩu.',
              'Create your first administrator account for HVR and save the credentials.',
            )}
          </div>
        )}

        {error && (
          <div className="dktx-alert-banner dktx-alert-error" style={{ marginBottom: 0 }} role="alert">
            {error}
          </div>
        )}

        {bootstrapRequired ? (
          <form onSubmit={(e) => void handleBootstrap(e)} style={{ display: 'flex', flexDirection: 'column', gap: 13 }}>
            <div className="dktx-field">
              <label htmlFor="boot-setup-token" className="dktx-label">
                {bi('Mã cài đặt một lần', 'One-time setup code')}
              </label>
              <div className="dktx-hint" style={{ fontSize: 12, marginTop: -2, marginBottom: 2 }}>
                {setupCodeFilled
                  ? bi('HVR trên máy này đã tự điền mã.', 'HVR on this computer has filled in the code for you.')
                  : bi(
                      'Trong cửa sổ HVR trên máy tính, mã được điền sẵn. Nếu mở bằng trình duyệt: lấy mã trong file bootstrap.token ở thư mục dữ liệu HVR.',
                      'In the HVR window on your computer the code is filled in for you. In a browser: copy it from the bootstrap.token file in the HVR data folder.',
                    )}
              </div>
              <input
                id="boot-setup-token"
                type="password"
                className="dktx-input"
                autoComplete="one-time-code"
                value={setupToken}
                onChange={(e) => setSetupToken(e.target.value)}
                disabled={busy}
                required
              />
            </div>

            <div className="dktx-field">
              <label htmlFor="boot-login" className="dktx-label">
                {bi('Tên đăng nhập quản trị', 'Administrator login name')}
              </label>
              <input
                id="boot-login"
                type="text"
                className="dktx-input"
                autoComplete="username"
                value={loginName}
                onChange={(e) => setLoginName(e.target.value)}
                disabled={busy}
                required
              />
            </div>

            <div className="dktx-field">
              <label htmlFor="boot-password" className="dktx-label">
                {bi('Mật khẩu', 'Password')}
              </label>
              <div className="dktx-hint" style={{ fontSize: 12, marginTop: -2, marginBottom: 2 }}>
                {bi(
                  'Dài ít nhất 12 ký tự, gồm chữ hoa, chữ thường và số (hoặc ký tự đặc biệt).',
                  'Use at least 12 characters with uppercase, lowercase, and a number or symbol.',
                )}
              </div>
              <input
                id="boot-password"
                type="password"
                className="dktx-input"
                autoComplete="new-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                disabled={busy}
                required
              />
            </div>

            <div className="dktx-field">
              <label htmlFor="boot-confirm" className="dktx-label">
                {bi('Nhập lại mật khẩu', 'Confirm password')}
              </label>
              <input
                id="boot-confirm"
                type="password"
                className="dktx-input"
                autoComplete="new-password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                disabled={busy}
                required
              />
            </div>

            <div className="dktx-field">
              <label htmlFor="boot-device" className="dktx-label">
                {bi('Tên thiết bị đang dùng', 'Session device label')}
              </label>
              <input
                id="boot-device"
                type="text"
                className="dktx-input"
                value={deviceLabel}
                onChange={(e) => setDeviceLabel(e.target.value)}
                disabled={busy}
              />
            </div>

            <div className="dktx-field">
              <label htmlFor="boot-google-email" className="dktx-label">
                {bi('Email Google của bạn (tùy chọn — để đăng nhập nhanh)', 'Host Google email (optional — links this admin to Google Sign-In)')}
              </label>
              <input
                id="boot-google-email"
                type="email"
                className="dktx-input"
                autoComplete="email"
                placeholder="host@gmail.com"
                value={bootstrapGoogleEmail}
                onChange={(e) => setBootstrapGoogleEmail(e.target.value)}
                disabled={busy}
              />
            </div>

            <button type="submit" className="dktx-btn dktx-btn-primary" disabled={busy}>
              {busy ? bi('Đang tạo tài khoản…', 'Creating Administrator…') : bi('Tạo tài khoản & Bắt đầu', 'Create Admin & Start')}
            </button>
          </form>
        ) : googleMfaPending ? (
          <form onSubmit={(e) => void handleGoogleMfaSubmit(e)} style={{ display: 'flex', flexDirection: 'column', gap: 13 }}>
            <div className="dktx-alert-banner dktx-alert-info" style={{ marginBottom: 0 }}>
              Google identity verified against allowlist. Enter your 6-digit TOTP code to complete login.
            </div>
            <div className="dktx-field">
              <label htmlFor="google-mfa-totp" className="dktx-label">
                6-digit TOTP code
              </label>
              <input
                id="google-mfa-totp"
                type="text"
                inputMode="numeric"
                pattern="[0-9]{6}"
                maxLength={6}
                autoComplete="one-time-code"
                className="dktx-input dktx-totp-input"
                placeholder="000000"
                value={googleMfaTotp}
                onChange={(e) => setGoogleMfaTotp(e.target.value.replace(/\D/g, '').slice(0, 6))}
                disabled={busy}
                autoFocus
                required
              />
            </div>
            <button type="submit" className="dktx-btn dktx-btn-primary" disabled={busy}>
              {busy ? 'Verifying…' : 'Verify & Complete Google Sign-In'}
            </button>
            <button
              type="button"
              className="dktx-btn dktx-btn-ghost"
              disabled={busy}
              onClick={() => {
                setGoogleMfaPending(false);
                setGoogleMfaTotp('');
                setError(null);
              }}
            >
              Use Password / Passkey instead
            </button>
          </form>
        ) : (
          <>
            {googleConfig?.enabled && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                <button
                  type="button"
                  className="dktx-btn dktx-btn-primary"
                  disabled={busy || desktopGoogleWaiting || !googleConfig.keyPinned}
                  onClick={async () => {
                    setError(null);
                    const isDesktopWebView =
                      typeof navigator !== 'undefined' &&
                      navigator.userAgent.includes('DktxHvrDesktop/');
                    if (!isDesktopWebView) {
                      window.location.assign('/api/auth/google/start');
                      return;
                    }
                    const runId = desktopPollRunRef.current + 1;
                    desktopPollRunRef.current = runId;
                    setDesktopGoogleWaiting(true);
                    try {
                      if (desktopPollTimerRef.current !== null && typeof window !== 'undefined') {
                        window.clearTimeout(desktopPollTimerRef.current);
                        desktopPollTimerRef.current = null;
                      }
                      const label = deviceLabel.trim() || defaultDeviceLabel();
                      const handoff = await api.startDesktopGoogleSignIn({ deviceLabel: label });
                      if (!mountedRef.current || desktopPollRunRef.current !== runId) {
                        void api
                          .cancelDesktopGoogleSignIn({
                            state: handoff.state,
                            pollToken: handoff.pollToken,
                          })
                          .catch(() => {});
                        return;
                      }
                      activeDesktopTxRef.current = {
                        state: handoff.state,
                        pollToken: handoff.pollToken,
                      };
                      setDesktopGoogleConfirm({
                        userCode: handoff.userCode,
                        deviceLabel: handoff.deviceLabel || label,
                      });
                      window.open(handoff.launchUrl, '_blank', 'noopener,noreferrer');
                      const startedAt = Date.now();
                      let consecutiveTransientErrors = 0;

                      const scheduleNextPoll = (delayMs: number) => {
                        if (!mountedRef.current || desktopPollRunRef.current !== runId) {
                          return;
                        }
                        desktopPollTimerRef.current = window.setTimeout(() => {
                          void pollOnce();
                        }, delayMs);
                      };

                      const pollOnce = async () => {
                        if (!mountedRef.current || desktopPollRunRef.current !== runId) {
                          return;
                        }
                        if (Date.now() - startedAt > 5 * 60_000) {
                          stopDesktopGooglePolling(true);
                          setError(GOOGLE_ERROR_MESSAGES.state_expired);
                          return;
                        }
                        try {
                          const res = await api.pollDesktopGoogleSignIn({
                            state: handoff.state,
                            pollToken: handoff.pollToken,
                            deviceLabel: label,
                          });
                          if (!mountedRef.current || desktopPollRunRef.current !== runId) {
                            return;
                          }
                          consecutiveTransientErrors = 0;
                          if (res.status === 'pending') {
                            scheduleNextPoll(850);
                            return;
                          }
                          stopDesktopGooglePolling();
                          if (res.status === 'mfa_required') {
                            setGoogleMfaPending(true);
                          } else if (res.status === 'authenticated' && res.user) {
                            onAuthenticated(res.user);
                          } else {
                            const code = res.error ?? 'token_invalid';
                            setError(
                              GOOGLE_ERROR_MESSAGES[code] ??
                                'Google Sign-In did not complete. Use Local Break-Glass Admin Login below.',
                            );
                          }
                        } catch (err) {
                          if (!mountedRef.current || desktopPollRunRef.current !== runId) {
                            return;
                          }
                          if (err instanceof ApiError && err.status >= 400 && err.status < 500 && err.status !== 429) {
                            stopDesktopGooglePolling();
                            setError(
                              err.status === 404
                                ? GOOGLE_ERROR_MESSAGES.state_expired
                                : err.message || 'Google Sign-In session is no longer valid. Please retry.',
                            );
                            return;
                          }
                          consecutiveTransientErrors += 1;
                          if (consecutiveTransientErrors <= 3 && Date.now() - startedAt < 5 * 60_000) {
                            scheduleNextPoll(1200);
                            return;
                          }
                          stopDesktopGooglePolling();
                          setError(
                            err instanceof Error
                              ? err.message
                              : 'Could not complete desktop Google Sign-In.',
                          );
                        }
                      };

                      scheduleNextPoll(850);
                    } catch (err) {
                      if (!mountedRef.current || desktopPollRunRef.current !== runId) {
                        return;
                      }
                      stopDesktopGooglePolling();
                      setError(
                        err instanceof Error
                          ? err.message
                          : GOOGLE_ERROR_MESSAGES.hub_unreachable,
                      );
                    }
                  }}
                >
                  <span aria-hidden="true">G</span>
                  <span>
                    {desktopGoogleWaiting
                      ? 'Waiting for Google sign-in in browser…'
                      : 'Continue with Google (hnmo.au)'}
                  </span>
                </button>

                {desktopGoogleWaiting && desktopGoogleConfirm && (
                  <div
                    className="dktx-alert-banner dktx-alert-info"
                    style={{
                      flexDirection: 'column',
                      alignItems: 'flex-start',
                      gap: 6,
                      fontSize: 13,
                    }}
                  >
                    <div>
                      <strong>Confirm in your browser / Xác nhận trên trình duyệt:</strong>
                    </div>
                    <div>
                      Device / Thiết bị:{' '}
                      <code className="dktx-code">{desktopGoogleConfirm.deviceLabel}</code>
                    </div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <span>Code / Mã xác nhận:</span>
                      <code
                        className="dktx-code"
                        style={{ fontSize: 16, fontWeight: 700, letterSpacing: '0.1em' }}
                      >
                        {desktopGoogleConfirm.userCode}
                      </code>
                    </div>
                    <div className="dktx-hint" style={{ fontSize: 12 }}>
                      Enter this exact code in your browser after signing in via{' '}
                      {googleConfig.hubOrigin} to prove only this HVR window requested access.
                    </div>
                  </div>
                )}

                {desktopGoogleWaiting && (
                  <button
                    type="button"
                    className="dktx-btn dktx-btn-ghost dktx-btn-sm"
                    onClick={() => stopDesktopGooglePolling(true)}
                  >
                    Cancel waiting & use Break-Glass login
                  </button>
                )}

                <div className="dktx-hint" style={{ fontSize: 12 }}>
                  {googleConfig.keyPinned
                    ? `Unified host Google account via ${googleConfig.hubOrigin} (+ 2FA & allowlist). Confirm the receiving HVR origin on ${googleConfig.hubOrigin} when prompted; ${googleConfig.hubOrigin} sign-in history records this Control Plane host/VPS IP for the code exchange.`
                    : `Awaiting live ${googleConfig.hubOrigin} identity key pin — use Local Break-Glass Admin Login below meanwhile.`}
                </div>
              </div>
            )}

            {passkeySupported && (
              <>
                <div className="dktx-divider">{bi('hoặc', 'or')}</div>
                <button
                  type="button"
                  className="dktx-btn dktx-btn-secondary"
                  disabled={busy || desktopGoogleWaiting}
                  onClick={() => void handlePasskeyLogin()}
                >
                  <span aria-hidden="true">&#128273;</span>
                  <span>{bi('Đăng nhập bằng Passkey (khóa thiết bị)', 'Sign in with Passkey (WebAuthn)')}</span>
                </button>
              </>
            )}

            <div className="dktx-divider">{bi('hoặc đăng nhập cục bộ', 'or local break-glass')}</div>

            <form
              onSubmit={(e) => void handlePasswordLogin(e)}
              style={{
                display: 'flex',
                flexDirection: 'column',
                gap: 12,
                padding: 12,
                borderRadius: 10,
                border: '1px solid rgba(148, 163, 184, 0.25)',
                background: 'rgba(15, 23, 42, 0.35)',
              }}
            >
              <div>
                <div style={{ fontWeight: 600, fontSize: 13 }}>
                  {bi('Đăng nhập bằng tên và mật khẩu trên máy này', 'Local Admin Login')}
                </div>
                <div className="dktx-hint" style={{ fontSize: 11.5 }}>
                  {bi(
                    'Dùng tên đăng nhập, mật khẩu và mã 2FA trên máy này khi không kết nối được hnmo.au.',
                    'Use this local username + password + 2FA when hnmo.au is unreachable.',
                  )}
                </div>
              </div>

              <div className="dktx-field">
                <label htmlFor="login-name" className="dktx-label">
                  {bi('Tên đăng nhập', 'Login name')}
                </label>
                <input
                  id="login-name"
                  type="text"
                  className="dktx-input"
                  autoComplete="username"
                  placeholder="admin"
                  value={loginName}
                  onChange={(e) => setLoginName(e.target.value)}
                  disabled={busy}
                  autoFocus={!googleConfig?.enabled || !googleConfig.keyPinned}
                  required
                />
              </div>

              <div className="dktx-field">
                <label htmlFor="login-password" className="dktx-label">
                  {bi('Mật khẩu', 'Password')}
                </label>
                <input
                  id="login-password"
                  type="password"
                  className="dktx-input"
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  disabled={busy}
                  required
                />
              </div>

              {(needsTotp || showTotpOptional) ? (
                <div className="dktx-field">
                  <label htmlFor="login-totp" className="dktx-label">
                    {bi('Mã 6 số (TOTP)', '6-digit TOTP code')}
                  </label>
                  <input
                    id="login-totp"
                    type="text"
                    inputMode="numeric"
                    pattern="[0-9]{6}"
                    maxLength={6}
                    autoComplete="one-time-code"
                    className="dktx-input dktx-totp-input"
                    placeholder="000000"
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                    disabled={busy}
                    autoFocus={needsTotp}
                  />
                </div>
              ) : (
                <button
                  type="button"
                  className="dktx-btn dktx-btn-ghost dktx-btn-sm"
                  style={{ alignSelf: 'flex-start', paddingLeft: 2 }}
                  onClick={() => setShowTotpOptional(true)}
                >
                  {bi('+ Nhập mã 6 số (TOTP)', '+ Enter 6-digit TOTP code')}
                </button>
              )}

              <button type="submit" className="dktx-btn dktx-btn-secondary" disabled={busy || desktopGoogleWaiting}>
                {busy ? bi('Đang đăng nhập…', 'Signing in…') : bi('Đăng nhập', 'Sign in')}
              </button>
            </form>
          </>
        )}

        <div className="dktx-hint" style={{ fontSize: 11, textAlign: 'center' }}>
          {bi('Bảng điều khiển mạng riêng tự lưu trữ • Phiên đăng nhập bảo mật', 'Self-hosted private network console • Secure local sessions')}
        </div>
      </section>
    </main>
  );
}
