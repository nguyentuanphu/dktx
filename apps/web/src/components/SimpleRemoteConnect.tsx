import { useEffect, useMemo, useRef, useState } from 'react';
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import '@xterm/xterm/css/xterm.css';
import {
  canPerform,
  isPrivateMeshHost,
  type HelperRdpLaunchRequest,
  type StepUpProof,
  type UserProfile,
  type VpsInstance,
} from '@dktx/shared';
import { api, type HelperBridge } from '../api/client';
import { useSimpleMode } from '../context/SimpleModeContext';
import {
  connectBrowserSsh2,
  type BrowserSsh2Session,
  type SshHostKeyInfo,
} from '../utils/browserSsh2';
import {
  getOrCreateDeviceSshIdentity,
  rotateDeviceSshIdentity,
  type DeviceSshIdentity,
} from '../utils/deviceSshKey';
import {
  buildAuthorizedKeysInstallCommand,
  buildCredentialFreeRdpFilename,
  evaluateSshHostKeyTofu,
  writePinnedSshHostKey,
  type SshHostPinRecord,
} from '../utils/sshTofuPin';
import { HelpBox, HelpButton, PlainErrorAlert } from './HelpToggle';
import { SafeSecretInput } from './SafeSecretInput';
import { StepUpDialog } from './StepUpDialog';

export interface SimpleRemoteConnectProps {
  instance: VpsInstance;
  user: UserProfile;
  helperBridge?: HelperBridge;
  helperPort?: number;
  helperPairingToken?: string;
}

type SshUiState = 'idle' | 'connecting' | 'connected' | 'closed' | 'error';

type HostKeyPromptState =
  | {
      kind: 'first_use';
      info: SshHostKeyInfo;
      resolve: (trusted: boolean) => void;
    }
  | {
      kind: 'mismatch';
      pinned: SshHostPinRecord;
      received: SshHostKeyInfo;
      resolve: (trusted: boolean) => void;
    };

interface PasswordFallbackPromptState {
  allowedMethods: string[];
  resolve: (password: string | null) => void;
}

interface RdpIntentResult {
  intent: HelperRdpLaunchRequest;
  dktxUri: string;
  rdpUri: string;
  rdpFileContent: string;
}

function resolvePrivateHost(instance: VpsInstance): string {
  const candidates = [instance.tailscaleIp, instance.tailscaleHostname, instance.privateIp];
  for (const candidate of candidates) {
    if (candidate && isPrivateMeshHost(candidate, true)) {
      return candidate;
    }
  }
  return '';
}

function getSafeStorage(): Storage | null {
  try {
    return typeof window !== 'undefined' && window.localStorage ? window.localStorage : null;
  } catch {
    return null;
  }
}

/**
 * Simple Mode "Kết nối" panel (Screens 9a Linux Phone Browser SSH2 & 9b Windows RDP Phase A).
 * - Linux: browser-resident non-extractable keypair, 2FA-gated single-use ticket (<=60s),
 *   strict TOFU host-key pinning, 15m idle disconnect, Phone Touch Keybar, and 1-tap `ssh://` fallback.
 * - Windows: 2FA-gated RDP intent returning credential-less `rdp://` + `.rdp` download + HVR helper loopback.
 */
export function SimpleRemoteConnect({
  instance,
  user,
  helperBridge,
  helperPort = 47390,
  helperPairingToken = '',
}: SimpleRemoteConnectProps) {
  const { bi } = useSimpleMode();
  const isWindows = instance.osType === 'windows';
  const privateHost = useMemo(() => resolvePrivateHost(instance), [instance]);
  const meshReady = Boolean(privateHost);
  const sshUser = instance.sshUsername?.trim() || 'ubuntu';
  const sshPort = instance.sshPort || 22;

  const canSsh = canPerform(user.role, 'instance:ssh');
  const canRdp = canPerform(user.role, 'instance:rdp');

  const [helpOpen, setHelpOpen] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [err, setErr] = useState<unknown>(null);

  // Device key state (Linux)
  const [deviceIdentity, setDeviceIdentity] = useState<DeviceSshIdentity | null>(null);
  const [showPublicKeyCmd, setShowPublicKeyCmd] = useState(false);
  const [keyBusy, setKeyBusy] = useState(false);

  // Step-up 2FA state
  const [stepUpOpen, setStepUpOpen] = useState(false);
  const [stepUpBusy, setStepUpBusy] = useState(false);
  const [stepUpError, setStepUpError] = useState<string | null>(null);

  // Linux Browser SSH2 state
  const [sshState, setSshState] = useState<SshUiState>('idle');
  const [sshStatusMsg, setSshStatusMsg] = useState<string | null>(null);
  const [ctrlArmed, setCtrlArmed] = useState(false);
  const [hostPrompt, setHostPrompt] = useState<HostKeyPromptState | null>(null);
  const [mismatchAckChecked, setMismatchAckChecked] = useState(false);
  const [passwordPrompt, setPasswordPrompt] = useState<PasswordFallbackPromptState | null>(null);
  const [oneTimePassword, setOneTimePassword] = useState('');

  // Windows RDP Phase A state
  const [fullScreenRdp, setFullScreenRdp] = useState(true);
  const [rdpResult, setRdpResult] = useState<RdpIntentResult | null>(null);
  const [helperMsg, setHelperMsg] = useState<string | null>(null);

  const terminalHostRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<Terminal | null>(null);
  const fitAddonRef = useRef<FitAddon | null>(null);
  const sessionRef = useRef<BrowserSsh2Session | null>(null);
  const ctrlArmedRef = useRef(false);
  const terminalMounted = !isWindows && sshState !== 'idle';

  useEffect(() => {
    ctrlArmedRef.current = ctrlArmed;
  }, [ctrlArmed]);

  useEffect(() => {
    if (isWindows) return;
    let active = true;
    void getOrCreateDeviceSshIdentity()
      .then((id) => {
        if (active) setDeviceIdentity(id);
      })
      .catch(() => {
        // Handled lazily when connecting if WebCrypto fails.
      });
    return () => {
      active = false;
    };
  }, [isWindows]);

  // Mount xterm once when Linux terminal surface opens; do not dispose on sshState transitions.
  useEffect(() => {
    if (!terminalMounted) return;
    const hostEl = terminalHostRef.current;
    if (!hostEl || termRef.current) return;

    const term = new Terminal({
      cursorBlink: true,
      fontSize: 13,
      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
      scrollback: 1800,
      convertEol: false,
      theme: {
        background: '#050911',
        foreground: '#e2e8f0',
        cursor: '#38bdf8',
        selectionBackground: 'rgba(56, 189, 248, 0.28)',
      },
    });
    const fitAddon = new FitAddon();
    term.loadAddon(fitAddon);
    term.open(hostEl);
    try {
      fitAddon.fit();
    } catch {
      // Ignore layout fit error before paint.
    }

    const onDataDisp = term.onData((data) => {
      if (ctrlArmedRef.current && data.length === 1) {
        const upper = data.toUpperCase().charCodeAt(0);
        if (upper >= 64 && upper <= 95) {
          sessionRef.current?.sendInput(String.fromCharCode(upper - 64));
          ctrlArmedRef.current = false;
          setCtrlArmed(false);
          return;
        }
      }
      sessionRef.current?.sendInput(data);
    });
    const onResizeDisp = term.onResize(({ cols, rows }) => {
      sessionRef.current?.resize(cols, rows);
    });
    const handleFit = () => {
      try {
        fitAddon.fit();
      } catch {
        // Ignore hidden resize errors.
      }
    };
    window.addEventListener('resize', handleFit);

    termRef.current = term;
    fitAddonRef.current = fitAddon;

    return () => {
      window.removeEventListener('resize', handleFit);
      onDataDisp.dispose();
      onResizeDisp.dispose();
      sessionRef.current?.close();
      sessionRef.current = null;
      fitAddon.dispose();
      term.dispose();
      termRef.current = null;
      fitAddonRef.current = null;
    };
  }, [terminalMounted]);

  const authInstallCommand = useMemo(
    () => (deviceIdentity ? buildAuthorizedKeysInstallCommand(deviceIdentity.publicKeyOpenSsh) : ''),
    [deviceIdentity],
  );

  const sshAppUri = useMemo(() => {
    if (!privateHost) return '#';
    const userPart = encodeURIComponent(sshUser);
    return sshPort === 22
      ? `ssh://${userPart}@${privateHost}`
      : `ssh://${userPart}@${privateHost}:${sshPort}`;
  }, [privateHost, sshUser, sshPort]);

  const handleCopyText = async (text: string, okMsg: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setNotice(okMsg);
    } catch {
      setShowPublicKeyCmd(true);
      setNotice(
        bi(
          'Trình duyệt chặn tự chép — hãy chạm giữ đoạn lệnh bên dưới để sao chép thủ công.',
          'Clipboard access was blocked — press and hold the command box below to copy manually.',
        ),
      );
    }
  };

  const handleRotateDeviceKey = async () => {
    setKeyBusy(true);
    setNotice(null);
    setErr(null);
    try {
      const next = await rotateDeviceSshIdentity();
      setDeviceIdentity(next);
      setNotice(
        bi(
          'Đã tạo khóa SSH mới gắn trên thiết bị này. Hãy chạy lại lệnh thêm khóa vào VPS.',
          'Generated a new device-bound SSH keypair. Run the install command on the VPS to trust it.',
        ),
      );
    } catch (e) {
      setErr(e);
    } finally {
      setKeyBusy(false);
    }
  };

  const verifyHostKeyWithTofu = (info: SshHostKeyInfo): Promise<boolean> => {
    const storage = getSafeStorage();
    const evaluation = evaluateSshHostKeyTofu(storage, instance.id, privateHost, sshPort, info);
    if (evaluation.status === 'trusted') {
      return Promise.resolve(true);
    }
    return new Promise<boolean>((resolve) => {
      setMismatchAckChecked(false);
      if (evaluation.status === 'first_use') {
        setHostPrompt({ kind: 'first_use', info, resolve });
      } else {
        setHostPrompt({
          kind: 'mismatch',
          pinned: evaluation.pinned,
          received: info,
          resolve,
        });
      }
    });
  };

  const promptOneTimePassword = (allowedMethods: string[]): Promise<string | null> => {
    return new Promise<string | null>((resolve) => {
      setOneTimePassword('');
      setPasswordPrompt({ allowedMethods, resolve });
    });
  };

  const sendTouchKey = async (seq: string | 'CTRL' | 'PASTE') => {
    if (seq === 'CTRL') {
      const next = !ctrlArmed;
      ctrlArmedRef.current = next;
      setCtrlArmed(next);
      termRef.current?.focus();
      return;
    }
    if (seq === 'PASTE') {
      try {
        const clip = await navigator.clipboard.readText();
        if (clip) sessionRef.current?.sendInput(clip);
      } catch {
        setNotice(
          bi(
            'Trình duyệt không cho đọc bộ nhớ tạm — hãy chạm giữ vào màn hình lệnh rồi chọn Dán.',
            'Clipboard paste blocked — long-press inside the terminal to paste.',
          ),
        );
      }
      termRef.current?.focus();
      return;
    }
    if (ctrlArmedRef.current && seq.length === 1) {
      const upper = seq.toUpperCase().charCodeAt(0);
      sessionRef.current?.sendInput(String.fromCharCode(upper - 64));
      ctrlArmedRef.current = false;
      setCtrlArmed(false);
    } else {
      sessionRef.current?.sendInput(seq);
    }
    termRef.current?.focus();
  };

  const handleConfirmStepUp = async (proof: StepUpProof) => {
    setStepUpBusy(true);
    setStepUpError(null);
    setErr(null);
    setNotice(null);

    try {
      if (isWindows) {
        const data = await api.rdpLaunchIntent(instance.id, { fullScreen: fullScreenRdp }, proof);
        setRdpResult(data);
        setHelperMsg(null);
        setStepUpOpen(false);

        const token = helperPairingToken.trim();
        if (token.length >= 16) {
          try {
            const resp = await fetch(`http://127.0.0.1:${helperPort}/rdp`, {
              method: 'POST',
              headers: {
                'Content-Type': 'application/json',
                'X-Dktx-Pairing-Token': token,
              },
              body: JSON.stringify(data.intent),
            });
            const body = (await resp.json().catch(() => ({}))) as { ok?: boolean; message?: string };
            if (resp.ok && body.ok !== false) {
              setHelperMsg(
                body.message ??
                  bi(
                    `Đã mở cửa sổ Remote Desktop trên Windows tới ${data.intent.host}.`,
                    `Opened Windows Remote Desktop to ${data.intent.host}.`,
                  ),
              );
            }
          } catch {
            // Optional on phone or when desktop helper is closed; mobile rdp:// + .rdp cards remain active.
          }
        } else if (helperBridge) {
          // Do not fail mobile RDP flow if helper is absent.
          setHelperMsg(null);
        }
        return;
      }

      // Linux Phone Browser SSH2 over 2FA-gated /ws/ssh-tunnel
      const identity = deviceIdentity ?? (await getOrCreateDeviceSshIdentity());
      setDeviceIdentity(identity);
      const issued = await api.createSshTicket(instance.id, proof);
      const wsUrl = api.getSshWebSocketUrl(instance.id, issued.ticket, issued.wsPath);

      setStepUpOpen(false);
      sessionRef.current?.close();
      setSshState('connecting');
      setSshStatusMsg(
        bi('Đang mở đường truyền SSH2 qua mạng riêng…', 'Opening SSH2 tunnel over private mesh…'),
      );

      // Wait one paint frame so terminal container mounts when sshState transitions from idle.
      window.setTimeout(() => {
        try {
          fitAddonRef.current?.fit();
        } catch {
          // Ignore fit before layout.
        }
        const cols = termRef.current?.cols ?? 80;
        const rows = termRef.current?.rows ?? 24;
        termRef.current?.reset();
        termRef.current?.writeln(
          `\x1b[36m[HVR SSH2]\x1b[0m ${bi('Đang kết nối tới', 'Connecting to')} ${sshUser}@${privateHost}…`,
        );

        sessionRef.current = connectBrowserSsh2({
          wsUrl,
          username: sshUser,
          cols,
          rows,
          deviceIdentity: identity,
          onVerifyHostKey: verifyHostKeyWithTofu,
          onPublicKeyRejected: promptOneTimePassword,
          onBannerDetected: (banner) => {
            setSshStatusMsg(`${bi('Phản hồi máy chủ', 'SSH banner')}: ${banner}`);
          },
          onStatus: (msg) => setSshStatusMsg(msg),
          onConnected: () => {
            setSshState('connected');
            setSshStatusMsg(
              bi(
                'Đã kết nối an toàn (tự ngắt sau 15 phút không thao tác).',
                'Secure SSH2 session active (auto-closes after 15m idle).',
              ),
            );
            termRef.current?.focus();
          },
          onData: (chunk) => {
            termRef.current?.write(chunk);
          },
          onError: (e) => {
            setSshState('error');
            setSshStatusMsg(null);
            setErr(e);
            termRef.current?.writeln(`\r\n\x1b[31m[LỖI]\x1b[0m ${e.message}`);
          },
          onClose: (reason) => {
            setSshState((prev) => (prev === 'error' ? prev : 'closed'));
            setSshStatusMsg(reason);
          },
        });
      }, 30);
    } catch (e) {
      setStepUpError(e instanceof Error ? e.message : 'Verification failed.');
    } finally {
      setStepUpBusy(false);
    }
  };

  const handleDownloadRdp = () => {
    if (!rdpResult) return;
    const blob = new Blob([rdpResult.rdpFileContent], {
      type: 'application/x-rdp;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = buildCredentialFreeRdpFilename(instance.displayName, instance.id);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    setNotice(
      bi(
        'Đã tải file .rdp (không chứa mật khẩu). Hãy mở file bằng ứng dụng Windows App.',
        'Downloaded credential-less .rdp file. Open it with Windows App.',
      ),
    );
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <section className="sm-card">
        <div className="sm-page-head">
          <div>
            <strong style={{ fontSize: 16 }}>
              {isWindows
                ? bi('Mở màn hình Windows (RDP)', 'Open Windows Screen (RDP)')
                : bi('Kết nối cửa sổ lệnh Linux (SSH2)', 'Connect Linux Shell (SSH2)')}
            </strong>
            <div style={{ marginTop: 6, display: 'flex', flexWrap: 'wrap', gap: 6, alignItems: 'center' }}>
              <span className={meshReady ? 'dktx-badge dktx-badge-ok' : 'dktx-badge dktx-badge-warn'}>
                {meshReady
                  ? bi('● Sẵn sàng qua mạng riêng', '● Ready over Tailscale')
                  : bi('● Chưa bật / chưa gắn Tailscale', '● Tailscale address missing')}
              </span>
              {privateHost && (
                <span className="dktx-badge dktx-badge-neutral">{privateHost}</span>
              )}
            </div>
          </div>
          <HelpButton open={helpOpen} onToggle={() => setHelpOpen((v) => !v)} />
        </div>

        <HelpBox
          open={helpOpen}
          viText={
            isWindows
              ? 'Sau khi xác nhận mã 2FA, bạn có thể bấm Mở thẳng app Windows App trên điện thoại hoặc tải file .rdp sạch (không bao giờ lưu mật khẩu).'
              : 'Khóa SSH được tạo và giữ cứng trong thiết bị này, không bao giờ gửi lên máy chủ. Lần đầu mở lệnh, bạn xác nhận dấu vân tay máy chủ để chống giả mạo.'
          }
          enText={
            isWindows
              ? 'After 2FA step-up, launch Microsoft Windows App directly via rdp:// or download a credential-less .rdp file over Tailscale.'
              : 'Your SSH private key is non-extractable and stays strictly on this device. Host fingerprints are pinned with strict TOFU verification.'
          }
        />

        {err ? <PlainErrorAlert error={err} onRetry={() => setErr(null)} /> : null}
        {notice && <div className="sm-safe-note">✓ {notice}</div>}

        {!meshReady && (
          <div className="sm-impact-box">
            ⚠{' '}
            {bi(
              'Máy này chưa có địa chỉ Tailscale hoặc IP mạng riêng. Hãy vào Thiết lập -> Tự tìm máy qua Tailscale trước khi kết nối.',
              'No Tailscale or private-mesh address is recorded for this machine yet. Run Discovery in Setup first.',
            )}
          </div>
        )}

        {isWindows ? (
          <>
            <label className="dktx-checkbox">
              <input
                type="checkbox"
                checked={fullScreenRdp}
                onChange={(e) => setFullScreenRdp(e.target.checked)}
              />
              <span>{bi('Mở toàn màn hình khi vào Windows', 'Open in full screen')}</span>
            </label>

            <button
              type="button"
              className="sm-btn sm-btn-primary"
              disabled={!meshReady || !canRdp}
              onClick={() => {
                setStepUpError(null);
                setStepUpOpen(true);
              }}
            >
              🪟 {bi('Mở màn hình Windows', 'Open Windows Screen')}
            </button>

            {!canRdp && (
              <p className="sm-page-desc" style={{ marginTop: 0 }}>
                {bi(
                  'Tài khoản Xem (Viewer) không được phép mở màn hình Windows.',
                  'Viewer accounts cannot open Windows RDP sessions.',
                )}
              </p>
            )}

            {helperMsg && <div className="sm-safe-note">💻 {helperMsg}</div>}

            {rdpResult && (
              <div
                style={{
                  border: '1px solid var(--border-strong)',
                  borderRadius: 12,
                  padding: 12,
                  background: 'rgba(15, 23, 42, 0.72)',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 10,
                }}
              >
                <strong style={{ fontSize: 14 }}>
                  📱 {bi('Mở trên điện thoại (Microsoft Windows App)', 'Open on Phone (Windows App)')}
                </strong>
                <div className="sm-btn-grid-2">
                  <a href={rdpResult.rdpUri} className="sm-btn sm-btn-primary">
                    ▶ {bi('Mở Windows App', 'Launch App')}
                  </a>
                  <button type="button" className="sm-btn" onClick={handleDownloadRdp}>
                    ⬇ {bi('Tải file .rdp', 'Download .rdp')}
                  </button>
                </div>
                <ol className="sm-checklist">
                  <li>
                    {bi(
                      'Cài ứng dụng "Windows App" (Microsoft) từ App Store hoặc CH Play.',
                      'Install Microsoft "Windows App" from App Store or Google Play.',
                    )}
                  </li>
                  <li>
                    {bi(
                      'Bật công tắc Tailscale sang màu xanh trên điện thoại.',
                      'Turn on Tailscale (green switch) on this device.',
                    )}
                  </li>
                  <li>
                    {bi(
                      `Bấm "Mở Windows App" hoặc chạm file .rdp vừa tải, rồi gõ mật khẩu user "${rdpResult.intent.username}" trong app (dktx không lưu mật khẩu).`,
                      `Tap "Launch App" or open the .rdp file, then enter Windows credentials for "${rdpResult.intent.username}" inside Windows App.`,
                    )}
                  </li>
                </ol>
              </div>
            )}
          </>
        ) : (
          <>
            <button
              type="button"
              className="sm-btn sm-btn-primary"
              disabled={!meshReady || !canSsh || sshState === 'connecting'}
              onClick={() => {
                setStepUpError(null);
                setStepUpOpen(true);
              }}
            >
              💻{' '}
              {sshState === 'connecting'
                ? bi('Đang kết nối SSH2…', 'Connecting SSH2…')
                : sshState === 'connected'
                  ? bi('Mở phiên lệnh mới (SSH2)', 'Reconnect SSH2')
                  : bi('Mở cửa sổ lệnh (SSH2 qua mạng riêng)', 'Open SSH2 Shell (Private Mesh)')}
            </button>

            {sshStatusMsg && (
              <div className="sm-page-desc" style={{ marginTop: 0 }}>
                {sshStatusMsg}
              </div>
            )}

            {/* Strict TOFU Host Key Verification / Mismatch Loud Warning */}
            {hostPrompt?.kind === 'first_use' && (
              <div className="sm-card" style={{ borderColor: '#38bdf8', background: '#091525' }}>
                <strong style={{ fontSize: 15 }}>
                  🔐 {bi('Xác nhận dấu vân tay máy chủ (lần đầu)', 'Verify Host Fingerprint (First Use)')}
                </strong>
                <p className="sm-page-desc" style={{ marginTop: 0 }}>
                  {bi(
                    `Máy chủ ${privateHost}:${sshPort} gửi dấu vân tay (${hostPrompt.info.algorithm}):`,
                    `Host ${privateHost}:${sshPort} presented (${hostPrompt.info.algorithm}):`,
                  )}
                </p>
                <pre className="sm-code-box">{hostPrompt.info.fingerprintSha256}</pre>
                <div className="sm-btn-grid-2">
                  <button
                    type="button"
                    className="sm-btn sm-btn-primary"
                    onClick={() => {
                      const prompt = hostPrompt;
                      setHostPrompt(null);
                      writePinnedSshHostKey(
                        getSafeStorage(),
                        instance.id,
                        privateHost,
                        sshPort,
                        prompt.info,
                      );
                      prompt.resolve(true);
                    }}
                  >
                    ✓ {bi('Tin cậy & lưu lại', 'Trust & Pin Host')}
                  </button>
                  <button
                    type="button"
                    className="sm-btn sm-btn-danger"
                    onClick={() => {
                      const prompt = hostPrompt;
                      setHostPrompt(null);
                      prompt.resolve(false);
                    }}
                  >
                    ✕ {bi('Hủy kết nối', 'Cancel')}
                  </button>
                </div>
              </div>
            )}

            {hostPrompt?.kind === 'mismatch' && (
              <div className="sm-plain-alert">
                <h3 className="sm-plain-alert-title">
                  ⚠ {bi('CẢNH BÁO BẢO MẬT: DẤU VÂN TAY MÁY CHỦ ĐÃ ĐỔI', 'SECURITY WARNING: HOST KEY CHANGED')}
                </h3>
                <p className="sm-plain-alert-desc">
                  {bi(
                    'Có thể có máy giả mạo trên đường truyền, hoặc bạn vừa cài lại mới hệ điều hành VPS. Nếu không chắc, hãy ngắt kết nối ngay.',
                    'Another host may be impersonating your server, or the VPS was reinstalled. Disconnect unless you expected this change.',
                  )}
                </p>
                <div style={{ fontSize: 12, color: '#cbd5e1' }}>
                  {bi('Đã lưu trước đó', 'Pinned before')}:
                </div>
                <pre className="sm-code-box">{hostPrompt.pinned.fingerprintSha256}</pre>
                <div style={{ fontSize: 12, color: '#fecaca' }}>
                  {bi('Vừa nhận được', 'Received now')}:
                </div>
                <pre className="sm-code-box">{hostPrompt.received.fingerprintSha256}</pre>
                <label className="dktx-checkbox">
                  <input
                    type="checkbox"
                    checked={mismatchAckChecked}
                    onChange={(e) => setMismatchAckChecked(e.target.checked)}
                  />
                  <span>
                    {bi(
                      'Tôi vừa cài lại VPS và chắc chắn muốn cập nhật dấu vân tay mới',
                      'I reinstalled this VPS and want to trust this new host key',
                    )}
                  </span>
                </label>
                <div className="sm-btn-grid-2">
                  <button
                    type="button"
                    className="sm-btn sm-btn-danger"
                    onClick={() => {
                      const prompt = hostPrompt;
                      setHostPrompt(null);
                      prompt.resolve(false);
                    }}
                  >
                    🛑 {bi('Ngắt kết nối ngay', 'Disconnect Now')}
                  </button>
                  <button
                    type="button"
                    className="sm-btn"
                    disabled={!mismatchAckChecked}
                    onClick={() => {
                      const prompt = hostPrompt;
                      setHostPrompt(null);
                      writePinnedSshHostKey(
                        getSafeStorage(),
                        instance.id,
                        privateHost,
                        sshPort,
                        prompt.received,
                      );
                      prompt.resolve(true);
                    }}
                  >
                    {bi('Cập nhật dấu vân tay mới', 'Accept New Key')}
                  </button>
                </div>
              </div>
            )}

            {/* Transient one-shot password prompt ONLY if VPS rejected device publickey */}
            {passwordPrompt && (
              <div className="sm-card" style={{ borderColor: '#f59e0b' }}>
                <strong style={{ fontSize: 14.5 }}>
                  🔑 {bi('VPS chưa có khóa thiết bị này', 'VPS does not recognize device key yet')}
                </strong>
                <p className="sm-page-desc" style={{ marginTop: 0 }}>
                  {bi(
                    'Bạn có thể nhập mật khẩu dùng 1 lần (không lưu lại) để vào và dán lệnh thêm khóa, hoặc Hủy rồi chép lệnh bên dưới.',
                    'Optionally enter a one-time password (held only in memory, never saved) or Cancel and install your public key.',
                  )}
                </p>
                <SafeSecretInput
                  label={bi('Mật khẩu SSH tạm (1 lần)', 'One-time SSH password')}
                  value={oneTimePassword}
                  onChange={setOneTimePassword}
                  placeholder={bi('Nhập mật khẩu VPS…', 'Enter VPS password…')}
                />
                <div className="sm-btn-grid-2">
                  <button
                    type="button"
                    className="sm-btn sm-btn-primary"
                    disabled={!oneTimePassword}
                    onClick={() => {
                      const pw = oneTimePassword;
                      const res = passwordPrompt.resolve;
                      setOneTimePassword('');
                      setPasswordPrompt(null);
                      res(pw);
                    }}
                  >
                    {bi('Đăng nhập 1 lần', 'Send Once')}
                  </button>
                  <button
                    type="button"
                    className="sm-btn"
                    onClick={() => {
                      const res = passwordPrompt.resolve;
                      setOneTimePassword('');
                      setPasswordPrompt(null);
                      res(null);
                    }}
                  >
                    {bi('Hủy', 'Cancel')}
                  </button>
                </div>
              </div>
            )}

            {/* Interactive xterm + Phone Touch Keybar when active or previously started */}
            {sshState !== 'idle' && (
              <div
                style={{
                  border: '1px solid var(--border-strong)',
                  borderRadius: 12,
                  padding: 8,
                  background: '#050911',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 8,
                }}
              >
                <div
                  ref={terminalHostRef}
                  style={{ width: '100%', height: 240, overflow: 'hidden', borderRadius: 8 }}
                />
                <div className="sm-term-keybar">
                  <button type="button" className="sm-tkey" onClick={() => void sendTouchKey('\t')}>
                    Tab
                  </button>
                  <button
                    type="button"
                    className="sm-tkey"
                    style={
                      ctrlArmed
                        ? { borderColor: '#38bdf8', background: 'rgba(56, 189, 248, 0.25)' }
                        : undefined
                    }
                    onClick={() => void sendTouchKey('CTRL')}
                  >
                    Ctrl {ctrlArmed ? '●' : ''}
                  </button>
                  <button type="button" className="sm-tkey" onClick={() => void sendTouchKey('\x1b[A')}>
                    ↑
                  </button>
                  <button type="button" className="sm-tkey" onClick={() => void sendTouchKey('PASTE')}>
                    {bi('Dán', 'Paste')}
                  </button>
                  <button type="button" className="sm-tkey" onClick={() => void sendTouchKey('\x1b[D')}>
                    ←
                  </button>
                  <button type="button" className="sm-tkey" onClick={() => void sendTouchKey('\x1b[B')}>
                    ↓
                  </button>
                  <button type="button" className="sm-tkey" onClick={() => void sendTouchKey('\x1b[C')}>
                    →
                  </button>
                  <button type="button" className="sm-tkey" onClick={() => void sendTouchKey('\x1b')}>
                    Esc
                  </button>
                </div>
                {sshState === 'connected' && (
                  <button
                    type="button"
                    className="sm-btn sm-btn-danger"
                    onClick={() => {
                      sessionRef.current?.close();
                      setSshState('closed');
                    }}
                  >
                    ⏹ {bi('Ngắt kết nối SSH', 'Disconnect')}
                  </button>
                )}
              </div>
            )}

            {/* 1-tap external SSH app fallback link */}
            {meshReady && (
              <a href={sshAppUri} className="sm-btn">
                📱 {bi('Mở bằng ứng dụng SSH', 'Open in external SSH App')}
              </a>
            )}
          </>
        )}
      </section>

      {/* Linux On-Device Non-Extractable SSH Key Card */}
      {!isWindows && (
        <section className="sm-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
            <strong style={{ fontSize: 14.5 }}>
              🔐 {bi('Khóa SSH riêng của thiết bị này', 'This Device SSH Key')}
            </strong>
            <span className="dktx-badge dktx-badge-ok" style={{ whiteSpace: 'nowrap', flexShrink: 0 }}>
              {deviceIdentity?.nonExtractable
                ? bi('Khóa cứng thiết bị', 'Non-extractable')
                : bi('Chỉ trên thiết bị', 'Device-only')}
            </span>
          </div>
          <p
            className="sm-page-desc"
            style={{ marginTop: 0, overflowWrap: 'anywhere', wordBreak: 'break-word' }}
          >
            {deviceIdentity
              ? `${deviceIdentity.algorithm} · ${deviceIdentity.fingerprintSha256}`
              : bi('Đang tạo khóa thiết bị…', 'Initializing device key…')}
          </p>
          {deviceIdentity && (
            <>
              <div className="sm-btn-grid-2">
                <button
                  type="button"
                  className="sm-btn"
                  onClick={() =>
                    void handleCopyText(
                      authInstallCommand,
                      bi(
                        'Đã chép lệnh thêm khóa công khai — hãy dán vào VPS một lần.',
                        'Copied install command — run it once on your VPS.',
                      ),
                    )
                  }
                >
                  📋 {bi('Chép lệnh thêm khóa vào VPS', 'Copy VPS key command')}
                </button>
                <button
                  type="button"
                  className="sm-btn"
                  disabled={keyBusy}
                  onClick={() => void handleRotateDeviceKey()}
                >
                  🔄 {bi('Đổi khóa thiết bị', 'Rotate Key')}
                </button>
              </div>
              <button
                type="button"
                className="sm-chip-btn"
                style={{ alignSelf: 'flex-start' }}
                onClick={() => setShowPublicKeyCmd((v) => !v)}
              >
                {showPublicKeyCmd
                  ? bi('Ẩn lệnh cài khóa', 'Hide key command')
                  : bi('Hiện lệnh cài khóa công khai', 'Show public key command')}
              </button>
              {showPublicKeyCmd && <pre className="sm-code-box">{authInstallCommand}</pre>}
            </>
          )}
        </section>
      )}

      <StepUpDialog
        open={stepUpOpen}
        title={
          isWindows
            ? bi(`Mở màn hình Windows: ${instance.displayName}`, `Open Windows RDP: ${instance.displayName}`)
            : bi(`Mở lệnh SSH2: ${instance.displayName}`, `Open SSH2 Shell: ${instance.displayName}`)
        }
        description={
          isWindows
            ? bi(
                'Nhập mã bảo mật 2 lớp để tạo liên kết mở màn hình qua mạng riêng (không lưu mật khẩu Windows).',
                'Verify 2FA to generate a private-mesh RDP launch link (never stores passwords).',
              )
            : bi(
                'Nhập mã 2FA để cấp vé kết nối 1 lần (hết hạn sau 60 giây, tự ngắt nếu rỗi 15 phút).',
                'Verify 2FA to issue a single-use SSH tunnel ticket (expires in 60s, 15m idle disconnect).',
              )
        }
        confirmLabel={
          isWindows
            ? bi('Xác nhận & Tạo liên kết RDP', 'Verify & Open RDP')
            : bi('Xác nhận & Mở cửa sổ lệnh', 'Verify & Open Shell')
        }
        totpEnabled={user.totpEnabled}
        passkeyCount={user.passkeyCount}
        busy={stepUpBusy}
        error={stepUpError}
        onCancel={() => {
          setStepUpOpen(false);
          setStepUpError(null);
        }}
        onConfirm={handleConfirmStepUp}
      />
    </div>
  );
}
