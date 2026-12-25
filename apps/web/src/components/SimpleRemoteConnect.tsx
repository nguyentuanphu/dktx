import { useEffect, useMemo, useRef, useState } from 'react';
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import '@xterm/xterm/css/xterm.css';
import {
  canPerform,
  isPrivateMeshHost,
  type HelperKeyMetadata,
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
import { hasGuideBeenUsed, markGuideUsed } from '../utils/collapsePrefs';
import {
  deleteImportedSshKey,
  getImportedSshKeyMetadata,
  getOrCreateDeviceSshIdentity,
  importDeviceSshKey,
  rotateDeviceSshIdentity,
  unlockImportedSshIdentityAfter2Fa,
  type DeviceSshIdentity,
  type ImportedSshKeyMetadata,
} from '../utils/deviceSshKey';
import { buildSignedHelperWsUrl } from '../utils/helperWsAuth';
import {
  detectOsKindFromInstance,
  getDefaultUsernameForOsKind,
  type SimpleOsKind,
} from '../utils/osSelection';
import {
  SshKeyImportError,
  SUPPORTED_SSH_KEY_TYPES_SUMMARY_EN,
  SUPPORTED_SSH_KEY_TYPES_SUMMARY_VI,
} from '../utils/sshKeyParser';
import {
  buildAppendNewKeyCommand,
  buildAuthorizedKeysInstallCommand,
  buildCredentialFreeRdpFilename,
  evaluateSshHostKeyTofu,
  writePinnedSshHostKey,
  type SshHostPinRecord,
} from '../utils/sshTofuPin';
import { CollapsibleBlock } from './CollapsibleBlock';
import { HelpBox, HelpButton, PlainErrorAlert } from './HelpToggle';
import { OsFirstPicker } from './OsFirstPicker';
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
type SshKeySourceMode = 'device' | 'existing';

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
 * Simple Mode "Kết nối / Vào máy" panel (Screens 9a Linux & 9b Windows):
 * - OS-first picker (`"Máy này chạy gì? Windows / Ubuntu / Linux khác"` auto-selected with `"Đổi"` link).
 * - Distinct `"Khoá SSH (để vào máy Linux)"` identity (emerald accent) so never confused with Oracle API keys.
 * - Offers BOTH `"Tạo khoá mới trên thiết bị này"` and `"Dùng khoá SSH có sẵn"` (paste/file pick + passphrase,
 *   encrypted on-device in HVR DPAPI or WebCrypto IndexedDB behind 2FA, showing only fingerprint), plus
 *   `"Thêm khoá mới vào máy"` migration once connected.
 * - Long/wide blocks collapsed by default (`Xem thêm / Thu gọn`), zero horizontal overflow at `390 px`.
 */
export function SimpleRemoteConnect({
  instance,
  user,
  helperBridge,
  helperPort = 47390,
  helperPairingToken = '',
}: SimpleRemoteConnectProps) {
  const { bi } = useSimpleMode();

  // Item 4: Choose OS first, auto-selected from Oracle image with 1-tap "Đổi"
  const [selectedOs, setSelectedOs] = useState<SimpleOsKind>(() => detectOsKindFromInstance(instance));
  const [customSshUser, setCustomSshUser] = useState<string>(() => instance.sshUsername?.trim() || '');
  const isWindows = selectedOs === 'windows';
  const sshUser = useMemo(() => {
    if (customSshUser.trim()) return customSshUser.trim();
    return getDefaultUsernameForOsKind(selectedOs);
  }, [customSshUser, selectedOs]);

  const privateHost = useMemo(() => resolvePrivateHost(instance), [instance]);
  const meshReady = Boolean(privateHost);
  const onlyVcnPrivateIp = Boolean(
    !instance.tailscaleIp && !instance.tailscaleHostname && instance.privateIp,
  );
  const sshPort = instance.sshPort || 22;

  const canSsh = canPerform(user.role, 'instance:ssh');
  const canRdp = canPerform(user.role, 'instance:rdp');

  const [helpOpen, setHelpOpen] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [err, setErr] = useState<unknown>(null);

  // Item 3: Device key vs Existing key
  const [keySourceMode, setKeySourceMode] = useState<SshKeySourceMode>('device');
  const [deviceIdentity, setDeviceIdentity] = useState<DeviceSshIdentity | null>(null);
  const [importedMeta, setImportedMeta] = useState<ImportedSshKeyMetadata | null>(null);
  const [helperKeys, setHelperKeys] = useState<HelperKeyMetadata[]>([]);
  const [selectedHelperKeyId, setSelectedHelperKeyId] = useState<string>('');
  const [helperPairedReady, setHelperPairedReady] = useState(false);

  // Ephemeral import inputs (cleared from RAM immediately on import/cancel)
  const [showImportForm, setShowImportForm] = useState(false);
  const [importLabel, setImportLabel] = useState('Oracle SSH Key');
  const [importKeyText, setImportKeyText] = useState('');
  const [importPassphrase, setImportPassphrase] = useState('');
  const [importBusy, setImportBusy] = useState(false);
  const [importErr, setImportErr] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // Migration ("Thêm khoá mới vào máy") once connected with existing key
  const [connectedUsingExisting, setConnectedUsingExisting] = useState(false);
  const [confirmAppendOpen, setConfirmAppendOpen] = useState(false);
  const [keyBusy, setKeyBusy] = useState(false);

  // Step-up 2FA state
  const [stepUpOpen, setStepUpOpen] = useState(false);
  const [stepUpBusy, setStepUpBusy] = useState(false);
  const [stepUpError, setStepUpError] = useState<string | null>(null);

  // Linux Browser SSH2 / Helper PTY state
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
  const helperWsRef = useRef<WebSocket | null>(null);
  const ctrlArmedRef = useRef(false);
  const terminalMounted = !isWindows && sshState !== 'idle';

  useEffect(() => {
    setSelectedOs(detectOsKindFromInstance(instance));
    setCustomSshUser(instance.sshUsername?.trim() || '');
  }, [instance]);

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
        // Handled cleanly on connect attempt.
      });
    void getImportedSshKeyMetadata()
      .then((meta) => {
        if (active) setImportedMeta(meta);
      })
      .catch(() => {
        // Ignore if IndexedDB unavailable.
      });

    const token = helperPairingToken.trim();
    if (token.length >= 16) {
      void fetch(`http://127.0.0.1:${helperPort}/keys`, {
        headers: { 'X-Dktx-Pairing-Token': token },
      })
        .then(async (res) => {
          if (!res.ok) return;
          const body = (await res.json()) as { keys?: HelperKeyMetadata[] };
          if (!active) return;
          setHelperPairedReady(true);
          const keys = Array.isArray(body.keys) ? body.keys : [];
          setHelperKeys(keys);
          if (keys.length > 0) setSelectedHelperKeyId((prev) => prev || keys[0]!.id);
        })
        .catch(() => {
          if (active) setHelperPairedReady(false);
        });
    } else if (helperBridge) {
      void helperBridge
        .listKeys()
        .then((keys) => {
          if (!active || keys.length === 0) return;
          setHelperPairedReady(true);
          setHelperKeys(keys);
          setSelectedHelperKeyId((prev) => prev || keys[0]!.id);
        })
        .catch(() => {
          // Optional PC helper.
        });
    }

    return () => {
      active = false;
    };
  }, [isWindows, helperPort, helperPairingToken, helperBridge]);

  const sendActiveTerminalInput = (data: string) => {
    const hws = helperWsRef.current;
    if (hws && hws.readyState === WebSocket.OPEN) {
      hws.send(JSON.stringify({ type: 'input', data }));
      return;
    }
    sessionRef.current?.sendInput(data);
  };

  // Mount xterm once when Linux terminal opens; keep alive across state transitions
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
          sendActiveTerminalInput(String.fromCharCode(upper - 64));
          ctrlArmedRef.current = false;
          setCtrlArmed(false);
          return;
        }
      }
      sendActiveTerminalInput(data);
    });
    const onResizeDisp = term.onResize(({ cols, rows }) => {
      const hws = helperWsRef.current;
      if (hws && hws.readyState === WebSocket.OPEN) {
        hws.send(JSON.stringify({ type: 'resize', cols, rows }));
        return;
      }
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
      if (helperWsRef.current) {
        try {
          helperWsRef.current.close(1000, 'Terminal unmounted');
        } catch {
          // ignore
        }
        helperWsRef.current = null;
      }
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

  const handleOsKindChanged = (nextOs: SimpleOsKind) => {
    setSelectedOs(nextOs);
    setCustomSshUser(getDefaultUsernameForOsKind(nextOs));
    setNotice(null);
    setErr(null);
  };

  const handleCopyText = async (text: string, okMsg: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setNotice(okMsg);
    } catch {
      setNotice(
        bi(
          'Trình duyệt chặn tự chép — hãy mở khung chi tiết và chạm giữ để sao chép.',
          'Clipboard blocked — expand details below to copy manually.',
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
          'Đã tạo Khoá SSH mới trên thiết bị này. Hãy chép lệnh và thêm vào VPS.',
          'Generated a new device-bound SSH keypair. Run the install command on your VPS.',
        ),
      );
    } catch (e) {
      setErr(e);
    } finally {
      setKeyBusy(false);
    }
  };

  const handleFilePick = async (file: File | undefined) => {
    if (!file) return;
    setImportErr(null);
    try {
      const text = await file.text();
      setImportKeyText(text);
      if (!importLabel.trim() || importLabel === 'Oracle SSH Key') {
        setImportLabel(file.name.slice(0, 60));
      }
    } catch {
      setImportErr(bi('Không đọc được tệp khóa đã chọn.', 'Could not read selected key file.'));
    }
  };

  const handleSaveImportedKey = async () => {
    setImportBusy(true);
    setImportErr(null);
    setErr(null);
    setNotice(null);

    const rawKey = importKeyText;
    const rawPass = importPassphrase;
    const labelText = importLabel.trim() || 'Oracle SSH Key';

    try {
      const token = helperPairingToken.trim();
      if (helperPairedReady && token.length >= 16) {
        const res = await fetch(`http://127.0.0.1:${helperPort}/keys/import`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Dktx-Pairing-Token': token,
          },
          body: JSON.stringify({
            label: labelText,
            privateKeyContent: rawKey,
            ...(rawPass ? { passphrase: rawPass } : {}),
          }),
        });
        const json = (await res.json().catch(() => ({}))) as {
          key?: HelperKeyMetadata;
          error?: string;
        };
        if (!res.ok || !json.key) {
          throw new Error(json.error || `HVR Helper từ chối lưu khóa (HTTP ${res.status}).`);
        }
        setHelperKeys((prev) => [json.key!, ...prev]);
        setSelectedHelperKeyId(json.key.id);
        setImportKeyText('');
        setImportPassphrase('');
        setShowImportForm(false);
        setNotice(
          bi(
            `Đã mã hóa DPAPI và lưu khóa "${json.key.label}" ngay trên Windows PC này (chỉ hiện dấu vân tay).`,
            `Encrypted and saved "${json.key.label}" inside HVR Windows DPAPI vault.`,
          ),
        );
        return;
      }

      // Phone / Browser path: parse in RAM, store non-extractably in WebCrypto/IndexedDB behind 2FA
      const meta = await importDeviceSshKey(labelText, rawKey, rawPass || undefined);
      setImportedMeta(meta);
      setImportKeyText('');
      setImportPassphrase('');
      setShowImportForm(false);
      setNotice(
        bi(
          `Đã mã hóa khóa "${meta.label}" trong WebCrypto trên thiết bị này (khóa chỉ mở khi xác nhận 2FA; không bao giờ tải lên máy chủ).`,
          `Encrypted "${meta.label}" in on-device WebCrypto IndexedDB behind 2FA unlock (never uploaded).`,
        ),
      );
    } catch (e) {
      if (e instanceof SshKeyImportError) {
        setImportErr(e.message);
      } else {
        setImportErr(e instanceof Error ? e.message : bi('Không nhập được khóa SSH.', 'Failed to import SSH key.'));
      }
    } finally {
      setImportBusy(false);
    }
  };

  const handleDeleteImportedKey = async () => {
    setErr(null);
    setNotice(null);
    const token = helperPairingToken.trim();
    try {
      if (helperPairedReady && token.length >= 16 && selectedHelperKeyId) {
        const res = await fetch(`http://127.0.0.1:${helperPort}/keys/delete`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Dktx-Pairing-Token': token,
          },
          body: JSON.stringify({ id: selectedHelperKeyId }),
        });
        if (!res.ok) {
          const payload = (await res.json().catch(() => null)) as { error?: string } | null;
          throw new Error(
            payload?.error ||
              bi(
                `HVR.exe từ chối hoặc không xóa được khóa (HTTP ${res.status}).`,
                `HVR Helper refused or failed to delete key (HTTP ${res.status}).`,
              ),
          );
        }
        setHelperKeys((prev) => prev.filter((k) => k.id !== selectedHelperKeyId));
        setSelectedHelperKeyId('');
      }
      await deleteImportedSshKey();
      setImportedMeta(null);
      setShowImportForm(false);
      setNotice(bi('Đã xóa khóa SSH đã nhập khỏi thiết bị này.', 'Removed imported SSH key from this device.'));
    } catch (error) {
      setErr(
        error instanceof Error
          ? error
          : new Error(bi('Không xóa được khóa SSH.', 'Failed to remove SSH key.')),
      );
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
        if (clip) sendActiveTerminalInput(clip);
      } catch {
        setNotice(
          bi(
            'Trình duyệt không cho đọc bộ nhớ tạm — hãy chạm giữ vào màn hình lệnh rồi chọn Dán.',
            'Clipboard paste blocked — long-press inside terminal to paste.',
          ),
        );
      }
      termRef.current?.focus();
      return;
    }
    if (ctrlArmedRef.current && seq.length === 1) {
      const upper = seq.toUpperCase().charCodeAt(0);
      sendActiveTerminalInput(String.fromCharCode(upper - 64));
      ctrlArmedRef.current = false;
      setCtrlArmed(false);
    } else {
      sendActiveTerminalInput(seq);
    }
    termRef.current?.focus();
  };

  const handleConfirmAppendDeviceKey = () => {
    if (!deviceIdentity) return;
    const cmd = buildAppendNewKeyCommand(deviceIdentity.publicKeyOpenSsh);
    sendActiveTerminalInput(`${cmd}\r`);
    setConfirmAppendOpen(false);
    setKeySourceMode('device');
    setNotice(
      bi(
        'Đã gửi lệnh thêm Khoá SSH mới của thiết bị này vào ~/.ssh/authorized_keys! Từ lần sau bạn có thể vào bằng khoá thiết bị, không cần file cũ.',
        'Appended this device SSH key to ~/.ssh/authorized_keys! You can use this device key next time without the old key file.',
      ),
    );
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
        markGuideUsed('rdp-phone-guide');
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
            // Optional desktop helper; phone links stay visible.
          }
        }
        return;
      }

      // Linux Path A: If user chose existing key AND stored in Windows Helper DPAPI vault
      const token = helperPairingToken.trim();
      if (keySourceMode === 'existing' && helperPairedReady && token.length >= 16 && selectedHelperKeyId) {
        // Server verifies 2FA step-up, audits, and signs a short-lived ticket with a server-chosen target.
        const helperTicket = await api.createHelperSshTicket(instance.id, proof);
        const helperWsUrl = await buildSignedHelperWsUrl(helperPort, token);
        setStepUpOpen(false);
        sessionRef.current?.close();
        helperWsRef.current?.close();
        setConnectedUsingExisting(true);
        setSshState('connecting');
        setSshStatusMsg(bi('Đang kết nối qua khoá DPAPI trên HVR.exe…', 'Connecting via HVR DPAPI key…'));

        window.setTimeout(() => {
          try {
            fitAddonRef.current?.fit();
          } catch {
            // ignore
          }
          const cols = termRef.current?.cols ?? 80;
          const rows = termRef.current?.rows ?? 24;
          termRef.current?.reset();
          termRef.current?.writeln(
            `\x1b[36m[HVR DPAPI]\x1b[0m Connecting to ${helperTicket.connectInfo.username}@${helperTicket.connectInfo.host}…`,
          );

          const ws = new WebSocket(helperWsUrl);
          ws.binaryType = 'arraybuffer';
          helperWsRef.current = ws;
          ws.onopen = () => {
            // Target comes exclusively from the server-signed ticket — never from the browser.
            ws.send(
              JSON.stringify({
                ticket: helperTicket.ticket,
                keyId: selectedHelperKeyId,
                cols,
                rows,
              }),
            );
            setSshState('connected');
            setSshStatusMsg(bi('Đã kết nối SSH qua khoá DPAPI an toàn.', 'Connected via local DPAPI SSH key.'));
            termRef.current?.focus();
          };
          ws.onmessage = (ev) => {
            if (typeof ev.data === 'string') termRef.current?.write(ev.data);
            else if (ev.data instanceof ArrayBuffer) {
              termRef.current?.write(new TextDecoder().decode(new Uint8Array(ev.data)));
            }
          };
          ws.onerror = () => {
            setSshState('error');
            setErr(new Error('Không kết nối được với HVR Helper trên máy Windows.'));
          };
          ws.onclose = (ev) => {
            helperWsRef.current = null;
            setSshState((p) => (p === 'error' ? p : 'closed'));
            setSshStatusMsg(ev.reason || 'Phiên SSH đã đóng.');
          };
        }, 30);
        return;
      }

      // Linux Path B: Browser SSH2 over 2FA-gated /ws/ssh-tunnel (works on both Phone and PC!)
      const activeIdentity =
        keySourceMode === 'existing'
          ? await unlockImportedSshIdentityAfter2Fa()
          : (deviceIdentity ?? (await getOrCreateDeviceSshIdentity()));
      if (keySourceMode === 'device') setDeviceIdentity(activeIdentity);

      const issued = await api.createSshTicket(instance.id, proof);
      const wsUrl = api.getSshWebSocketUrl(instance.id, issued.ticket, issued.wsPath);

      setStepUpOpen(false);
      sessionRef.current?.close();
      helperWsRef.current?.close();
      setConnectedUsingExisting(keySourceMode === 'existing');
      setSshState('connecting');
      setSshStatusMsg(
        bi('Đang mở đường truyền SSH2 qua mạng riêng…', 'Opening SSH2 tunnel over private mesh…'),
      );

      window.setTimeout(() => {
        try {
          fitAddonRef.current?.fit();
        } catch {
          // ignore
        }
        const cols = termRef.current?.cols ?? 80;
        const rows = termRef.current?.rows ?? 24;
        termRef.current?.reset();
        termRef.current?.writeln(
          `\x1b[36m[HVR SSH2]\x1b[0m ${bi('Đang kết nối tới', 'Connecting to')} ${sshUser}@${privateHost}…`,
        );

        sessionRef.current = connectBrowserSsh2({
          wsUrl,
          username: issued.connectInfo?.username ?? sshUser,
          cols,
          rows,
          sandboxMode: issued.connectInfo?.sandboxMode === true,
          deviceIdentity: activeIdentity,
          onVerifyHostKey: verifyHostKeyWithTofu,
          onPublicKeyRejected: promptOneTimePassword,
          onBannerDetected: (banner) => setSshStatusMsg(`${bi('Phản hồi máy chủ', 'SSH banner')}: ${banner}`),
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
          onData: (chunk) => termRef.current?.write(chunk),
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

  const activeExistingKeyMeta =
    helperPairedReady && selectedHelperKeyId
      ? helperKeys.find((k) => k.id === selectedHelperKeyId) ?? null
      : importedMeta;

  const canLaunchSshNow =
    meshReady &&
    canSsh &&
    sshState !== 'connecting' &&
    (keySourceMode === 'device' || Boolean(activeExistingKeyMeta));

  const rdpGuideFirstTime = !hasGuideBeenUsed('rdp-phone-guide');

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12, minWidth: 0 }}>
      {/* Item 4: Choose OS first, auto-selected with 1-tap "Đổi" link */}
      <OsFirstPicker
        value={selectedOs}
        onChange={handleOsKindChanged}
        autoDetected={true}
      />

      <section className="sm-card">
        <div className="sm-page-head">
          <div style={{ minWidth: 0 }}>
            <strong style={{ fontSize: 16 }}>
              {isWindows
                ? bi('Mở màn hình Windows (RDP)', 'Open Windows Screen (RDP)')
                : bi('Vào máy Linux (SSH2)', 'Enter Linux Shell (SSH2)')}
            </strong>
            <div style={{ marginTop: 6, display: 'flex', flexWrap: 'wrap', gap: 6, alignItems: 'center' }}>
              <span className={meshReady ? 'dktx-badge dktx-badge-ok' : 'dktx-badge dktx-badge-warn'}>
                {meshReady
                  ? bi('● Sẵn sàng qua mạng riêng', '● Ready over Tailscale')
                  : bi('● Chưa bật / chưa gắn Tailscale', '● Tailscale address missing')}
              </span>
              {privateHost && <span className="dktx-badge dktx-badge-neutral">{privateHost}</span>}
              {!isWindows && (
                <span className="dktx-badge dktx-badge-info">User: {sshUser}</span>
              )}
            </div>
          </div>
          <HelpButton open={helpOpen} onToggle={() => setHelpOpen((v) => !v)} />
        </div>

        <HelpBox
          open={helpOpen}
          viText={
            isWindows
              ? 'Sau khi xác nhận mã 2FA, bạn mở thẳng app Windows App trên điện thoại hoặc tải file .rdp sạch (không bao giờ lưu mật khẩu).'
              : 'Trên Linux, bạn dùng Khoá SSH (khác Khoá API Oracle). Bạn có thể tạo khoá mới ngay trên thiết bị hoặc nhập file .key cũ mà Oracle đã cho tải lúc tạo máy.'
          }
          enText={
            isWindows
              ? 'After 2FA step-up, launch Microsoft Windows App directly via rdp:// or download a credential-less .rdp file over Tailscale.'
              : 'Linux uses an SSH key (different from the Oracle API key). Generate a device-bound key or import your existing Oracle .key file encrypted on this device.'
          }
        />

        {err ? <PlainErrorAlert error={err} onRetry={() => setErr(null)} /> : null}
        {notice && <div className="sm-safe-note">✓ {notice}</div>}

        {!meshReady && (
          <div className="sm-impact-box">
            ⚠{' '}
            {bi(
              'Máy này chưa có địa chỉ Tailscale hoặc IP mạng riêng. Hãy vào Thiết lập -> Quét máy qua Tailscale trước khi kết nối.',
              'No Tailscale or private-mesh address is recorded for this machine yet. Run Discovery in Setup first.',
            )}
          </div>
        )}

        {meshReady && isWindows && onlyVcnPrivateIp && (
          <div className="sm-impact-box">
            ⚠{' '}
            {bi(
              `Máy Windows này hiện chỉ có IP nội bộ Oracle (${instance.privateIp}) và chưa có IP Tailscale (100.x). Hãy cài/đăng nhập Tailscale trên VPS Windows rồi quét lại để mở Remote Desktop từ máy nhà.`,
              `This Windows VPS currently has only an OCI VCN IP (${instance.privateIp}) without a Tailscale (100.x) address. Install/sign in to Tailscale on the VPS and re-scan so RDP works from your PC.`,
            )}
          </div>
        )}

        {/* Strictly either Windows OR Linux steps — never side by side */}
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

            {helperMsg && <div className="sm-safe-note">💻 {helperMsg}</div>}

            {rdpResult && (
              <div className="sm-power-box">
                <strong style={{ fontSize: 14 }}>
                  📱 {bi('Mở trên điện thoại (Windows App)', 'Open on Phone (Windows App)')}
                </strong>
                <div className="sm-btn-grid-2">
                  <a href={rdpResult.rdpUri} className="sm-btn sm-btn-primary">
                    ▶ {bi('Mở Windows App', 'Launch App')}
                  </a>
                  <button type="button" className="sm-btn" onClick={handleDownloadRdp}>
                    ⬇ {bi('Tải file .rdp', 'Download .rdp')}
                  </button>
                </div>
                <CollapsibleBlock
                  storageKey={`rdp-phone-guide-${instance.id}`}
                  summary={bi('Hướng dẫn 3 bước mở Windows App', '3-step Windows App guide')}
                  defaultExpanded={rdpGuideFirstTime}
                >
                  <ol className="sm-checklist">
                    <li>
                      {bi(
                        'Cài ứng dụng "Windows App" (Microsoft) từ App Store / CH Play.',
                        'Install Microsoft "Windows App" from App Store / Play Store.',
                      )}
                    </li>
                    <li>
                      {bi(
                        'Bật công tắc Tailscale sang màu xanh trên điện thoại.',
                        'Turn on Tailscale (green switch).',
                      )}
                    </li>
                    <li>
                      {bi(
                        `Bấm "Mở Windows App" hoặc mở file .rdp rồi nhập mật khẩu user "${rdpResult.intent.username}" trong app (dktx không lưu mật khẩu).`,
                        `Tap "Launch App" or open the .rdp file, then enter Windows credentials for "${rdpResult.intent.username}" inside Windows App.`,
                      )}
                    </li>
                  </ol>
                </CollapsibleBlock>
              </div>
            )}
          </>
        ) : (
          <>
            {/* Linux user override (for Ubuntu / Linux khác / custom user) */}
            <CollapsibleBlock
              storageKey={`ssh-user-${instance.id}`}
              summary={bi(`Tài khoản Linux đang dùng: ${sshUser}`, `Linux username: ${sshUser}`)}
              defaultExpanded={false}
            >
              <div className="dktx-field">
                <label className="dktx-label" htmlFor="sm-ssh-user">
                  {bi(
                    'Tên đăng nhập Linux (Ubuntu mặc định là ubuntu, Oracle Linux là opc):',
                    'Linux SSH username (ubuntu for Ubuntu, opc for Oracle Linux):',
                  )}
                </label>
                <div style={{ display: 'flex', gap: 6 }}>
                  <input
                    id="sm-ssh-user"
                    className="dktx-input dktx-mono"
                    value={sshUser}
                    onChange={(e) => setCustomSshUser(e.target.value)}
                  />
                  <button
                    type="button"
                    className="sm-chip-btn"
                    onClick={() => setCustomSshUser('ubuntu')}
                  >
                    ubuntu
                  </button>
                  <button
                    type="button"
                    className="sm-chip-btn"
                    onClick={() => setCustomSshUser('opc')}
                  >
                    opc
                  </button>
                </div>
              </div>
            </CollapsibleBlock>

            {/* Primary Connect CTA */}
            <button
              type="button"
              className="sm-btn sm-btn-primary"
              disabled={!canLaunchSshNow}
              onClick={() => {
                setStepUpError(null);
                setStepUpOpen(true);
              }}
            >
              💻{' '}
              {sshState === 'connecting'
                ? bi('Đang kết nối SSH2…', 'Connecting SSH2…')
                : keySourceMode === 'existing'
                  ? bi('Mở cửa sổ lệnh bằng khóa có sẵn (2FA)', 'Open Shell with Imported Key (2FA)')
                  : sshState === 'connected'
                    ? bi('Mở phiên lệnh mới (SSH2)', 'Reconnect SSH2')
                    : bi('Mở cửa sổ lệnh (SSH2 qua mạng riêng)', 'Open SSH2 Shell (Private Mesh)')}
            </button>

            {keySourceMode === 'existing' && !activeExistingKeyMeta && (
              <div className="sm-impact-box">
                🗝{' '}
                {bi(
                  'Hãy chọn hoặc dán file Khoá SSH cũ bên dưới trước khi mở cửa sổ lệnh.',
                  'Import or paste your existing SSH key file below before opening the shell.',
                )}
              </div>
            )}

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
                <pre className="sm-code-box">{hostPrompt.info.fingerprintSha256}</pre>
                <div className="sm-btn-grid-2">
                  <button
                    type="button"
                    className="sm-btn sm-btn-primary"
                    onClick={() => {
                      const prompt = hostPrompt;
                      setHostPrompt(null);
                      writePinnedSshHostKey(getSafeStorage(), instance.id, privateHost, sshPort, prompt.info);
                      prompt.resolve(true);
                    }}
                  >
                    ✓ {bi('Tin cậy & lưu lại', 'Trust & Pin')}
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
                    'Có thể có máy giả mạo, hoặc bạn vừa cài lại mới hệ điều hành VPS. Nếu không chắc, hãy ngắt kết nối ngay.',
                    'Another host may be impersonating your server, or the VPS was reinstalled. Disconnect unless expected.',
                  )}
                </p>
                <pre className="sm-code-box">
                  {`${bi('Đã lưu', 'Pinned')}: ${hostPrompt.pinned.fingerprintSha256}\n${bi('Vừa nhận', 'Received')}: ${hostPrompt.received.fingerprintSha256}`}
                </pre>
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
                      writePinnedSshHostKey(getSafeStorage(), instance.id, privateHost, sshPort, prompt.received);
                      prompt.resolve(true);
                    }}
                  >
                    {bi('Cập nhật dấu vân tay mới', 'Accept New Key')}
                  </button>
                </div>
              </div>
            )}

            {/* One-shot password prompt ONLY if publickey rejected */}
            {passwordPrompt && (
              <div className="sm-card" style={{ borderColor: '#f59e0b' }}>
                <strong style={{ fontSize: 14.5 }}>
                  🔑 {bi('VPS chưa nhận khóa vừa dùng', 'VPS did not accept this SSH key yet')}
                </strong>
                <SafeSecretInput
                  label={bi('Mật khẩu SSH tạm (1 lần, không lưu)', 'One-time SSH password (RAM only)')}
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

            {/* Interactive xterm + Phone Touch Keybar + "Thêm khoá mới vào máy" once connected with existing key */}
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

                {/* Item 3 Migration CTA: once connected via old/existing key, append this device key */}
                {sshState === 'connected' && connectedUsingExisting && deviceIdentity && (
                  <div className="sm-safe-note" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                    {!confirmAppendOpen ? (
                      <>
                        <div>
                          <strong>🔑 {bi('Đã vào bằng khóa cũ!', 'Connected with existing key!')}</strong>{' '}
                          {bi(
                            'Bạn có thể thêm luôn khóa mới của thiết bị này vào VPS để lần sau không cần file khóa cũ.',
                            'Append this device key now so next logins work without carrying the old key file.',
                          )}
                        </div>
                        <button
                          type="button"
                          className="sm-btn sm-btn-primary"
                          onClick={() => setConfirmAppendOpen(true)}
                        >
                          🔑 {bi('Thêm khoá mới vào máy', 'Add new device key to VPS')}
                        </button>
                      </>
                    ) : (
                      <>
                        <strong>{bi('Xác nhận gắn khoá mới của thiết bị này?', 'Confirm appending new device key?')}</strong>
                        <div style={{ fontSize: 12, overflowWrap: 'anywhere' }}>
                          {deviceIdentity.algorithm} · {deviceIdentity.fingerprintSha256}
                        </div>
                        <div className="sm-btn-grid-2">
                          <button
                            type="button"
                            className="sm-btn sm-btn-primary"
                            onClick={handleConfirmAppendDeviceKey}
                          >
                            ✓ {bi('Xác nhận thêm khoá', 'Confirm Add')}
                          </button>
                          <button
                            type="button"
                            className="sm-btn"
                            onClick={() => setConfirmAppendOpen(false)}
                          >
                            {bi('Để sau', 'Not now')}
                          </button>
                        </div>
                      </>
                    )}
                  </div>
                )}

                {sshState === 'connected' && (
                  <button
                    type="button"
                    className="sm-btn sm-btn-danger"
                    onClick={() => {
                      sessionRef.current?.close();
                      helperWsRef.current?.close();
                      setSshState('closed');
                    }}
                  >
                    ⏹ {bi('Ngắt kết nối SSH', 'Disconnect')}
                  </button>
                )}
              </div>
            )}

            {meshReady && (
              <a href={sshAppUri} className="sm-btn">
                📱 {bi('Mở bằng ứng dụng SSH', 'Open in external SSH App')}
              </a>
            )}
          </>
        )}
      </section>

      {/* Item 2 & 3: Distinct Emerald/Cyan SSH Key card ("Khoá SSH (để vào máy Linux)") */}
      {!isWindows && (
        <section className="sm-card" style={{ borderColor: 'rgba(16, 185, 129, 0.42)' }}>
          <div className="sm-key-ssh-card">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
              <strong style={{ fontSize: 14.5, color: '#a7f3d0' }}>
                🔐 {bi('Khoá SSH (để vào máy Linux)', '🔐 SSH Key (to log into Linux)')}
              </strong>
              <span className="dktx-badge dktx-badge-ok" style={{ whiteSpace: 'nowrap', flexShrink: 0 }}>
                {bi('Chỉ trên thiết bị', 'Device-only')}
              </span>
            </div>
            <div className="dktx-hint" style={{ color: '#cbd5e1' }}>
              {bi(
                'Dùng để đăng nhập vào cửa sổ lệnh Linux (khác với Khoá API Oracle lúc thêm tài khoản).',
                'Used only to enter your Linux shell (separate from the Oracle API key).',
              )}
            </div>
          </div>

          <div className="sm-btn-grid-2">
            <button
              type="button"
              className={`sm-chip-btn${keySourceMode === 'device' ? ' active' : ''}`}
              style={{ width: '100%' }}
              onClick={() => setKeySourceMode('device')}
            >
              ✨ {bi('Tạo khoá mới trên thiết bị này', 'New key on this device')}
            </button>
            <button
              type="button"
              className={`sm-chip-btn${keySourceMode === 'existing' ? ' active' : ''}`}
              style={{ width: '100%' }}
              onClick={() => setKeySourceMode('existing')}
            >
              🗝 {bi('Dùng khoá SSH có sẵn', 'Use existing SSH key')}
            </button>
          </div>

          {keySourceMode === 'device' ? (
            deviceIdentity && (
              <>
                <div className="sm-btn-grid-2">
                  <button
                    type="button"
                    className="sm-btn"
                    onClick={() =>
                      void handleCopyText(
                        authInstallCommand,
                        bi(
                          'Đã chép lệnh thêm Khoá SSH — dán vào VPS một lần.',
                          'Copied SSH key command — run once on VPS.',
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

                {/* Item 1: Fingerprint & full key/command collapsed by default */}
                <CollapsibleBlock
                  storageKey={`ssh-device-key-${instance.id}`}
                  summary={bi('Chi tiết dấu vân tay & lệnh cài khóa', 'Fingerprint & key install command')}
                  badgeText={deviceIdentity.algorithm}
                  defaultExpanded={false}
                >
                  <div style={{ fontSize: 12, overflowWrap: 'anywhere', wordBreak: 'break-word' }}>
                    <strong>Fingerprint:</strong> {deviceIdentity.fingerprintSha256}
                  </div>
                  <pre className="sm-code-box">{authInstallCommand}</pre>
                </CollapsibleBlock>
              </>
            )
          ) : (
            <>
              <div className="sm-help-box" style={{ padding: '9px 11px' }}>
                💡{' '}
                {bi(
                  'Khóa có sẵn là file .key / .pem mà Oracle cho bạn tải về lúc mới tạo máy trên Oracle Cloud.',
                  'This is the private .key / .pem file Oracle had you download when creating the VM.',
                )}
              </div>

              {activeExistingKeyMeta && !showImportForm ? (
                <div className="sm-power-box">
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                    <strong style={{ fontSize: 13.5 }}>✓ {activeExistingKeyMeta.label}</strong>
                    <span className="dktx-badge dktx-badge-ok" style={{ whiteSpace: 'nowrap' }}>
                      {helperPairedReady && selectedHelperKeyId
                        ? 'HVR DPAPI Vault'
                        : bi('WebCrypto · Mở bằng 2FA', 'WebCrypto · 2FA')}
                    </span>
                  </div>
                  <div className="dktx-hint" style={{ overflowWrap: 'anywhere', wordBreak: 'break-word' }}>
                    {activeExistingKeyMeta.algorithm} · {activeExistingKeyMeta.fingerprintSha256}
                  </div>
                  <div className="sm-btn-grid-2">
                    <button
                      type="button"
                      className="sm-btn"
                      onClick={() => setShowImportForm(true)}
                    >
                      {bi('Đổi sang khóa khác', 'Replace key')}
                    </button>
                    <button
                      type="button"
                      className="sm-btn sm-btn-danger"
                      onClick={() => void handleDeleteImportedKey()}
                    >
                      🗑 {bi('Xóa khóa đã nhập', 'Delete key')}
                    </button>
                  </div>
                </div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                  {importErr && (
                    <div className="sm-plain-alert">
                      <p className="sm-plain-alert-desc">{importErr}</p>
                    </div>
                  )}

                  <input
                    ref={fileInputRef}
                    type="file"
                    accept=".key,.pem,.txt,*"
                    style={{ display: 'none' }}
                    onChange={(e) => void handleFilePick(e.target.files?.[0])}
                  />

                  <div className="sm-btn-grid-2">
                    <button
                      type="button"
                      className="sm-btn"
                      onClick={() => fileInputRef.current?.click()}
                    >
                      📂 {bi('Chọn file .key / .pem', 'Pick .key / .pem file')}
                    </button>
                    {activeExistingKeyMeta && (
                      <button
                        type="button"
                        className="sm-btn"
                        onClick={() => {
                          setShowImportForm(false);
                          setImportKeyText('');
                          setImportPassphrase('');
                          setImportErr(null);
                        }}
                      >
                        {bi('Hủy', 'Cancel')}
                      </button>
                    )}
                  </div>

                  <div className="dktx-field">
                    <label className="dktx-label" htmlFor="sm-import-key-label">
                      {bi('Tên gợi nhớ cho khóa:', 'Key label:')}
                    </label>
                    <input
                      id="sm-import-key-label"
                      className="dktx-input"
                      value={importLabel}
                      onChange={(e) => setImportLabel(e.target.value)}
                      placeholder="Oracle SSH Key"
                    />
                  </div>

                  <div className="dktx-field">
                    <label className="dktx-label" htmlFor="sm-import-key-text">
                      {bi('Hoặc dán nội dung khóa SSH vào đây (chỉ lưu mã hóa trên máy này):', 'Or paste private SSH key (stored encrypted on this device only):')}
                    </label>
                    <textarea
                      id="sm-import-key-text"
                      className="dktx-input dktx-mono"
                      rows={4}
                      value={importKeyText}
                      onChange={(e) => setImportKeyText(e.target.value)}
                      placeholder={bi('Dán nội dung tệp khóa .key / .pem tại đây…', 'Paste your .key / .pem content here…')}
                      autoComplete="off"
                      spellCheck={false}
                    />
                  </div>

                  <SafeSecretInput
                    label={bi('Mật khẩu của khóa (bỏ trống nếu file .key không đặt mật khẩu)', 'Key passphrase (leave empty if unencrypted)')}
                    value={importPassphrase}
                    onChange={setImportPassphrase}
                    placeholder={bi('Nhập passphrase nếu có…', 'Enter passphrase if set…')}
                  />

                  <button
                    type="button"
                    className="sm-btn sm-btn-primary"
                    disabled={importBusy || !importKeyText.trim()}
                    onClick={() => void handleSaveImportedKey()}
                  >
                    🔒{' '}
                    {importBusy
                      ? bi('Đang mã hóa khóa…', 'Encrypting…')
                      : helperPairedReady
                        ? bi('Lưu vào HVR DPAPI Vault', 'Save to HVR DPAPI Vault')
                        : bi('Mã hóa & Lưu trên thiết bị (2FA)', 'Encrypt & Lock on Device (2FA)')}
                  </button>

                  <CollapsibleBlock
                    storageKey="ssh-supported-formats"
                    summary={bi('Các loại khóa SSH hỗ trợ & bảo mật', 'Supported SSH key formats')}
                    defaultExpanded={false}
                  >
                    <p className="sm-page-desc" style={{ margin: 0 }}>
                      {bi(SUPPORTED_SSH_KEY_TYPES_SUMMARY_VI, SUPPORTED_SSH_KEY_TYPES_SUMMARY_EN)}
                    </p>
                  </CollapsibleBlock>
                </div>
              )}
            </>
          )}
        </section>
      )}

      <StepUpDialog
        open={stepUpOpen}
        title={
          isWindows
            ? bi(`Mở màn hình Windows: ${instance.displayName}`, `Open Windows RDP: ${instance.displayName}`)
            : bi(`Vào máy Linux: ${instance.displayName}`, `Open SSH2 Shell: ${instance.displayName}`)
        }
        description={
          isWindows
            ? bi(
                'Nhập mã 2FA để tạo liên kết mở màn hình qua mạng riêng (không lưu mật khẩu Windows).',
                'Verify 2FA to generate a private-mesh RDP launch link (never stores passwords).',
              )
            : keySourceMode === 'existing'
              ? bi(
                  'Nhập mã 2FA để mở khóa SSH đã mã hóa trên thiết bị và cấp vé kết nối 1 lần (60 giây).',
                  'Verify 2FA to unlock your on-device encrypted SSH key and issue a single-use 60s ticket.',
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
