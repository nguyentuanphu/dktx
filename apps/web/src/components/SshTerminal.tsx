import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import '@xterm/xterm/css/xterm.css';
import {
  canPerform,
  isPrivateMeshHost,
  type HelperKeyMetadata,
  type StepUpProof,
  type UserProfile,
  type VpsInstance,
} from '@dktx/shared';
import { ApiError, api, type HelperBridge } from '../api/client';
import { SafeSecretInput } from './SafeSecretInput';
import { StepUpDialog } from './StepUpDialog';

export type SshTerminalMode = 'helper' | 'server';

export type SshConnectionState =
  | 'disconnected'
  | 'connecting'
  | 'connected_helper'
  | 'connected_server'
  | 'error';

export interface SshTerminalProps {
  instance: VpsInstance;
  user: UserProfile;
  helperBridge?: HelperBridge;
  /** Optional shared helper port state managed by parent InstanceDetailPage. */
  helperPort?: number;
  onHelperPortChange?: (port: number) => void;
  /** Optional shared helper pairing token (browser-only, never sent to dktx server). */
  helperPairingToken?: string;
  onHelperPairingTokenChange?: (token: string) => void;
}

const DEFAULT_HELPER_PORT = 47390;

function resolvePreferredSshHost(instance: VpsInstance): string {
  const candidates = [
    instance.tailscaleIp,
    instance.tailscaleHostname,
    instance.privateIp,
  ];
  for (const candidate of candidates) {
    if (candidate && isPrivateMeshHost(candidate, true)) {
      return candidate;
    }
  }
  return instance.tailscaleIp ?? instance.tailscaleHostname ?? instance.privateIp ?? '';
}

function generateNonceHex(byteLength = 12): string {
  const bytes = new Uint8Array(byteLength);
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i += 1) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

async function computeHelperWsSignatureHex(
  pairingToken: string,
  path: string,
  timestampUnixSeconds: number,
  nonce: string,
): Promise<string> {
  if (typeof crypto === 'undefined' || !crypto.subtle) {
    throw new Error('Web Crypto API is unavailable in this browser context.');
  }
  const encoder = new TextEncoder();
  const keyBytes = encoder.encode(pairingToken.trim());
  const canonical = `${timestampUnixSeconds}\nWS\n${path}\n${nonce.trim()}`;
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const signature = await crypto.subtle.sign('HMAC', cryptoKey, encoder.encode(canonical));
  return Array.from(new Uint8Array(signature), (b) => b.toString(16).padStart(2, '0')).join('');
}

function buildServerTunnelUrl(instanceId: string, ticket: string, wsPath?: string): string {
  if (wsPath && wsPath.trim().length > 0) {
    const cleanPath = wsPath.trim();
    const pathWithTicket = cleanPath.includes('ticket=')
      ? cleanPath
      : `${cleanPath}${cleanPath.includes('?') ? '&' : '?'}ticket=${encodeURIComponent(ticket)}`;
    return api.getSshWebSocketUrl(instanceId, ticket, pathWithTicket);
  }
  return api.getSshWebSocketUrl(
    instanceId,
    ticket,
    `/ws/ssh-tunnel?ticket=${encodeURIComponent(ticket)}`,
  );
}

/**
 * Interactive browser SSH terminal powered by `@xterm/xterm` and `@xterm/addon-fit`.
 * Supports zero-server-key Windows Helper Local Key Mode (`ws://127.0.0.1:<port>/ws/ssh`),
 * Server Authorized Tunnel / Sandbox Mode (`POST /api/instances/:id/ssh-ticket`),
 * and native mobile `ssh://` client links.
 */
export function SshTerminal({
  instance,
  user,
  helperBridge,
  helperPort: controlledPort,
  onHelperPortChange,
  helperPairingToken: controlledToken,
  onHelperPairingTokenChange,
}: SshTerminalProps) {
  const terminalHostRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<Terminal | null>(null);
  const fitAddonRef = useRef<FitAddon | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const modeRef = useRef<SshTerminalMode>('helper');

  const [mode, setMode] = useState<SshTerminalMode>('helper');
  const [connState, setConnState] = useState<SshConnectionState>('disconnected');
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [rawTunnelBannerHint, setRawTunnelBannerHint] = useState(false);

  const [localPort, setLocalPort] = useState<number>(controlledPort ?? DEFAULT_HELPER_PORT);
  const [localPairingToken, setLocalPairingToken] = useState<string>(controlledToken ?? '');
  const activePort = controlledPort ?? localPort;
  const activePairingToken = controlledToken ?? localPairingToken;

  const setHelperPort = (port: number) => {
    if (onHelperPortChange) {
      onHelperPortChange(port);
    } else {
      setLocalPort(port);
    }
  };

  const setHelperPairingToken = (token: string) => {
    if (onHelperPairingTokenChange) {
      onHelperPairingTokenChange(token);
    } else {
      setLocalPairingToken(token);
    }
  };

  const [sshHost, setSshHost] = useState<string>(() => resolvePreferredSshHost(instance));
  const [sshPort, setSshPort] = useState<number>(instance.sshPort || 22);
  const [sshUsername, setSshUsername] = useState<string>(instance.sshUsername || 'ubuntu');

  const [helperKeys, setHelperKeys] = useState<HelperKeyMetadata[]>([]);
  const [selectedKeyId, setSelectedKeyId] = useState<string>('');
  const [ephemeralSecret, setEphemeralSecret] = useState<string>('');
  const [helperProbeInfo, setHelperProbeInfo] = useState<string | null>(null);
  const [loadingKeys, setLoadingKeys] = useState(false);

  const [stepUpOpen, setStepUpOpen] = useState(false);
  const [stepUpBusy, setStepUpBusy] = useState(false);
  const [stepUpError, setStepUpError] = useState<string | null>(null);
  const [requiresTypedTarget, setRequiresTypedTarget] = useState(false);
  const [copiedCli, setCopiedCli] = useState(false);

  const canSsh = canPerform(user.role, 'instance:ssh');

  useEffect(() => {
    setSshHost(resolvePreferredSshHost(instance));
    setSshPort(instance.sshPort || 22);
    setSshUsername(instance.sshUsername || 'ubuntu');
  }, [instance]);

  useEffect(() => {
    modeRef.current = mode;
  }, [mode]);

  const disconnectSocket = useCallback((notice?: string) => {
    const ws = wsRef.current;
    wsRef.current = null;
    if (ws) {
      try {
        if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
          ws.close(1000, 'User disconnected');
        }
      } catch {
        // Ignore socket teardown errors.
      }
    }
    setConnState('disconnected');
    if (notice) {
      setStatusMessage(notice);
      termRef.current?.writeln(`\r\n\x1b[33m[disconnected] ${notice}\x1b[0m`);
    }
  }, []);

  useEffect(() => {
    const container = terminalHostRef.current;
    if (!container) return;

    const term = new Terminal({
      cursorBlink: true,
      fontSize: 13,
      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
      scrollback: 2500,
      convertEol: false,
      theme: {
        background: '#04070d',
        foreground: '#e2e8f0',
        cursor: '#38bdf8',
        selectionBackground: 'rgba(56, 189, 248, 0.28)',
      },
    });
    const fitAddon = new FitAddon();
    term.loadAddon(fitAddon);
    term.open(container);
    try {
      fitAddon.fit();
    } catch {
      // Container may initially be hidden or zero-sized.
    }

    term.writeln('\x1b[36m[dktx SSH]\x1b[0m Terminal ready. Keys never touch the dktx server.');
    term.writeln(
      '\x1b[90mChoose "Windows Helper Local Key Mode" (DPAPI / local vault) or "Server Authorized Tunnel / Sandbox".\x1b[0m',
    );

    const dataDisposable = term.onData((data) => {
      const ws = wsRef.current;
      if (!ws || ws.readyState !== WebSocket.OPEN) return;
      if (modeRef.current === 'helper') {
        ws.send(JSON.stringify({ type: 'input', data }));
      } else {
        ws.send(data);
      }
    });

    const resizeDisposable = term.onResize(({ cols, rows }) => {
      const ws = wsRef.current;
      if (!ws || ws.readyState !== WebSocket.OPEN) return;
      if (modeRef.current === 'helper') {
        ws.send(JSON.stringify({ type: 'resize', cols, rows }));
      }
    });

    const handleFit = () => {
      try {
        fitAddon.fit();
      } catch {
        // Ignore fit error when panel is collapsed.
      }
    };

    const resizeObserver =
      typeof ResizeObserver !== 'undefined' ? new ResizeObserver(handleFit) : null;
    resizeObserver?.observe(container);
    window.addEventListener('resize', handleFit);

    termRef.current = term;
    fitAddonRef.current = fitAddon;

    return () => {
      window.removeEventListener('resize', handleFit);
      resizeObserver?.disconnect();
      dataDisposable.dispose();
      resizeDisposable.dispose();
      if (wsRef.current) {
        try {
          wsRef.current.close(1000, 'Terminal unmounted');
        } catch {
          // Ignore close error on unmount.
        }
        wsRef.current = null;
      }
      fitAddon.dispose();
      term.dispose();
      termRef.current = null;
      fitAddonRef.current = null;
    };
  }, []);

  const writeIncomingFrame = useCallback((payload: unknown, activeMode: SshTerminalMode) => {
    const term = termRef.current;
    if (!term) return;

    if (typeof payload === 'string') {
      if (activeMode === 'helper' && payload.startsWith('{')) {
        try {
          const parsed = JSON.parse(payload) as { type?: string; message?: string };
          if (parsed.type === 'error' && parsed.message) {
            setError(parsed.message);
            term.writeln(`\r\n\x1b[31m[helper error] ${parsed.message}\x1b[0m`);
            return;
          }
        } catch {
          // Plain text terminal output that starts with '{'
        }
      }
      if (activeMode === 'server' && payload.startsWith('SSH-2.0-')) {
        setRawTunnelBannerHint(true);
      }
      term.write(payload);
      return;
    }

    if (payload instanceof ArrayBuffer) {
      const bytes = new Uint8Array(payload);
      if (activeMode === 'server') {
        const preview = new TextDecoder().decode(bytes.slice(0, 16));
        if (preview.startsWith('SSH-2.0-')) {
          setRawTunnelBannerHint(true);
        }
      }
      term.write(bytes);
      return;
    }

    if (payload instanceof Blob) {
      void payload.arrayBuffer().then((buf) => {
        const bytes = new Uint8Array(buf);
        if (activeMode === 'server') {
          const preview = new TextDecoder().decode(bytes.slice(0, 16));
          if (preview.startsWith('SSH-2.0-')) {
            setRawTunnelBannerHint(true);
          }
        }
        termRef.current?.write(bytes);
      });
    }
  }, []);

  const handleLoadHelperKeys = async () => {
    setError(null);
    setHelperProbeInfo(null);
    setLoadingKeys(true);
    const base = `http://127.0.0.1:${activePort}`;

    try {
      const healthRes = await fetch(`${base}/health`);
      if (!healthRes.ok) {
        throw new Error(`Windows Helper /health returned HTTP ${healthRes.status}`);
      }
      const healthJson = (await healthRes.json()) as {
        deviceName?: string;
        version?: string;
        tailscaleIp?: string | null;
      };

      const token = activePairingToken.trim();
      if (!token) {
        setHelperProbeInfo(
          `Helper reachable on 127.0.0.1:${activePort} (${healthJson.deviceName ?? 'Windows'}, v${healthJson.version ?? '0.1.0'}). Enter your Pairing Token from the tray app to load DPAPI SSH keys.`,
        );
        return;
      }

      const keysRes = await fetch(`${base}/keys`, {
        headers: {
          'X-Dktx-Pairing-Token': token,
        },
      });
      if (!keysRes.ok) {
        if (keysRes.status === 401) {
          throw new Error('Windows Helper rejected the pairing token (HTTP 401).');
        }
        throw new Error(`Windows Helper /keys returned HTTP ${keysRes.status}`);
      }
      const keysBody = (await keysRes.json()) as { keys?: HelperKeyMetadata[] };
      const keys = Array.isArray(keysBody.keys) ? keysBody.keys : [];
      setHelperKeys(keys);
      if (keys.length > 0 && !selectedKeyId) {
        setSelectedKeyId(keys[0].id);
      }
      setHelperProbeInfo(
        `Connected to helper "${healthJson.deviceName ?? 'Windows'}" on port ${activePort} — ${keys.length} DPAPI SSH key(s) available.`,
      );
    } catch (err) {
      if (helperBridge && activePort === DEFAULT_HELPER_PORT) {
        try {
          const fallbackKeys = await helperBridge.listKeys();
          setHelperKeys(fallbackKeys);
          if (fallbackKeys.length > 0 && !selectedKeyId) {
            setSelectedKeyId(fallbackKeys[0].id);
          }
          setHelperProbeInfo(`Loaded ${fallbackKeys.length} key(s) via helper bridge.`);
          return;
        } catch {
          // Fall through to detailed error message below.
        }
      }
      setError(
        err instanceof Error
          ? `${err.message} (Verify Windows Helper is running on 127.0.0.1:${activePort} and origin is allowlisted.)`
          : 'Unable to reach Windows Helper on loopback.',
      );
    } finally {
      setLoadingKeys(false);
    }
  };

  const handleConnectHelper = () => {
    setError(null);
    setStatusMessage(null);
    setRawTunnelBannerHint(false);

    if (!canSsh) {
      setError('Operator or Administrator role is required to open SSH sessions.');
      return;
    }

    const token = activePairingToken.trim();
    if (token.length < 16) {
      setError('Enter the Windows Helper pairing token (min 16 characters) from your tray app before connecting.');
      return;
    }
    if (!selectedKeyId && !ephemeralSecret) {
      setError('Select a DPAPI vault SSH key from Windows Helper or enter a one-time passphrase/password.');
      return;
    }

    setStepUpError(null);
    setRequiresTypedTarget(false);
    setMode('helper');
    modeRef.current = 'helper';
    setStepUpOpen(true);
  };

  const executeHelperConnectWithStepUp = async (proof: StepUpProof) => {
    setStepUpBusy(true);
    setStepUpError(null);
    setError(null);

    try {
      const helperTicket = await api.createHelperSshTicket(instance.id, proof);
      const token = activePairingToken.trim();
      setStepUpOpen(false);

      disconnectSocket();
      setConnState('connecting');
      setMode('helper');
      modeRef.current = 'helper';

      fitAddonRef.current?.fit();
      const cols = termRef.current?.cols ?? 120;
      const rows = termRef.current?.rows ?? 36;
      const ts = Math.floor(Date.now() / 1000);
      const nonce = generateNonceHex();
      const wsPath = '/ws/ssh';
      const sig = await computeHelperWsSignatureHex(token, wsPath, ts, nonce);
      const wsUrl = `ws://127.0.0.1:${activePort}${wsPath}?ts=${ts}&nonce=${encodeURIComponent(nonce)}&sig=${encodeURIComponent(sig)}`;

      termRef.current?.writeln(
        `\r\n\x1b[36m[helper]\x1b[0m Connecting via Windows Helper (127.0.0.1:${activePort}) to ${helperTicket.connectInfo.username}@${helperTicket.connectInfo.host}:${helperTicket.connectInfo.port}...`,
      );

      const ws = new WebSocket(wsUrl);
      ws.binaryType = 'arraybuffer';
      wsRef.current = ws;

      const secretToSend = ephemeralSecret || undefined;
      setEphemeralSecret('');

      ws.onopen = () => {
        if (wsRef.current !== ws) return;
        ws.send(
          JSON.stringify({
            ticket: helperTicket.ticket,
            keyId: selectedKeyId || undefined,
            cols,
            rows,
            ...(secretToSend ? { password: secretToSend } : {}),
          }),
        );
        setConnState('connected_helper');
        setStatusMessage(
          `Windows Helper PTY active (${helperTicket.connectInfo.username}@${helperTicket.connectInfo.host}:${helperTicket.connectInfo.port}).`,
        );
        termRef.current?.focus();
      };

      ws.onmessage = (event) => {
        writeIncomingFrame(event.data, 'helper');
      };

      ws.onerror = () => {
        setConnState('error');
        setError(
          `WebSocket error connecting to Windows Helper at 127.0.0.1:${activePort}. Check pairing token, origin allowlist, or tray consent dialog.`,
        );
      };

      ws.onclose = (event) => {
        if (wsRef.current === ws) {
          wsRef.current = null;
        }
        setConnState((prev) => (prev === 'error' ? 'error' : 'disconnected'));
        const reason = event.reason ? ` (${event.reason})` : '';
        termRef.current?.writeln(`\r\n\x1b[90m[helper closed: code ${event.code}${reason}]\x1b[0m`);
      };
    } catch (err) {
      if (
        err instanceof ApiError &&
        (err.requiresTypedConfirmation || /typed|confirm/i.test(err.message))
      ) {
        setRequiresTypedTarget(true);
      }
      setConnState('disconnected');
      setStepUpError(err instanceof Error ? err.message : 'Failed to issue Windows Helper SSH ticket.');
    } finally {
      setStepUpBusy(false);
    }
  };

  const handleConnectServerTunnel = async (proof: StepUpProof) => {
    setStepUpBusy(true);
    setStepUpError(null);
    setError(null);
    setRawTunnelBannerHint(false);

    try {
      const ticketRes = await api.createSshTicket(instance.id, proof);
      setStepUpOpen(false);
      setRequiresTypedTarget(false);

      disconnectSocket();
      setConnState('connecting');
      setMode('server');
      modeRef.current = 'server';

      const wsUrl = buildServerTunnelUrl(instance.id, ticketRes.ticket, ticketRes.wsPath);
      termRef.current?.writeln(
        `\r\n\x1b[36m[server tunnel]\x1b[0m Opening single-use authorized WebSocket (${ticketRes.wsPath})...`,
      );

      const ws = new WebSocket(wsUrl);
      ws.binaryType = 'arraybuffer';
      wsRef.current = ws;

      ws.onopen = () => {
        if (wsRef.current !== ws) return;
        setConnState('connected_server');
        setStatusMessage(
          `Authorized server tunnel connected (ticket expires ${new Date(ticketRes.expiresAt).toLocaleTimeString()}).`,
        );
        fitAddonRef.current?.fit();
        termRef.current?.focus();
      };

      ws.onmessage = (event) => {
        writeIncomingFrame(event.data, 'server');
      };

      ws.onerror = () => {
        setConnState('error');
        setError('Server SSH WebSocket tunnel encountered a network or ticket error.');
      };

      ws.onclose = (event) => {
        if (wsRef.current === ws) {
          wsRef.current = null;
        }
        setConnState((prev) => (prev === 'error' ? 'error' : 'disconnected'));
        const reason = event.reason ? ` (${event.reason})` : '';
        termRef.current?.writeln(`\r\n\x1b[90m[server tunnel closed: code ${event.code}${reason}]\x1b[0m`);
      };
    } catch (err) {
      if (
        err instanceof ApiError &&
        (err.requiresTypedConfirmation || /typed|confirm/i.test(err.message))
      ) {
        setRequiresTypedTarget(true);
      }
      setStepUpError(err instanceof Error ? err.message : 'Failed to issue SSH tunnel ticket.');
    } finally {
      setStepUpBusy(false);
    }
  };

  const privateHostValid = useMemo(() => isPrivateMeshHost(sshHost.trim(), true), [sshHost]);

  const mobileSshUri = useMemo(() => {
    const cleanHost = sshHost.trim();
    const cleanUser = sshUsername.trim() || 'ubuntu';
    if (!cleanHost) return null;
    const portSuffix = sshPort && sshPort !== 22 ? `:${sshPort}` : '';
    return `ssh://${encodeURIComponent(cleanUser)}@${cleanHost}${portSuffix}`;
  }, [sshHost, sshPort, sshUsername]);

  const cliSshCommand = useMemo(() => {
    const cleanHost = sshHost.trim() || '<tailscale-ip>';
    const cleanUser = sshUsername.trim() || 'ubuntu';
    const portFlag = sshPort && sshPort !== 22 ? `-p ${sshPort} ` : '';
    return `ssh ${portFlag}${cleanUser}@${cleanHost}`;
  }, [sshHost, sshPort, sshUsername]);

  const handleCopyCli = async () => {
    try {
      await navigator.clipboard.writeText(cliSshCommand);
      setCopiedCli(true);
      window.setTimeout(() => setCopiedCli(false), 2000);
    } catch {
      setError('Clipboard copy failed; select and copy the command manually.');
    }
  };

  return (
    <section className="dktx-card" aria-label="Browser SSH Terminal">
      <div className="dktx-card-header">
        <div>
          <h2 className="dktx-card-title">Browser SSH Terminal</h2>
          <div className="dktx-hint">
            Zero server key custody — private SSH keys stay in your Windows DPAPI /{' '}
            <code className="dktx-code">ssh-agent</code> or native mobile SSH app.
          </div>
        </div>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
          <span
            className={
              connState === 'connected_helper' || connState === 'connected_server'
                ? 'dktx-badge dktx-badge-ok'
                : connState === 'connecting'
                  ? 'dktx-badge dktx-badge-warn'
                  : connState === 'error'
                    ? 'dktx-badge dktx-badge-danger'
                    : 'dktx-badge dktx-badge-muted'
            }
          >
            {connState === 'connected_helper'
              ? 'Connected (Windows Helper)'
              : connState === 'connected_server'
                ? 'Connected (Server Tunnel)'
                : connState === 'connecting'
                  ? 'Connecting…'
                  : connState === 'error'
                    ? 'Connection Error'
                    : 'Disconnected'}
          </span>
          {(connState === 'connected_helper' ||
            connState === 'connected_server' ||
            connState === 'connecting') && (
            <button
              type="button"
              className="dktx-btn dktx-btn-danger dktx-btn-sm"
              onClick={() => disconnectSocket('Session closed by user.')}
            >
              Disconnect
            </button>
          )}
          <button
            type="button"
            className="dktx-btn dktx-btn-ghost dktx-btn-sm"
            onClick={() => termRef.current?.clear()}
          >
            Clear
          </button>
        </div>
      </div>

      {/* Mode Switcher */}
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginBottom: 14 }}>
        <button
          type="button"
          className={`dktx-btn dktx-btn-sm ${
            mode === 'helper' ? 'dktx-btn-primary' : 'dktx-btn-secondary'
          }`}
          onClick={() => setMode('helper')}
        >
          Windows Helper Local Key Mode (Recommended)
        </button>
        <button
          type="button"
          className={`dktx-btn dktx-btn-sm ${
            mode === 'server' ? 'dktx-btn-primary' : 'dktx-btn-secondary'
          }`}
          onClick={() => setMode('server')}
        >
          Server Authorized Tunnel / Sandbox Mode
        </button>
      </div>

      {/* Endpoint Target Row */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))',
          gap: 10,
          marginBottom: 12,
        }}
      >
        <div className="dktx-field">
          <label htmlFor="ssh-target-host" className="dktx-label">
            Private Mesh Host / IP
          </label>
          <input
            id="ssh-target-host"
            type="text"
            className="dktx-input dktx-mono"
            placeholder="100.64.0.x or host.tailnet.ts.net"
            value={sshHost}
            onChange={(e) => setSshHost(e.target.value)}
          />
        </div>
        <div className="dktx-field">
          <label htmlFor="ssh-target-port" className="dktx-label">
            SSH Port
          </label>
          <input
            id="ssh-target-port"
            type="number"
            min={1}
            max={65535}
            className="dktx-input"
            value={sshPort}
            onChange={(e) => setSshPort(Math.max(1, Math.min(65535, Number(e.target.value) || 22)))}
          />
        </div>
        <div className="dktx-field">
          <label htmlFor="ssh-target-user" className="dktx-label">
            SSH Username
          </label>
          <input
            id="ssh-target-user"
            type="text"
            className="dktx-input"
            value={sshUsername}
            onChange={(e) => setSshUsername(e.target.value)}
          />
        </div>
      </div>

      {!privateHostValid && sshHost.trim().length > 0 && (
        <div className="dktx-alert-banner dktx-alert-warning" role="alert">
          <span>
            Target <code className="dktx-code">{sshHost}</code> is not a Tailscale (
            <code className="dktx-code">100.64.0.0/10</code> / <code className="dktx-code">*.ts.net</code>)
            or private mesh IP. Update the Private Mesh Endpoint above before connecting.
          </span>
        </div>
      )}

      {mode === 'helper' ? (
        <div
          style={{
            background: 'rgba(9, 16, 27, 0.72)',
            border: '1px solid var(--border-subtle)',
            borderRadius: 10,
            padding: 14,
            marginBottom: 14,
            display: 'flex',
            flexDirection: 'column',
            gap: 12,
          }}
        >
          <div className="dktx-hint">
            Connects directly from your browser to{' '}
            <code className="dktx-code">ws://127.0.0.1:{activePort}/ws/ssh</code> using HMAC-signed
            pairing credentials. SSH private keys remain inside Windows DPAPI /{' '}
            <code className="dktx-code">ssh-agent</code> and never touch the control-plane server.
          </div>

          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))',
              gap: 10,
            }}
          >
            <div className="dktx-field">
              <label htmlFor="helper-port-input" className="dktx-label">
                Windows Helper Loopback Port
              </label>
              <div style={{ display: 'flex', gap: 6 }}>
                <input
                  id="helper-port-input"
                  type="number"
                  min={1}
                  max={65535}
                  className="dktx-input"
                  value={activePort}
                  onChange={(e) =>
                    setHelperPort(Math.max(1, Math.min(65535, Number(e.target.value) || DEFAULT_HELPER_PORT)))
                  }
                />
                <button
                  type="button"
                  className="dktx-btn dktx-btn-secondary dktx-btn-sm"
                  disabled={loadingKeys}
                  onClick={() => void handleLoadHelperKeys()}
                >
                  {loadingKeys ? 'Checking…' : 'Probe & Load Keys'}
                </button>
              </div>
            </div>

            <div className="dktx-field">
              <label htmlFor="helper-key-select" className="dktx-label">
                Local DPAPI Key (Optional if using password)
              </label>
              <select
                id="helper-key-select"
                className="dktx-select"
                value={selectedKeyId}
                onChange={(e) => setSelectedKeyId(e.target.value)}
              >
                <option value="">
                  {helperKeys.length > 0
                    ? '-- Select DPAPI key or use passphrase below --'
                    : '-- Probe helper to list DPAPI keys --'}
                </option>
                {helperKeys.map((k) => (
                  <option key={k.id} value={k.id}>
                    {k.label} ({k.algorithm} · {k.fingerprintSha256.slice(0, 18)}…)
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))',
              gap: 10,
            }}
          >
            <SafeSecretInput
              id="helper-pairing-token"
              label="Paired Helper Token (Browser-only)"
              value={activePairingToken}
              onChange={setHelperPairingToken}
              placeholder="Paste pairing token from Windows Helper Tray"
              securityHint="Never sent to dktx server"
            />

            <SafeSecretInput
              id="helper-ephemeral-secret"
              label="Ephemeral Passphrase / Password (Optional)"
              value={ephemeralSecret}
              onChange={setEphemeralSecret}
              placeholder="Cleared from browser memory right after handshake"
              securityHint="One-time local loopback use only"
            />
          </div>

          {helperProbeInfo && (
            <div className="dktx-alert-banner dktx-alert-success" style={{ marginBottom: 0 }}>
              <span>{helperProbeInfo}</span>
            </div>
          )}

          <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'center', gap: 10 }}>
            <span className="dktx-hint">
              Native SSH link:{' '}
              {mobileSshUri ? (
                <a href={mobileSshUri} className="dktx-code">
                  {mobileSshUri}
                </a>
              ) : (
                'Set private host first'
              )}
            </span>
            <button
              type="button"
              className="dktx-btn dktx-btn-primary"
              disabled={!canSsh || !privateHostValid || connState === 'connecting'}
              title={
                !canSsh
                  ? 'Operator or Administrator role required'
                  : 'Open interactive SSH session via Windows Helper'
              }
              onClick={() => void handleConnectHelper()}
            >
              {connState === 'connecting' ? 'Connecting…' : 'Connect via Windows Helper'}
            </button>
          </div>
        </div>
      ) : (
        <div
          style={{
            background: 'rgba(9, 16, 27, 0.72)',
            border: '1px solid var(--border-subtle)',
            borderRadius: 10,
            padding: 14,
            marginBottom: 14,
            display: 'flex',
            flexDirection: 'column',
            gap: 10,
          }}
        >
          <div className="dktx-hint">
            Requests a single-use 30s ticket via <code className="dktx-code">POST /api/instances/{instance.id}/ssh-ticket</code>{' '}
            (requires 2FA step-up) and connects to <code className="dktx-code">ws(s)://…/ws/ssh-tunnel?ticket=…</code>.
            Sandbox Mock accounts launch an interactive simulated shell; real VPS endpoints open an
            authenticated private-mesh tunnel or let you launch mobile SSH clients (Termius / Blink).
          </div>

          <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'center', gap: 10 }}>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
              {mobileSshUri && (
                <a
                  href={mobileSshUri}
                  className="dktx-btn dktx-btn-secondary dktx-btn-sm"
                  title="Open in Termius, Blink, or default ssh:// handler"
                >
                  Open Mobile SSH ({mobileSshUri})
                </a>
              )}
              <button
                type="button"
                className="dktx-btn dktx-btn-ghost dktx-btn-sm"
                onClick={() => void handleCopyCli()}
              >
                {copiedCli ? '✓ Copied CLI command' : `Copy "${cliSshCommand}"`}
              </button>
            </div>

            <button
              type="button"
              className="dktx-btn dktx-btn-primary"
              disabled={!canSsh || connState === 'connecting'}
              title={
                !canSsh
                  ? 'Operator or Administrator role required'
                  : 'Request single-use SSH ticket with 2FA step-up'
              }
              onClick={() => {
                setStepUpError(null);
                setRequiresTypedTarget(false);
                setMode('server');
                modeRef.current = 'server';
                setStepUpOpen(true);
              }}
            >
              {connState === 'connecting'
                ? 'Opening Tunnel…'
                : 'Request Ticket & Connect (2FA)'}
            </button>
          </div>
        </div>
      )}

      {error && (
        <div className="dktx-alert-banner dktx-alert-error" role="alert">
          <span>{error}</span>
          <button
            type="button"
            className="dktx-btn dktx-btn-ghost dktx-btn-sm"
            onClick={() => setError(null)}
          >
            Dismiss
          </button>
        </div>
      )}

      {statusMessage && !error && (
        <div className="dktx-alert-banner dktx-alert-info" role="status">
          <span>{statusMessage}</span>
        </div>
      )}

      {rawTunnelBannerHint && (
        <div className="dktx-alert-banner dktx-alert-warning" role="status">
          <span>
            Received raw SSH protocol handshake (<code className="dktx-code">SSH-2.0</code>) from a
            real VM over the server TCP tunnel. For interactive browser typing without placing keys
            on the server, switch to <strong>Windows Helper Local Key Mode</strong> or use the{' '}
            <code className="dktx-code">ssh://</code> link above.
          </span>
        </div>
      )}

      <div
        ref={terminalHostRef}
        className="dktx-terminal-container"
        aria-label="Interactive xterm SSH terminal"
      />

      <StepUpDialog
        open={stepUpOpen}
        title={
          mode === 'helper'
            ? `Authorize Windows Helper SSH Ticket for "${instance.displayName}"`
            : `Authorize Server SSH Ticket for "${instance.displayName}"`
        }
        description={
          mode === 'helper'
            ? 'Verify 2FA to issue a single-use signed ticket with server-selected host for Windows Helper.'
            : 'Verify 2FA to issue a single-use 30-second private-mesh SSH tunnel ticket.'
        }
        confirmLabel="Issue Ticket & Connect"
        requiredTargetName={requiresTypedTarget ? instance.displayName : undefined}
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
        onConfirm={(proof) =>
          mode === 'helper' ? executeHelperConnectWithStepUp(proof) : handleConnectServerTunnel(proof)
        }
      />
    </section>
  );
}
