import { randomBytes } from 'node:crypto';
import type { IncomingMessage } from 'node:http';
import net from 'node:net';
import type { RawData, WebSocket, WebSocketServer } from 'ws';
import { isPrivateMeshHost, type Role } from '@dktx/shared';
import type { AuditLogInput, AuditLogger } from '../security/audit.js';

const DEFAULT_TICKET_TTL_MS = 30_000;
const MAX_TICKET_TTL_MS = 60_000;
const DEFAULT_SSH_IDLE_TIMEOUT_MS = 15 * 60 * 1000;
const MAX_PENDING_CLIENT_BYTES = 256 * 1024;

export interface AttachSshTunnelOptions {
  /** Idle inactivity timeout in ms before closing the tunnel and logging to audit (default: 15 min). */
  idleTimeoutMs?: number;
}

export interface SshTicketClaims {
  userId: string;
  loginName?: string;
  role: Role;
  instanceId: string;
  host: string;
  port: number;
  username: string;
  sandboxMode: boolean;
}

export interface IssuedSshTicket {
  ticket: string;
  expiresAt: string;
  claims: SshTicketClaims;
}

interface StoredSshTicket {
  claims: SshTicketClaims;
  expiresAtMs: number;
}

export interface SshTunnelAuditLogger {
  log(input: AuditLogInput): unknown;
}

export interface SshTicketVerifier {
  consume(ticket: string): SshTicketClaims | null;
}

function validateHostAndPort(host: string, port: number): void {
  if (!host || !host.trim()) {
    throw new Error('SSH target host is required.');
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('SSH target port must be an integer between 1 and 65535.');
  }
  if (!isPrivateMeshHost(host, true)) {
    throw new Error(
      `Refusing SSH tunnel to non-private-mesh host "${host}". Only Tailscale, WireGuard RFC1918, or loopback hosts are allowed.`,
    );
  }
}

/**
 * Issues and verifies short-lived (default 30s) single-use tickets authorizing
 * an interactive SSH WebSocket tunnel without storing any SSH private keys on the server.
 */
export class SshTicketService implements SshTicketVerifier {
  private readonly ttlMs: number;
  private readonly tickets = new Map<string, StoredSshTicket>();
  private readonly nowMs: () => number;

  constructor(ttlMs = DEFAULT_TICKET_TTL_MS, nowMs: () => number = () => Date.now()) {
    if (!Number.isFinite(ttlMs) || ttlMs <= 0 || ttlMs > MAX_TICKET_TTL_MS) {
      throw new Error(`SSH ticket TTL must be between 1 and ${MAX_TICKET_TTL_MS} ms (<= 60s).`);
    }
    this.ttlMs = ttlMs;
    this.nowMs = nowMs;
  }

  private pruneExpired(currentMs: number): void {
    for (const [token, entry] of this.tickets.entries()) {
      if (entry.expiresAtMs <= currentMs) {
        this.tickets.delete(token);
      }
    }
  }

  /**
   * Issues a single-use ticket bound to user, role, instance, and private-mesh SSH endpoint.
   */
  issue(claims: SshTicketClaims): IssuedSshTicket {
    const cleanHost = claims.host.trim();
    const cleanUsername = claims.username.trim() || 'ubuntu';
    validateHostAndPort(cleanHost, claims.port);

    const now = this.nowMs();
    this.pruneExpired(now);

    const token = randomBytes(32).toString('base64url');
    const expiresAtMs = now + this.ttlMs;
    const normalizedClaims: SshTicketClaims = {
      ...claims,
      host: cleanHost,
      username: cleanUsername,
    };

    this.tickets.set(token, {
      claims: normalizedClaims,
      expiresAtMs,
    });

    return {
      ticket: token,
      expiresAt: new Date(expiresAtMs).toISOString(),
      claims: { ...normalizedClaims },
    };
  }

  /**
   * Atomically consumes a ticket once. Returns `null` if unknown, already used, or expired.
   */
  consume(ticket: string): SshTicketClaims | null {
    const token = ticket.trim();
    if (!token) {
      return null;
    }
    const entry = this.tickets.get(token);
    if (!entry) {
      return null;
    }
    // Single-use: always delete immediately even if expired.
    this.tickets.delete(token);
    if (this.nowMs() > entry.expiresAtMs) {
      return null;
    }
    return { ...entry.claims };
  }

  get activeCount(): number {
    this.pruneExpired(this.nowMs());
    return this.tickets.size;
  }
}

function rawDataToBuffer(data: RawData): Buffer {
  if (Buffer.isBuffer(data)) {
    return data;
  }
  if (Array.isArray(data)) {
    return Buffer.concat(data);
  }
  return Buffer.from(data);
}

function extractClientIp(req: IncomingMessage): string {
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.trim().length > 0) {
    return forwarded.split(',')[0].trim();
  }
  return req.socket.remoteAddress ?? '127.0.0.1';
}

function safeAudit(auditLogger: SshTunnelAuditLogger, input: AuditLogInput): void {
  try {
    auditLogger.log(input);
  } catch {
    // Audit write errors must not tear down active network handling unsafely.
  }
}

function attachSandboxInteractiveShell(
  ws: WebSocket,
  claims: SshTicketClaims,
  sourceIp: string,
  auditLogger: SshTunnelAuditLogger,
  idleTimeoutMs = DEFAULT_SSH_IDLE_TIMEOUT_MS,
): void {
  const hostname = claims.instanceId.replace(/[^a-zA-Z0-9._-]/g, '-').slice(0, 32) || 'sandbox-vps';
  const prompt = `${claims.username}@${hostname}:~$ `;
  let lineBuffer = '';
  let closed = false;
  let disconnectReason = 'ws_close';
  let idleTimer: ReturnType<typeof setTimeout> | null = null;

  const refreshIdleTimer = (): void => {
    if (idleTimer) clearTimeout(idleTimer);
    if (closed || idleTimeoutMs <= 0) return;
    idleTimer = setTimeout(() => {
      if (closed) return;
      closed = true;
      disconnectReason = 'idle_timeout_15m';
      if (ws.readyState === ws.OPEN || ws.readyState === ws.CONNECTING) {
        ws.close(1000, 'Idle timeout (15 min)');
      }
    }, idleTimeoutMs);
  };

  refreshIdleTimer();

  const sendText = (text: string): void => {
    if (!closed && ws.readyState === ws.OPEN) {
      ws.send(text);
    }
  };

  const executeCommand = (rawCmd: string): void => {
    const cmd = rawCmd.trim();
    if (!cmd) {
      sendText(prompt);
      return;
    }
    const lower = cmd.toLowerCase();

    if (lower === 'exit' || lower === 'logout' || lower === 'quit') {
      sendText('logout\r\n');
      closed = true;
      ws.close(1000, 'Sandbox shell exited');
      return;
    }

    if (lower === 'clear') {
      sendText(`\x1b[2J\x1b[H${prompt}`);
      return;
    }

    if (lower === 'help') {
      sendText(
        [
          'dktx sandbox SSH terminal (in-memory simulation; no real VPS dialed)',
          'Available commands: help, whoami, id, hostname, uname -a, pwd, ls, uptime, df -h, free -m, date, echo, clear, exit',
          '',
        ].join('\r\n') + prompt,
      );
      return;
    }

    if (lower === 'whoami') {
      sendText(`${claims.username}\r\n${prompt}`);
      return;
    }

    if (lower === 'id') {
      sendText(`uid=1000(${claims.username}) gid=1000(${claims.username}) groups=1000(${claims.username}),27(sudo)\r\n${prompt}`);
      return;
    }

    if (lower === 'hostname') {
      sendText(`${hostname}\r\n${prompt}`);
      return;
    }

    if (lower === 'uname' || lower === 'uname -a') {
      sendText(`Linux ${hostname} 6.8.0-dktx-sandbox #1 SMP aarch64 GNU/Linux\r\n${prompt}`);
      return;
    }

    if (lower === 'pwd') {
      sendText(`/home/${claims.username}\r\n${prompt}`);
      return;
    }

    if (lower === 'ls' || lower === 'ls -la' || lower === 'ls -l') {
      sendText(
        [
          'drwxr-xr-x 2 root root 4096 .ssh',
          '-rw-r--r-- 1 root root  220 .bash_logout',
          '-rw-r--r-- 1 root root  807 .profile',
          '',
        ].join('\r\n') + prompt,
      );
      return;
    }

    if (lower === 'uptime') {
      sendText(' 12:00:00 up 14 days,  3:21,  1 user,  load average: 0.14, 0.18, 0.12\r\n' + prompt);
      return;
    }

    if (lower === 'df' || lower === 'df -h') {
      sendText(
        [
          'Filesystem      Size  Used Avail Use% Mounted on',
          '/dev/sda1        97G   33G   64G  34% /',
          'tmpfs           5.8G     0  5.8G   0% /dev/shm',
          '',
        ].join('\r\n') + prompt,
      );
      return;
    }

    if (lower === 'free' || lower === 'free -m') {
      sendText(
        [
          '               total        used        free      shared  buff/cache   available',
          'Mem:           12000        4280        4912         128        2808        7720',
          'Swap:              0           0           0',
          '',
        ].join('\r\n') + prompt,
      );
      return;
    }

    if (lower === 'date') {
      sendText(`${new Date().toUTCString()}\r\n${prompt}`);
      return;
    }

    if (cmd.startsWith('echo ')) {
      sendText(`${cmd.slice(5)}\r\n${prompt}`);
      return;
    }

    sendText(`-bash: ${cmd.split(/\s+/)[0]}: simulated command not found (type "help")\r\n${prompt}`);
  };

  sendText(
    [
      `\r\n[dktx sandbox] Interactive SSH simulation for ${claims.instanceId} (${claims.username}@${claims.host}:${claims.port})`,
      'Type "help" for available commands or "exit" to disconnect.',
      '',
    ].join('\r\n') + prompt,
  );

  let sandboxHandshakeChecked = false;
  ws.on('message', (raw: RawData) => {
    if (closed) return;
    refreshIdleTimer();
    let text = rawDataToBuffer(raw).toString('utf8');
    if (!sandboxHandshakeChecked) {
      sandboxHandshakeChecked = true;
      if (text.startsWith('SSH-2.0-')) {
        text = text.replace(/^SSH-2\.0-[^\r\n]*(?:\r?\n)?/, '');
        if (!text) return;
      }
    }
    for (let i = 0; i < text.length; i += 1) {
      const ch = text[i];
      if (ch === '\r' || ch === '\n') {
        if (ch === '\r' && text[i + 1] === '\n') {
          i += 1;
        }
        const cmd = lineBuffer;
        lineBuffer = '';
        sendText('\r\n');
        executeCommand(cmd);
      } else if (ch === '\x7f' || ch === '\b') {
        if (lineBuffer.length > 0) {
          lineBuffer = lineBuffer.slice(0, -1);
          sendText('\b \b');
        }
      } else if (ch === '\x03') {
        lineBuffer = '';
        sendText(`^C\r\n${prompt}`);
      } else if (ch === '\x04') {
        if (lineBuffer.length === 0) {
          sendText('logout\r\n');
          closed = true;
          ws.close(1000, 'EOF');
          return;
        }
      } else if (ch >= ' ') {
        lineBuffer += ch;
        sendText(ch);
      }
    }
  });

  ws.once('close', () => {
    closed = true;
    if (idleTimer) {
      clearTimeout(idleTimer);
      idleTimer = null;
    }
    safeAudit(auditLogger, {
      actorUserId: claims.userId,
      actorLoginName: claims.loginName ?? claims.userId,
      actorRole: claims.role,
      sourceIp,
      operation: 'ssh.tunnel.disconnect',
      targetType: 'instance',
      targetId: claims.instanceId,
      outcome: 'success',
      details: { sandboxMode: true, host: claims.host, port: claims.port, reason: disconnectReason },
    });
  });
}

/**
 * Attaches an authenticated raw-TCP SSH tunnel WebSocket bridge to `wss`.
 * Validates single-use ticket and private-mesh host policy before dialing TCP;
 * enforces idle timeout (default 15 min) and logs disconnect events.
 */
export function attachSshTunnelWebSocket(
  wss: WebSocketServer,
  tickets: SshTicketVerifier,
  auditLogger: AuditLogger | SshTunnelAuditLogger,
  options: AttachSshTunnelOptions = {},
): void {
  const idleTimeoutMs =
    typeof options.idleTimeoutMs === 'number' &&
    Number.isFinite(options.idleTimeoutMs) &&
    options.idleTimeoutMs > 0
      ? options.idleTimeoutMs
      : DEFAULT_SSH_IDLE_TIMEOUT_MS;

  wss.on('connection', (ws: WebSocket, req: IncomingMessage) => {
    const sourceIp = extractClientIp(req);
    let ticketToken = '';
    try {
      const parsedUrl = new URL(req.url ?? '/', 'http://localhost');
      ticketToken = parsedUrl.searchParams.get('ticket')?.trim() ?? '';
    } catch {
      ticketToken = '';
    }

    const claims = tickets.consume(ticketToken);
    if (!claims) {
      safeAudit(auditLogger, {
        actorUserId: null,
        actorLoginName: 'anonymous',
        actorRole: 'Unknown',
        sourceIp,
        operation: 'ssh.tunnel.connect',
        targetType: 'instance',
        targetId: 'unknown',
        outcome: 'denied',
        details: { reason: 'invalid_or_expired_ticket' },
      });
      ws.close(4401, 'Invalid or expired SSH ticket');
      return;
    }

    if (
      !Number.isInteger(claims.port) ||
      claims.port < 1 ||
      claims.port > 65535 ||
      !isPrivateMeshHost(claims.host, true)
    ) {
      safeAudit(auditLogger, {
        actorUserId: claims.userId,
        actorLoginName: claims.loginName ?? claims.userId,
        actorRole: claims.role,
        sourceIp,
        operation: 'ssh.tunnel.connect',
        targetType: 'instance',
        targetId: claims.instanceId,
        outcome: 'denied',
        details: {
          reason: 'non_private_mesh_host',
          host: claims.host,
          port: claims.port,
        },
      });
      ws.close(4403, 'Target host must be on private mesh');
      return;
    }

    if (claims.sandboxMode) {
      safeAudit(auditLogger, {
        actorUserId: claims.userId,
        actorLoginName: claims.loginName ?? claims.userId,
        actorRole: claims.role,
        sourceIp,
        operation: 'ssh.tunnel.connect',
        targetType: 'instance',
        targetId: claims.instanceId,
        outcome: 'success',
        details: {
          sandboxMode: true,
          host: claims.host,
          port: claims.port,
          username: claims.username,
        },
      });
      attachSandboxInteractiveShell(ws, claims, sourceIp, auditLogger, idleTimeoutMs);
      return;
    }

    const tcpSocket = net.createConnection({
      host: claims.host,
      port: claims.port,
    });
    tcpSocket.setNoDelay(true);

    let connected = false;
    let disconnectAudited = false;
    let pendingBytes = 0;
    const pendingChunks: Buffer[] = [];
    let idleTimer: ReturnType<typeof setTimeout> | null = null;

    const clearIdleTimer = (): void => {
      if (idleTimer) {
        clearTimeout(idleTimer);
        idleTimer = null;
      }
    };

    const auditDisconnect = (reason: string): void => {
      if (disconnectAudited) return;
      disconnectAudited = true;
      safeAudit(auditLogger, {
        actorUserId: claims.userId,
        actorLoginName: claims.loginName ?? claims.userId,
        actorRole: claims.role,
        sourceIp,
        operation: 'ssh.tunnel.disconnect',
        targetType: 'instance',
        targetId: claims.instanceId,
        outcome: 'success',
        details: {
          sandboxMode: false,
          host: claims.host,
          port: claims.port,
          reason,
        },
      });
    };

    const teardown = (reason: string, wsCode = 1000, wsReason = 'Tunnel closed'): void => {
      clearIdleTimer();
      auditDisconnect(reason);
      if (!tcpSocket.destroyed) {
        tcpSocket.destroy();
      }
      if (ws.readyState === ws.OPEN || ws.readyState === ws.CONNECTING) {
        ws.close(wsCode, wsReason.slice(0, 120));
      }
    };

    const refreshIdleTimer = (): void => {
      clearIdleTimer();
      if (disconnectAudited || idleTimeoutMs <= 0) return;
      idleTimer = setTimeout(() => {
        teardown('idle_timeout_15m', 1000, 'Idle timeout (15 min)');
      }, idleTimeoutMs);
    };

    refreshIdleTimer();

    tcpSocket.once('connect', () => {
      connected = true;
      safeAudit(auditLogger, {
        actorUserId: claims.userId,
        actorLoginName: claims.loginName ?? claims.userId,
        actorRole: claims.role,
        sourceIp,
        operation: 'ssh.tunnel.connect',
        targetType: 'instance',
        targetId: claims.instanceId,
        outcome: 'success',
        details: {
          sandboxMode: false,
          host: claims.host,
          port: claims.port,
          username: claims.username,
        },
      });

      while (pendingChunks.length > 0 && !tcpSocket.destroyed) {
        const chunk = pendingChunks.shift()!;
        pendingBytes -= chunk.byteLength;
        tcpSocket.write(chunk);
      }
    });

    tcpSocket.on('data', (chunk: Buffer) => {
      refreshIdleTimer();
      if (ws.readyState === ws.OPEN) {
        ws.send(chunk, { binary: true }, (err) => {
          if (err) {
            teardown(`ws_send_error:${err.message}`, 1011, 'WebSocket send error');
          }
        });
      }
    });

    tcpSocket.once('end', () => {
      teardown('tcp_end', 1000, 'Remote SSH socket closed');
    });

    tcpSocket.once('close', () => {
      teardown('tcp_close', 1000, 'Remote SSH socket closed');
    });

    tcpSocket.once('error', (err) => {
      if (!connected) {
        safeAudit(auditLogger, {
          actorUserId: claims.userId,
          actorLoginName: claims.loginName ?? claims.userId,
          actorRole: claims.role,
          sourceIp,
          operation: 'ssh.tunnel.connect',
          targetType: 'instance',
          targetId: claims.instanceId,
          outcome: 'failed',
          details: {
            host: claims.host,
            port: claims.port,
            error: err.message,
          },
        });
      }
      teardown(`tcp_error:${err.message}`, 1011, 'Upstream SSH connection failed');
    });

    ws.on('message', (data: RawData) => {
      refreshIdleTimer();
      const buf = rawDataToBuffer(data);
      if (buf.byteLength === 0) return;

      if (!connected) {
        if (pendingBytes + buf.byteLength > MAX_PENDING_CLIENT_BYTES) {
          teardown('buffer_overflow', 1009, 'Buffered SSH frames exceeded limit');
          return;
        }
        pendingChunks.push(buf);
        pendingBytes += buf.byteLength;
        return;
      }

      if (!tcpSocket.destroyed) {
        const ok = tcpSocket.write(buf);
        if (!ok) {
          ws.pause();
          tcpSocket.once('drain', () => {
            if (ws.readyState === ws.OPEN) {
              ws.resume();
            }
          });
        }
      }
    });

    ws.once('close', () => {
      clearIdleTimer();
      auditDisconnect('ws_close');
      if (!tcpSocket.destroyed) {
        tcpSocket.end();
        tcpSocket.destroy();
      }
    });

    ws.once('error', (err) => {
      teardown(`ws_error:${err.message}`, 1011, 'WebSocket error');
    });
  });
}
