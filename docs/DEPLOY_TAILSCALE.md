# Private Network Deployment Guide (Tailscale / WireGuard + Private HTTPS)

This guide walks you through deploying `dktx` with **zero public management ports**, encrypted private-mesh connectivity, valid HTTPS for PWA installability / WebAuthn Passkeys / Web Push notifications, Windows Helper pairing, and safe **sandbox testing before touching real production VPSs**.

---

## Architecture Overview (Zero Public Management Ports)

```text
  [ Your Phone (PWA) ] ──┐
                         ├──► Tailscale / WireGuard Mesh (100.64.0.0/10 or RFC1918)
  [ Windows PC + Helper ]┘         │
                                   ├──► https://<node>.<tailnet>.ts.net:443
                                   │       └──► Caddy / Nginx (on private mesh)
                                   │             └──► 127.0.0.1:3001 (dktx apps/server)
                                   │
                                   ├──► SSH (22) / RDP (3389) directly from PC/Phone to VPS
                                   └──► Optional HNMO Bridge (/api/control/*) over tailnet
```

**Core rule:** Neither `dktx`, SSH (`22`), RDP (`3389`), nor HNMO Bridge should ever listen on public `0.0.0.0` ports exposed to the internet.

---

## Step 1: Test First in `sandbox_mock` Mode (Before Real VPSs)

Before connecting any live Oracle Cloud account or altering firewall rules on a real VPS, verify the entire flow safely using `sandbox_mock`:

1. Ensure **Node.js `>=24.0.0`** is installed.
2. Clone the repository and build/test locally:
   ```bash
   npm install
   npm run build
   npm test
   npm run hygiene
   ```
3. Start the control plane and web UI in local development mode:
   ```bash
   npm run dev:server
   npm run dev:web
   ```
4. Create your first `Administrator` user, enroll **TOTP** (and test WebAuthn Passkey on `https://localhost` / Tailscale HTTPS).
5. In **Accounts -> Add Oracle Account**, set **Provider Mode** to `sandbox_mock`:
   - Confirm multi-account dashboard gauges (`1,500`/`9,000` vs `3,000`/`18,000` A1 quota caps), 7-day idle reclamation warnings, and Windows licensing warning notices render cleanly.
   - Test **Step-Up 2FA** + **typed target confirmation** on simulated power actions (`START`/`STOP`/`RESET`).
   - Test the **120-second commit-confirmed safety lock**: trigger a simulated lock and intentionally let the 120s timer expire to verify automatic transition to `reverted`.
   - Verify `SafeSecretInput` masking and check the **Audit Log** hash chain.
6. *(Optional disposable cloud rehearsal)* Before touching a production VPS, spin up a disposable `VM.Standard.E2.1.Micro` test VM with a **Phase 1 `read_only`** OCI policy (`privilegeMode: 'read_only'`) to validate real OCI signing and metrics collection without write risk.

---

## Step 2: Set Up Tailscale (or WireGuard) on All Nodes

### Option A: Tailscale (Recommended)

Install Tailscale on:
1. Each Oracle Cloud VPS (Linux or Windows Server).
2. The `dktx` control-plane host (if separate from the VPSs).
3. Your Windows PC and mobile phone.

On Linux nodes:
```bash
curl -fsSL https://tailscale.com/install.sh | sh
sudo tailscale up
```

In the Tailscale Admin Console:
1. Enable **MagicDNS**.
2. Enable **HTTPS Certificates** (gives your control-plane host a valid TLS domain such as `<dktx-host>.<your-tailnet>.ts.net`).
3. *(Optional)* Restrict Tailscale ACLs so only your personal PC and phone can reach the `dktx` control-plane port, SSH (`22`), RDP (`3389`), and HNMO Bridge ports.

### Option B: Self-Hosted WireGuard Mesh

If you prefer self-hosted WireGuard instead of Tailscale:
- Assign every node an **RFC1918** private tunnel address (for example inside a `10.x.y.0/24` subnet). `packages/shared/src/tailscale.ts` accepts both Tailscale (`100.64.0.0/10`, `*.ts.net`) and WireGuard RFC1918 private addresses via `isPrivateMeshHost` / `validatePrivateBridgeUrl`.
- Pair your WireGuard domain with an internal DNS name and valid HTTPS certificate (e.g., via DNS-01 ACME challenge in Caddy) so WebAuthn Passkeys, PWA install, and Web Push still work in modern browsers.

---

## Step 3: Lock Down Public Management Ports (Zero Exposure)

> **Safety warning:** Keep an active Tailscale session verified **and** verify OCI Serial Console access before blocking public port `22` / `3389`. When using `dktx`'s firewall safety lock, confirm within 120 seconds only after verifying you can still log in over Tailscale.

1. **Oracle Cloud VCN Security Lists / NSGs:**
   - Remove `0.0.0.0/0` ingress rules for TCP `22` (SSH), TCP `3389` (RDP), `dktx` (`3001`), and HNMO Bridge ports.
   - Leave only public game/app ports intentionally meant for public players/visitors (if any).
2. **Linux Guest Firewall (`ufw` example):**
   ```bash
   sudo ufw allow in on tailscale0 to any port 22 proto tcp
   sudo ufw delete allow 22/tcp
   sudo ufw status verbose
   ```
   *(Replace `tailscale0` with `wg0` if using WireGuard.)*
3. **Windows Server Firewall:**
   - Scope Remote Desktop (TCP `3389`) and optional HNMO Bridge inbound rules strictly to the Tailscale interface / `100.64.0.0/10` remote subnet (never `Any` / public profile).

---

## Step 4: Configure & Run the `dktx` Control Plane (`apps/server`)

`apps/server` is cross-platform Node 24 TypeScript and runs natively on **either a Linux VPS or a Windows Server VPS** (with `apps/web/dist` served statically over private Tailscale HTTPS, and zero extra agents needed on the managed VPSs). By owner decision (`17 Dec 2026`), deploy **one** instance on your existing **Linux Oracle VPS** (or use the Windows Server VPS instructions below if ever moved).

1. Build production artifacts with **Node.js `>=24.0.0`** (keep devDependencies installed during build, then optionally prune):
   ```bash
   npm ci
   npm run build
   ```

### Linux VPS Setup (`systemd` + `/var/lib/dktx` + `/etc/dktx/keys/master.key`)

1. Create a dedicated runtime data directory outside the git repository AND a separate key directory `/etc/dktx/keys` kept apart from the data folder (so backing up or copying `/var/lib/dktx` alone does not include `master.key`):
   ```bash
   sudo mkdir -p /var/lib/dktx /etc/dktx/keys
   sudo chown -R dktx:dktx /var/lib/dktx /etc/dktx/keys
   sudo chmod 700 /var/lib/dktx /etc/dktx/keys
   ```
2. Store runtime environment settings outside git (`/etc/dktx/dktx.env`, `chmod 600` owned by `root:root`), keeping `HOST=127.0.0.1` so `apps/server` only accepts traffic from your local reverse proxy:
   - `HOST=127.0.0.1`
   - `PORT=3001`
   - `DKTX_RP_ID=<dktx-host>.<your-tailnet>.ts.net`
   - `DKTX_RP_ORIGIN=https://<dktx-host>.<your-tailnet>.ts.net`
   - `DKTX_COOKIE_SECURE=true`
   - `DKTX_DATA_DIR=/var/lib/dktx`
   - `DKTX_MASTER_KEY_PATH=/etc/dktx/keys/master.key` (mode `0600`, kept outside `DKTX_DATA_DIR`)
   - `DKTX_SETUP_TOKEN_PATH=/etc/dktx/keys/bootstrap.token` (single-use first-run setup token, `0600`, deleted after `/api/auth/bootstrap`)
   - VAPID keys (optional Web Push) and Google OAuth env vars (or enter via Admin UI `SafeSecretInput`)
   - **Admin-only key rotation override (optional, leave unset normally):** `HVR_RELEASE_PUBLIC_KEY` (overrides the pinned HVR Ed25519 key and logs a startup/check security warning)
3. Run `npm start` (executes `node apps/server/dist/src/index.js`) under a dedicated service user via `systemd` with `Restart=on-failure`.

### Windows Server VPS Alternative (PowerShell + NTFS ACLs + Task Scheduler / Service)

If running the `dktx` Control Plane on a Windows Server VPS (with Node.js `>=24.0.0`):

1. Create a dedicated data directory outside the repo AND a separate key directory (`C:\ProgramData\dktx-keys`), restricting NTFS permissions to `SYSTEM` and `Administrators`:
   ```powershell
   New-Item -ItemType Directory -Force -Path 'C:\ProgramData\dktx', 'C:\ProgramData\dktx-keys' | Out-Null
   icacls 'C:\ProgramData\dktx' /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
   icacls 'C:\ProgramData\dktx-keys' /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
   ```
   *(Note: when `apps/server` generates `master.key` in `C:\ProgramData\dktx-keys\master.key`, it is kept apart from the data folder `C:\ProgramData\dktx` so backups of the data folder alone do not include `master.key`. `CryptoVault` also strips inherited ACLs on `master.key` via `icacls` and handles Windows `SIGBREAK` / `SIGINT` clean SQLite shutdown.)*
2. Set environment variables in Machine / service scope (never inside git):
   - `HOST=127.0.0.1`
   - `PORT=3001`
   - `DKTX_RP_ID=<dktx-host>.<your-tailnet>.ts.net`
   - `DKTX_RP_ORIGIN=https://<dktx-host>.<your-tailnet>.ts.net`
   - `DKTX_COOKIE_SECURE=true`
   - `DKTX_DATA_DIR=C:\ProgramData\dktx`
   - `DKTX_MASTER_KEY_PATH=C:\ProgramData\dktx-keys\master.key`
   - `DKTX_SETUP_TOKEN_PATH=C:\ProgramData\dktx-keys\bootstrap.token`
3. Start with `npm start` (or `node apps\server\dist\src\index.js` via Scheduled Task at startup / Windows service wrapper) behind Caddy for Windows (`tailscale cert` / Tailscale Caddy integration bound strictly to your Tailscale IP), and keep Windows Firewall inbound port `443` scoped strictly to `100.64.0.0/10`.

---

## Step 5: Configure Private HTTPS Reverse Proxy (Caddy or Nginx)

Browsers require a **Secure Context (`https://`)** for **WebAuthn Passkeys** (`@simplewebauthn/browser`), **PWA installation**, and **Web Push** service workers.

### Option A: Caddy (with Root-Renewed `tailscale cert` — Zero Operator Privileges)

Generate the `*.ts.net` TLS cert as `root` via `tailscale cert` (renewed daily by a systemd timer without granting Caddy Tailscale operator privileges), make the private key readable only by `root:caddy` (`0640`), and bind Caddy strictly to your Tailscale IP (`<tailscale-ip>`) so port `443` never listens on public interfaces:

```caddyfile
https://<dktx-host>.<your-tailnet>.ts.net {
  bind <tailscale-ip>
  tls /etc/caddy/certs/<dktx-host>.<your-tailnet>.ts.net.crt /etc/caddy/certs/<dktx-host>.<your-tailnet>.ts.net.key

  header {
    Strict-Transport-Security "max-age=31536000; includeSubDomains"
    X-Content-Type-Options "nosniff"
    X-Frame-Options "DENY"
    Referrer-Policy "no-referrer"
  }

  # API & WebSocket traffic -> Node 24 loopback control plane
  @backend {
    path /api/* /ws*
  }
  reverse_proxy @backend 127.0.0.1:3001

  # Built React PWA static bundle (or proxy everything to apps/server if served by Express)
  root * /opt/dktx/apps/web/dist
  try_files {path} /index.html
  file_server
}
```

### Option B: Nginx + `tailscale cert`

1. Fetch a TLS certificate from Tailscale (renew periodically via cron/systemd timer; Tailscale certs expire every ~90 days):
   ```bash
   sudo tailscale cert \
     --cert-file /etc/ssl/tailscale/dktx.crt \
     --key-file /etc/ssl/tailscale/dktx.key \
     <dktx-host>.<your-tailnet>.ts.net
   ```
2. Configure Nginx to listen **only** on `<tailscale-ip>:443` (never `0.0.0.0:443`):
   ```nginx
   server {
       listen <tailscale-ip>:443 ssl http2;
       server_name <dktx-host>.<your-tailnet>.ts.net;

       ssl_certificate     /etc/ssl/tailscale/dktx.crt;
       ssl_certificate_key /etc/ssl/tailscale/dktx.key;

       add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
       add_header X-Content-Type-Options "nosniff" always;
       add_header X-Frame-Options "DENY" always;
       add_header Referrer-Policy "no-referrer" always;

       location /api/ {
           proxy_pass http://127.0.0.1:3001;
           proxy_set_header Host $host;
           proxy_set_header X-Real-IP $remote_addr;
           proxy_set_header X-Forwarded-Proto https;
       }

       location /ws {
           proxy_pass http://127.0.0.1:3001;
           proxy_http_version 1.1;
           proxy_set_header Upgrade $http_upgrade;
           proxy_set_header Connection "upgrade";
           proxy_set_header Host $host;
       }

       location / {
           root /opt/dktx/apps/web/dist;
           try_files $uri $uri/ /index.html;
       }
   }
   ```

### Optional Step 5b: Enable Google Sign-In Over Tailscale MagicDNS (`*.ts.net`)

Google OAuth **rejects** raw Tailscale IP addresses (`100.64.x.y`), so HTTPS via MagicDNS (`https://<dktx-host>.<your-tailnet>.ts.net`) is required:

1. In Google Cloud Console -> **APIs & Services -> Credentials**, create an **OAuth 2.0 Client ID** (`Web application`).
2. Add your exact Authorized Redirect URI shown in `dktx` **Audit & Security -> Google Sign-In Settings**:
   ```text
   https://<dktx-host>.<your-tailnet>.ts.net/api/auth/google/callback
   ```
3. In `dktx` (`Audit & Security -> Google Sign-In Settings`), enter your Client ID and encrypted Client Secret via `SafeSecretInput`, enable Google Sign-In, and bind allowed users' `Google Email` addresses in **User & Role Management** (unknown Google accounts are rejected with `403`, and `google_sub` pins automatically on first verified login). Note: the single-use Google `id_token`/`jti` replay cache is held in process memory and resets on server restart (protected additionally by short token lifetimes, per-session OAuth `nonce`, and mandatory second-factor TOTP/Passkey MFA).
4. Set `DKTX_RP_ORIGIN=https://<dktx-host>.<your-tailnet>.ts.net` in `/etc/dktx/dktx.env` so `dktx` constructs the exact Tailscale redirect URI for Google OAuth, Passkeys, and Web Push.

---

## Step 6: Enroll 2FA & Add Oracle Cloud Accounts via `SafeSecretInput`

1. Open `https://<dktx-host>.<your-tailnet>.ts.net` from your PC or phone over Tailscale.
2. Sign in with your bootstrap `Administrator` account, immediately enroll:
   - A **WebAuthn Passkey** (Windows Hello / Touch ID / hardware key)
   - An **Authenticator TOTP** app (protected by `lastAcceptedTotpStep` anti-replay)
3. In **OCI Console** (for each Oracle account):
   - Create a dedicated IAM user (max 3 API signing keys/user), generate an RSA signing key pair, and attach the **Phase 1 Read-Only Policy** from `docs/DESIGN.md`.
4. In `dktx` **Accounts -> Add Oracle Account**:
   - Paste Tenancy OCID, User OCID, Home Region, Subscribed Regions, Fingerprint, and Private Key PEM into the `SafeSecretInput` fields.
   - Leave `Privilege Mode = read_only` initially and verify inventory, metrics, and `DAILY` usage cost sync cleanly.
   - Upgrade an account to `Privilege Mode = operator` only after attaching the compartment-scoped Phase 2 IAM policy in OCI Console.

---

## Step 7: Pair the `.NET 10` Windows Tray Helper (`apps/windows-helper`)

Your SSH private keys never leave your Windows PC. The Windows Tray Helper handles local SSH/RDP connections:

1. Ensure **.NET 10** SDK/Runtime is installed on your Windows PC.
2. Build and run `apps/windows-helper`:
   ```powershell
   dotnet build apps/windows-helper
   ```
   Launch the tray helper and verify:
   - It binds strictly to `127.0.0.1` loopback.
   - The `dktx://` URI scheme is registered for your Windows user.
3. In the `dktx` web UI (**Devices -> Pair Helper Device** as `Administrator`):
   - Complete the pairing flow to register a `PairedHelperDevice` (`publicKeyFingerprint` + optional `roleCap`).
   - Load or reference your SSH private key locally inside the helper (stored via **Windows DPAPI** or Windows `ssh-agent` — never uploaded to `apps/server`).
4. Verify both remote-access flows over Tailscale:
   - **Browser SSH (`xterm.js`):** Open a Linux VPS terminal in `dktx`, pass Step-Up 2FA, and confirm the terminal connects through your local helper directly to `<tailscale-ip>:22`.
   - **Native RDP (`mstsc.exe`):** Click **Launch RDP** on a Windows VPS and confirm `mstsc.exe` opens pointing at `<tailscale-ip>:3389`.
5. Test emergency device revocation from **Devices** to confirm a revoked helper cannot open new tunnels.

---

## Step 8: Optional HNMO Bridge Linking

If you run an HNMO server and want unified realm/backup/disk monitoring inside `dktx`:

1. Confirm HNMO Bridge `/api/control/*` binds only to its Tailscale IP (`100.64.x.y`) or `127.0.0.1` — never a public interface.
2. In `dktx`, link the VPS instance to its HNMO Bridge URL (e.g., `https://<hnmo-node>.<your-tailnet>.ts.net:<port>` or `http://100.64.x.y:<port>` over encrypted tailnet) and paste the host token into `SafeSecretInput`.
   - `validatePrivateBridgeUrl` (`packages/shared/src/tailscale.ts`) automatically rejects non-private/public URLs and embedded credentials.
3. Verify `HnmoControlStatus` (`realmStatuses`, `disk.usedPercent`, `backups`, `crashWatch`) appears on the instance card.

---

## Final Production Checklist

- [ ] Public port scan against each VPS's public IP shows **zero open management ports** (`22`, `3389`, `3001`, HNMO Bridge).
- [ ] `npm run hygiene` passes with **0 findings** before every commit/push.
- [ ] At least one `Administrator` has both **WebAuthn Passkey** and **TOTP** active, plus a tested offline backup of the SQLite database + encryption master key.
- [ ] `OracleFreeTierQuota` matches each OCI account's verified tier (`1500`/`9000` vs `3000`/`18000` A1 hours).
- [ ] 120-second commit-confirmed safety lock tested in `sandbox_mock` before running live network changes.
