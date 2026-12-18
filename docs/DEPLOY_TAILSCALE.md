# Private Network & Zero-Client Access Guide (Mode T: Tailscale + Mode N: Cloudflare Tunnel & Access + Portable `HVR.exe`)

This guide covers all **three supported ways to run `dktx`** with **zero public management ports**:

1. **Portable `HVR.exe` on Windows PC (local control plane):** Zero install; stores its own local SQLite DB, encrypted vault, DPAPI-protected local keys, and Tailscale state in a user-only app data folder (`HVR.exe`'s own app data is an explicit owner exception to the "no PC files" rule; includes Hub-signed SHA-256 update verification and a **Settings -> Erase local data** button; see `docs/SETUP_GUIDE.md`).
2. **24/7 Linux VPS (`Mode T` and/or `Mode N`):** Keeps its DB, `master.key`, Tailscale state, and Mode N config on the Linux VPS and runs **24/7 continuous monitoring & alerts**:
   - **Mode T (Tailscale -- main private mesh):** Your phone and home PC sign in to the Tailscale app (no manual key files) and reach `dktx`, SSH/RDP, and paired HNMO hosts over encrypted `*.ts.net` HTTPS / `100.64.0.0/10`.
   - **Mode N ("Nothing Installed" -- complete Cloudflare Tunnel + Access mode):** Every `dktx` feature works from any browser (including work PCs with zero client software installed) through **Cloudflare Access** -> **outbound-only Cloudflare Tunnel** -> **`dktx` (`Cf-Access-Jwt-Assertion` + passkey session)**, with browser `xterm.js` SSH, an additive **browser RDP gateway** on the `dktx` VPS, and private-link HNMO admin-panel proxying.
3. **Both at once:** Run `HVR.exe` on your PC alongside the 24/7 Linux VPS (`HVR.exe` keeps local `mstsc.exe`/tray convenience while the Linux VPS provides 24/7 alerts, phone access, and Mode N browser access).

> **Owner PC key rule (`18 Dec 2026`):** Even when using `HVR.exe`, never create or download Oracle/SSH key files by hand — Oracle keys are still generated inside `dktx` (paste only the public key in OCI Console), and `HVR.exe`'s app data stays encrypted at rest under user-only Windows permissions with a **Settings -> Erase local data** control. The browser RDP gateway on the Linux VPS is an **addition** for Mode N and devices without `HVR.exe`, not a replacement for `HVR.exe`.

---

## Architecture Overview (Mode T + Mode N, Zero Open Ports)

```text
  Mode T (Phone / Home PC via Tailscale app login; optional portable HVR.exe on Home PC):
  [ Phone / Home PC (+ optional HVR.exe) ] ──► Tailscale HTTPS (*.ts.net, tag:mgmt -> autogroup:owner only)
                                                      │
                                                      ▼
  [ Any Browser (Work/Unmanaged PC — zero apps installed) ]
        │   Mode N (when enabled in Settings):
        └──► Cloudflare Access (Google/Email + 2FA)
                   └──► Outbound-only Cloudflare Tunnel (cloudflared)
                              └──► [ dktx Linux VPS: Caddy / Loopback Control Plane ]
                                         │  (Verifies Cf-Access-Jwt-Assertion + dktx Passkey; 24/7 Alerts)
                                         ├──► Browser SSH (xterm.js) -> VPS :22 over Tailscale
                                         ├──► Browser RDP Gateway     -> Win VPS :3389 over Tailscale
                                         │    (addition for Mode N / non-HVR devices; HVR.exe keeps mstsc.exe)
                                         └──► Proxied HNMO AdminPanel -> Paired HNMO host over Tailscale
                                                                        (HNMO's own login stays required)

  Home-hosted game sharing (outside tailnet):
  [ Friends ] ──► Tailscale "Share" of SINGLE game machine only (tag:game — NEVER invited to tailnet)
```

**Core rules:**
1. Neither `dktx`, SSH (`22`), RDP (`3389`), nor HNMO Bridge ever listens on public `0.0.0.0` ports exposed to the internet.
2. Friends are **never** invited to the tailnet. Game sharing uses Tailscale **"Share"** of a single game machine only (`tag:game`).
3. Stopping Mode N in `Settings` stops the `cloudflared` tunnel so the public hostname returns nothing (`no listener`).

**Where Data Lives & 24/7 Alerts Boundary:**
- **`HVR.exe` on PC (local):** Keeps its SQLite DB, encrypted vault, DPAPI keys, and Tailscale state in `HVR.exe`'s own user-only app data folder (`%LOCALAPPDATA%` / app folder on PC; **Settings -> Erase local data** *coming in Code PR A*). Alerts only run while `HVR.exe` is running (not 24/7).
- **24/7 Linux VPS (`Mode T` / `Mode N`):** Keeps `/var/lib/dktx` (DB), `/etc/dktx/keys/master.key`, Tailscale state, and Mode N Tunnel config on the Linux VPS. **Continuous 24/7 alerting runs here.**
- **Both at once:** Keeps two independent DB/vault instances (one on PC for portable tray convenience, one on the Linux VPS for 24/7 alerts + Mode T/N access).

---

## Step 1: Test First in `sandbox_mock` Mode *(Developers & CI Only)*

> **Note for the owner:** Cloning the repo and running `npm install` / `npm run build` / `npm test` / `npm run dev:*` locally is for **development and CI only**. As the owner, run the released portable **`HVR.exe`** (from Hub-signed updates/releases) or use the Linux VPS deploy (`Deploy-To-Linux-Vps.cmd` / `scripts/install-linux-vps.sh` in Part B of `docs/SETUP_GUIDE.md`) — never clone source code or create build/key files by hand on your personal PC.

For developers and CI testing `sandbox_mock` before touching a real VPS:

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

## Step 2: Set Up Tailscale (Mode T) & Required ACL Isolation

### Option A: Tailscale (Recommended Main Network -- Mode T)

Install Tailscale on:
1. The **Linux `dktx` control-plane VPS** (runs 24/7 as a tailnet member tagged `tag:mgmt`).
2. Each managed **Oracle Cloud VPS** (Linux or Windows Server, tagged `tag:mgmt` or `tag:game` as appropriate).
3. Your **phone and home PC** (by owner decision: sign in only through the Tailscale app -- zero key files on your PC). *(Devices without Tailscale use **Mode N** in Step 7 below.)*

On Linux nodes:
```bash
curl -fsSL https://tailscale.com/install.sh | sh
sudo tailscale up --advertise-tags=tag:mgmt
```

*(Auth keys for headless VPS onboarding can be generated in the Tailscale Admin Console or `dktx` flow, tagged, ephemeral or pre-approved, and pasted web-to-web -- never written as files to your personal PC.)*

In the Tailscale Admin Console:
1. Enable **MagicDNS**.
2. Enable **HTTPS Certificates** (gives your control-plane host a valid TLS domain such as `<dktx-host>.<your-tailnet>.ts.net`).
3. **Apply strict Tailscale ACL tags (mandatory):**
   - `tag:mgmt`: covers `dktx`, VPS SSH (`22`), VPS RDP (`3389`), and HNMO admin panels. **Only your owner devices (`autogroup:owner` or your owner Tailscale user) can reach `tag:mgmt`.**
   - `tag:game`: covers game and public/shared web ports on shared game machines only.
   - **Default deny** for everything else.
   - **Never invite friends to the tailnet.** If hosting a home game for friends, use Tailscale **"Share"** of that **single game machine** only (`tag:game`).
   - `dktx` generates this ACL JSON in the UI with a **Copy** button so you can paste it straight into Tailscale Admin Console (never creating a file), and if you supply a **read-only Tailscale API token** inside `dktx`, polls live ACL policy and warns whenever `tag:mgmt` becomes reachable by anyone other than the owner *(**Coming in Code PR A**)*.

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

## Step 6: Enroll 2FA & Add Oracle Cloud Accounts (No Files on Your PC)

1. Open `https://<dktx-host>.<your-tailnet>.ts.net` over Mode T (or your Cloudflare Access hostname over Mode N).
2. Sign in with your bootstrap `Administrator` account, and immediately enroll:
   - A **WebAuthn Passkey** (required for Mode N two-lock security & step-up)
   - An **Authenticator TOTP** app (protected by `lastAcceptedTotpStep` anti-replay)
3. **Create the Oracle API key inside `dktx` *(Coming in Code PR A)* (do NOT download private key files to your PC):**
   - Inside `dktx` **Accounts -> Add Oracle Account**, let `dktx` generate an RSA API signing key pair internally. `dktx` encrypts and stores the private key at rest and displays **only the public key** + fingerprint *(**Coming in Code PR A**)*.
   - In **OCI Console** (for each Oracle account), open your dedicated IAM user (`Phase 1 Read-Only Policy` from `docs/DESIGN.md`), choose **"Paste a public key"** (never click *"Generate key pair"*, which downloads a private key file to your PC), and paste the public key shown by `dktx`.
4. Paste Tenancy OCID, User OCID, Home Region, and Subscribed Regions into `dktx` via `SafeSecretInput`:
   - Leave `Privilege Mode = read_only` initially and verify inventory, metrics, and `DAILY` usage cost sync cleanly.
   - Upgrade an account to `Privilege Mode = operator` only after attaching the compartment-scoped Phase 2 IAM policy in OCI Console.

---

## Step 7: Configure Mode N ("Nothing Installed" via Cloudflare Tunnel + Access) & Browser SSH/RDP Addition *(Coming in Code PR B & C)*

Mode N is a **full access mode**, not a stripped-down fallback: any browser without Tailscale or `HVR.exe` (for example a work PC) gets every `dktx` capability with **zero local files**. This sits alongside portable `HVR.exe` (not replacing it).

1. **Follow `dktx`'s built-in EN/VI Mode N Wizard *(Coming in Code PR B)* (web-to-web setup, zero PC files):**
   - **Cloudflare Zero Trust -> Networks -> Tunnels:** Create a Tunnel (`cloudflared`) routing your chosen hostname (for example `dktx.<your-domain>`) strictly to `http://127.0.0.1:3001` on the `dktx` Linux VPS (outbound-only tunnel; zero public inbound ports on VCN/firewall). Copy the Tunnel token and paste it into `dktx`'s `SafeSecretInput` *(Coming in Code PR B)*.
   - **Cloudflare Zero Trust -> Access -> Applications:** Create a **Self-hosted** Access application protecting that hostname with an Allow policy restricted strictly to your **Google / email identity + 2FA**. Copy your Access team domain (`https://<team>.cloudflareaccess.com`) and Application **Audience (AUD)** tag into `dktx` *(Coming in Code PR B)*.
2. **Two independent security locks + JWT verification *(Coming in Code PR B)*:**
   - When Mode N traffic arrives through the tunnel, `dktx` verifies the `Cf-Access-Jwt-Assertion` header against your Cloudflare Access team's public JWK certs and AUD tag (refusing any Mode N request lacking a valid Access JWT) **and** still requires your independent `dktx` **Passkey / TOTP session** behind Access.
3. **Full features + fresh second factor on dangerous actions:**
   - **SSH (`xterm.js`):** opens in-browser through `dktx` over the VPS's Tailscale link to `<vps-ts>:22`.
   - **RDP (browser RDP gateway on `dktx` VPS — *Coming in Code PR C*):** additive browser RDP gateway through the `dktx` Linux VPS to `<win-vps-ts>:3389` for Mode N and non-`HVR.exe` devices (`HVR.exe` continues supporting native `mstsc.exe` on Windows PC).
   - **HNMO AdminPanel proxy *(Coming in Code PR B)*:** proxied strictly over the VPS private link to paired HNMO hosts (no open proxy; HNMO's own AdminPanel login remains required).
   - **Step-up gate *(5-minute fresh second-factor check Coming in Code PR B)*:** dangerous actions (**stop/delete VPS**, **firewall edits**, **starting an SSH or RDP session**, and **HNMO update/restore/emergency lock**) require a **fresh second factor inside `dktx`** (passkey or TOTP verified within the **last 5 minutes**) plus **typing the machine name**.
4. **Built-in self-test & independent Mode N off switch *(Coming in Code PR B)*:**
   - Open `dktx`'s **Mode N Self-Test** screen to confirm green status for both the live Tunnel connection and `Cf-Access-Jwt-Assertion` verification.
   - Use the **Mode N switch in Settings** whenever you want Tailscale-only access: turning Mode N **off** immediately stops the Cloudflare Tunnel (`cloudflared`), leaving **no listener** and returning nothing at the public hostname while Mode T keeps running normally.

---

## Step 8: Optional HNMO Bridge Linking

If you run an HNMO server and want unified realm/backup/disk monitoring inside `dktx`:

1. Confirm HNMO Bridge `/api/control/*` binds only to its Tailscale IP (`100.64.x.y`) or `127.0.0.1` (and trusts authenticated private-link requests from `dktx` when proxying the AdminPanel in Mode N — *Code PR B*) — never a public interface.
2. In `dktx`, link the VPS instance to its paired HNMO Bridge URL (e.g., `https://<hnmo-node>.<your-tailnet>.ts.net:<port>` or `http://100.64.x.y:<port>` over encrypted tailnet; anti-SSRF paired-host proxy enforcement *Coming in Code PR B*) and complete pairing without saving key files on the owner's PC.
3. Verify `HnmoControlStatus` across all four realms (**S6.3**, **S9**, **Arena**, and **Classic 0.97d** with `realm` as an explicit field), `disk.usedPercent`, `backups`, and `crashWatch` appears on the instance card.

---

## Final Production Checklist

- [ ] Public port scan against each VPS's public IP shows **zero open management ports** (`22`, `3389`, `3001`, HNMO Bridge).
- [ ] Tailscale ACLs restrict `tag:mgmt` strictly to `autogroup:owner` / owner user *(confirmed by `dktx` ACL audit check coming in Code PR A)*; friends are never invited to the tailnet (`Share` single game machine with `tag:game` only).
- [ ] *(Coming in Code PR B)* Mode N self-test shows green when enabled (`Cf-Access-Jwt-Assertion` verified, independent `dktx` passkey session active, fresh 5-minute second factor enforced on dangerous actions, paired-host-only proxy); disabling Mode N stops the tunnel (`no listener`).
- [ ] If using portable `HVR.exe`, app data folder has user-only permissions, vault stays encrypted, Hub-signed SHA-256 verification is intact, and **Settings -> Erase local data** *(coming in Code PR A)* is available.
- [ ] `npm run hygiene` passes with **0 findings** before every commit/push.
- [ ] At least one `Administrator` has both **WebAuthn Passkey** and **TOTP** active, plus a tested offline backup of the SQLite database + encryption master key.
- [ ] `OracleFreeTierQuota` matches each OCI account's verified tier (`1500`/`9000` vs `3000`/`18000` A1 hours).
- [ ] 120-second commit-confirmed safety lock tested in `sandbox_mock` before running live network changes.
