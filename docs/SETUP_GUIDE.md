# HNMO VPS Remote (HVR) Setup Guide — `HVR.exe`, Auto-Setup & VPS Deployment

Follow **Part A** first to run **`HVR.exe`** locally on your Windows PC and safely explore everything using **1-Click Demo (`sandbox_mock`)** accounts and built-in **Tailscale + HNMO Auto-Discovery**. When ready for 24/7 uptime, follow **Part B** to deploy the single Control Plane onto your **Linux Oracle VPS** behind Tailscale MagicDNS HTTPS (`*.ts.net`).

---

## Prerequisites

- **Control Plane Host (your Windows PC or Linux VPS):** **Node.js `>=24.0.0`** (`node -v`).
- **Windows PC (`HVR.exe`):** **`.NET 10 Desktop Runtime`** (or **`.NET 10 SDK`** when building from source; you can also download the prebuilt **`HVR-Windows-x64`** zip containing `HVR.exe` from GitHub Actions CI runs).
- **For Remote VPS & Multi-Device Mesh (Part B):** **Tailscale** signed in on your Windows PC, Linux VPS, Windows VPS, and phone under the same tailnet, with **MagicDNS** and **HTTPS Certificates** enabled in the Tailscale Admin Console.

---

## Part A: Run Single-File `HVR.exe` on Windows PC (Zero CMD Windows)

Nothing in Part A modifies Oracle Cloud or any remote VPS.

### 1. Build or Download `HVR.exe` & Double-Click to Run

* **Option 1 — Download `HVR.exe` (`HVR-Windows-x64` CI artifact):** Extract `HVR.exe` into your `HVR` project folder (or any folder — you can set the workspace folder inside **Pairing Token & Origins...** -> **Browse...**).
* **Option 2 — Build & Launch Automatically via `Start-Dktx-Local.cmd`:** Inside the folder, double-click **`Start-Dktx-Local.cmd`** once (it installs npm packages if missing, builds the backend & PWA, compiles `dist/HVR/HVR.exe`, and starts it in the Windows system tray).
* **Option 3 — Manual build:**
  ```powershell
  npm ci
  npm run build:hvr
  ```
  Then double-click **`dist\HVR\HVR.exe`**.

> **Zero Console Windows:** `HVR.exe` automatically starts `apps/server` silently in the background on `http://localhost:3410` and keeps running safely in your Windows system tray near the clock — you will never lose the tray icon when closing a terminal!

### 2. First-Run Setup Inside the Browser (`http://localhost:3410`)

Right-click the **`HVR`** tray icon -> **Open Dashboard** (or let `HVR.exe` open it automatically):

1. Start HVR and obtain the one-time **Bootstrap Setup Token** generated at first start (printed to the local console/logs and saved mode `0600` in `bootstrap.token`), then create your initial **`Administrator`** account + strong password (`>= 12` chars, 3+ character classes). The token is invalidated immediately after use.
2. Enroll **TOTP** (scan or copy secret into Google Authenticator / 1Password / Bitwarden) and optionally register a Windows Hello **Passkey**. *(Save backup recovery info safely.)*
3. Open the **Setup & Guide** tab (built straight into the app):
   - Click **⚡ Scan Network & Auto-Detect**:
     - Detects **local HNMO Admin Panel** (`127.0.0.1:8095–8097`) and **Bridge** (`127.0.0.1:8080`) on your PC.
     - Lists online **Tailscale peers** and suggests matches strictly by exact identity (Tailscale node ID or full hostname + tailnet suffix). Review each match and approve with **Administrator Step-Up 2FA** + typed confirmation (`apply-discovery`).
     - Detects remote HNMO Bridges and loopback-only Admin Panels on your VPSs and provides a **⚡ Connect via HVR SSH Tunnel** button that opens remote `127.0.0.1:8095` right in your browser over encrypted SSH.
   - Click **▶ Load 2 Demo Accounts in 1 Click** (Step 2) if you want to safely test multi-account quotas, power actions, 120-second firewall rollback safety locks, and audit log verification before adding real Oracle keys.

### 3. Pair `HVR.exe` & Add Local SSH Keys (For SSH, RDP & HNMO AdminPanel Tunnels)

1. In HVR Web UI -> **Setup & Guide** (Step 3) -> click **+ Generate HVR.exe Pairing Code**, authorize with 2FA, and copy the one-time pairing code.
2. Right-click the **`HNMO VPS Remote (HVR)`** tray icon near your Windows clock:
   - Click **`Pairing Token & Origins...`** -> paste the **Pairing Token**, click **`Use Local :3410`** so **Dashboard URL** is `http://localhost:3410` (matching the Allowed Origin), optionally check **`Start HNMO VPS Remote automatically with Windows`**, and click **`Save`**.
   - Click **`Manage Local SSH Keys...`** -> **Import Key** or **Paste Key** for your Oracle VPS SSH key (stored encrypted inside Windows DPAPI — never uploaded to the server).
   - Right-click the tray icon -> **`Open Local HNMO Admin Panel (Auto-Detect)`** anytime to jump straight into a running HNMO Admin Panel, or **`Open Dashboard`** to open HVR.

---

## Part B: Deploy 24/7 on Your Linux Oracle VPS Over Tailscale (`*.ts.net`)

Per the `17 Dec 2026` design, **only ONE HVR Control Plane runs on your existing Linux Oracle VPS** — no 3rd VPS is required, and your **Windows VPS needs zero HVR downloads** (managed remotely via OCI API + Tailscale RDP/SSH/HNMO). Full reference configs live in [`docs/DEPLOY_TAILSCALE.md`](./DEPLOY_TAILSCALE.md).

### 1. One-Click Remote Deploy From Your Windows PC (Easiest)

Make sure **Tailscale** is signed in on both your Windows PC and Linux VPS, then double-click **`Deploy-To-Linux-Vps.cmd`** inside your project folder (uses your local PC OpenSSH over Tailscale, never uploading SSH keys to any server). It packs the bundle, verifies its SHA-256 in a private `mktemp -d` staging folder, unpacks as the non-root `dktx` service user into `/opt/dktx`, installs **Node.js 24 LTS** (pinned binary checksum verification, zero `curl | bash`) + **Caddy**, stores `/etc/dktx/keys/master.key` (`0600`) kept apart from `/var/lib/dktx` (`0700`) so backing up the data directory alone does not include the master key, renews Tailscale certs via a root systemd timer without granting Caddy Tailscale operator privileges, and prints your ready `https://*.ts.net` URL and first-run `bootstrap.token` path.

*Or run directly on the Linux VPS inside the project folder:* `sudo bash scripts/install-linux-vps.sh`

*(Windows Server VPS alternative if hosting Control Plane on Windows instead of Linux: `.\scripts\install-windows-vps.ps1` as Administrator.)*

---

<details>
<summary>Manual Step-by-Step Alternative (Linux VPS Custom Config)</summary>

1. From inside your project directory on Linux:
   ```bash
   npm ci
   npm run build

   sudo mkdir -p /var/lib/dktx /etc/dktx
   sudo chmod 700 /var/lib/dktx /etc/dktx
   ```

2. Check your Linux VPS Tailscale MagicDNS hostname (`tailscale status`), create `/etc/dktx/keys` (`chown dktx:dktx`, `chmod 700`) **kept apart from the data folder** `/var/lib/dktx` (so backing up or copying `/var/lib/dktx` alone does not include `master.key`), and create `/etc/dktx/dktx.env` (`chmod 600`):
   ```dotenv
   HOST=127.0.0.1
   PORT=3001
   NODE_ENV=production
   DKTX_DATA_DIR=/var/lib/dktx
   DKTX_MASTER_KEY_PATH=/etc/dktx/keys/master.key
   DKTX_SETUP_TOKEN_PATH=/etc/dktx/keys/bootstrap.token
   DKTX_RP_ID=<linux-vps>.<your-tailnet>.ts.net
   DKTX_RP_ORIGIN=https://<linux-vps>.<your-tailnet>.ts.net
   DKTX_COOKIE_SECURE=true
   # Admin-only override (never set in standard installs; logs a warning when active):
   # HVR_RELEASE_PUBLIC_KEY=
   # Optional Web Push (generate with: npx web-push generate-vapid-keys):
   # DKTX_VAPID_PUBLIC_KEY=...
   # DKTX_VAPID_PRIVATE_KEY=...
   # DKTX_VAPID_SUBJECT=mailto:you@example.com
   ```

3. Run `node /opt/dktx/apps/server/dist/src/index.js` under `systemd` and configure Caddy (`bind <tailscale-ip>`) so HTTPS `443` listens **strictly on Tailscale** (`100.64.0.0/10`) and proxies to `127.0.0.1:3001` (exact examples in [`docs/DEPLOY_TAILSCALE.md`](./DEPLOY_TAILSCALE.md#step-5-configure-private-https-reverse-proxy-caddy-or-nginx)).
4. Confirm in `ufw` and OCI VCN Security Lists that public SSH (`22`), RDP (`3389`), and `3001` are **never** open to `0.0.0.0/0` (verify Tailscale SSH + OCI Serial Console fallback **before** removing public `22`).

</details>

### 2. Connect Your Real Oracle Accounts, Google Sign-In & HNMO Safely

1. Open **`https://<linux-vps>.<your-tailnet>.ts.net`** from your Windows PC or phone (while Tailscale is running).
2. Complete Step 1 (**TOTP + Passkey**) and update `HVR.exe` -> **Pairing Token & Origins...** on your Windows PC so **Dashboard URL** is `https://<linux-vps>.<your-tailnet>.ts.net` (with **Allow HTTPS Tailscale MagicDNS origins** checked).
3. *(Optional)* In Google Cloud Console -> OAuth 2.0 Web Client, authorize:
   ```text
   https://<linux-vps>.<your-tailnet>.ts.net/api/auth/google/callback
   ```
   Copy Client ID + Client Secret into HVR **Audit & Security** via `SafeSecretInput`, then bind your Google Email to your `Administrator` user.
4. In OCI Console for each Oracle tenancy, follow the walkthrough in **Setup & Guide -> Step 2** to create an `hvr-service` IAM user + Read-Only Policy + RSA API signing key, add each account in **Oracle Accounts** starting with **`Privilege Mode = read_only`**, sync inventory/quotas/costs, and use **Setup & Guide -> Auto-Discovery** to auto-link Tailscale IPs and connect HNMO AdminPanel & Bridge!
