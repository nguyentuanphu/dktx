# HNMO VPS Remote (HVR) Setup Guide — `HVR.exe`, Mode T / Mode N & 24/7 VPS Deployment

`dktx` supports **three ways to run** — use any single one or both together:

1. **Part A — Portable `HVR.exe` on Windows PC (Local):** Zero installer; runs the local Control Plane and Windows tray helper directly on your PC.
2. **Part B & C — 24/7 Linux Oracle VPS (`Mode T` Tailscale and/or `Mode N` Cloudflare Tunnel + Access):** Always-on VPS deployment for **24/7 continuous monitoring & alerts**, phone Tailscale access, and zero-install browser access (with additive browser `xterm.js` SSH & browser RDP gateway for devices without `HVR.exe`).
3. **Both at once:** Run `HVR.exe` locally on your PC while keeping the 24/7 Linux VPS active for continuous alerts, phone access, and Mode N browser access.

---

## Where Data Lives & When Alerts Run (`24/7`)

| Run Mode | Where DB, Vault & State Live | When Alerts Run | PC Safety & Key Handling |
| :--- | :--- | :--- | :--- |
| **`HVR.exe` on PC (Local)** | Local SQLite DB, AES-256-GCM vault, DPAPI SSH keys, and Tailscale state stored in `HVR.exe`'s own **user-only** app data directory. | **Local only** (checks pause when `HVR.exe` exits or PC sleeps). | Explicit owner exception strictly for `HVR.exe`'s own app data: encrypted at rest, user-only ACL permissions, code-signed / Hub-signed SHA-256 verified update, plus **Settings → Erase local data** *(coming in Code PR A)*. |
| **24/7 Linux VPS (`Mode T` / `Mode N`)** | `/var/lib/dktx` (DB), `/etc/dktx/keys/master.key`, Tailscale `tag:mgmt` state, and optional Mode N Tunnel config on VPS. | **True 24/7** background polling, idle checks & Web Push alerts. | Mode T requires only Tailscale app sign-in on phone/home PC (no manual key files); Mode N *(coming in Code PR B)* requires zero software or files on any browser device. |
| **Both at once** | Separate independent DB/vault on PC (`HVR.exe`) and on Linux VPS. | **24/7 alerts run continuously on the Linux VPS.** | Never create or download Oracle key files by hand in any mode: in-`dktx` Oracle key pair generation displaying **only the public key** to paste in OCI Console (*"Paste a public key"*) is **coming in Code PR A**. |

### Which Mode Is Right for Me?

- **Local `HVR.exe` only:** Fastest zero-VPS option if you only manage instances from your Windows PC and don't need 24/7 alerts when your PC is off.
- **24/7 Linux VPS (`Mode T` and/or `Mode N`):** Pick this when you want **24/7 monitoring & Web Push alerts**, **phone** management (`Mode T`), or full browser management from a **work/unmanaged PC with nothing installed** (`Mode N` + browser RDP gateway — *coming in Code PR B/C*).
- **Both at once:** Best if you want **24/7 VPS alerts & Mode T/N access** while keeping portable **`HVR.exe`** tray shortcuts and native `mstsc.exe` RDP on your home PC.

---

## Prerequisites

- **Control Plane Host (your Windows PC or Linux VPS):** **Node.js `>=24.0.0`** (`node -v`).
- **Windows PC (`HVR.exe` portable exe):** **`.NET 10 Desktop Runtime`** (or **`.NET 10 SDK`** when building from source; published `HVR.exe` updates are checksum/Ed25519-verified via Hub release metadata).
- **For Mode T Remote Mesh & 24/7 VPS (Part B):** **Tailscale** signed in on your Linux VPS (`tag:mgmt`), Windows VPS, and your phone/home PC under the same tailnet, with **MagicDNS** and **HTTPS Certificates** enabled. Never invite friends to the tailnet — home-hosted games use Tailscale **"Share"** of a single `tag:game` machine only.
- **For Mode N ("Nothing Installed", Part C):** A Cloudflare account with **Zero Trust Tunnel + Access** (zero client software on work/unmanaged browsers).

---

## Part A: Run Portable `HVR.exe` on Windows PC (Zero Installer, Zero CMD Windows)

Nothing in Part A modifies Oracle Cloud or any remote VPS. `HVR.exe` stays supported as a portable zero-install executable whose own encrypted database, vault, and Tailscale state live in a user-only local folder *(cleanable anytime via **Settings → Erase local data** — coming in Code PR A)*.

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

1. Open **`https://<linux-vps>.<your-tailnet>.ts.net`** over **Mode T** (from your phone or home PC signed into Tailscale), or open your **Mode N** Cloudflare Access URL from any browser (no client apps needed).
2. Complete Step 1 (**TOTP + Passkey**) and (if also using `HVR.exe` on your PC) update `HVR.exe` -> **Pairing Token & Origins...** so **Dashboard URL** points to `https://<linux-vps>.<your-tailnet>.ts.net` (with **Allow HTTPS Tailscale MagicDNS origins** checked), or keep `HVR.exe` on local `:3410` alongside the 24/7 VPS.
3. *(Optional)* In HVR **Audit & Security**, pre-bind your `Google Email` to your `Administrator` user (no Google Cloud Console app or per-host Client ID/Secret needed — HVR relays Google Sign-In through `https://hnmo.au` using the pinned `'hvr-auth'` Ed25519 key while keeping TOTP/Passkey 2FA and Local Break-Glass Admin Login active).
4. In `dktx` **Oracle Accounts**, let `dktx` generate each OCI RSA API signing key pair internally (encrypting the private key inside `dktx`) and display **only the public key** *(**Coming in Code PR A**)*. In OCI Console for each tenancy, attach the Read-Only Policy and select **"Paste a public key"** (never click *"Generate key pair"* to download a key file to your PC). Sync inventory/quotas/costs starting in `Privilege Mode = read_only`, and use **Setup & Guide -> Auto-Discovery** to auto-link Tailscale IPs and connect HNMO AdminPanel & Bridge across all four realms (`S6.3`, `S9`, `Arena`, `Classic 0.97d`).
5. **Mode T ACL Safety *(Coming in Code PR A)*:** Copy `dktx`'s generated ACL JSON (`tag:mgmt` owner-only, `tag:game` shared game ports only, default deny) into Tailscale Admin Console; supply an optional read-only Tailscale API token so `dktx` warns if `tag:mgmt` is exposed to non-owners.

---

## Part C: Enable Mode N ("Nothing Installed" via Cloudflare Tunnel + Access) *(Coming in Code PR B & C)*

1. Use `dktx`'s built-in **EN/VI Mode N Setup Guide** *(Coming in Code PR B)* to create an outbound-only Cloudflare Tunnel (`http://127.0.0.1:3001`) + Cloudflare Access application (your Google/email login + 2FA) without creating files on your PC.
2. Paste the Tunnel token, team domain, and AUD tag into `dktx`'s `SafeSecretInput` and verify green status on the **Mode N Self-Test** screen (`Cf-Access-Jwt-Assertion` + Tunnel connected) *(Coming in Code PR B)*.
3. In Mode N, every feature works from any browser (`xterm.js` SSH; additive browser RDP gateway on the `dktx` Linux VPS **Coming in Code PR C**; paired-host HNMO AdminPanel proxy **Coming in Code PR B** with HNMO login still required). Dangerous actions require typing the machine name + a **fresh passkey/TOTP second factor within the last 5 minutes** *(Coming in Code PR B)*.
4. Toggle Mode N **off** in **Settings** anytime to stop the tunnel listener cleanly while keeping Mode T and/or `HVR.exe` active *(Coming in Code PR B)*.
