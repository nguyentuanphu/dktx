# `dktx` Setup Guide — Local PC Test & Live VPS Deployment

Follow **Part A** first to safely test the entire UI, multi-account dashboard, Step-Up 2FA, and Windows Helper on your personal PC using `sandbox_mock` data (zero changes to real cloud accounts or VPSs). When ready, follow **Part B** to deploy the single `dktx` Control Plane onto your **Linux Oracle VPS** behind Tailscale MagicDNS HTTPS (`*.ts.net`).

---

## Prerequisites

- **On the Control Plane host (Local PC or Linux/Windows VPS):** **Node.js `>=24.0.0`** (`node -v`).
- **On your personal Windows PC (to run the Windows Helper Tray for SSH & RDP):** **`.NET 10 SDK`** (or download the `dktx-windows-helper-win-x64` artifact from GitHub Actions CI runs).
- **For Part B (Live VPS mesh):** **Tailscale** installed on your Linux VPS, Windows VPS, Windows PC, and phone under the same tailnet, with **MagicDNS** and **HTTPS Certificates** enabled in the Tailscale Admin Console.

---

## Part A: Test Locally on Your Windows PC (`sandbox_mock` Mode)

Nothing in Part A touches Oracle Cloud or any remote VPS.

### 1. Launch One-Click Local Console (Built-In Setup Wizard Opens Automatically)

* **Fastest (Zero Commands):** Inside the `dktx` folder, **double-click `Start-Dktx-Local.cmd`** (or right-click `Start-Dktx-Local.ps1` -> **Run with PowerShell**). It checks Node 24, builds if needed, launches Windows Helper Tray, starts `apps/server`, and automatically opens **`http://localhost:3410`** in your browser.
* **Or manually from PowerShell inside the `dktx` folder:**

```powershell
npm ci
npm run build
npm start
```

You should see output ending with:
`[dktx] Open web console at: http://localhost:3410`

### 2. First-Run Bootstrap & Explore Safely

1. Open **`http://localhost:3410`** in your browser (use `localhost`, not `127.0.0.1`, so browser Passkeys / PWA features treat it as a Secure Context).
2. Create your initial **`Administrator`** login + strong password (`>= 12` chars, 3+ classes).
3. Scan or copy the **TOTP** secret into your authenticator app and verify a 6-digit code. *(Save the recovery codes shown.)*
4. Go to **Accounts -> Add Oracle Account**:
   - Set **Provider Mode** = `sandbox_mock`.
   - Add two mock accounts (for example, `Account A — Ampere 1500/9000` and `Account B — Legacy 3000/18000` + a mock Windows Server VM) via `SafeSecretInput`.
5. Test key safety workflows safely in **Dashboard**, **Instance Detail**, and **Audit & Security**:
   - Multi-account instance cards, CPU/RAM/disk/bandwidth charts, Always Free quota meters, 7-day idle warnings, and Windows license cost warnings.
   - **Step-Up 2FA + typed target confirmation** for simulated power actions (`START` / `SOFTSTOP` / `SOFTRESET`) and boot-volume backups.
   - **120-second Commit-Confirmed Safety Lock** in **Audit & Security** / Safety Lock tests (try both confirming within 120s and letting it expire to verify automatic revert).
   - **Tamper-Evident Audit Log -> Verify Hash Chain**.

### 3. Pair & Test the Windows Helper Tray Locally (Optional)

In a **second PowerShell terminal** inside the `dktx` folder:

```powershell
npm run helper:run
```

*(Or build a standalone folder under `dist/windows-helper/` using `npm run helper:publish` and run `Dktx.Helper.Tray.exe` directly.)*

Then pair it with your local console:
1. In `dktx` web UI -> **Audit & Security -> Paired Windows Helper Devices**: enter a device name (e.g. `My-Windows-PC`), role cap (`Operator` or `Administrator`), complete Step-Up 2FA, and copy the **one-time Pairing Code**.
2. Right-click the **`dktx Helper — 127.0.0.1:47390`** tray icon near the Windows clock:
   - Click **`Pairing Token & Origins...`**: enter the pairing token/code, verify Allowed Origin includes `http://localhost:3410`, and set Dashboard URL = `http://localhost:3410`.
   - Click **`Manage Local SSH Keys...`** to generate or import a local SSH key (protected by Windows DPAPI — never uploaded to `apps/server`).
   - Click **`Open Dashboard`** from the tray menu to launch `dktx`.

---

## Part B: Deploy on Your Linux Oracle VPS Over Tailscale (`*.ts.net`)

Per the `17 Dec 2026` decision, **only ONE `dktx` Control Plane runs on your existing Linux Oracle VPS** — no 3rd VPS is needed, and the Windows VPS stays completely independent (managed remotely via OCI API + Tailscale RDP/SSH/HNMO). Full reference configs live in [`docs/DEPLOY_TAILSCALE.md`](./DEPLOY_TAILSCALE.md).

> **Note:** If you ever choose to run the Control Plane on a Windows Server VPS instead, follow the Windows Server section in [`docs/DEPLOY_TAILSCALE.md#windows-server-vps-alternative-powershell--ntfs-acls--task-scheduler--service`](./DEPLOY_TAILSCALE.md).

### 1. Run the Automated VPS Installer (Recommended — Zero Manual Editing)

Upload or unpack the `dktx` folder on your **Linux Oracle VPS** (or run inside your existing local checkout directory), then execute **one command**:

```bash
sudo bash scripts/install-linux-vps.sh
```

That script automatically installs/builds the project into `/opt/dktx`, creates `/var/lib/dktx` (`chmod 700`) and `/etc/dktx/dktx.env` (`chmod 600`), reads your VPS's Tailscale `*.ts.net` name and `100.64.x.y` IP, starts `dktx.service` via `systemd`, configures Caddy privately on the Tailscale IP, and prints your ready URL.

*(Windows Server VPS equivalent: run `.\scripts\install-windows-vps.ps1` as Administrator inside the `dktx` folder.)*

---

<details>
<summary>Manual Step-by-Step Alternative (for custom setups)</summary>

1. From inside your `dktx` project directory:
```bash
# Install Node.js >= 24.0.0 first, then:
npm ci
npm run build

sudo mkdir -p /var/lib/dktx /etc/dktx
sudo chmod 700 /var/lib/dktx /etc/dktx
```

### 2. Create Protected Environment Config (`/etc/dktx/dktx.env`)

Check your Linux VPS Tailscale MagicDNS hostname with `tailscale status` (e.g., `linux-vps.your-tailnet.ts.net`), then create `/etc/dktx/dktx.env` (`chmod 600`):

```dotenv
HOST=127.0.0.1
PORT=3001
NODE_ENV=production
DKTX_DATA_DIR=/var/lib/dktx
DKTX_MASTER_KEY_PATH=/var/lib/dktx/master.key
DKTX_RP_ID=<linux-vps>.<your-tailnet>.ts.net
DKTX_RP_ORIGIN=https://<linux-vps>.<your-tailnet>.ts.net
DKTX_COOKIE_SECURE=true
# Optional Web Push (generate with: npx web-push generate-vapid-keys):
# DKTX_VAPID_PUBLIC_KEY=...
# DKTX_VAPID_PRIVATE_KEY=...
# DKTX_VAPID_SUBJECT=mailto:you@example.com
```

### 3. Run Under `systemd` + Private HTTPS Proxy (Caddy on Tailscale IP)

1. Run `node /opt/dktx/apps/server/dist/src/index.js` as a `systemd` service loading `EnvironmentFile=/etc/dktx/dktx.env`.
2. Check your VPS's Tailscale IPv4 (`tailscale ip -4`, inside `100.64.0.0/10`).
3. Configure Caddy (`bind <tailscale-ip>`) so port `443` for `https://<linux-vps>.<your-tailnet>.ts.net` listens **strictly on Tailscale** (never interfering with public `0.0.0.0:443` if you run game web services separately) and proxies `/api/*` + `/ws*` + frontend requests cleanly to `127.0.0.1:3001` (exact Caddyfile & Nginx examples are in [`docs/DEPLOY_TAILSCALE.md`](./DEPLOY_TAILSCALE.md#step-5-configure-private-https-reverse-proxy-caddy-or-nginx)).
4. Confirm in `ufw` and OCI VCN Security Lists that public SSH (`22`), RDP (`3389`), and `dktx` (`3001`) are **never** open to `0.0.0.0/0` (verify working Tailscale + OCI Serial Console fallback **before** removing public `22`).

### 4. First Login, Google Sign-In, Windows Helper & Oracle Accounts

1. Open **`https://<linux-vps>.<your-tailnet>.ts.net`** from your PC or phone (while connected to Tailscale).
2. Bootstrap your `Administrator` account + enroll **TOTP** and a **Passkey**.
3. *(Optional)* In Google Cloud Console -> OAuth 2.0 Web Client, authorize:
   ```text
   https://<linux-vps>.<your-tailnet>.ts.net/api/auth/google/callback
   ```
   Then enable **Google Sign-In** in `dktx` **Audit & Security** via `SafeSecretInput` and bind your `Google Email` onto your allowlisted `Administrator` user.
4. On your Windows PC, open **`Pairing Token & Origins...`** in `dktx Helper`: add `https://<linux-vps>.<your-tailnet>.ts.net` to Allowed Origins and Dashboard URL.
5. In OCI Console for each Oracle account, create a dedicated `dktx-service` IAM user + RSA signing key + **Phase 1 Read-Only Policy** (or copy both directly from the built-in **Setup & Guide** tab inside `dktx`), and add both accounts starting in **`Privilege Mode = read_only`** first. Upgrade to **`operator`** only after verifying inventory, Always Free quotas, and Oracle Cloud Agent metrics look right.

</details>
