# HNMO VPS Remote (HVR) — Multi-Account Oracle Cloud & Private Fleet Console

**`HNMO VPS Remote (HVR)`** (`dktx` internal workspace) is an independent, self-hosted control plane, PWA, and Windows Tray app (**`HVR.exe`**) for managing multiple **Oracle Cloud Infrastructure (OCI)** accounts, Linux and Windows Server VPS instances, Always Free quotas, costs, direct private-mesh **SSH / RDP**, and **HNMO** game-server auto-discovery & management — **with zero public management ports and zero SSH private keys stored on the server**.

> **Important Security Boundaries**
> - **Private Mesh Only:** HVR, SSH (`22`), RDP (`3389`), and HNMO AdminPanel/Bridge are accessed only over **Tailscale** (`100.64.0.0/10`, `*.ts.net`) or **WireGuard** (`RFC1918`). Never expose management ports to `0.0.0.0/0`.
> - **Zero Server-Side SSH/RDP Secrets:** SSH private keys remain strictly in your Windows PC's **DPAPI** vault / local `ssh-agent` (`HVR.exe`), RDP launches native `mstsc.exe` directly over Tailscale, and loopback-only HNMO AdminPanels (`127.0.0.1:8095–8097`) open via 1-click **HVR SSH Local Port-Forward Tunnels**.
> - **Independent from HNMO:** HVR has its own repository, auth, and CI. HNMO keeps its own AdminPanel login; HVR discovers and connects to HNMO safely over Tailscale or SSH tunnel (`docs/HNMO_NEEDS.md`).

---

## Documentation & Setup Links

| Guide | What It Covers |
| :--- | :--- |
| **[Setup Guide (Local PC & VPS)](./docs/SETUP_GUIDE.md)** | Start here: single-file `HVR.exe` launcher (no CMD window), built-in Tailscale & HNMO Auto-Discovery, pairing, `sandbox_mock` testing, and Linux/Windows VPS setup. |
| **[Private Network & TLS Deployment](./docs/DEPLOY_TAILSCALE.md)** | Caddy / Nginx reverse-proxy configs, `systemd` & Windows Server instructions, firewall rules, Google OAuth over `*.ts.net`, and Web Push VAPID setup. |
| **[Architecture & Security Design](./docs/DESIGN.md)** | Official OCI IAM least-privilege policies, threat model, split-trust SSH/RDP architecture, Always Free limits, Google Sign-In allowlist design, and roadmap. |
| **[Post-1.0.7 HNMO Needs](./docs/HNMO_NEEDS.md)** | Checklist of changes requested on the HNMO `1.0.8` side once HNMO `1.0.7` finishes release gates. |

---

## Quick Start (`HVR.exe` — No Console Window Needed)

Requires **Node.js `>=24.0.0`** and **`.NET 10`** (SDK to build from source, or `.NET 10 Desktop Runtime` when running the published **`HVR.exe`**):

- **Build single-file `HVR.exe` + PWA + Server in 1 command:**
  ```bash
  npm ci
  npm run build:hvr
  ```
  Then double-click **`dist/HVR/HVR.exe`** (or run `Start-Dktx-Local.cmd` once to auto-install/build and start `HVR.exe`).
  - `HVR.exe` starts the local Control Plane silently in the background (`http://localhost:3410`), stays in the Windows system tray (survives closing any terminal), auto-detects local HNMO AdminPanels, and opens the dashboard on click.
  - Double-click **`Deploy-To-Linux-Vps.cmd`** when ready to deploy 24/7 to your Linux VPS over Tailscale (the Windows VPS still needs zero HVR files!).
- **Manual terminal option (without `HVR.exe`):**
  ```bash
  npm ci
  npm run build
  npm start
  ```

Open **`http://localhost:3410`** in your browser — the **Setup & Guide** tab inside the app automatically scans Tailscale peers, local/remote HNMO instances, and Oracle accounts step by step.

---

## Repository Structure

- `packages/shared` (`@dktx/shared`): Shared TypeScript DTOs, RBAC permission matrix (`Viewer` / `Operator` / `Administrator`), Step-Up 2FA & typed confirmation rules, and Tailscale/WireGuard CIDR validation.
- `apps/server` (`@dktx/server`): Cross-platform Node 24 Control Plane (Express + WebSockets, SQLite WAL + AES-256-GCM `CryptoVault`, TOTP + WebAuthn Passkeys + Google OAuth2 PKCE pinned-`sub` allowlist, OCI HTTP Signature v1 signer, `DAILY` usage caching + `429` backoff, Tailscale/HNMO auto-discovery routes, 120s commit-confirmed rollback watchdog, hash-chained Audit Log, Web Push).
- `apps/web` (`@dktx/web`): React 19 + Vite PWA (`HNMO VPS Remote (HVR)` multi-account dashboard, `SafeSecretInput`, Always Free gauges, 7-day idle warnings, `xterm.js` terminal, Built-In Auto-Discovery & HNMO SSH Tunnel controls, Alerts & Audit Log console).
- `apps/windows-helper` (`.NET 10`): `Dktx.Helper.Core` (`SSH.NET` interactive shell + `ForwardedPortLocal` AdminPanel tunnel + `SanitizedRdpBuilder` + `TailscaleGuard`) and `Dktx.Helper.Tray` (single-file `HVR.exe` tray app on `127.0.0.1:47390`, High-DPI responsive dialogs, headless `LocalServerManager`, DPAPI SSH key vault, `mstsc.exe` launcher).

---

## Verification Commands

```bash
npm run hygiene      # Public-repo scanner (keys, OCIDs, public IPs, local paths)
npm run typecheck    # TypeScript across shared, server, and web
npm run build        # Compile packages and Vite PWA bundle
npm test             # Node 24 test suite (shared + server + web)
npm run helper:test  # .NET 10 Dktx.Helper.Core test suite
npm run helper:publish # Publish single-file Windows binary -> dist/HVR/HVR.exe
```
