# `dktx` — Multi-Account Oracle Cloud & Private Fleet Console

**`dktx`** is an independent, self-hosted control plane, PWA, and Windows Tray Helper for managing multiple **Oracle Cloud Infrastructure (OCI)** accounts, Linux and Windows Server VPS instances, Always Free quotas, costs, direct private-mesh **SSH / RDP**, and optional **HNMO** game-server management — **with zero public management ports and zero SSH private keys stored on the server**.

> **Important Security Boundaries**
> - **Private Mesh Only:** `dktx`, SSH (`22`), RDP (`3389`), and HNMO AdminPanel are accessed only over **Tailscale** (`100.64.0.0/10`, `*.ts.net`) or **WireGuard** (`RFC1918`). Never expose management ports to `0.0.0.0/0`.
> - **Zero Server-Side SSH/RDP Secrets:** SSH private keys remain strictly in your Windows PC's **DPAPI** vault / local `ssh-agent` (`apps/windows-helper`), and RDP launches native `mstsc.exe` directly over Tailscale.
> - **Independent from HNMO:** `dktx` has its own repository, auth, and CI. HNMO keeps its own AdminPanel login; `dktx` pairs over the private network as a revocable client device (`docs/HNMO_NEEDS.md`).

---

## Documentation & Setup Links

| Guide | What It Covers |
| :--- | :--- |
| **[Setup Guide (Local PC & VPS)](./docs/SETUP_GUIDE.md)** | Start here: copy-paste steps to test locally with `sandbox_mock`, publish/pair the Windows Helper Tray, and deploy to your Linux (or Windows) VPS over Tailscale `*.ts.net`. |
| **[Private Network & TLS Deployment](./docs/DEPLOY_TAILSCALE.md)** | Caddy / Nginx reverse-proxy configs, `systemd` & Windows Server instructions, firewall rules, Google OAuth over `*.ts.net`, and Web Push VAPID setup. |
| **[Architecture & Security Design](./docs/DESIGN.md)** | Official OCI IAM least-privilege policies, threat model, split-trust SSH/RDP architecture, Always Free limits, Google Sign-In allowlist design, and roadmap. |
| **[Post-1.0.7 HNMO Needs](./docs/HNMO_NEEDS.md)** | Checklist of changes requested on the HNMO `1.0.8` side once HNMO `1.0.7` finishes release gates. |

---

## One-Click Start (Local PC `sandbox_mock` Test)

Requires **Node.js `>=24.0.0`** (and optional **`.NET 10 SDK`** for Windows Helper Tray):

- **Zero-download VPS option / One-click remote VPS deploy:**
  - **Local PC only (`Start-Dktx-Local.cmd`):** Double-click on your Windows PC — **neither VPS** needs any file downloaded or installed.
  - **24/7 Linux VPS deploy (`Deploy-To-Linux-Vps.cmd`):** Double-click on your Windows PC to automatically push & install `dktx` + Node 24 + Caddy + `*.ts.net` HTTPS onto your Linux VPS over Tailscale (the Windows VPS still needs zero `dktx` files!).
- **Manual terminal option inside the project directory:**

```bash
npm ci
npm run build
npm start
```

Open **`http://localhost:3410`** in your browser — the **Built-in Setup & Guide** inside the app walks you through every step (including **1-click Demo Accounts**).

To run the Windows Tray Helper standalone from terminal:

```bash
npm run helper:run
```

---

## Repository Structure

- `packages/shared` (`@dktx/shared`): Shared TypeScript DTOs, RBAC permission matrix (`Viewer` / `Operator` / `Administrator`), Step-Up 2FA & typed confirmation rules, and Tailscale/WireGuard CIDR validation.
- `apps/server` (`@dktx/server`): Cross-platform Node 24 Control Plane (Express + WebSockets, SQLite WAL + AES-256-GCM `CryptoVault`, TOTP + WebAuthn Passkeys + Google OAuth2 PKCE pinned-`sub` allowlist, OCI HTTP Signature v1 signer, `DAILY` usage caching + `429` backoff, 120s commit-confirmed rollback watchdog, hash-chained Audit Log, Web Push).
- `apps/web` (`@dktx/web`): React 19 + Vite PWA (multi-account dashboard, `SafeSecretInput`, Always Free gauges, 7-day idle warnings, `xterm.js` terminal, Alerts & Audit Log console).
- `apps/windows-helper` (`.NET 10`): `Dktx.Helper.Core` (`SSH.NET` + `SanitizedRdpBuilder` + `TailscaleGuard`) and `Dktx.Helper.Tray` (system tray on `127.0.0.1:47390`, DPAPI SSH key vault, interactive consent + host-key TOFU dialogs, `mstsc.exe` launcher).

---

## Verification Commands

```bash
npm run hygiene      # Public-repo scanner (keys, OCIDs, public IPs, local paths)
npm run typecheck    # TypeScript across shared, server, and web
npm run build        # Compile packages and Vite PWA bundle
npm test             # Node 24 test suite (shared + server + web)
npm run helper:test  # .NET 10 Dktx.Helper.Core test suite
```
