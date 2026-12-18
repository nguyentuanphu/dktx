# HNMO VPS Remote (HVR) — Multi-Account Oracle Cloud & Private Fleet Console

**`HNMO VPS Remote (HVR)`** (`dktx` internal workspace) is an independent, self-hosted fleet console, PWA, and portable Windows Tray app (**`HVR.exe`**) for managing multiple **Oracle Cloud Infrastructure (OCI)** accounts, Linux and Windows Server VPS instances, Always Free quotas, costs, private-mesh **SSH / RDP**, and **HNMO** game-server auto-discovery & management across all four realms (**S6.3**, **S9**, **Arena**, **Classic 0.97d**) — **with zero public management ports**.

---

## Three Supported Ways to Run `dktx` (Data Placement & 24/7 Alerts)

| Run Mode | Where Data & State Live | Alerting & Uptime | Best Used For |
| :--- | :--- | :--- | :--- |
| **1. Portable `HVR.exe` on PC (Local)** | SQLite DB, AES-256-GCM vault, DPAPI keys, and Tailscale state stored on your PC inside **`HVR.exe`'s own user-only app data folder** *(explicit exception strictly for `HVR.exe`'s own app data; **Settings → Erase local data** coming in Code PR A)*. | **Only while `HVR.exe` is running** on your PC (pauses on close/sleep; **not** 24/7). | Quick portable desktop launches, local tray/DPAPI SSH keys, and native `mstsc.exe` RDP without installing anything. |
| **2. 24/7 Linux VPS (`Mode T` & `Mode N`)** | SQLite DB (`/var/lib/dktx`), `master.key` (`/etc/dktx/keys/master.key`), Tailscale `tag:mgmt` state, and optional Mode N Tunnel config stored on the Linux VPS. | **True 24/7** background polling, idle checks, and Web Push alerts. | Always-on monitoring, phone Tailscale (`Mode T`), and zero-install access from any browser (`Mode N` coming in Code PR B; browser RDP gateway coming in Code PR C). |
| **3. Both at Once** | Each runtime keeps its own isolated DB/vault/state independently (`HVR.exe` can point to `:3410` or `https://*.ts.net`). | **24/7 alerts run on the Linux VPS**; PC keeps portable `HVR.exe` tray convenience. | Recommended full setup: portable `HVR.exe` on home PC + 24/7 alerts, phone access, and Mode N browser access on VPS. |

### Which Mode Is Right for Me?
- Choose **Portable `HVR.exe` only** if you manage VPSs occasionally from your Windows PC, want zero VPS setup for `dktx`, and do not need 24/7 uptime/push alerts when your PC is off.
- Choose **24/7 Linux VPS (`Mode T` and/or `Mode N`)** if you want **24/7 alerts**, access from your **phone** over Tailscale (`Mode T`), or full browser management (including SSH & browser RDP gateway — *Coming in Code PR B/C*) from a **work/unmanaged PC with zero apps installed (`Mode N`)**.
- Choose **Both at once** if you want 24/7 VPS alerting, phone Tailscale (`Mode T`), and Mode N browser access everywhere **plus** portable `HVR.exe` tray launch & native `mstsc.exe` RDP on your home Windows PC.

> **Important Security Boundaries**
> - **Private Mesh + Mode N Two-Lock Access:** Management ports (`22`, `3389`, `3001`, HNMO Bridge) never open to `0.0.0.0/0`. **Mode T** uses Tailscale (`tag:mgmt` owner-only; friends are **never** invited to the tailnet — home game hosts use Tailscale **"Share"** of a single `tag:game` machine; copyable ACL JSON generator + live ACL warning **coming in Code PR A**). **Mode N** *(coming in Code PR B)* exposes zero open ports via an outbound Cloudflare Tunnel behind **Cloudflare Access** (Google/email + 2FA + `Cf-Access-Jwt-Assertion`) plus `dktx`'s passkey session and a 5-minute fresh second-factor check on dangerous actions.
> - **No Hand-Downloaded Key Files & `HVR.exe` PC Safety:** Never create/download Oracle or SSH key files by hand (in-`dktx` Oracle RSA key generation displaying **only the public key** to paste in OCI Console *"Paste a public key"* is **coming in Code PR A**). `HVR.exe` keeps its vault encrypted at rest under user-only Windows permissions *(ACL audit check & **Settings → Erase local data** coming in Code PR A)* and verifies updates via Hub-signed Ed25519 + SHA-256 checksums.
> - **Independent from HNMO:** HVR has its own repository, auth, and CI. HNMO keeps its own AdminPanel login; HVR discovers and connects to HNMO safely over Tailscale or trusted private-link proxy (`docs/HNMO_NEEDS.md`).

---

## Documentation & Setup Links

| Guide | What It Covers |
| :--- | :--- |
| **[Setup Guide (PC `HVR.exe` & 24/7 VPS)](./docs/SETUP_GUIDE.md)** | Start here: all 3 supported run modes (`HVR.exe`, 24/7 Linux VPS, or both), data location & 24/7 alert boundaries, `HVR.exe` safety, and auto-discovery. |
| **[Network Modes (`Mode T` & `Mode N`) & TLS](./docs/DEPLOY_TAILSCALE.md)** | Mode T Tailscale ACLs (`tag:mgmt`/`tag:game`, single-machine Share), Mode N Cloudflare Tunnel + Access (`Cf-Access-Jwt-Assertion`), Caddy/Nginx, and `HVR.exe` pairing. |
| **[Architecture & Security Design](./docs/DESIGN.md)** | Official OCI IAM least-privilege policies, threat model, split-trust SSH/RDP architecture, Always Free limits, Google Sign-In allowlist design, and roadmap. |
| **[dktx & HNMO Integration](./docs/hnmo-integration.md)** | Owner decisions (`17–18 Dec 2026`), Mode T/Mode N design, no-PC-files key method + `HVR.exe` app-data exception, and 4-realm contract (`S6.3`, `S9`, `Arena`, `Classic 0.97d`). |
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
