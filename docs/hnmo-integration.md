# dktx and HNMO: how they connect

Status: owner decisions updated (17-18 Dec 2026). HNMO keeps its own login; `dktx` opens it as a paired revocable device and supports **all three ways to run**: (1) portable `HVR.exe` on Windows PC (local control plane), (2) 24/7 Linux VPS via Mode T (Tailscale) and/or Mode N ("nothing installed" Cloudflare Tunnel + Access), or (3) both at once.

## Split of work
- **dktx** manages machines: Oracle accounts, VPS state, start/stop/snapshot, SSH (`HVR.exe` / `xterm.js`), RDP (`HVR.exe` native `mstsc.exe` on PC, plus an additive browser RDP gateway on the `dktx` Linux VPS for Mode N and devices without `HVR.exe`), resources, cost, Tailscale / Cloudflare Access connectivity, alerts, audit log.
- **HNMO** manages the game: all four realms (`S6.3`, `S9`, `Arena`, `Classic 0.97d`), players, backups, updates, logs, maintenance, game alerts. Its admin panel and its own login stay as they are.

## Three ways to run & Three layers
- **Supported run modes:**
  1. **`HVR.exe` on Windows PC (portable local):** Zero installer; runs the local control plane and tray helper on the PC, keeping its own SQLite database, AES-256-GCM encrypted vault, and Tailscale state in `HVR.exe`'s own user-only app data folder (**explicit owner exception** to the "no files on PC" rule, strictly for `HVR.exe`'s own app data). Continuous background alerts run 24/7 only on the VPS.
  2. **24/7 Linux VPS (`Mode T` and/or `Mode N`):** Runs continuously on the Linux VPS with VPS-stored DB/vault/Tailscale state and 24/7 alerting.
  3. **Both at once:** Keep portable `HVR.exe` on the PC alongside the 24/7 Linux VPS.

1. **Network (Mode T + Mode N + local `HVR.exe`).**
   - `dktx` runs 24/7 on a Linux VPS inside the owner's tailnet (`100.64.0.0/10` / `*.ts.net`). Neither `dktx` nor VPS SSH/RDP/HNMO opens management ports to the public internet.
   - **Mode T (Tailscale -- main network):** the owner's phone and home PC join the tailnet (signing in to the Tailscale app only; no manual key files) and open `dktx` via Tailscale HTTPS (`*.ts.net`).
   - **Mode N ("nothing installed" -- complete mode, not just a fallback) *(Coming in Code PR B & C)*:** every `dktx` feature works from any browser (including work PCs or unmanaged browsers) with zero client software installed. Traffic travels Browser -> Cloudflare Access (Google/email + 2FA) -> outbound-only Cloudflare Tunnel to `dktx` on the Linux VPS, where `dktx` enforces its own passkey session behind Access (two locks) and verifies `Cf-Access-Jwt-Assertion` (team audience tag and signing certs).
   - Mode T and Mode N can both run at once; a `Settings` switch turns Mode N off (stopping the tunnel so the public hostname returns nothing / no listener) *(Coming in Code PR B)*.
   - **Tailscale sharing boundary (required):** friends are **never** invited to the tailnet. For a home-hosted game, the host uses Tailscale **"Share"** of that single game machine only.
   - **Tailscale ACL tags:** `tag:mgmt` covers `dktx`, VPS SSH/RDP, and admin panels (reachable only by `autogroup:owner` or the owner's user); `tag:game` exposes only game/web ports to shared users; default deny for everything else. `dktx` generates this ACL JSON (Copy button -- never a manual file) and checks live ACLs via the Tailscale API when a read-only token is configured, warning if `tag:mgmt` is reachable by anyone else *(Coming in Code PR A)*.
   - **SSH & RDP across modes (keeping `HVR.exe`):** `HVR.exe` stays supported on the PC (native `mstsc.exe` + local SSH/AdminPanel tunnels). As an **addition** (not a replacement) for Mode N and for devices without `HVR.exe`, `dktx` provides browser `xterm.js` SSH and a browser RDP gateway on the `dktx` Linux VPS reachable only through `dktx` / Tailscale *(browser RDP gateway addition Coming in Code PR C)*.
   - **Mode N HNMO admin-panel proxying & step-up gate *(Coming in Code PR B)*:** `dktx` proxies paired HNMO admin panels strictly over the VPS private link to paired hosts (no open proxy; HNMO's own login stays required). Dangerous actions (stop/delete VPS, firewall changes, starting SSH/RDP sessions, HNMO update/restore/emergency lock) are available in full and require a **fresh second factor inside `dktx`** (passkey or TOTP within the last 5 minutes) plus **typing the machine name**.
2. **Identity.** HNMO has its own login. `dktx` is paired to each HNMO host once (one-time code or QR shown on the host) and then holds its own revocable device key with a role: view only, operator, administrator. Dangerous actions require typing the machine name and a fresh second factor (within 5 minutes) *(5-minute fresh window enforced in Code PR B)*.
3. **Contract.** HNMO publishes a versioned management API covering all four realms (**S6.3**, **S9**, **Arena**, and **Classic 0.97d**) per realm (`status`, `players`, `backups`, `logs`, `updates`), with `realm` as an explicit field. `dktx` calls only that API and never reads HNMO files or its database. Both repos run a contract test.

## What the owner sees
A machine card per VPS. A machine that runs HNMO shows a game server card (state, version, players, last backup, alerts) with buttons: open admin panel (over Tailscale directly in Mode T, or proxied over the private link by `dktx` in Mode N *Coming in Code PR B*; HNMO's own login still required), backups, players, update, emergency lock. A Mode N setup & self-test page *(Coming in Code PR B)* guides Tunnel + Access creation step-by-step in EN/VI, takes the tunnel token in a `SafeSecretInput`, shows green/red Access + Tunnel health, and offers a Mode N on/off switch. Alerts and audit entries from both sides appear in one timeline.

## Secret, ACL, and API key method (no manual key files on PC)
- **Nothing is created or downloaded on the owner's personal PC (except `HVR.exe`'s own user-only app data).** Secrets in general (Oracle keys, Tailscale auth keys, Cloudflare Tunnel tokens) are generated in-service and pasted web-to-web; never ask the owner to create or upload a file by hand.
- **Oracle API keys:** do **not** use Oracle's *"Generate key pair"* download button. Instead, **`dktx` generates the key pair itself** *(Coming in Code PR A)*, stores the private key encrypted at rest inside `dktx`, and displays **only the public key** for pasting into the Oracle Console (*"Paste a public key"*).
- **Tailscale auth keys & ACL JSON:** `dktx` generates copyable ACL JSON *(Coming in Code PR A)* (owner pastes into Tailscale Admin Console) and accepts ephemeral/pre-approved tagged auth keys pasted web-to-web.
- **Cloudflare Tunnel token *(Coming in Code PR B)*:** created in the Cloudflare dashboard following built-in EN/VI steps and pasted directly into `dktx`'s `SafeSecretInput`.

## What HNMO still needs (HNMO 1.0.8, groups admin and hub)
- Host access check must accept the private network (`100.64.0.0/10`, `*.ts.net`, and trusted `dktx` VPS private-link reverse-proxied requests for paired admin-panel access) instead of rejecting them.
- Per-device keys instead of one shared host token; revoke from the host.
- Token file protected with Windows ACL, or `0600` owned by the service user on Linux.
- Tailscale doc parity: friends are never invited to the owner's tailnet -- home-hosted games share only the single game machine via Tailscale **"Share"** (`tag:game`), isolated from `tag:mgmt`.
- Versioned management API covering all four realms (**S6.3**, **S9**, **Arena**, and **Classic 0.97d**) per realm (`status`, `players`, `backups`, `logs`) with `realm` as an explicit field, plus a contract test shared with `dktx`.

## Safety rules
- **Owner PC rule & `HVR.exe` exception:** nothing is created or downloaded by hand on the owner's personal PC (never create or download key files); all manual secrets/keys are generated inside services and pasted web-to-web. The **only approved exception** on the PC is portable **`HVR.exe`'s own app data** (local SQLite DB, encrypted vault, and Tailscale state), protected with:
  - Vault encrypted at rest (AES-256-GCM + Windows DPAPI);
  - User-only file/folder ACL permissions on `HVR.exe`'s app data folder;
  - Code signing when available, and Hub-signed Ed25519 + SHA-256 checksum verification on every HVR update;
  - An **"Erase local data"** button in Settings *(Coming in Code PR A)*.
- **24/7 alerting boundary:** background alert monitoring runs 24/7 only on the Linux VPS deployment (local `HVR.exe` pauses checks when closed).
- **Zero-install browser guarantee (Mode N):** Mode N still requires zero software or files on any browser device (`HVR.exe` is never needed on work/unmanaged PCs).
- **Tailscale isolation:** friends are never added to the tailnet; `tag:mgmt` is strictly restricted to the owner (`autogroup:owner` / owner user) and monitored by `dktx`'s live ACL audit check; home game sharing uses single-machine Share (`tag:game`).
- **Two locks in Mode N:** Cloudflare Access (Google/email + 2FA) + `Cf-Access-Jwt-Assertion` signature/audience verification in `dktx` + `dktx` passkey session. Requests missing valid Access JWTs are refused when Mode N is active; disabling Mode N stops the tunnel listener completely.
- **Oracle API keys:** generated inside `dktx` (never via Oracle's *"Generate key pair"* download); `dktx` stores the private key encrypted and shows only the public key for pasting into Oracle Console (*"Paste a public key"*). Keys are read-only by default, least privilege, one per Oracle account (verify current Oracle documentation for what can be granted and what the free tier allows).
- **HNMO proxy anti-SSRF:** `dktx`'s Mode N admin-panel proxy accepts targets strictly from paired HNMO hosts (no open proxy).
- **Fresh step-up on dangerous actions:** stop/delete VPS, firewall edits, starting SSH/RDP sessions, and HNMO update/restore/emergency lock require a fresh second factor (passkey or TOTP verified within the last 5 minutes) plus typing the machine name.
- No secrets in this repo or in chat; secrets are entered by the owner in the app's own secret input and stored encrypted.
- Anything that could lock the owner out reverts by itself after 2 minutes unless confirmed.
- Every action is logged with who, when and from which device.

## Open questions (remaining)
- Exact minimum Oracle permissions (verify in documentation).
- Implementation details & library selection for the Linux VPS browser RDP gateway (e.g. containerized/local FreeRDP + Guacamole/WebRTC/noVNC bridge isolated behind `127.0.0.1`).
- Contract format and where the shared HNMO/`dktx` contract test lives.

## Unified Google Sign-In via hnmo.au Hub Relay
- `dktx` delegates Google OAuth through `hnmo.au` (`GET /api/hvr-auth/public-key`, `GET /api/hvr-auth/start`, `POST /api/hvr-auth/exchange`) with **mandatory PKCE `S256`** on both `/start` and `/exchange`, eliminating per-host Google OAuth Client ID/Secret setup.
- Assertions are signed with a dedicated Hub Ed25519 key (`HNMO-HVR-IDENTITY-V1\n`, `purpose: "hvr-google-signin-v1"`) pinned fail-closed in `dktx`.
- **Single-use `jti`/`nonce` replay cache:** `dktx` requires `jti` + bound `nonce` + short `nbf`/`exp` bounds on every signed assertion and records consumed `jti`, `nonce`, and assertion digests in a single-use replay cache.
- Generic Hub refusal codes (`signin_refused`, `auth_failed`, `bad_origin` / `unregistered_origin`) map cleanly to login guidance alongside **Local Break-Glass Admin Login**, and UI notices inform the host that `hnmo.au` confirms the receiving HVR origin and records the Control Plane host/VPS IP in sign-in history.
