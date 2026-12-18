# dktx and HNMO: how they connect

Status: owner decisions updated (17-18 Dec 2026). HNMO keeps its own login; `dktx` opens it as a paired revocable device and supports both Mode T (Tailscale) and Mode N ("nothing installed" Cloudflare Tunnel + Access) with zero files or helper apps on the owner's personal PC.

## Split of work
- **dktx** manages machines: Oracle accounts, VPS state, start/stop/snapshot, in-browser SSH (`xterm.js`), in-browser RDP (via a gateway on the `dktx` VPS), resources, cost, Tailscale / Cloudflare Access connectivity, alerts, audit log.
- **HNMO** manages the game: all four realms (`S6.3`, `S9`, `Arena`, `Classic 0.97d`), players, backups, updates, logs, maintenance, game alerts. Its admin panel and its own login stay as they are.

## Three layers
1. **Network (two full modes, Mode T + Mode N).**
   - `dktx` runs 24/7 on a Linux VPS inside the owner's tailnet (`100.64.0.0/10` / `*.ts.net`). Neither `dktx` nor VPS SSH/RDP/HNMO opens management ports to the public internet.
   - **Mode T (Tailscale -- main network):** the owner's phone and home PC join the tailnet (signing in to the Tailscale app only; no key files) and open `dktx` via Tailscale HTTPS (`*.ts.net`).
   - **Mode N ("nothing installed" -- complete mode, not just a fallback):** every `dktx` feature works from any browser (including work PCs or unmanaged browsers) with zero client software installed. Traffic travels Browser -> Cloudflare Access (Google/email + 2FA) -> outbound-only Cloudflare Tunnel to `dktx` on the Linux VPS, where `dktx` enforces its own passkey session behind Access (two locks) and verifies `Cf-Access-Jwt-Assertion` (team audience tag and signing certs).
   - Mode T and Mode N can both run at once; a `Settings` switch turns Mode N off (stopping the tunnel so the public hostname returns nothing / no listener).
   - **Tailscale sharing boundary (required):** friends are **never** invited to the tailnet. For a home-hosted game, the host uses Tailscale **"Share"** of that single game machine only.
   - **Tailscale ACL tags:** `tag:mgmt` covers `dktx`, VPS SSH/RDP, and admin panels (reachable only by `autogroup:owner` or the owner's user); `tag:game` exposes only game/web ports to shared users; default deny for everything else. `dktx` generates this ACL JSON (Copy button -- never a file) and checks live ACLs via the Tailscale API when a read-only token is configured, warning if `tag:mgmt` is reachable by anyone else.
   - **Browser RDP & SSH (no `HVR.exe` on the owner's PC):** SSH uses `xterm.js` in the browser through `dktx`; RDP runs in the browser through a gateway on the `dktx` VPS reachable only through `dktx` / Tailscale (over Mode T or Mode N).
   - **Mode N HNMO admin-panel proxying & step-up gate:** `dktx` proxies paired HNMO admin panels strictly over the VPS private link to paired hosts (no open proxy; HNMO's own login stays required). Dangerous actions (stop/delete VPS, firewall changes, starting SSH/RDP sessions, HNMO update/restore/emergency lock) are available in full and require a **fresh second factor inside `dktx`** (passkey or TOTP within the last 5 minutes) plus **typing the machine name**.
2. **Identity.** HNMO has its own login. `dktx` is paired to each HNMO host once (one-time code or QR shown on the host) and then holds its own revocable device key with a role: view only, operator, administrator. Dangerous actions require typing the machine name and a fresh second factor (within 5 minutes).
3. **Contract.** HNMO publishes a versioned management API covering all four realms (**S6.3**, **S9**, **Arena**, and **Classic 0.97d**) per realm (`status`, `players`, `backups`, `logs`, `updates`), with `realm` as an explicit field. `dktx` calls only that API and never reads HNMO files or its database. Both repos run a contract test.

## What the owner sees
A machine card per VPS. A machine that runs HNMO shows a game server card (state, version, players, last backup, alerts) with buttons: open admin panel (over Tailscale directly in Mode T, or proxied over the private link by `dktx` in Mode N; HNMO's own login still required), backups, players, update, emergency lock. A Mode N setup & self-test page guides Tunnel + Access creation step-by-step in EN/VI, takes the tunnel token in a `SafeSecretInput`, shows green/red Access + Tunnel health, and offers a Mode N on/off switch. Alerts and audit entries from both sides appear in one timeline.

## Secret, ACL, and API key method (no files on PC)
- **Nothing is created or downloaded on the owner's personal PC (no key files, no downloads).** Secrets in general (Oracle keys, Tailscale auth keys, Cloudflare Tunnel tokens) are generated in-service and pasted web-to-web; never ask the owner to create or upload a file.
- **Oracle API keys:** do **not** use Oracle's *"Generate key pair"* download button. Instead, **`dktx` generates the key pair itself**, stores the private key encrypted at rest inside `dktx`, and displays **only the public key** for pasting into the Oracle Console (*"Paste a public key"*).
- **Tailscale auth keys & ACL JSON:** `dktx` generates copyable ACL JSON (owner pastes into Tailscale Admin Console) and accepts ephemeral/pre-approved tagged auth keys pasted web-to-web.
- **Cloudflare Tunnel token:** created in the Cloudflare dashboard following built-in EN/VI steps and pasted directly into `dktx`'s `SafeSecretInput`.

## What HNMO still needs (HNMO 1.0.8, groups admin and hub)
- Host access check must accept the private network (`100.64.0.0/10`, `*.ts.net`, and trusted `dktx` VPS private-link reverse-proxied requests for paired admin-panel access) instead of rejecting them.
- Per-device keys instead of one shared host token; revoke from the host.
- Token file protected with Windows ACL, or `0600` owned by the service user on Linux.
- Tailscale doc parity: friends are never invited to the owner's tailnet -- home-hosted games share only the single game machine via Tailscale **"Share"** (`tag:game`), isolated from `tag:mgmt`.
- Versioned management API covering all four realms (**S6.3**, **S9**, **Arena**, and **Classic 0.97d**) per realm (`status`, `players`, `backups`, `logs`) with `realm` as an explicit field, plus a contract test shared with `dktx`.

## Safety rules
- **Owner PC rule:** nothing is created, downloaded, or required to be installed on the owner's personal PC (no key files, no downloads, and no `HVR.exe`/local helper required on the owner's PC); Mode T uses Tailscale login only and Mode N requires zero client apps.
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
