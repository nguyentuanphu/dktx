# What `dktx` Needs From HNMO (Post-1.0.7 Owner Checklist)

> **Scope note:** Do **not** ask the HNMO team to change anything before HNMO `1.0.7` finishes its final release gate (`Q1`–`Q4`). This list records the exact HNMO `1.0.8` items needed once `1.0.7` ships, grounded in reading HNMO `HostOnly.cs`, `HostAccountEndpoints.cs`, `ControlEndpoints.cs`, `TailscaleHelper.cs`, `AdminPanel` roles (`ApiKeyRole.cs`), and `docs/deploy/vps.md`.

## Summary of Current HNMO Behavior vs `dktx` Integration

Owner decision (`17 Dec 2026`): **HNMO keeps its own AdminPanel login.** `dktx` acts as one more paired, revocable management device over the private network (Tailscale / WireGuard), opens the HNMO AdminPanel through the private network, and calls HNMO's management API without reading HNMO files or HNMO's PostgreSQL database directly.

Today (`1.0.7`), HNMO's Bridge (`/api/control/*`) only trusts loopback requests carrying the single shared `save/host-setup.token` (`HostOnly.cs`). To connect `dktx` cleanly over a private network in HNMO `1.0.8`:

## Requested HNMO 1.0.8 Changes

1. **Private-Network Host Access Policy (`HostOnly.cs` -> `ControlAccessPolicy`)**
   - Allow authenticated Bridge management requests arriving from a verified Tailscale peer (`100.64.0.0/10`, `*.ts.net`, using `TailscaleHelper`) or an explicit trusted private-link reverse proxy on the `dktx` Linux VPS (for Mode N browser AdminPanel proxying to paired hosts) when paired authentication succeeds.
   - Keep `HostOnly` strict for unauthenticated requests and never accept spoofed `X-Forwarded-*` headers from untrusted public interfaces.
   - **Tailscale sharing parity:** friends are **never** invited to the owner's tailnet -- for a home-hosted game, HNMO/docs must instruct the host to use Tailscale **"Share"** of that single game machine only (`tag:game`), isolated from `tag:mgmt` (owner-only).

2. **Per-Device Paired Keys & Revocation (replacing single `HostSetupToken`)**
   - Replace the single shared `X-HNMO-Host-Token` secret (`save/host-setup.token`) with one-time pairing (short code or QR shown locally on the HNMO host) that issues a per-device key (`Ed25519` public key or hashed device token) with an assigned HNMO role (`Viewer`, `Operator`, or `Administrator`).
   - Allow listing and revoking paired devices (including `dktx`) directly inside the HNMO AdminPanel / host window without rotating tokens on every other device.

3. **Host Secret File Permissions (`HostAccountEndpoints.cs`)**
   - Protect token/secret files with **Windows ACL** (restricting read/write to the owning user/service account and `SYSTEM`), or **`0600` owned by the service user on Linux**, so unprivileged local accounts cannot read host tokens.

4. **Versioned Management API (`/api/control/v2/*`) + Shared Contract Test**
   - Stabilize a versioned HTTP+JSON (and optional SSE log stream) management contract consumed by `dktx`:
     - `GET /api/control/v2/status` (overall health, `version`, `adminUrl`, per-realm readiness & online player counts across **all four realms: `S6.3`, `S9`, `Arena`, and `Classic 0.97d`** with `realm` as an explicit field, last backup timestamp, disk usage, `crashWatch` incidents, update availability).
     - `GET /api/control/v2/players` (online players list per realm across `S6.3`, `S9`, `Arena`, `Classic 0.97d` with `realm` as an explicit field).
     - `GET /api/control/v2/logs` (per-realm log view/stream with `realm` as an explicit field).
     - `POST /api/control/v2/emergency-lock` (locks new logins / maintenance mode and stops game servers cleanly while keeping database and Bridge up).
     - `GET/POST /api/control/v2/update` (check/apply host updates with changelog/notes).
     - `GET /api/control/v2/backups` / `GET /api/control/v2/backups/{fileName}` (per-realm backup listing & HTTP `Range` streaming download) and `POST /api/control/v2/restore` (requiring second-factor / typed confirmation parity).
   - Publish a shared JSON schema / fixture contract test checked in both `HNMO` CI and `dktx` CI so API shape drift is caught automatically.

5. **Google Sign-In Integration Alignment in HNMO 1.0.8 AdminPanel**
   - Since host administrators register via Google Sign-In in HNMO AdminPanel and `dktx` acts as the unified Fleet Manager web app over Tailscale (Mode T) or Cloudflare Access + `dktx` private-link proxy (Mode N):
   - Keep HNMO AdminPanel's independent session & pinned Google `sub` allowlist (requiring TOTP / Passkey step-up for destructive AdminPanel actions).
   - Support Tailscale MagicDNS HTTPS callback URIs (`https://<hnmo-host>.<tailnet>.ts.net/...`) and trusted `dktx` private-link proxying so `Open Admin Panel` works in both Mode T and Mode N with zero open public admin ports.
