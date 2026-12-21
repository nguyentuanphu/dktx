# `dktx` Architecture & Design Document

> **Plain-language summary:** `dktx` is an independent, self-hosted control plane for monitoring and safely operating multiple Oracle Cloud (OCI) accounts, Linux and Windows VPS instances, Always Free quotas, costs, SSH/RDP access, and optional HNMO game-server status — **without exposing public management ports and without storing SSH private keys or RDP passwords on the control-plane server**.

---

## 1. Oracle Cloud (OCI) API, Console & Minimum Permissions

### 1.1 Verified Official Oracle Help Center Sources

All Oracle Cloud facts in this design are cross-checked against canonical Oracle Help Center documentation:

1. **Always Free Resources & Limits**:  
   `https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm`
2. **IAM Policy Reference (Verbs, Resource-Types, Syntax)**:  
   `https://docs.oracle.com/en-us/iaas/Content/Identity/Reference/policyreference.htm`
3. **Core Services Policy Reference (Compute, Block Volume, Virtual Network)**:  
   `https://docs.oracle.com/en-us/iaas/Content/Identity/Reference/core_services_policy_reference.htm`
4. **OCI API Request Signing (HTTP Signature v1 / RSA-SHA256)**:  
   `https://docs.oracle.com/en-us/iaas/Content/API/Concepts/signingrequests.htm`
5. **OCI Monitoring Overview (`oci_computeagent` & Oracle Cloud Agent)**:  
   `https://docs.oracle.com/en-us/iaas/Content/Monitoring/Concepts/monitoringoverview.htm`
6. **Cost Analysis & Usage Reports Overview**:  
   `https://docs.oracle.com/en-us/iaas/Content/Billing/Concepts/costanalysisoverview.htm`

---

### 1.2 Multi-Account OCI Setup

Owners frequently operate more than one Oracle Cloud account (for example, two separate tenancies in different regions or with different free-tier histories). `dktx` treats multi-account support as a first-class model (`OracleAccountSummary` in `packages/shared/src/types.ts`):

- **Dedicated IAM Service User per Tenancy:** Never reuse your interactive OCI Console administrator user for automation. In each OCI tenancy, create a dedicated IAM user (for example, `dktx-service`) assigned to a least-privilege IAM group.
- **Dedicated RSA API Signing Key Pair:** Generate a 2048-bit (or stronger) RSA API signing key pair per tenancy/service user.
  - **OCI Quota Constraint:** Oracle IAM allows a **maximum of 3 API signing keys per IAM user**. Giving `dktx` its own IAM user preserves all 3 key slots for clean key rotation without interfering with your personal OCI CLI keys.
- **Write-Only Encrypted Key Custody in `dktx`:**
  - When adding or updating an account (`OracleAccountCreateInput` / `OracleAccountUpdateInput`), `privateKeyPem` is submitted via `SafeSecretInput` in the UI, encrypted at rest by `apps/server`, and **never returned in any API response**.
  - `OracleAccountSummary` only exposes masked identifiers (`tenancyOcidMasked`, `userOcidMasked`), `keyFingerprint`, and `hasPrivateKey: boolean`.
- **OCI Request Signing:** Every outbound OCI REST API call from `apps/server` is signed per Oracle's HTTP Signature specification (`date` / `x-date`, `(request-target)`, `host`, and for mutating requests `content-length`, `content-type`, `x-content-sha256` using `rsa-sha256`).
- **Per-Account Guardrails:** Each configured account independently stores:
  - `privilegeMode`: `'read_only'` or `'operator'` (software guard in `dktx` blocks mutating OCI calls on `'read_only'` accounts even if IAM permits them).
  - `providerMode`: `'oci'` (live OCI REST API) or `'sandbox_mock'` (local deterministic simulator for safe testing).
  - `quota`: customizable `OracleFreeTierQuota` limits per account.

---

### 1.3 Exact Phase 1 Read-Only IAM Policy Statements

In OCI IAM, verbs follow a cumulative hierarchy: `inspect` < `read` < `use` < `manage`.  
**Important OCI detail:** Listing and reading full compute instance attributes (shape, lifecycle state, OCIDs, and VNIC/IP metadata via Core Services) requires `read`, **not** `inspect`. `inspect` alone is insufficient for compute inventory sync.

Create a group (for example `dktx-readonly-group`) and attach this Phase 1 policy at the tenancy root:

```text
Allow group dktx-readonly-group to inspect compartments in tenancy
Allow group dktx-readonly-group to read instance-family in tenancy
Allow group dktx-readonly-group to read volume-family in tenancy
Allow group dktx-readonly-group to read virtual-network-family in tenancy
Allow group dktx-readonly-group to read metrics in tenancy
Allow group dktx-readonly-group to read alarms in tenancy
Allow group dktx-readonly-group to read usage-report in tenancy
Allow group dktx-readonly-group to read usage-budgets in tenancy
```

If you want to restrict monitoring reads strictly to guest VM metrics, you may optionally scope the metrics statement with a condition:

```text
Allow group dktx-readonly-group to read metrics in tenancy where target.metrics.namespace = 'oci_computeagent'
```

**What Phase 1 permits:** Discovering compartments, listing VMs and VNICs (private/public IPs), inspecting boot/block volumes and backup counts, reading CPU/memory/network/disk I/O telemetry, viewing OCI alarms, and reading daily cost/usage summaries.  
**What Phase 1 forbids:** Starting, stopping, rebooting, terminating, or modifying any VM, volume, backup, or VCN.

---

### 1.4 Exact Phase 2 Operator IAM Policy Statements

When you are ready to allow `dktx` to perform power actions (`START`, `STOP`, `SOFTSTOP`, `RESET`, `SOFTRESET`) and boot-volume snapshots/backups, add a second group (for example `dktx-operator-group`) scoped to the specific compartment(s) containing your VMs (`in compartment <comp>` rather than `in tenancy`):

```text
Allow group dktx-operator-group to use instances in compartment <comp>
Allow group dktx-operator-group to manage boot-volume-backups in compartment <comp>
Allow group dktx-operator-group to use volumes in compartment <comp>
```

**Why these exact verbs:**

- `use instances in compartment <comp>`: Permits instance lifecycle power actions (`START`, `STOP`, `SOFTSTOP`, `RESET`, `SOFTRESET`) **without** granting delete/terminate permissions (`manage instances` is intentionally omitted so neither a software bug nor a compromised app server can terminate a VM).
- `manage boot-volume-backups in compartment <comp>` + `use volumes in compartment <comp>`: Permits creating and cleaning up boot-volume backups (to stay under the Always Free 5-backup / 200 GB ceiling) without allowing VCN changes or instance termination.
- All Phase 2 actions in `dktx` additionally require `privilegeMode: 'operator'` on the account, `Operator` (or `Administrator`) RBAC role, **Step-Up 2FA**, and **typed target confirmation** (`requiresStepUp2FA` and `requiresTypedConfirmation` in `packages/shared/src/roles.ts`).

---

### 1.5 Verified Always Free Tier Facts & Operational Caveats

The following facts are verified in the canonical Oracle Help Center pages listed above and modeled in `DEFAULT_ALWAYS_FREE_QUOTA` and `VpsInstance` (`packages/shared/src/types.ts`):

1. **`VM.Standard.A1.Flex` (Ampere ARM):**
   - Current Oracle Always Free documentation specifies **1,500 OCPU hours** and **9,000 GB-hours per month** (equal to **2 OCPUs and 12 GB RAM running 24/7**).
   - **Historical / Legacy Note:** Older Always Free documentation and legacy tenancies historically provided **3,000 OCPU hours and 18,000 GB-hours per month** (4 OCPUs / 24 GB RAM 24/7). Because existing accounts can differ, `dktx` makes `ampereOcpuHoursLimit` (default `1500`) and `ampereGbHoursLimit` (default `9000`) **configurable per account** in `OracleFreeTierQuota`.
2. **`VM.Standard.E2.1.Micro` (AMD):**
   - Up to **2 instances** per tenancy (`amdMicroCountLimit: 2`), **1/8 OCPU**, **1 GB RAM**, and **50 Mbps** internet bandwidth per VM.
3. **Storage (Boot + Block Volumes + Backups):**
   - **200 GB total** Boot Volume + Block Volume storage per tenancy (`blockStorageGbLimit: 200`).
   - Linux boot volumes have a minimum size of **~50 GB** (46.6 GiB / 50 GB), so 2–4 VMs consume most or all of the 200 GB allocation quickly.
   - Up to **5 volume backups** in Always Free (`volumeBackupsCountLimit: 5`), and **volume backups count toward the 200 GB storage cap**.
4. **Networking & Object Storage:**
   - **10 TB/month** outbound data transfer (`outboundEgressTbLimit: 10`), **2 VCNs**, **1 Flexible Load Balancer (10 Mbps)**, **1 Network Load Balancer (NLB)**, and **20 GB Object Storage**.
5. **Windows Server Licensing Caveat:**
   - **There is NO Always Free Windows Server image or OS license.**
   - Windows Server instances incur paid **OS licensing charges** (or require paid-only **Microsoft BYOL**, which is **prohibited on Free Tier / trial tenancies**). `dktx` renders `windowsLicenseNotice` on Windows `VpsInstance` entries so billing exposure is always visible.
6. **7-Day Idle Reclamation Policy:**
   - Oracle may reclaim Always Free compute instances that sit idle for **7 consecutive days**, defined as:
     - 95th percentile (P95) **CPU utilization < 20%**, **AND**
     - **Network utilization < 20%**, **AND**
     - *(for Ampere `VM.Standard.A1.Flex`)* **Memory utilization < 20%** over 7 consecutive days.
   - `dktx` tracks `IdleReclamationRisk` (`cpuP95_7d`, `memoryP95_7d`, `networkUtilP95_7d`, `atRisk`) and triggers an `idle_reclamation_risk` alert before reclamation occurs.
7. **Telemetry & Usage API Rate Limits:**
   - **`oci_computeagent` requirements:** CPU, memory, disk I/O, and network metrics require the **Oracle Cloud Agent — Compute Instance Monitoring plugin** to be enabled and running inside each VM.
   - **No native filesystem disk `%`:** `oci_computeagent` reports disk read/write bytes and IOPS, **not** OS filesystem space used (`df -h` percentage). In `dktx`, `InstanceMetricPoint.diskUsedPercent` stays `null` unless supplied by an optional host probe or the HNMO Bridge (`/api/control/*` `disk.usedPercent`).
   - **Usage API throttling (`HTTP 429`):** OCI Usage API (`requestSummarizedUsages`) enforces tight rate limits and returns `HTTP 429` under frequent polling. `dktx` requests **`DAILY` granularity**, caches usage responses locally, and applies **exponential backoff** when throttled.

---

### 1.6 What We Could Not Verify Live

Because design documentation is written without connecting to your private production tenancies, the following real-world facts **could not be verified live** and must be checked once you connect your accounts:

1. **Exact Quota Tier on Each of Your Two Oracle Accounts:** Whether either account retains the legacy 3,000 OCPU-hr / 18,000 GB-hr A1 allowance or uses the current 1,500 OCPU-hr / 9,000 GB-hr limit.
2. **Billing Tier (Always Free vs Free Trial vs Pay-As-You-Go):** Critical for knowing whether a Windows Server VM is incurring hourly OS licensing charges, whether BYOL is permitted, and how idle-reclamation rules apply.
3. **Oracle Cloud Agent Status on Both Existing VMs:** Whether the Compute Instance Monitoring plugin is installed, enabled, and successfully emitting `oci_computeagent` metrics (or blocked by guest firewall/OS configuration).
4. **Actual Compartment Names & Hierarchy:** Whether your VMs sit in the root tenancy compartment or child compartments, and which home/subscribed OCI regions host them.
5. **Current Consumption Against Free Caps:** Existing boot volume sizes, manual/scheduled backups consuming the 5-backup / 200 GB pool, and current monthly egress.
6. **Guest Network & HNMO Topology:** Which private Tailscale IPs, SSH/RDP ports, and optional HNMO Bridge endpoints exist on each VM.

---

## 2. Threat List & Mitigations

| Threat | Realistic Attack / Failure Scenario | `dktx` Mitigations |
| :--- | :--- | :--- |
| **1. Stolen PC** | Laptop/desktop is lost, stolen, or accessed while unlocked; attacker tries to reuse browser session, local SSH keys, or RDP shortcuts. | - Short-lived `HttpOnly` / `SameSite=Strict` session cookies with remote session listing and one-click revocation (`SessionInfo`).<br>- Mandatory **Step-Up 2FA** (WebAuthn Passkey or TOTP) + **typed target confirmation** for power, snapshot, SSH, safety-lock, and account-write operations (`packages/shared/src/roles.ts`).<br>- **Windows Helper (`apps/windows-helper`)** protects local SSH keys using **Windows DPAPI** (`ProtectedData` scoped to the Windows user) or Windows `ssh-agent`, binds only to `127.0.0.1`, and pairs via a revocable `PairedHelperDevice` token with an optional `roleCap`. |
| **2. Stolen Key / Token** | An OCI PEM key, session cookie, helper device token, or HNMO host token leaks from logs, backups, browser inspection, or git history. | - **Write-only secret inputs (`SafeSecretInput`)**: secrets are encrypted at rest with a server master key stored outside git/DB and never returned in API responses (`hasPrivateKey`, `hasHostToken`, masked OCIDs).<br>- **Least-privilege OCI IAM**: Phase 1 is strictly `read_only`; Phase 2 omits `manage instances` so leaked keys cannot terminate VMs or delete VCNs.<br>- **Dedicated OCI API user** (max 3 keys/user) allows instant revocation in OCI Console without affecting SSH/CLI access.<br>- **Remote device revocation** (`PairedHelperDevice.revokedAt`) and **SecurityStamp** session invalidation.<br>- **`scripts/check-hygiene.mjs`** + `.gitignore` block secrets, `.pem`, `.key`, `.sqlite`, `.env`, real OCIDs, and local paths from entering git.<br>- **Tamper-evident hash-chained audit trail** (`AuditLogEntry`: `seq`, `prevHash`, `entryHash`). |
| **3. Hostile Network** | User accesses `dktx` from café Wi-Fi, mobile roaming, or an untrusted ISP; scanners probe VPS public IPs for management ports. | - **Zero public management ports:** Control plane, HNMO Bridge, SSH, and RDP are reachable only over **Tailscale** (`100.64.0.0/10` / `*.ts.net`) or **WireGuard** (`RFC1918`).<br>- **Strict private-mesh validation (`packages/shared/src/tailscale.ts`):** `isTailscaleIpv4`, `isTailscaleHost`, `isRfc1918Ipv4`, and `validatePrivateBridgeUrl` mirror HNMO `TailscaleHelper` rules — rejecting public endpoints, embedded URL credentials, and unencrypted non-loopback HTTP.<br>- **`HostOnly`-style trust discipline:** Untrusted `X-Forwarded-For` headers are never trusted outside an explicit loopback reverse proxy.<br>- **Private HTTPS** via Tailscale certificates (`*.ts.net`) or private reverse proxy protects cookies, WebAuthn Passkeys, and Web Push end-to-end. |
| **4. Compromised App Server** | Attacker gains code execution on the host running `apps/server`. | - **Zero SSH private keys and zero RDP passwords on `apps/server`:** Breaching the control plane does **not** yield SSH shells or Windows RDP logins on managed VPSs.<br>- **No VM termination rights:** Even decrypted Phase 2 OCI API keys only allow `use instances` and `manage boot-volume-backups` in scoped compartments — never `terminate` or VCN destruction.<br>- **Step-up 2FA required at action time:** Stolen server storage cannot satisfy fresh WebAuthn Passkey assertions or live TOTP codes.<br>- **Append-only hash-chained audit log** records mutations (`prevHash` -> `entryHash`) and exposes post-hoc log tampering. |
| **5. Accidental Self-Lockout** | Operator applies a broken firewall rule, edits `sshd_config`, alters Tailscale ACL/routes, or breaks auth policy and locks themselves out. | - **120-Second Commit-Confirmed Watchdog (`SafetyLockRecord`):** Modeled on HNMO `i262`. Risky changes (`firewall`, `tailscale`, `ssh_config`, `auth_policy`) record `rollbackSummary` and enter `pending` with a 120s `deadlineAt`. If the operator does not explicitly confirm within 120 seconds, the watchdog automatically reverts the change (`reverted` / `revert_failed` alert).<br>- **Out-of-band OCI recovery:** OCI Compute power actions (`RESET`, `STOP`, `START`) bypass guest firewalls via Oracle's hypervisor API, and OCI Serial Console remains available as emergency fallback.<br>- **Last-Admin guard:** Users cannot disable or demote the sole active `Administrator`. |
| **6. Brute Force / Replay Attacks** | Automated login/2FA password guessing, replayed TOTP 6-digit codes, or replayed WebAuthn payloads. | - **Salted `scrypt` password hashing** with constant-time comparison plus sliding-window rate limiting and exponential backoff on login and 2FA endpoints.<br>- **TOTP anti-replay (`lastAcceptedTotpStep`):** Server persists the last accepted 30-second TOTP time-step per user and rejects any code from the same or earlier time step.<br>- **WebAuthn single-use challenges** (`@simplewebauthn/server`) bound to strict RP ID + origin with signature counter verification.<br>- **SecurityStamp rotation** on password change, 2FA reset, or explicit session revocation immediately invalidates all prior tokens/cookies. |

---

## 3. Architecture Choice & Rejected Alternatives

### 3.1 Chosen Architecture

`dktx` uses a **split-trust, private-mesh architecture** across four clean components:

1. **Control Plane Server (`apps/server`) — Node 24 + TypeScript (`NodeNext` ESM)**
   - Express REST API + `ws` real-time event stream + `@simplewebauthn/server` + `web-push`.
   - Embedded SQLite persistence for accounts (encrypted secrets), instance cache, metrics/usage history, alerts, 120s safety locks, users/sessions, paired devices, and hash-chained audit logs.
   - Multi-account OCI REST signer + sync scheduler (`DAILY` usage caching + `429` backoff) + `sandbox_mock` provider.
   - Optional HNMO Bridge client consuming `/api/control/*` (`HnmoControlStatus`) strictly over validated private-mesh endpoints.
2. **Web / Mobile PWA (`apps/web`) — React 19 + Vite + TypeScript**
   - Installable Progressive Web App with Web Push alerts, Passkey + TOTP login/step-up modals, `SafeSecretInput` secret entry, multi-account Always Free quota bars, idle-risk and Windows licensing warnings, 120s safety lock countdown UI, audit log viewer, and `@xterm/xterm` terminal UI.
3. **Windows Desktop Tray Helper (`apps/windows-helper`) — .NET 10 Windows Tray App**
   - Runs locally on the owner's Windows PC, binds strictly to `127.0.0.1`, and handles `dktx://` URI launches.
   - Holds SSH private keys locally in **Windows DPAPI** or delegates to Windows `ssh-agent`.
   - Opens end-to-end SSH connections directly from the Windows PC to VPSs over Tailscale and launches native `mstsc.exe` for Windows VPS RDP sessions.
4. **Shared Contract Package (`packages/shared`)**
   - Pure TypeScript DTOs (`types.ts`), RBAC & step-up rules (`roles.ts`), and private-mesh validators (`tailscale.ts`) shared identically between `apps/server` and `apps/web`.

### 3.1a What Is the `dktx` Control Plane Server (`apps/server`) and Where Does It Run?

In plain terms, the **Control Plane Server** (`apps/server`) is the small always-on backend brain of `dktx` (a Node.js HTTP/WebSocket service + embedded SQLite database). Without an always-on backend, a browser PWA alone cannot hold encrypted OCI API keys, poll OCI usage/metrics every minute, trigger 120-second commit-confirmed auto-rollbacks, or send phone Web Push notifications when your VPS goes down.

Because `dktx` runs purely on your **private network (Tailscale / WireGuard)** with zero public management ports, you only need **one** `dktx` Control Plane instance (no extra agent on the other VPS):
1. **Selected by Owner (`17 Dec 2026` — Zero Extra VM, Always-On 24/7):** Run the single `apps/server` instance on your **existing Linux Oracle VPS** behind Caddy/Nginx listening only on your Tailscale IP (`127.0.0.1:3001` proxied to `https://<linux-node>.<tailnet>.ts.net`). Both Linux and Windows VPSs remain completely independent for Tailscale SSH/RDP and HNMO AdminPanel.
2. **Alternative (dedicated monitor node, adds OS maintenance):** Run `apps/server` on a separate small `VM.Standard.E2.1.Micro` Always Free Linux VM *(not chosen so we avoid maintaining or risking charges on a 3rd VM)*.
3. **Alternative (home PC on Tailscale):** Keeps OCI keys on your home PC, at the cost of alerts pausing when your PC sleeps.

### 3.1b Unified Fleet Manager & Google Sign-In Integration (Owner Decision `17 Dec 2026`)

- **`dktx` IS the single unified Fleet Manager web app:** One private-mesh portal for multi-account Oracle VPS inventory/monitoring/power/SSH/RDP **and** linked HNMO management cards (`Open Admin Panel`, `Backups`, `Players`, `Update`, `Emergency Lock`).
- **Google Sign-In with Fail-Closed Pinned `sub` Allowlist (`docs/hnmo-integration.md` compliant):** Both `dktx` and HNMO `1.0.8` AdminPanel support Google Sign-In over Tailscale MagicDNS `https://<node>.<tailnet>.ts.net/api/auth/google/callback` (as well as `http://localhost:3410/api/auth/google/callback` in Mode L):
  - `dktx` relays sign-in through `https://hnmo.au` (`/api/auth/google/start`, `/api/auth/google/desktop-start`, `/api/auth/google/callback`, `/api/auth/google/desktop-complete`) using Authorization Code + PKCE (`S256`) and verifies short-lived Ed25519-signed `'hvr-auth'` assertions offline against the pinned Hub public key (`config/hvr-auth-key-id.txt`) with zero per-host Google OAuth Client ID/Secret.
  - **Fail-closed allowlist:** Unknown Google accounts are rejected with `403` (zero auto-provisioning). Administrators explicitly pre-bind a `googleEmail` on allowlisted `dktx` users, and `dktx` pins Google's immutable `sub` claim on first verified sign-in.
  - **Defense in depth:** When a user has TOTP enabled (`totpEnabled`), Google login completes **only** after entering a valid 6-digit TOTP (or recovery code) at `/api/auth/google/mfa`, while keeping break-glass local password + TOTP/Passkey login active.
  - **HNMO keeps its own AdminPanel session:** Opening HNMO from `dktx` sends the owner over Tailscale to the HNMO host's independent AdminPanel (which also signs in via Google against HNMO's pinned host allowlist), while `dktx`'s background card polls HNMO via a revocable per-device credential.

### 3.2 HNMO Concepts Reused (100% Independent Codebase)

`dktx` deliberately builds on proven security and operational patterns originally developed in HNMO, **while maintaining zero repository, build, or runtime dependency on HNMO**:

- **RBAC Tiers:** `Viewer`, `Operator`, `Administrator` (`Role` and `ACTION_MIN_ROLE` in `packages/shared/src/roles.ts`).
- **`HostOnly`-style Trust Discipline:** Never blindly trust spoofable forwarding headers or open loopback/admin APIs to non-local interfaces.
- **`TailscaleHelper` Private-Mesh Rules:** `100.64.0.0/10` CGNAT and `*.ts.net` validation (`packages/shared/src/tailscale.ts`) plus `RFC1918` WireGuard support.
- **HNMO Bridge `/api/control/*` Adapter:** Typed DTO integration (`HnmoControlStatus`, `HnmoRealmStatus`, `HnmoBackupEntry`, `HnmoLinkSummary`) providing game-realm readiness, crashWatch status, backups, and OS `disk.usedPercent` telemetry when linked — and cleanly omitted when no HNMO host is configured. Per the HNMO split-of-work decision (`docs/hnmo-integration.md`, PR `#1`), HNMO keeps its own AdminPanel login and `dktx` acts as a revocable paired device calling only the HTTP management API over the private network (never reading HNMO files or its database directly). See [`docs/HNMO_NEEDS.md`](./HNMO_NEEDS.md) for the exact post-1.0.7 items requested from HNMO (`1.0.8`).
- **Tamper-Evident Audit Trail:** Hash-chained `AuditLogEntry` (`seq`, `prevHash`, `entryHash`).
- **120-Second Commit-Confirmed Watchdog (`i262` pattern):** Automatic rollback on unconfirmed network/firewall/SSH/auth changes (`SafetyLockRecord`).

### 3.3 How Browser SSH Works Without Putting SSH Keys on the Server

Traditional web terminals require uploading your SSH private key to the control-plane server. `dktx` refuses that model:

1. **On Windows Desktop (Browser PWA + Windows Helper):**
   - Your SSH private key stays strictly on your Windows PC inside **DPAPI-encrypted local storage** or your local Windows **`ssh-agent`**. `apps/server` only knows non-secret connection targets (`tailscaleIp`/`tailscaleHostname`, `sshPort`, `sshUsername`) and public key fingerprints (`HelperKeyMetadata`).
   - Clicking **SSH Terminal** in the PWA triggers Step-Up 2FA (`instance:ssh`) on `apps/server` to authorize the UI workflow and verify your session.
   - The browser tab then opens a local loopback channel (`127.0.0.1` / `dktx://`) to `apps/windows-helper` using your paired helper credential (`PairedHelperDevice`).
   - `apps/windows-helper` connects **directly from your PC to the target VPS over Tailscale** (`100.64.x.y:22`), signs the SSH challenge locally, and streams terminal bytes directly into `xterm.js` in the browser.
   - **Result:** `apps/server` never holds SSH keys, never sees passphrases, and never sits in the SSH cryptographic path.
2. **On Mobile Phone / Tablet (Mobile PWA):**
   - Mobile browsers cannot run a local desktop helper daemon. Instead:
     - **Primary Path:** One-tap native SSH deep link (`ssh://user@100.64.x.y:22` or Tailscale SSH) hands off directly to your phone's native SSH app (using keys protected by iOS Secure Enclave / Android Keystore) over Tailscale.
     - **Optional Fallback:** If an interactive browser session is needed without a native client, only an **ephemeral, short-lived client key** (held transiently in client session memory/short-TTL certificate) is used — never a long-lived private key stored on `apps/server`.

### 3.4 Why RDP Uses the Windows Helper Launching `mstsc.exe`

- Server-side WebRDP gateways (such as Apache Guacamole) require storing Windows credentials on the server, running heavyweight transcoding daemons (`guacd`), and sacrificing native display sharpness, clipboard fidelity, and latency.
- In `dktx`, clicking **RDP** on a Windows VPS sends a `HelperRdpLaunchRequest` (`host`, `port`, `username`, `displayName`, `fullScreen`) to `apps/windows-helper`, which launches Microsoft's native **`mstsc.exe`** over the encrypted Tailscale/WireGuard tunnel.
- On mobile, the PWA surfaces the Tailscale address and port so you can connect directly using Microsoft's official mobile Remote Desktop client over Tailscale.

### 3.5 Rejected Alternatives

| Alternative | Why Rejected |
| :--- | :--- |
| **Desktop-only Windows app (WPF/WinUI without web server)** | Cannot monitor fleet alerts, acknowledge incidents, verify 2FA, or issue emergency VPS restarts from a phone away from the desk. |
| **Blazor Server (SignalR-bound UI)** | SignalR circuits drop frequently across mobile Wi-Fi/5G handoffs, freezing interactive state; lacks clean offline-shell PWA and Web Push ergonomics while adding unnecessary server statefulness for an Always Free host. |
| **Server-stored SSH keys / WebRDP (Apache Guacamole)** | Turns the control-plane server into a single catastrophic target holding keys/passwords to every VPS, while adding heavy Java/transcoding dependencies and attack surface. |
| **Public internet management ports (`0.0.0.0/0` SSH/RDP/Dashboard)** | Exposes management endpoints to automated Internet scanning, credential stuffing, and zero-day exploits; running inside Tailscale/WireGuard eliminates public scanner exposure entirely. |

---

## 4. Phased Plan with Hours & Owner Prerequisites

### 4.1 Phased Delivery Plan

| Phase | Scope & Deliverables | Estimated Hours |
| :--- | :--- | :---: |
| **Phase 1: Core Security, Read-Only Multi-Account OCI & Fleet PWA** | Monorepo (`packages/shared`, `apps/server`, `apps/web`), hygiene check & CI, SQLite schema, auth + TOTP (`lastAcceptedTotpStep`) + WebAuthn Passkeys + SecurityStamp + RBAC, encrypted secret vault + `SafeSecretInput`, hash-chained audit log, OCI HTTP Request Signer, multi-account read-only sync (`DAILY` usage caching + `429` backoff), Always Free quota gauges (`1500`/`3000` configurable), 7-day idle reclamation risk detector, Windows license alert, `sandbox_mock` mode, fleet dashboard & alerts PWA, Tailscale deployment guide. | **~45–60h** |
| **Phase 2: Operator Controls, 120s Safety Lock, Windows Helper & HNMO Bridge** | Step-Up 2FA + typed-confirmation gate on OCI `START`/`STOP`/`SOFTSTOP`/`RESET`/`SOFTRESET` and boot-volume backups (`privilegeMode === 'operator'`), 120-second commit-confirmed watchdog (`SafetyLockRecord`) with auto-rollback, `.NET 10` Windows Tray Helper (`dktx://` + `127.0.0.1` loopback, DPAPI / `ssh-agent` SSH bridge for `xterm.js`, native `mstsc.exe` RDP launcher), `PairedHelperDevice` management & revocation, optional HNMO Bridge `/api/control/*` adapter & `diskUsedPercent` integration, Web Push notifications. | **~55–75h** |
| **Phase 3: Automation, Backup Policies & Operational Resilience** | Scheduled boot-volume backup rotation respecting the 5-backup / 200 GB Always Free limits (pre-flight quota checks), automated audit-chain integrity verification & incident export, mobile PWA offline read-only cache & native SSH launcher polish, key/master-secret rotation playbooks, end-to-end disaster recovery drills. | **~40–55h** |
| **Total** | Full 3-phase delivery | **~140–190h** |

---

### 4.2 Owner Prerequisites

| Prerequisite | Purpose | How Supplied / Configured | Security Rule |
| :--- | :--- | :--- | :--- |
| **OCI Credentials (per account)** | Authenticates OCI inventory, metrics, usage, and (in Phase 2) power/backup API calls. | Create dedicated IAM user + least-privilege group/policy in OCI Console; enter OCIDs, region, fingerprint, and RSA private key PEM in `dktx` **`SafeSecretInput` UI**. | **Never** commit keys/OCIDs to git or `.env` files; respect OCI's 3-key-per-user limit. |
| **Tailscale (or WireGuard Mesh)** | Provides private encrypted connectivity (`100.64.0.0/10` / `*.ts.net` or `RFC1918`) across PC, phone, control plane, and VPSs. | Install Tailscale (or WireGuard) on control-plane host, both Oracle VMs, PC, and phone; enable MagicDNS. | Close public SSH (`22`), RDP (`3389`), and dashboard ports in OCI Security Lists and OS firewalls. |
| **Private Domain & HTTPS TLS** | Required by browsers for PWA install, WebAuthn Passkeys, and Web Push APIs. | Use Tailscale HTTPS (`tailscale cert` for `*.ts.net`) behind Caddy/nginx, or private DNS + DNS-01 ACME TLS. | Terminate TLS inside the private mesh without opening public ports `80`/`443` unless intentionally serving public apps. |
| **Disposable Test VM (or `sandbox_mock`)** | Validates power actions, 120s rollback watchdog, SSH/RDP helper, and alerts safely before touching production VMs. | Start locally with `providerMode: 'sandbox_mock'`, then test on a throwaway `E2.1.Micro` VM or local VM. | Never run untested watchdog or firewall changes directly on production servers. |
| **Optional: HNMO Bridge Token & URL** | Integrates HNMO realm status, crashWatch, backups, and guest disk `%` into `dktx`. | Enter private Tailscale/RFC1918 Bridge URL and host token via `SafeSecretInput` in `dktx` UI. | `validatePrivateBridgeUrl` rejects public URLs and embedded URL credentials. |

---

## 5. Repository Layout & CI Plan

### 5.1 Repository Layout

```text
dktx/
├── .github/workflows/ci.yml      # Automated CI: hygiene, typecheck, build, test, .NET helper check
├── .gitignore                    # Blocks node_modules, dist, .env, *.sqlite, *.pem, *.key, *.rdp, data/
├── package.json                  # npm workspaces root scripts (build, typecheck, test, hygiene, dev:*)
├── tsconfig.base.json            # Shared TypeScript strict NodeNext compiler options
├── scripts/
│   └── check-hygiene.mjs         # Public-repo scanner blocking secrets, real OCIDs/IPs, local paths, HNMO coupling
├── packages/
│   └── shared/                   # @dktx/shared: types.ts, roles.ts, tailscale.ts & shared unit tests
├── apps/
│   ├── server/                   # @dktx/server: Node 24 TypeScript control plane, SQLite, OCI, auth, watchdog
│   ├── web/                      # @dktx/web: React 19 + Vite PWA, WebAuthn/TOTP, SafeSecretInput, xterm.js
│   └── windows-helper/           # .NET 10 Windows Tray Helper: DPAPI/ssh-agent SSH bridge & mstsc.exe RDP
└── docs/
    ├── DESIGN.md                 # This architecture, IAM permissions, threats & roadmap document
    └── DEPLOY_TAILSCALE.md       # Step-by-step private-mesh & TLS deployment guide
```

### 5.2 Continuous Integration (`.github/workflows/ci.yml`)

Every push and pull request runs automated checks before merge:

1. **Hygiene Check (`npm run hygiene` -> `scripts/check-hygiene.mjs`):**
   - Fails immediately if any tracked file contains PEM private key headers, real OCI OCIDs, `.env` secrets, non-documentation IP literals, local workstation paths (drive-letter or user home directory paths), or forbidden cross-repo HNMO imports/paths.
2. **Workspace Typecheck (`npm run typecheck`):**
   - Runs `tsc --noEmit` across `packages/shared`, `apps/server`, and `apps/web`.
3. **Workspaces Test Matrix (`ubuntu-latest` and `windows-latest`):**
   - `node-workspace` (`npm run hygiene`, `typecheck`, `build`, `test`) and `windows-helper` (`.NET 10` build & tests) both execute on **both `ubuntu-latest` (Linux) and `windows-latest` (Windows Server)** on every push and pull request.
4. **Automated Test Suite (`npm run test`):**
   - Executes unit and integration tests using Node 24's built-in test runner (`node --test`) across `packages/shared`, `apps/server`, and `apps/web` (covering RBAC/step-up rules, private-mesh validation, TOTP anti-replay, audit log hash chain, safety-lock auto-revert, Google Sign-In PKCE/sub allowlist, and OCI signer/mock sync) on both Linux and Windows, enforcing owner-only secret file permissions (`0o600` on POSIX and inherited-ACL stripping via `icacls` on Windows).
5. **Windows Helper Verification (`.NET 10`):**
   - Builds and tests `apps/windows-helper` with the .NET 10 SDK when present in CI.

---

## 6. Recorded Owner Decisions (`17 Dec 2026`) & Remaining Open Questions

### Recorded Decisions (`17 Dec 2026`)
- **Unified Fleet Manager + Google Sign-In (`A1`):** Confirmed — `dktx` IS the single Fleet Manager web app; both `dktx` and HNMO `1.0.8` AdminPanel enable Google Sign-In (fail-closed pinned Google `sub` allowlist + TOTP/Passkey step-up), while HNMO keeps its own independent login session over Tailscale.
- **Private Mesh & HTTPS (`A2`):** Confirmed — Tailscale MagicDNS (`*.ts.net` + `tailscale cert` / Caddy TLS) so Google OAuth, WebAuthn Passkeys, and Web Push work without opening internet management ports.
- **Control Plane Hosting (`A3`):** Confirmed — Host the **single** `dktx` Control Plane (`apps/server`) on the **existing Linux Oracle VPS** over Tailscale (`*.ts.net`) for 24/7 phone access and Web Push alerts without adding a 3rd VPS (avoiding extra maintenance or potential Always Free / PAYG overrun). Each VPS continues operating independently (own Tailscale SSH/RDP + HNMO AdminPanel).
- **Account Quota Defaults (`A4`):** Unconfirmed live — initialize safely with `sandbox_mock` / Phase 1 Read-Only and configurable A1 caps (`1,500`/`9,000` vs `3,000`/`18,000`) verified post-connection inside the app.
- **Rollout Mode (`A5`):** Operator controls (`privilegeMode: 'operator'`) will be loaded once ready **with** mandatory Step-Up 2FA + typed instance name confirmation (still blocked behind explicit written owner approval per live VM step; always test `sandbox_mock` + disposable VM first).
- **Telemetry & Mesh Prerequisites (`A6`):** Oracle Cloud Agent monitoring plugin + Tailscale are installed or enableable on both Linux and Windows VPSs.

### Remaining Open Questions Only the Owner Can Confirm (Post-Connection)

1. **Real Live Tenancy Checks (post-connection):** Confirm exact A1 quota (`1500`/`9000` vs `3000`/`18000`), Windows license tier (PAYG vs BYOL), actual compartment hierarchy, and current boot-volume/backup usage in the app.
2. **Alert Thresholds & Backup Slot Budget:** Confirm whether `DEFAULT_ALERT_RULES` (90% CPU, 88% RAM, 85% disk, $5/day cost, 80% free-tier quota, 14-day cert expiry) fit your workload and how many of the 5 free backup slots to reserve for automated vs manual snapshots.
