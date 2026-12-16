# dktx and HNMO: how they connect

Status: design draft. No code. Owner decision (17 Dec 2026): HNMO keeps its own login; dktx opens it and acts as one more paired device.

## Split of work
- **dktx** manages machines: Oracle accounts, VPS state, start/stop/snapshot, SSH, RDP, resources, cost, private network, alerts, audit log.
- **HNMO** manages the game: realms, players, backups, updates, logs, maintenance, game alerts. Its admin panel and its own login stay as they are.

## Three layers
1. **Network.** One private network (Tailscale or WireGuard) joins the owner's devices and the VPS. No management port is open to the internet. dktx sets up and watches it.
2. **Identity.** HNMO has its own login. dktx is paired to each HNMO host once (one-time code or QR shown on the host) and then holds its own revocable device key with a role: view only, operator, administrator. Dangerous actions need the machine name typed and a second factor.
3. **Contract.** HNMO publishes a versioned management API (status, realms, players, backups, logs, updates). dktx calls only that API and never reads HNMO files or its database. Both repos run a contract test.

## What the owner sees
A machine card per VPS. A machine that runs HNMO shows a game server card (state, version, players, last backup, alerts) with buttons: open admin panel (through the private network, the panel's own login), backups, players, update, emergency lock. Alerts and audit entries from both sides appear in one timeline.

## What HNMO still needs (HNMO 1.0.8, groups admin and hub)
- Host access check must accept the private network and trusted forwarded requests instead of rejecting them.
- Per-device keys instead of one shared host token; revoke from the host.
- Token file protected with Windows file permissions.
- Versioned management API with a contract test shared with dktx.

## Safety rules
- No secrets in this repo or in chat; secrets are entered by the owner in the app's own secret input and stored encrypted.
- Oracle API keys are read-only by default, least privilege, one per Oracle account. Verify current Oracle documentation for what can be granted and what the free tier allows.
- Anything that could lock the owner out reverts by itself after 2 minutes unless confirmed.
- Every action is logged with who, when and from which device.

## Open questions
- Exact minimum Oracle permissions (verify in documentation).
- How the browser gets an SSH terminal safely; why RDP needs a small Windows helper.
- Contract format and where the shared contract test lives.
