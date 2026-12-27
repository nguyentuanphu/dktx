# Control API v2 Contract

Shared JSON Schema and canonical 4-realm fixture suite for `/api/control/v2/*` management endpoints.

## Realms

Every realm-scoped payload uses explicit lowercase canonical realm keys:

- `s6` (Season 6.3)
- `s9` (Season 9)
- `arena` (Arena)
- `classic` (Classic 0.97d)

## Error Envelope

All non-2xx `/api/control/v2/*` responses (including `401`/`403` auth denials, validation errors, conflicts, and server failures) return the canonical JSON envelope (`error.schema.json`) without leaking raw exception messages.

```json
{
  "apiVersion": "v2",
  "ok": false,
  "error": "snake_case_code",
  "message": "...",
  "messageVi": "...",
  "details": {}
}
```

Auth errors:
- `401 unauthorized`
- `403 forbidden_peer`
- `403 insufficient_role` (`details: { requiredRole, actualRole }`)

## Files

- `error.schema.json` / `error.fixture.json` — canonical error envelope for all non-2xx `/api/control/v2/*` responses
- `status.schema.json` / `status.fixture.json` — `GET /api/control/v2/status` (`Viewer`; the secret admin path is left out below `Operator`: `websiteAdminPath` is empty and `adminUrl` has no path)
- `players.schema.json` / `players.fixture.json` — `GET /api/control/v2/players` (`Viewer`)
- `logs.schema.json` / `logs.fixture.json` — `GET /api/control/v2/logs` (`Operator`; the lines can hold names and addresses of players)
- `backups.schema.json` / `backups.fixture.json` — `GET /api/control/v2/backups` (`Viewer`); `GET /api/control/v2/backups/{fileName}` requires `Administrator`
- `backup-create.schema.json` / `backup-create.fixture.json` — `POST /api/control/v2/backups` (`Operator`)
- `operation.schema.json` / `operation.fixture.json` — `POST /api/control/v2/realms/{realm}/{start|stop|restart}` (`Operator`), `POST /api/control/v2/restart` (`Administrator`), `GET /api/control/v2/operations/{operationId}` (`Viewer`)
- `update.schema.json` / `update.fixture.json` — `GET /api/control/v2/update` (`Viewer`)
- `update-trigger.schema.json` / `update-trigger.fixture.json` — `POST /api/control/v2/update` (`Administrator`)
- `emergency-lock.schema.json` / `emergency-lock.fixture.json` — `POST /api/control/v2/emergency-lock` (`Operator`, requires typing machine name or configured host label)
- `restore.schema.json` / `restore.fixture.json` — `POST /api/control/v2/restore` (`Administrator`, requires typing machine name or configured host label)
- `host-window.schema.json` / `host-window.fixture.json` — `POST /api/control/v2/host-window/{maintenance|weekend-boost|restart-countdown|restart-countdown/cancel}` (`Operator`)

- `POST /api/control/v2/realms/{realm}/visibility` `{ visible }` (`Operator`): shows or hides a realm from players (`/api/website/launcher-info`) and HVR (`status.realms[].visible`) without disabling host controls; returns `{ apiVersion, ok, realm, visible }`; errors `invalid_realm` (400), `invalid_visibility` (400), `settings_not_saved` (503)
- `POST /api/control/v2/kick-player` `{ realm, playerName }` (`Operator`): `{ apiVersion, ok, kicked, playerName, realm }`; errors `invalid_player` (400), `player_not_online` (404), `season_not_on` (409), `season_no_answer` (503)
- `POST /api/control/v2/broadcast` `{ message, realm? }` (`Operator`, 1 to 160 characters): `{ apiVersion, ok, sent, message, realms }`; `ok` is `false` when a season did not take it; errors `invalid_message` (400), `season_not_on`, `season_no_answer`
- `POST /api/control/v2/autostart` `{ enabled }` (`Administrator`): `{ apiVersion, ok, autostartEnabled }`; error `autostart_failed` (503)
- `POST /api/control/v2/theme` `{ theme: "green" | "blue" | "gold" | "red" | "violet" }` (`Operator`): `{ apiVersion, ok, theme }`; the colours of the host's brand go before the theme; errors `invalid_theme` (400), `settings_not_saved` (503)
- `POST /api/control/v2/backups/encrypted-export` (`Operator`): the newest backup of at most one hour, or a new one, as `application/octet-stream`, encrypted for the recovery key of the host, which no device ever gets. The file begins with `HNMO-ENC-V1\n`. Headers `x-backup-filename`, `x-backup-sha256`, `x-backup-size-bytes`, `x-backup-created-utc`, `x-backup-key-id`; errors `backup_in_progress`, `restore_in_progress`, `update_in_progress` (409), `backup_without_players` (503), `backup_failed` (500). The answer of `pairing/redeem` tells `backupKeyId`, `backupKeySaved` and `serverName`
- `POST /api/control/v2/connection-check` `{ scope: "local" | "external" }` (`Viewer`): looks at the ports on the host computer; `external` answers `tested: false` with the reason

`GET /api/control/v2/status` also includes `crashState` (`{ crashed, reasonCode, messageEn, messageVi, stoppedAtUtc }`) and `faults` (`[{ code, reasonCode, severity, target, messageEn, messageVi, fixEn, fixVi }]`), plus `visible` on each realm row.

`ok` of `host-window/maintenance` and `host-window/weekend-boost` is `true` only when at least one realm took the change and none failed.

## Paired devices

`GET /api/control/devices` tells per device in `pairedBy` which device made its pairing code (empty: this computer). Revoking a device
also drops the codes it made that are not used yet. A `ManagementControlPort` must not be a port HNMO uses itself, with any season on.

## Hosts with a shared program

`status.mode` says how the host runs its games:

- `shared`: one program has the admin panel and the server list of all seasons, and each season has its own program. `sharedHost` tells
  whether that program runs (`running`, `state`, `uptimeSeconds`, `crashRestarts24h`) and whether its admin panel and all server lists
  answer (`adminPanelUp`, `connectServerUp`). `healthy` needs it. There is one admin panel (`adminUrl`), not one per realm.
- `perSeason`: the older way, one program with everything per season. `sharedHost` is `null`.

`uptimeSeconds` and `crashRestarts24h` of a realm are those of its own program.

In `shared` mode the log of `s6` is `server-s6.log`; `server.log` is the one of the shared program and only comes with `realm=all`.

## Emergency lock

`POST /api/control/v2/emergency-lock` stops all realms and locks the host. The database stays up, and so does the shared program.

- `locked` is `true` when the lock is saved and every realm is confirmed down. A realm that was down before counts as stopped, so a
  second call answers `true` again. `errors` can still name a realm whose players were not confirmed as saved.
- With `locked: false` (HTTP 500) something did not stop or could not be saved; the lock itself holds all the same. Call it again.
- While the lock holds, nothing starts a realm: no start by an `Operator`, no restart, no scheduled restart, no start after a crash, an
  update, a restore, a restart of HNMO or of the computer. Such a call answers `409 host_locked`, and `status.locked` is `true`.
- **Unlock**: an `Administrator` starts a realm (`POST /api/control/v2/realms/{realm}/start`). This takes the lock away and starts that
  realm; the others stay down until they are started too. Turning the maintenance off does not unlock: do it after the start, because
  each realm keeps the maintenance the lock turned on.
- On the host itself, Start in the HNMO window or in the admin panel unlocks as well, also when the lock file (`save/host-lock.json`) is
  damaged. The lock is never part of a backup.

## Backups and restores

- `ok` of a new backup is `false` when it has no database dump although the host has a database (`databaseDump: false`): the file is
  there, but only with the settings.

- `POST /api/control/v2/backups` takes `{"manual": true}`: such a backup stays when old backups are cleaned up.
- `POST /api/control/v2/restore` starts the games again by itself; `restarted` and `message` tell how that went. A backup of an older
  HNMO without checksums is refused with `409 legacy_backup_unverified` until it is sent with `allowLegacyUnverified: true`.
- A backup is encrypted with the key of its computer. A downloaded copy can only be read with that key.

Both `HNMO` and external fleet managers validate serialized payloads against these schemas and fixtures to catch API shape drift automatically.
