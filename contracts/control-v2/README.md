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
- `status.schema.json` / `status.fixture.json` — `GET /api/control/v2/status` (`Viewer`)
- `players.schema.json` / `players.fixture.json` — `GET /api/control/v2/players` (`Viewer`)
- `logs.schema.json` / `logs.fixture.json` — `GET /api/control/v2/logs` (`Viewer`)
- `backups.schema.json` / `backups.fixture.json` — `GET /api/control/v2/backups` (`Viewer`); `GET /api/control/v2/backups/{fileName}` requires `Administrator`
- `backup-create.schema.json` / `backup-create.fixture.json` — `POST /api/control/v2/backups` (`Operator`)
- `operation.schema.json` / `operation.fixture.json` — `POST /api/control/v2/realms/{realm}/{start|stop|restart}` (`Operator`), `POST /api/control/v2/restart` (`Administrator`), `GET /api/control/v2/operations/{operationId}` (`Viewer`)
- `update.schema.json` / `update.fixture.json` — `GET /api/control/v2/update` (`Viewer`)
- `update-trigger.schema.json` / `update-trigger.fixture.json` — `POST /api/control/v2/update` (`Administrator`)
- `emergency-lock.schema.json` / `emergency-lock.fixture.json` — `POST /api/control/v2/emergency-lock` (`Operator`, requires typing machine name or configured host label)
- `restore.schema.json` / `restore.fixture.json` — `POST /api/control/v2/restore` (`Administrator`, requires typing machine name or configured host label)
- `host-window.schema.json` / `host-window.fixture.json` — `POST /api/control/v2/host-window/{maintenance|weekend-boost|restart-countdown|restart-countdown/cancel}` (`Operator`)
- Additional 1.0.9 routes:
  - `POST /api/control/v2/realms/{realm}/visibility` (`Operator`) — toggle launcher season visibility (`{ visible }`; refuses hiding last visible season with `409 last_visible_season`)
  - `POST /api/control/v2/kick-player` (`Operator`) — disconnect an online character
  - `POST /api/control/v2/broadcast` (`Operator`) — send an in-game notice (`1..160` chars)
  - `POST /api/control/v2/autostart` (`Administrator`) — toggle Start with Windows
  - `POST /api/control/v2/theme` (`Operator`) — sync UI color theme
  - `POST /api/control/v2/connection-check` (`Viewer`) — run local/external port checks

Both `HNMO` and external fleet managers validate serialized payloads against these schemas and fixtures to catch API shape drift automatically.
