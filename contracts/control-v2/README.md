# Control API v2 Contract

Frozen JSON Schema (`draft/2020-12`) and canonical 4-realm fixture suite for `/api/control/v2/*` management endpoints consumed by HVR (`dktx`).

## Canonical Realms

Every realm-scoped payload uses explicit lowercase keys:
- `s6` (Season 6.3)
- `s9` (Season 9)
- `arena` (Arena)
- `classic` (Classic 0.97d)

## Verification in CI

`apps/server/test/controlV2Contract.test.ts` validates:
1. All 11 bundled `.fixture.json` payloads against their `.schema.json` contracts.
2. All `HnmoBridgeClient` `v2` request builders, `Authorization: Bearer` headers, response parsers, error envelope handling (`error.schema.json`), and `mockMode` payloads across all 4 realms (`s6`, `s9`, `arena`, `classic`).
