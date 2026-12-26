import assert from 'node:assert/strict';
import { test } from 'node:test';
import { resolveHnmoServerName } from '../src/index.js';

test('resolveHnmoServerName prefers the name reported by HNMO', () => {
  assert.equal(
    resolveHnmoServerName({
      serverName: '  HNMO   Sài Gòn ',
      hint: 'win-box',
      bridgeBaseUrl: 'http://100.64.0.10:8080',
    }),
    'HNMO Sài Gòn',
  );
});

test('resolveHnmoServerName falls back to the known peer name, then to the address', () => {
  assert.equal(
    resolveHnmoServerName({ serverName: '', hint: 'win-box', bridgeBaseUrl: 'http://100.64.0.10:8080' }),
    'win-box',
  );
  assert.equal(
    resolveHnmoServerName({ serverName: null, hint: '   ', bridgeBaseUrl: 'http://100.64.0.10:8080/' }),
    'HNMO 100.64.0.10',
  );
  assert.equal(resolveHnmoServerName({ bridgeBaseUrl: 'not a url' }), 'HNMO');
});

test('resolveHnmoServerName strips control characters and caps the length', () => {
  const long = 'A'.repeat(200);
  assert.equal(
    resolveHnmoServerName({ serverName: long, bridgeBaseUrl: 'http://10.0.0.5:8080' }).length,
    64,
  );
  assert.equal(
    resolveHnmoServerName({ serverName: 'Máy\u0000chủ\nHNMO', bridgeBaseUrl: 'http://10.0.0.5:8080' }),
    'Máy chủ HNMO',
  );
});
