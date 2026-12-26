import assert from 'node:assert/strict';
import { test } from 'node:test';
import { describePairNewHnmoError, pickHnmoServerNameHint } from '../src/utils/hnmoHelpers.js';

test('pickHnmoServerNameHint returns the scanned peer name for the same address', () => {
  const endpoints = [
    { url: 'http://100.64.0.10:8080', peerName: 'win-hnmo-box' },
    { url: 'http://100.64.0.11:8080', peerName: '' },
  ];
  assert.equal(pickHnmoServerNameHint('http://100.64.0.10:8080/', endpoints), 'win-hnmo-box');
  assert.equal(pickHnmoServerNameHint('HTTP://100.64.0.10:8080', endpoints), 'win-hnmo-box');
  assert.equal(pickHnmoServerNameHint('http://100.64.0.11:8080', endpoints), null);
  assert.equal(pickHnmoServerNameHint('http://100.64.0.12:8080', endpoints), null);
  assert.equal(pickHnmoServerNameHint('', endpoints), null);
  assert.equal(pickHnmoServerNameHint('http://100.64.0.10:8080', null), null);
});

test('describePairNewHnmoError shows the plain server message in the page language', () => {
  const err = {
    status: 400,
    message: 'HNMO did not accept this code.',
    messageVi: 'HNMO không nhận mã này.',
  };
  assert.equal(describePairNewHnmoError(err, 'vi'), 'HNMO không nhận mã này.');
  assert.equal(describePairNewHnmoError(err, 'en'), 'HNMO did not accept this code.');
});

test('describePairNewHnmoError falls back to plain text when the network fails', () => {
  const vi = describePairNewHnmoError({ status: 0, message: 'Failed to fetch' }, 'vi');
  const en = describePairNewHnmoError({ status: 0, message: 'Failed to fetch' }, 'en');
  assert.match(vi, /Không ghép nối được/);
  assert.match(en, /Pairing did not work/);
  assert.equal(vi.includes('Failed to fetch'), false);
  assert.match(describePairNewHnmoError(null, 'vi'), /Không ghép nối được/);
});
