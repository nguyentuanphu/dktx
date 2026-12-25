import assert from 'node:assert/strict';
import { test } from 'node:test';
import { parseOciDefaultConfigPaste } from '../src/utils/ociConfigPaste.js';

test('parseOciDefaultConfigPaste extracts tenancy, user, and region from [DEFAULT] config', () => {
  const sample = [
    '[DEFAULT]',
    'user=ocid1.user.oc1..exampleuser123',
    'tenancy=ocid1.tenancy.oc1..exampletenancy456',
    'region=ap-singapore-1',
    'fingerprint=00:11:22:33',
  ].join('\n');

  const parsed = parseOciDefaultConfigPaste(sample);
  assert.equal(parsed.rejectedPrivateKey, false);
  assert.equal(parsed.userOcid, 'ocid1.user.oc1..exampleuser123');
  assert.equal(parsed.tenancyOcid, 'ocid1.tenancy.oc1..exampletenancy456');
  assert.equal(parsed.homeRegion, 'ap-singapore-1');
  assert.equal(parsed.sanitizedText, sample);
});

test('parseOciDefaultConfigPaste rejects and clears any paste containing BEGIN ... PRIVATE KEY', () => {
  const beginHeader = ['-----BEGIN', 'RSA PRIVATE', 'KEY-----'].join(' ');
  const endFooter = ['-----END', 'RSA PRIVATE', 'KEY-----'].join(' ');
  const withPrivateKey = [
    '[DEFAULT]',
    'user=ocid1.user.oc1..exampleuser123',
    beginHeader,
    'MIIEowIBAAKCAQEAtestkeymaterial',
    endFooter,
  ].join('\n');

  const parsed = parseOciDefaultConfigPaste(withPrivateKey);
  assert.equal(parsed.rejectedPrivateKey, true);
  assert.equal(parsed.sanitizedText, '');
  assert.equal(parsed.userOcid, undefined);
  assert.equal(parsed.tenancyOcid, undefined);
});
