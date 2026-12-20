import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import {
  OCI_SDK_REGIONS,
  formatOciRegionDisplay,
  getOciRegionShortLabel,
  groupOciRegionsForSelect,
  isOutsideHomeRegion,
  mergeOciRegionCatalog,
} from '../src/index.js';

const require = createRequire(import.meta.url);
const { Region } = require('oci-common') as {
  Region: { values: () => Array<{ regionId: string; regionCode?: string; realm?: { realmId?: string } }> };
};

test('OCI_SDK_REGIONS matches official oci-common Region.values() with zero guessed IDs', () => {
  const sdkIds = new Set(Region.values().map((r) => String(r.regionId).toLowerCase()));
  const catalogIds = new Set(OCI_SDK_REGIONS.map((r) => r.id));

  for (const id of catalogIds) {
    assert.ok(sdkIds.has(id), `Catalog region "${id}" must exist in oci-common Region.values()`);
  }
  for (const sdkId of sdkIds) {
    assert.ok(catalogIds.has(sdkId), `SDK region "${sdkId}" should be synced in OCI_SDK_REGIONS`);
  }
});

test('groupOciRegionsForSelect puts Asia-Pacific regions first with Singapore and Sydney at top', () => {
  const grouped = groupOciRegionsForSelect();
  assert.ok(grouped.asiaPacific.length >= 9);
  assert.equal(grouped.asiaPacific[0]?.id, 'ap-singapore-1');
  assert.equal(grouped.asiaPacific[1]?.id, 'ap-sydney-1');
  assert.equal(grouped.asiaPacific[2]?.id, 'ap-melbourne-1');

  const apIds = new Set(grouped.asiaPacific.map((r) => r.id));
  for (const reqId of [
    'ap-singapore-1',
    'ap-sydney-1',
    'ap-melbourne-1',
    'ap-tokyo-1',
    'ap-osaka-1',
    'ap-seoul-1',
    'ap-chuncheon-1',
    'ap-mumbai-1',
    'ap-hyderabad-1',
    'ap-singapore-2',
    'ap-delhi-1',
    'ap-batam-1',
    'ap-kulai-2',
  ]) {
    assert.ok(apIds.has(reqId), `Missing expected AP commercial region ${reqId}`);
  }

  assert.equal(getOciRegionShortLabel('ap-singapore-1', 'vi'), 'Singapore');
  assert.equal(getOciRegionShortLabel('ap-sydney-1', 'vi'), 'Sydney (Úc)');
  assert.ok(grouped.other.some((r) => r.id === 'us-ashburn-1'));
  assert.ok(grouped.other.every((r) => !r.id.startsWith('ap-')));
});

test('mergeOciRegionCatalog dynamically incorporates newly announced regions from OCI Region API', () => {
  const merged = mergeOciRegionCatalog([{ key: 'VNM', name: 'ap-hanoi-1' }]);
  const custom = merged.find((r) => r.id === 'ap-hanoi-1');
  assert.ok(custom);
  assert.equal(custom.code, 'VNM');
  const display = formatOciRegionDisplay(custom);
  assert.equal(display.isAsiaPacific, true);
  assert.equal(display.groupVi, 'Châu Á - Thái Bình Dương');

  assert.equal(isOutsideHomeRegion('ap-sydney-1', 'ap-singapore-1'), true);
  assert.equal(isOutsideHomeRegion('ap-singapore-1', 'ap-singapore-1'), false);
});
