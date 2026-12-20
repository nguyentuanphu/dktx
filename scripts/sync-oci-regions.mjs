#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const { Region } = require('oci-common');

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const outPath = path.join(repoRoot, 'packages', 'shared', 'src', 'ociRegions.generated.ts');

const rawValues = Region.values();
const seen = new Set();
const entries = [];

for (const region of rawValues) {
  const id = String(region?.regionId ?? '').trim().toLowerCase();
  if (!id || seen.has(id)) continue;
  seen.add(id);
  const code = String(region?.regionCode ?? '').trim().toUpperCase();
  const realm = String(region?.realm?.realmId ?? 'oc1').trim().toLowerCase();
  entries.push({ id, code, realm });
}

entries.sort((a, b) => a.id.localeCompare(b.id));

const banner = `// AUTO-GENERATED FROM oci-common Region.values() via scripts/sync-oci-regions.mjs.\n` +
  `// Do not hand-edit region IDs; run \`node scripts/sync-oci-regions.mjs\` to sync with the OCI SDK.\n\n` +
  `export interface OciSdkRegionEntry {\n` +
  `  readonly id: string;\n` +
  `  readonly code: string;\n` +
  `  readonly realm: string;\n` +
  `}\n\n` +
  `export const OCI_SDK_REGIONS: readonly OciSdkRegionEntry[] = ${JSON.stringify(entries, null, 2)} as const;\n`;

fs.writeFileSync(outPath, banner, 'utf8');
console.log(`Synced ${entries.length} OCI SDK regions -> ${path.relative(repoRoot, outPath)}`);
