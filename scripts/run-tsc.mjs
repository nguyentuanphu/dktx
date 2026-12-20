#!/usr/bin/env node
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const require = createRequire(import.meta.url);
const tscBin = require.resolve('typescript/bin/tsc', {
  paths: [process.cwd(), rootDir],
});

process.argv = [process.argv[0], tscBin, ...process.argv.slice(2)];
await import(pathToFileURL(tscBin).href);
