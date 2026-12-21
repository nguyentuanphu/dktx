#!/usr/bin/env node
/**
 * Builds HVR release bundles for Cloudflare R2 distribution:
 *   - HVR.exe (single-file Windows app)
 *   - HVR-Windows-x64.zip (full Windows bundle: HVR.exe + prebuilt Control Plane, PWA & prod node_modules)
 *   - HVR-linux-control-plane.tar.gz (Linux VPS bundle with prebuilt Control Plane, PWA & prod node_modules)
 *
 * Also pins the exact SHA-256 of `package-lock.json` (`lockfileSha256`) so updaters verify supply-chain
 * integrity without running `npm ci` over the network after manifest verification.
 */
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--linux-only') {
      out['linux-only'] = true;
    } else if (arg.startsWith('--') && i + 1 < argv.length) {
      out[arg.slice(2)] = argv[i + 1];
      i++;
    }
  }
  return out;
}

function copyTree(src, dst) {
  fs.mkdirSync(path.dirname(dst), { recursive: true });
  fs.cpSync(src, dst, { recursive: true, force: true, dereference: true });
}

function sha256File(filePath) {
  const bytes = fs.readFileSync(filePath);
  return {
    sha256: createHash('sha256').update(bytes).digest('hex'),
    size: bytes.length,
  };
}

function getProdDependencyEntries() {
  const args = ['ls', '--omit=dev', '--all', '--parseable'];
  const npmExec = process.env.npm_execpath;
  const raw =
    npmExec && fs.existsSync(npmExec)
      ? execFileSync(process.execPath, [npmExec, ...args], {
          cwd: REPO_ROOT,
          encoding: 'utf8',
          maxBuffer: 16 * 1024 * 1024,
        })
      : execFileSync(process.platform === 'win32' ? 'npm.cmd' : 'npm', args, {
          cwd: REPO_ROOT,
          encoding: 'utf8',
          maxBuffer: 16 * 1024 * 1024,
          shell: process.platform === 'win32',
        });

  const entries = new Map();
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const relFromRoot = path.relative(REPO_ROOT, trimmed);
    if (!relFromRoot || relFromRoot.startsWith('..') || path.isAbsolute(relFromRoot)) continue;
    const normalized = relFromRoot.replaceAll('\\', '/');
    if (
      normalized === 'packages/shared' ||
      normalized === 'apps/server' ||
      normalized === 'apps/web' ||
      normalized === 'node_modules/@dktx/shared' ||
      normalized === 'node_modules/@dktx/server' ||
      normalized === 'node_modules/@dktx/web' ||
      !normalized.includes('node_modules/')
    ) {
      continue;
    }
    entries.set(normalized, { srcDir: trimmed, relTarget: relFromRoot });
  }
  return Array.from(entries.values());
}

function findNativeNodeAddons(rootDir) {
  const found = [];
  if (!fs.existsSync(rootDir)) return found;
  const stack = [rootDir];
  while (stack.length > 0) {
    const dir = stack.pop();
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        stack.push(full);
      } else if (entry.isFile() && entry.name.endsWith('.node')) {
        found.push(path.relative(rootDir, full).replaceAll('\\', '/'));
      }
    }
  }
  return found;
}

function stageProdNodeModules(stageRoot, prodDepEntries) {
  const dstNm = path.join(stageRoot, 'node_modules');
  fs.mkdirSync(dstNm, { recursive: true });

  const sorted = [...prodDepEntries].sort(
    (a, b) => a.relTarget.length - b.relTarget.length,
  );
  const copiedPrefixes = [];
  for (const entry of sorted) {
    if (!fs.existsSync(entry.srcDir)) continue;
    const norm = entry.relTarget.replaceAll('\\', '/');
    if (copiedPrefixes.some((p) => norm.startsWith(`${p}/node_modules/`))) {
      continue;
    }
    copyTree(entry.srcDir, path.join(stageRoot, entry.relTarget));
    copiedPrefixes.push(norm);
  }

  // Materialize @dktx/shared directly (no broken symlinks across ZIP/tar extraction)
  const sharedDst = path.join(dstNm, '@dktx', 'shared');
  fs.mkdirSync(sharedDst, { recursive: true });
  fs.copyFileSync(path.join(REPO_ROOT, 'packages', 'shared', 'package.json'), path.join(sharedDst, 'package.json'));
  copyTree(path.join(REPO_ROOT, 'packages', 'shared', 'dist'), path.join(sharedDst, 'dist'));

  const nativeAddons = findNativeNodeAddons(dstNm);
  if (nativeAddons.length > 0) {
    throw new Error(`Refusing platform-specific native .node addons in bundled runtime node_modules: ${nativeAddons.join(', ')}`);
  }
}

function createZipArchive(sourceDir, outZipPath) {
  if (fs.existsSync(outZipPath)) fs.rmSync(outZipPath, { force: true });
  if (process.platform === 'win32') {
    execFileSync(
      'powershell.exe',
      [
        '-NoProfile',
        '-Command',
        `Compress-Archive -Path '${path.join(sourceDir, '*').replaceAll("'", "''")}' -DestinationPath '${outZipPath.replaceAll("'", "''")}' -Force`,
      ],
      { stdio: 'inherit' },
    );
  } else {
    execFileSync('zip', ['-rq', outZipPath, '.'], { cwd: sourceDir, stdio: 'inherit' });
  }
}

function createTarGzArchive(sourceDir, outTarPath) {
  if (fs.existsSync(outTarPath)) fs.rmSync(outTarPath, { force: true });
  execFileSync('tar', ['-czf', outTarPath, '-C', sourceDir, '.'], { stdio: 'inherit' });
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  const rawBase = fs.readFileSync(path.join(REPO_ROOT, 'VERSION'), 'utf8').trim();
  const tag = (args.tag || rawBase).trim();
  if (!/^\d+\.\d+\.\d+$/.test(tag)) {
    throw new Error(`Invalid release tag "${tag}". Expected SemVer like 0.2.0.`);
  }
  const linuxOnly = Boolean(args['linux-only']);
  const commit = (args.commit || process.env.GITHUB_SHA || 'local').trim().slice(0, 40);
  const exePath = path.resolve(REPO_ROOT, args.exe || 'dist/HVR/HVR.exe');
  const outDir = path.resolve(REPO_ROOT, args.out || 'dist/release');

  if (!linuxOnly && !fs.existsSync(exePath)) {
    throw new Error(`Single-file binary not found at ${exePath}. Run npm run helper:publish first.`);
  }
  for (const required of [
    'package-lock.json',
    'packages/shared/dist/src/index.js',
    'apps/server/dist/src/index.js',
    'apps/web/dist/index.html',
  ]) {
    if (!fs.existsSync(path.join(REPO_ROOT, required))) {
      throw new Error(`Missing built workspace artifact: ${required}. Run npm run build first.`);
    }
  }

  const lockfileMeta = sha256File(path.join(REPO_ROOT, 'package-lock.json'));
  const prodDepEntries = getProdDependencyEntries();

  fs.rmSync(outDir, { recursive: true, force: true });
  fs.mkdirSync(outDir, { recursive: true });

  const stageLinux = path.join(outDir, '_stage_linux');
  fs.mkdirSync(stageLinux, { recursive: true });
  const stageWin = path.join(outDir, '_stage_win');
  if (!linuxOnly) {
    fs.mkdirSync(stageWin, { recursive: true });
  }

  const versionJson = JSON.stringify(
    {
      version: tag,
      commit,
      builtAt: new Date().toISOString(),
      channel: 'official',
      lockfileSha256: lockfileMeta.sha256,
    },
    null,
    2,
  );

  // Common prebuilt workspace runtime files for both Windows full bundle and Linux VPS tarball
  const commonFiles = [
    'package.json',
    'package-lock.json',
    'README.md',
    'packages/shared/package.json',
    'apps/server/package.json',
    'apps/web/package.json',
    'scripts/install-linux-vps.sh',
    'docs/SETUP_GUIDE.md',
  ];
  const commonDirs = [
    'packages/shared/dist',
    'apps/server/dist',
    'apps/web/dist',
  ];

  const targetStages = linuxOnly ? [stageLinux] : [stageWin, stageLinux];
  for (const stage of targetStages) {
    fs.writeFileSync(path.join(stage, 'VERSION'), `${tag}\n`, 'utf8');
    fs.writeFileSync(path.join(stage, 'version.json'), `${versionJson}\n`, 'utf8');
    for (const rel of commonFiles) {
      const full = path.join(REPO_ROOT, rel);
      if (fs.existsSync(full)) copyTree(full, path.join(stage, rel));
    }
    for (const rel of commonDirs) {
      copyTree(path.join(REPO_ROOT, rel), path.join(stage, rel));
    }
    stageProdNodeModules(stage, prodDepEntries);
  }

  const linuxTar = path.join(outDir, 'HVR-linux-control-plane.tar.gz');
  createTarGzArchive(stageLinux, linuxTar);
  fs.rmSync(stageLinux, { recursive: true, force: true });

  const assets = {
    linuxTar: { file: 'HVR-linux-control-plane.tar.gz', ...sha256File(linuxTar) },
  };

  if (!linuxOnly) {
    // Windows-only launcher & deploy helpers
    for (const winRel of [
      'Start-Dktx-Local.cmd',
      'Start-Dktx-Local.ps1',
      'Deploy-To-Linux-Vps.cmd',
      'Deploy-To-Linux-Vps.ps1',
    ]) {
      const full = path.join(REPO_ROOT, winRel);
      if (fs.existsSync(full)) copyTree(full, path.join(stageWin, winRel));
    }
    fs.copyFileSync(exePath, path.join(stageWin, 'HVR.exe'));
    const loaderSibling = path.join(path.dirname(exePath), 'WebView2Loader.dll');
    if (fs.existsSync(loaderSibling)) {
      fs.copyFileSync(loaderSibling, path.join(stageWin, 'WebView2Loader.dll'));
    }

    const standaloneExe = path.join(outDir, 'HVR.exe');
    const winZip = path.join(outDir, 'HVR-Windows-x64.zip');
    fs.copyFileSync(exePath, standaloneExe);
    createZipArchive(stageWin, winZip);
    fs.rmSync(stageWin, { recursive: true, force: true });

    assets.windowsExe = { file: 'HVR.exe', ...sha256File(standaloneExe) };
    assets.windowsZip = { file: 'HVR-Windows-x64.zip', ...sha256File(winZip) };
  }

  const meta = {
    version: tag,
    commit,
    releaseDate: new Date().toISOString().slice(0, 10),
    lockfileSha256: lockfileMeta.sha256,
    assets,
  };
  fs.writeFileSync(path.join(outDir, 'release-meta.json'), `${JSON.stringify(meta, null, 2)}\n`, 'utf8');
  console.log(`Packaged HVR ${tag} into ${outDir}:`, meta.assets);
}

main();
