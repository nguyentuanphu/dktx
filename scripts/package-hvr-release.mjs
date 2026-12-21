#!/usr/bin/env node
/**
 * Builds HVR release bundles for Cloudflare R2 distribution:
 *   - HVR.exe (single-file Windows x64 app)
 *   - HVR-Windows-x64.zip (full Windows x64 bundle: HVR.exe + prebuilt Control Plane, PWA & prod node_modules)
 *   - HVR-Windows-arm64.zip (optional Windows ARM64 bundle when --arm64-exe is supplied)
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
    } else if (arg.startsWith('--')) {
      const next = argv[i + 1];
      if (i + 1 >= argv.length || next.startsWith('--') || next.trim().length === 0) {
        throw new Error(`Missing value for flag ${arg}.`);
      }
      out[arg.slice(2)] = next;
      i++;
    } else {
      throw new Error(`Unexpected positional argument "${arg}".`);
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

function getProdDependencyEntries(repoRoot = REPO_ROOT) {
  const args = ['ls', '--omit=dev', '--all', '--parseable'];
  const npmExec = process.env.npm_execpath;
  const raw =
    npmExec && fs.existsSync(npmExec)
      ? execFileSync(process.execPath, [npmExec, ...args], {
          cwd: repoRoot,
          encoding: 'utf8',
          maxBuffer: 16 * 1024 * 1024,
        })
      : execFileSync(process.platform === 'win32' ? 'npm.cmd' : 'npm', args, {
          cwd: repoRoot,
          encoding: 'utf8',
          maxBuffer: 16 * 1024 * 1024,
          shell: process.platform === 'win32',
        });

  const entries = new Map();
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const relFromRoot = path.relative(repoRoot, trimmed);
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

function stageProdNodeModules(stageRoot, prodDepEntries, repoRoot = REPO_ROOT) {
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
  fs.copyFileSync(path.join(repoRoot, 'packages', 'shared', 'package.json'), path.join(sharedDst, 'package.json'));
  copyTree(path.join(repoRoot, 'packages', 'shared', 'dist'), path.join(sharedDst, 'dist'));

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

const COMMON_FILES = [
  'package.json',
  'package-lock.json',
  'README.md',
  'packages/shared/package.json',
  'apps/server/package.json',
  'apps/web/package.json',
  'scripts/install-linux-vps.sh',
  'docs/SETUP_GUIDE.md',
];

const COMMON_DIRS = [
  'packages/shared/dist',
  'apps/server/dist',
  'apps/web/dist',
];

const WINDOWS_HELPER_SCRIPTS = [
  'Start-Dktx-Local.cmd',
  'Start-Dktx-Local.ps1',
  'Deploy-To-Linux-Vps.cmd',
  'Deploy-To-Linux-Vps.ps1',
];

function populateCommonStage({ stageDir, repoRoot, tag, versionJson, prodDepEntries }) {
  fs.mkdirSync(stageDir, { recursive: true });
  fs.writeFileSync(path.join(stageDir, 'VERSION'), `${tag}\n`, 'utf8');
  fs.writeFileSync(path.join(stageDir, 'version.json'), `${versionJson}\n`, 'utf8');
  for (const rel of COMMON_FILES) {
    const full = path.join(repoRoot, rel);
    if (fs.existsSync(full)) copyTree(full, path.join(stageDir, rel));
  }
  for (const rel of COMMON_DIRS) {
    copyTree(path.join(repoRoot, rel), path.join(stageDir, rel));
  }
  stageProdNodeModules(stageDir, prodDepEntries, repoRoot);
}

function stageWindowsZip({ stageDir, repoRoot, binaryPath, outZipPath, tag, versionJson, prodDepEntries }) {
  populateCommonStage({ stageDir, repoRoot, tag, versionJson, prodDepEntries });
  for (const winRel of WINDOWS_HELPER_SCRIPTS) {
    const full = path.join(repoRoot, winRel);
    if (fs.existsSync(full)) copyTree(full, path.join(stageDir, winRel));
  }
  fs.copyFileSync(binaryPath, path.join(stageDir, 'HVR.exe'));
  const loaderSibling = path.join(path.dirname(binaryPath), 'WebView2Loader.dll');
  if (fs.existsSync(loaderSibling)) {
    fs.copyFileSync(loaderSibling, path.join(stageDir, 'WebView2Loader.dll'));
  }
  createZipArchive(stageDir, outZipPath);
  fs.rmSync(stageDir, { recursive: true, force: true });
  return { file: path.basename(outZipPath), ...sha256File(outZipPath) };
}

export function packageHvrRelease({
  repoRoot = REPO_ROOT,
  tag: rawTag,
  commit: rawCommit,
  linuxOnly: rawLinuxOnly = false,
  exe,
  arm64Exe,
  out,
  prodDepEntries: suppliedProdDepEntries,
  log = console.log,
} = {}) {
  const rawBase = fs.readFileSync(path.join(repoRoot, 'VERSION'), 'utf8').trim();
  const tag = (rawTag || rawBase).trim();
  if (!/^\d+\.\d+\.\d+$/.test(tag)) {
    throw new Error(`Invalid release tag "${tag}". Expected SemVer like 0.2.0.`);
  }
  const linuxOnly = Boolean(rawLinuxOnly);
  const commit = (rawCommit || process.env.GITHUB_SHA || 'local').trim().slice(0, 40);
  const exePath = path.resolve(repoRoot, exe || 'dist/HVR/HVR.exe');
  const outDir = path.resolve(repoRoot, out || 'dist/release');

  if (!linuxOnly && !fs.existsSync(exePath)) {
    throw new Error(`Single-file binary not found at ${exePath}. Run npm run helper:publish first.`);
  }

  let arm64ExePath = null;
  if (!linuxOnly && typeof arm64Exe === 'string' && arm64Exe.trim().length > 0) {
    arm64ExePath = path.resolve(repoRoot, arm64Exe.trim());
    if (!fs.existsSync(arm64ExePath)) {
      throw new Error(`ARM64 single-file binary not found at ${arm64ExePath}.`);
    }
  }

  for (const required of [
    'package-lock.json',
    'packages/shared/dist/src/index.js',
    'apps/server/dist/src/index.js',
    'apps/web/dist/index.html',
  ]) {
    if (!fs.existsSync(path.join(repoRoot, required))) {
      throw new Error(`Missing built workspace artifact: ${required}. Run npm run build first.`);
    }
  }

  const lockfileMeta = sha256File(path.join(repoRoot, 'package-lock.json'));
  const prodDepEntries = suppliedProdDepEntries ?? getProdDependencyEntries(repoRoot);

  const stageLinux = path.join(outDir, '_stage_linux');
  let preservedWinAssets = {};
  const metaPath = path.join(outDir, 'release-meta.json');
  if (linuxOnly) {
    fs.mkdirSync(outDir, { recursive: true });
    fs.rmSync(stageLinux, { recursive: true, force: true });
    for (const staleSigned of ['hvr-manifest.json', 'hvr-manifest.json.sig']) {
      fs.rmSync(path.join(outDir, staleSigned), { force: true });
    }
    if (fs.existsSync(metaPath)) {
      try {
        const prev = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
        const sameReleaseContext =
          prev?.version === tag &&
          prev?.commit === commit &&
          prev?.lockfileSha256 === lockfileMeta.sha256;
        if (sameReleaseContext && prev?.assets && typeof prev.assets === 'object') {
          for (const key of ['windowsExe', 'windowsZip', 'windowsArm64Zip']) {
            const desc = prev.assets[key];
            if (
              desc &&
              typeof desc.file === 'string' &&
              desc.file.length > 0 &&
              path.basename(desc.file) === desc.file &&
              desc.file !== '.' &&
              desc.file !== '..' &&
              typeof desc.sha256 === 'string' &&
              /^[0-9a-f]{64}$/i.test(desc.sha256) &&
              Number.isSafeInteger(desc.size) &&
              desc.size > 0
            ) {
              const candidatePath = path.join(outDir, desc.file);
              if (fs.existsSync(candidatePath) && fs.statSync(candidatePath).isFile()) {
                const actual = sha256File(candidatePath);
                if (actual.sha256 === desc.sha256.toLowerCase() && actual.size === desc.size) {
                  preservedWinAssets[key] = { ...desc, sha256: actual.sha256 };
                }
              }
            }
          }
        }
      } catch {
        preservedWinAssets = {};
      }
    }
  } else {
    fs.rmSync(outDir, { recursive: true, force: true });
    fs.mkdirSync(outDir, { recursive: true });
  }
  fs.mkdirSync(stageLinux, { recursive: true });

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

  populateCommonStage({ stageDir: stageLinux, repoRoot, tag, versionJson, prodDepEntries });
  const linuxTar = path.join(outDir, 'HVR-linux-control-plane.tar.gz');
  createTarGzArchive(stageLinux, linuxTar);
  fs.rmSync(stageLinux, { recursive: true, force: true });

  const assets = {
    ...(linuxOnly ? preservedWinAssets : {}),
  };
  if (!linuxOnly) {
    const standaloneExe = path.join(outDir, 'HVR.exe');
    fs.copyFileSync(exePath, standaloneExe);

    assets.windowsExe = { file: 'HVR.exe', ...sha256File(standaloneExe) };
    assets.windowsZip = stageWindowsZip({
      stageDir: path.join(outDir, '_stage_win'),
      repoRoot,
      binaryPath: exePath,
      outZipPath: path.join(outDir, 'HVR-Windows-x64.zip'),
      tag,
      versionJson,
      prodDepEntries,
    });

    if (arm64ExePath) {
      assets.windowsArm64Zip = stageWindowsZip({
        stageDir: path.join(outDir, '_stage_win_arm64'),
        repoRoot,
        binaryPath: arm64ExePath,
        outZipPath: path.join(outDir, 'HVR-Windows-arm64.zip'),
        tag,
        versionJson,
        prodDepEntries,
      });
    }
  }
  assets.linuxTar = { file: 'HVR-linux-control-plane.tar.gz', ...sha256File(linuxTar) };

  const meta = {
    version: tag,
    commit,
    releaseDate: new Date().toISOString().slice(0, 10),
    lockfileSha256: lockfileMeta.sha256,
    assets,
  };
  fs.writeFileSync(path.join(outDir, 'release-meta.json'), `${JSON.stringify(meta, null, 2)}\n`, 'utf8');
  log(`Packaged HVR ${tag} into ${outDir}:`, meta.assets);
  return meta;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  packageHvrRelease({
    tag: args.tag,
    commit: args.commit,
    linuxOnly: Boolean(args['linux-only']),
    exe: args.exe,
    arm64Exe: args['arm64-exe'],
    out: args.out,
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename)) {
  main();
}
