#!/usr/bin/env node
/**
 * Public-repository security & path hygiene checker for dktx.
 * Walks workspace source files and exits with code 1 if any local paths,
 * private keys, real Oracle OCIDs, HNMO repo coupling leaks, or real
 * Tailscale/public IP secrets are detected.
 */

import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

const SKIP_DIRS = new Set([
  'node_modules',
  'dist',
  'dist-test',
  'bin',
  'obj',
  '.git',
  '.vs',
  'coverage',
  'data',
]);

const SKIP_FILES = new Set([
  '.env',
  '.env.local',
  '.DS_Store',
  'Thumbs.db',
]);

const BINARY_EXTS = new Set([
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.ico',
  '.woff',
  '.woff2',
  '.ttf',
  '.eot',
  '.pdf',
  '.zip',
  '.tar',
  '.gz',
  '.exe',
  '.dll',
  '.pdb',
  '.nupkg',
  '.snk',
  '.sqlite',
  '.db',
  '.pfx',
  '.p12',
]);

// Construct sensitive detection signatures dynamically so this script passes its own rules.
const PEM_BEGIN = '-----' + 'BEGIN';
const PEM_PRIVATE_KEY_RE = new RegExp(
  `${PEM_BEGIN}\\s+(?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED|PGP|SSH2 ENCRYPTED)\\s+)?PRIVATE\\s+KEY(?:\\s+BLOCK)?-----`,
  'i',
);

// Lowercased banned vendor/app/coupling tokens matched strictly via SHA-256 digests so
// disallowed literal terms do not appear in source files in any form.
const BANNED_LEGACY_TOKEN_HASHES = new Set([
  'b7b147d5ee37576596219f9b3ae33bb92cff7062881e594ba69accac68def322',
  'be00f1f06d3d9fdf9fa19444b5ff2483f42145d3b51c566515ef407c003b3bab',
  '28f2cc2d5ce9d8f14c5cb14104a05fdc13a214260875f7a417abf1d53c6a22fd',
]);
const BANNED_REPO_SLUG_HASH =
  'be7a115d5fde67c4e73b9b9e9069e26c2838b4605bf8d66dc16cb66331306ca8';

const WINDOWS_PATH_RE =
  /\b[A-Za-z]:(?:\\{1,2}|\/)(?:(?:WorkSpace|Workspace|HNMO|dktx)\b|(?:Users|Documents|Desktop|Downloads|OneDrive|Projects|Repos|Source|Temp|Dev)(?:\\{1,2}|\/)(?!\.\.\.|<)[A-Za-z0-9._-]+)/i;

const UNIX_HOME_PATH_RE = /(?:^|[\s"'`=:(])\/(?:Users|home)\/[A-Za-z0-9._-]{2,}/;

const OCID_RE =
  /\bocid1\.(?:tenancy|user|instance|compartment|bootvolume|volume|volumebackup|vnic|subnet|vcn)\.(?:oc1|oc\d+|region)\.(?:[a-z0-9-]*\.)?([a-z0-9]{16,})\b/gi;

const SYNTHETIC_TOKEN_RE =
  /(?:example|placeholder|dummy|fake|mock|sandbox|synthetic|sample|redacted|invalid|changeme|replace-with)/i;

const HNMO_REPO_URL_RE =
  /(?:github\.com\/[A-Za-z0-9_.-]+\/hnmo[a-z0-9-]*\b|git@github\.com:[A-Za-z0-9_.-]+\/hnmo[a-z0-9-]*\b)/i;
const GENERIC_OWNER_HANDLE_REPO_RE =
  /(?:^|[\s"'`(=:])(?!(?:tailscale|localhost)\b)[a-z][a-z0-9-]{7,37}\/hnmo[a-z0-9-]*\b/;
const GITHUB_LINK_RE = /(?:github\.com|gist\.github\.com)\/[A-Za-z0-9_.-]+/i;
const GITHUB_NOREPLY_EMAIL_RE = /\b(?:\d+\+)?[A-Za-z0-9-]+@users\.noreply\.github\.com\b/i;
const RELATIVE_HNMO_ESCAPE_RE = /\.\.[\\\/]+HNMO\b/i;
const HNMO_PROJECT_COUPLING_RE =
  /(?:\bHNMO\.(?:sln|csproj)\b|<ProjectReference[^>]*\bHNMO\b)/i;

function sha256Hex(value) {
  return createHash('sha256').update(value).digest('hex');
}

function detectBannedTokenKind(line) {
  const words = line.match(/[A-Za-z0-9]{3,64}/g);
  if (!words) return null;
  for (const word of words) {
    const candidates = new Set([word.toLowerCase()]);
    for (const part of word.split(/(?=[A-Z])/)) {
      if (part.length >= 3) {
        candidates.add(part.toLowerCase());
      }
    }
    for (const candidate of candidates) {
      const digest = sha256Hex(candidate);
      if (BANNED_LEGACY_TOKEN_HASHES.has(digest)) return 'legacy';
      if (digest === BANNED_REPO_SLUG_HASH) return 'coupling';
    }
  }
  return null;
}

const TAILSCALE_KEY_RE = /\btskey-(?:auth|api|client|k)-[A-Za-z0-9_-]{10,}\b/gi;
const TAILNET_HASH_HOST_RE = /\b[a-z0-9-]+\.tail([0-9a-f]{5,})\.ts\.net\b/gi;

const PROVIDER_TOKEN_PATTERNS = [
  { id: 'github-token', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/ },
  { id: 'github-pat', re: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/ },
  { id: 'aws-access-key', re: /\bAKIA[0-9A-Z]{16}\b/ },
  { id: 'slack-token', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
];

const ENV_EXAMPLE_SECRET_RE =
  /^\s*#?\s*[A-Z0-9_]*_(?:KEY|SECRET|PASSWORD|TOKEN)\s*=\s*([^\s#]+)/;

const IPV4_RE = /(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])/g;
const VERSION_CONTEXT_RE =
  /(?:AssemblyVersion|FileVersion|PackageVersion|TargetPlatform\w*Version|InformationalVersion|xmlns|oid|"version"\s*:|<Version>)/i;

export function shouldSkipFile(relPath, name) {
  const normalizedRel = String(relPath ?? '').replaceAll('\\', '/');
  // Skip only the repository-root .git worktree pointer file (matches SKIP_DIRS), never subdirectory .git files.
  if (normalizedRel === '.git') return true;
  if (SKIP_FILES.has(name)) return true;
  if (name.startsWith('.env.') && name !== '.env.example') return true;
  if (name.endsWith('.sqlite-wal') || name.endsWith('.sqlite-shm') || name.endsWith('.user') || name.endsWith('.log')) {
    return true;
  }
  const ext = path.extname(name).toLowerCase();
  if (BINARY_EXTS.has(ext)) return true;
  // Never allow real .pem/.key/.rdp files in the workspace root/subdirs except if ignored above;
  // Wait: if someone tries to commit a .pem/.key file, flag its existence unless ignored?
  // Note .pem/.key/.rdp are in .gitignore; let's still scan text .pem/.key/.rdp if present? No, private keys match PEM_PRIVATE_KEY_RE.
  return false;
}

export function walkWorkspace(dir, results = [], repoRoot = REPO_ROOT) {
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    const relPath = path.relative(repoRoot, fullPath).replaceAll('\\', '/');
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      walkWorkspace(fullPath, results, repoRoot);
    } else if (entry.isFile()) {
      if (shouldSkipFile(relPath, entry.name)) continue;
      results.push({ fullPath, relPath });
    }
  }
  return results;
}

function isSyntheticOcidSuffix(suffix) {
  if (SYNTHETIC_TOKEN_RE.test(suffix)) return true;
  if (/^test/i.test(suffix)) return true;
  if (/^(.)\1+$/i.test(suffix)) return true;
  if (/^0{8,}/i.test(suffix)) return true;
  return false;
}

function isTestFile(relPath) {
  return (
    /(?:^|\/)tests?\//i.test(relPath) ||
    /\.(?:test|spec)\.(?:ts|tsx|js|mjs|cjs)$/i.test(relPath) ||
    /Tests\.cs$/i.test(relPath)
  );
}

function isAllowedIpv4(a, b, c, d, inTestFile) {
  if (a > 255 || b > 255 || c > 255 || d > 255) return true; // Not a valid IPv4 address
  if (a === 0 || a === 127) return true; // Unspecified / loopback
  if (a === 10) return true; // RFC1918
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
  if (a === 192 && b === 168) return true; // RFC1918
  if (a === 169 && b === 254) return true; // Link-local / IMDS
  if (a >= 224) return true; // Multicast / reserved / broadcast
  if (b === 0 && c === 0 && d === 0) return true; // Version-like literal e.g. 1.0.0.0
  // RFC 5737 documentation/TEST-NET blocks
  if (a === 192 && b === 0 && c === 2) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  // IETF protocol / benchmarking
  if (a === 192 && b === 0 && c === 0) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  // Standard public DNS / dummy test literals
  if (
    (a === 1 && b === 1 && c === 1 && (d === 1 || d === 0)) ||
    (a === 8 && b === 8 && (c === 8 || c === 4) && (d === 8 || d === 4)) ||
    (a === 9 && b === 9 && c === 9 && d === 9) ||
    (a === 1 && b === 2 && c === 3 && d === 4)
  ) {
    return true;
  }
  // Tailscale CGNAT range 100.64.0.0/10 and immediate boundaries
  if (a === 100 && b === 63 && c === 255 && d === 255) return true;
  if (a === 100 && b === 128 && c === 0 && d === 0) return true;
  if (a === 100 && (b & 0xc0) === 64) {
    if (inTestFile) return true;
    // Allow doc/mock Tailscale range 100.64.0.x, 100.64.1.x, 100.64.10.x, 100.100.100.100, and range upper bound 100.127.255.255
    if (b === 64 && (c === 0 || c === 1 || c === 10)) return true;
    if (b === 100 && c === 100 && d === 100) return true;
    if (b === 127 && c === 255 && d === 255) return true;
    return false;
  }
  // Allow RFC1918 CIDR boundary literals in unit tests
  if (inTestFile) {
    if (a === 9 && b === 255 && c === 255 && d === 255) return true;
    if (a === 11 && b === 0 && c === 0 && d === 0) return true;
    if (a === 172 && b === 15 && c === 255 && d === 255) return true;
    if (a === 172 && b === 32 && c === 0 && d === 0) return true;
    if (a === 192 && b === 167 && c === 255 && d === 255) return true;
    if (a === 192 && b === 169 && c === 0 && d === 0) return true;
  }
  return false;
}

export function scanTextForHygiene(text, relPath) {
  const lines = text.split(/\r?\n/);
  const findings = [];
  const inTest = isTestFile(relPath);
  const isLockfile = relPath === 'package-lock.json';

  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const line = lines[i];
    const tokenKind = detectBannedTokenKind(line);

    if (WINDOWS_PATH_RE.test(line)) {
      findings.push({
        file: relPath,
        line: lineNum,
        rule: 'windows-local-path',
        message: 'Hardcoded local Windows drive path detected.',
      });
    }

    if (UNIX_HOME_PATH_RE.test(line)) {
      findings.push({
        file: relPath,
        line: lineNum,
        rule: 'unix-home-path',
        message: 'Hardcoded Unix home directory path detected.',
      });
    }

    if (PEM_PRIVATE_KEY_RE.test(line)) {
      findings.push({
        file: relPath,
        line: lineNum,
        rule: 'pem-private-key',
        message: 'PEM private key header literal detected (generate test keys dynamically instead).',
      });
    }

    OCID_RE.lastIndex = 0;
    let ocidMatch;
    while ((ocidMatch = OCID_RE.exec(line)) !== null) {
      if (!isSyntheticOcidSuffix(ocidMatch[1])) {
        findings.push({
          file: relPath,
          line: lineNum,
          rule: 'real-oci-ocid',
          message: 'Non-synthetic Oracle OCID detected.',
        });
      }
    }

    if (
      tokenKind === 'coupling' ||
      HNMO_REPO_URL_RE.test(line) ||
      GENERIC_OWNER_HANDLE_REPO_RE.test(line) ||
      RELATIVE_HNMO_ESCAPE_RE.test(line) ||
      HNMO_PROJECT_COUPLING_RE.test(line) ||
      (!isLockfile && GITHUB_LINK_RE.test(line)) ||
      (!isLockfile && !inTest && GITHUB_NOREPLY_EMAIL_RE.test(line))
    ) {
      findings.push({
        file: relPath,
        line: lineNum,
        rule: 'hnmo-coupling-leak',
        message: 'Direct GitHub/owner handle or external HNMO repository coupling reference detected.',
      });
    }

    if (tokenKind === 'legacy') {
      findings.push({
        file: relPath,
        line: lineNum,
        rule: 'hnmo-legacy-leak',
        message: 'Disallowed legacy repository or third-party vendor reference detected.',
      });
    }

    TAILSCALE_KEY_RE.lastIndex = 0;
    let tsKeyMatch;
    while ((tsKeyMatch = TAILSCALE_KEY_RE.exec(line)) !== null) {
      if (!SYNTHETIC_TOKEN_RE.test(tsKeyMatch[0])) {
        findings.push({
          file: relPath,
          line: lineNum,
          rule: 'tailscale-key-secret',
          message: 'Hardcoded Tailscale auth/API key detected.',
        });
      }
    }

    TAILNET_HASH_HOST_RE.lastIndex = 0;
    let tsHostMatch;
    while ((tsHostMatch = TAILNET_HASH_HOST_RE.exec(line)) !== null) {
      const hashPart = tsHostMatch[1].toLowerCase();
      if (!/^(?:0+|12345|123456|abcde|abcdef|deadbeef)$/.test(hashPart) && !inTest) {
        findings.push({
          file: relPath,
          line: lineNum,
          rule: 'tailscale-tailnet-host',
          message: 'Potentially real Tailscale tailnet hostname detected.',
        });
      }
    }

    for (const pattern of PROVIDER_TOKEN_PATTERNS) {
      if (pattern.re.test(line)) {
        findings.push({
          file: relPath,
          line: lineNum,
          rule: pattern.id,
          message: 'Hardcoded provider API token detected.',
        });
      }
    }

    if (relPath === '.env.example') {
      const envSecretMatch = ENV_EXAMPLE_SECRET_RE.exec(line);
      if (envSecretMatch) {
        const val = envSecretMatch[1].replace(/^['"]|['"]$/g, '');
        if (val.length > 0 && !SYNTHETIC_TOKEN_RE.test(val) && !/^<.*>$/.test(val)) {
          findings.push({
            file: relPath,
            line: lineNum,
            rule: 'env-example-non-placeholder-secret',
            message: 'Secret-like assignment in .env.example must use a clear placeholder value.',
          });
        }
      }
    }

    if (!isLockfile && !VERSION_CONTEXT_RE.test(line)) {
      IPV4_RE.lastIndex = 0;
      let ipMatch;
      while ((ipMatch = IPV4_RE.exec(line)) !== null) {
        const a = Number(ipMatch[1]);
        const b = Number(ipMatch[2]);
        const c = Number(ipMatch[3]);
        const d = Number(ipMatch[4]);
        if (!isAllowedIpv4(a, b, c, d, inTest)) {
          findings.push({
            file: relPath,
            line: lineNum,
            rule: 'public-or-tailscale-ip',
            message: `Potentially real public or Tailscale IP address detected (${a}.${b}.x.x).`,
          });
        }
      }
    }
  }

  return findings;
}

function scanFile(file) {
  const raw = fs.readFileSync(file.fullPath);
  if (raw.includes(0)) return []; // Skip binary content
  return scanTextForHygiene(raw.toString('utf8'), file.relPath);
}

function main() {
  const files = walkWorkspace(REPO_ROOT);
  const allFindings = [];
  for (const file of files) {
    allFindings.push(...scanFile(file));
  }

  if (allFindings.length > 0) {
    console.error(`Hygiene check FAILED with ${allFindings.length} violation(s):`);
    for (const f of allFindings) {
      console.error(`  ${f.file}:${f.line} [${f.rule}] ${f.message}`);
    }
    process.exit(1);
  }

  console.log(`Hygiene check passed (${files.length} workspace files scanned).`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename)) {
  main();
}
