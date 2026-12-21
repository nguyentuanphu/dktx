import assert from 'node:assert/strict';
import fs from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { scanTextForHygiene, shouldSkipFile, walkWorkspace } from './check-hygiene.mjs';

function decodeTestToken(bytes) {
  return Buffer.from(bytes.map((b) => b ^ 0x5a)).toString('utf8');
}

describe('scripts/check-hygiene.mjs', () => {
  it('detects banned legacy vendor, app, and protection abbreviations via SHA-256 without plaintext literals', () => {
    const abbr = decodeTestToken([51, 61, 57]);
    const vendor = decodeTestToken([13, 63, 56, 32, 63, 52]);
    const app = decodeTestToken([23, 47, 21, 52, 54, 51, 52, 63]);
    const repoSlug = decodeTestToken([50, 52, 55, 53, 56, 47, 61]);

    const f1 = scanTextForHygiene(`using ${abbr.toUpperCase()} helper module`, 'apps/web/src/test.ts');
    assert.ok(f1.some((f) => f.rule === 'hnmo-legacy-leak'));

    const f2 = scanTextForHygiene(`const client = "${vendor}Sdk";`, 'apps/server/src/x.ts');
    assert.ok(f2.some((f) => f.rule === 'hnmo-legacy-leak'));

    const f3 = scanTextForHygiene(`// D:\\${app}\\Server`, 'README.md');
    assert.ok(f3.some((f) => f.rule === 'hnmo-legacy-leak'));

    const f4 = scanTextForHygiene(`clone ${repoSlug} repo`, 'docs/SETUP_GUIDE.md');
    assert.ok(f4.some((f) => f.rule === 'hnmo-coupling-leak'));
  });

  it('flags generic GitHub owner links, handle/repo slugs, and noreply emails while allowing normal API/mesh text', () => {
    const ghLink = scanTextForHygiene(
      `url = ${['https://git', 'hub.com/someowner123/dktx'].join('')}`,
      'docs/SETUP_GUIDE.md',
    );
    assert.ok(ghLink.some((f) => f.rule === 'hnmo-coupling-leak'));

    const handleSlug = scanTextForHygiene(
      ['remote: someowner123', 'hnmo'].join('/'),
      'apps/web/src/App.tsx',
    );
    assert.ok(handleSlug.some((f) => f.rule === 'hnmo-coupling-leak'));

    const syntheticMail = ['someowner123', ['users', 'noreply', 'git' + 'hub', 'com'].join('.')].join('@');
    const noreplyFinding = scanTextForHygiene(`Author <${syntheticMail}>`, 'README.md');
    assert.ok(noreplyFinding.some((f) => f.rule === 'hnmo-coupling-leak'));

    const clean = scanTextForHygiene(
      'route /api/hnmo supports Tailscale/HNMO bridge and probe/HNMO checks',
      'apps/server/src/routes/hnmoRoutes.ts',
    );
    assert.equal(clean.length, 0);
  });

  it('skips only the repo-root .git worktree pointer file and still scans .git files in subdirectories', () => {
    assert.equal(shouldSkipFile('.git', '.git'), true);
    assert.equal(shouldSkipFile('subdir/.git', '.git'), false);
    assert.equal(shouldSkipFile('nested/deep/.git', '.git'), false);

    const tempRepo = fs.mkdtempSync(path.join(tmpdir(), 'dktx-hygiene-git-'));
    try {
      const leakedPath = ['gitdir: ', 'D', ':\\', 'WorkSpace', '\\dktx\\.git\\worktrees\\wt'].join('');
      fs.writeFileSync(path.join(tempRepo, '.git'), `${leakedPath}\n`, 'utf8');
      fs.mkdirSync(path.join(tempRepo, 'subdir'), { recursive: true });
      fs.writeFileSync(path.join(tempRepo, 'subdir', '.git'), `${leakedPath}\n`, 'utf8');

      const walked = walkWorkspace(tempRepo, [], tempRepo);
      assert.deepEqual(
        walked.map((f) => f.relPath),
        ['subdir/.git'],
      );

      const findings = scanTextForHygiene(fs.readFileSync(walked[0].fullPath, 'utf8'), walked[0].relPath);
      assert.ok(findings.some((f) => f.rule === 'windows-local-path'));
    } finally {
      fs.rmSync(tempRepo, { recursive: true, force: true });
    }
  });
});
