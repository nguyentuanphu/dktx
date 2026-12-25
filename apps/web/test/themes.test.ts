import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  contrastRatio,
  DEFAULT_HVR_THEME,
  hexColorDistance,
  HVR_THEME_LIST,
  HVR_THEMES,
  resolveThemeTokens,
} from '../src/utils/themes.js';

test('default HVR theme is dark green matching HNMO server launcher palette', () => {
  assert.equal(DEFAULT_HVR_THEME, 'green');
  const green = HVR_THEMES.green.tokens;
  assert.equal(green['--bg-root'], '#111613');
  assert.equal(green['--bg-surface'], '#191f1b');
  assert.equal(green['--bg-surface-elevated'], '#1d251f');
  assert.equal(green['--border-subtle'], '#303b32');
  assert.equal(green['--text-primary'], '#edf1e9');
  assert.equal(green['--text-secondary'], '#a3b1a6');
  assert.equal(green['--accent'], '#9ed6ae');
  assert.equal(green['--accent-soft'], '#24372b');
  assert.equal(green['--btn-bg'], '#37483c');
  assert.equal(green['--btn-border'], '#6f8a77');
  assert.equal(green['--warning'], '#f1c67e');
  assert.equal(green['--warning-soft'], '#3a2f21');
  assert.equal(green['--danger'], '#f5a68f');
  assert.equal(green['--danger-soft'], '#3c2923');
});

test('all 5 themes keep constant warning/danger colors and pass >= 4.5:1 WCAG AA contrast', () => {
  assert.equal(HVR_THEME_LIST.length, 5);

  for (const preset of HVR_THEME_LIST) {
    const t = preset.tokens;
    assert.equal(t['--warning'], '#f1c67e', `${preset.id} warning color must stay constant`);
    assert.equal(t['--warning-soft'], '#3a2f21', `${preset.id} warning bg must stay constant`);
    assert.equal(t['--danger'], '#f5a68f', `${preset.id} danger color must stay constant`);
    assert.equal(t['--danger-soft'], '#3c2923', `${preset.id} danger bg must stay constant`);

    assert.notEqual(t['--accent'].toLowerCase(), t['--warning'].toLowerCase());
    assert.notEqual(t['--accent'].toLowerCase(), t['--danger'].toLowerCase());
    assert.ok(
      hexColorDistance(t['--accent'], t['--warning']) >= 35,
      `${preset.id} accent ${t['--accent']} is too close to warning ${t['--warning']}`,
    );
    assert.ok(
      hexColorDistance(t['--accent'], t['--danger']) >= 35,
      `${preset.id} accent ${t['--accent']} is too close to danger ${t['--danger']}`,
    );

    const checks: Array<[string, string, string]> = [
      ['--text-primary on --bg-root', t['--text-primary'], t['--bg-root']],
      ['--text-primary on --bg-surface', t['--text-primary'], t['--bg-surface']],
      ['--text-primary on --bg-surface-elevated', t['--text-primary'], t['--bg-surface-elevated']],
      ['--text-secondary on --bg-root', t['--text-secondary'], t['--bg-root']],
      ['--text-secondary on --bg-surface', t['--text-secondary'], t['--bg-surface']],
      ['--text-secondary on --bg-surface-elevated', t['--text-secondary'], t['--bg-surface-elevated']],
      ['--text-muted on --bg-root', t['--text-muted'], t['--bg-root']],
      ['--text-muted on --bg-surface', t['--text-muted'], t['--bg-surface']],
      ['--accent on --bg-root', t['--accent'], t['--bg-root']],
      ['--accent on --bg-surface', t['--accent'], t['--bg-surface']],
      ['--accent on --accent-soft', t['--accent'], t['--accent-soft']],
      ['--text-primary on --btn-bg', t['--text-primary'], t['--btn-bg']],
      ['--warning on --warning-soft', t['--warning'], t['--warning-soft']],
      ['--danger on --danger-soft', t['--danger'], t['--danger-soft']],
    ];

    for (const [label, fg, bg] of checks) {
      const ratio = contrastRatio(fg, bg);
      assert.ok(
        ratio >= 4.5,
        `Theme "${preset.id}" contrast failed for ${label} (${fg} on ${bg}): ${ratio.toFixed(2)} < 4.5`,
      );
    }
  }
});

test('host brand overlay overrides theme colors and enforces >= 4.5:1 contrast', () => {
  const resolved = resolveThemeTokens('blue', {
    background: '#1a1410',
    surface: '#241c17',
    accent: '#302620', // intentionally too low contrast on dark bg
    text: '#2d241e',   // intentionally too low contrast on dark bg
  });

  assert.equal(resolved['--bg-root'], '#1a1410');
  assert.equal(resolved['--bg-surface'], '#241c17');
  assert.ok(contrastRatio(resolved['--text-primary'], resolved['--bg-root']) >= 4.5);
  assert.ok(contrastRatio(resolved['--text-primary'], resolved['--bg-surface']) >= 4.5);
  assert.ok(contrastRatio(resolved['--accent'], resolved['--bg-root']) >= 4.5);
  assert.ok(contrastRatio(resolved['--accent'], resolved['--bg-surface']) >= 4.5);
});
