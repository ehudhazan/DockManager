// File: src/eh.DockManager.Client/tests/theme-and-helpers.test.mjs
import assert from 'node:assert/strict';
import {
  normalizeDensityMode,
  normalizeThemeMode,
  resolveEffectiveTheme
} from '../.test-build/theme.mjs';
import { formatExactTimestamp } from '../.test-build/ui.mjs';

let passed = 0;
function test(name, fn) {
  fn();
  passed += 1;
}

test('normalizeThemeMode defaults invalid/empty values to dark', () => {
  assert.equal(normalizeThemeMode(null), 'dark');
  assert.equal(normalizeThemeMode('LIGHT'), 'light');
  assert.equal(normalizeThemeMode('system'), 'system');
  assert.equal(normalizeThemeMode('bogus'), 'dark');
});

test('normalizeDensityMode distinguishes compact vs comfortable', () => {
  assert.equal(normalizeDensityMode(null), 'compact');
  assert.equal(normalizeDensityMode('comfortable'), 'comfortable');
  assert.equal(normalizeDensityMode('  COMFORTABLE  '), 'comfortable');
  assert.equal(normalizeDensityMode('other'), 'compact');
});

test('resolveEffectiveTheme resolves system theme against OS preference', () => {
  assert.equal(resolveEffectiveTheme('dark', true), 'dark');
  assert.equal(resolveEffectiveTheme('light', false), 'light');
  assert.equal(resolveEffectiveTheme('system', true), 'light');
  assert.equal(resolveEffectiveTheme('system', false), 'dark');
});

test('formatExactTimestamp formats ISO dates with YYYY-MM-DD HH:mm:ss', () => {
  assert.equal(formatExactTimestamp(null), 'Never');
  assert.equal(formatExactTimestamp(''), 'Never');
  const formatted = formatExactTimestamp('2026-12-04T10:15:30Z');
  assert.match(formatted, /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/);
});

console.log(`theme-and-helpers.test.mjs: ${passed} checks passed`);
