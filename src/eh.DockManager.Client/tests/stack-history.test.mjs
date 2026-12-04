// File: src/eh.DockManager.Client/tests/stack-history.test.mjs
import assert from 'node:assert/strict';
import { computeLineDiff, formatRevisionSource } from '../.test-build/stackHistoryUtils.mjs';

let passed = 0;
function test(name, fn) {
  fn();
  passed += 1;
}

test('computeLineDiff detects identical documents with zero adds/removes', () => {
  const yaml = 'services:\n  app:\n    image: nginx:1.25\n';
  const res = computeLineDiff(yaml, yaml.replace(/\n/g, '\r\n'));
  assert.equal(res.identical, true);
  assert.equal(res.added, 0);
  assert.equal(res.removed, 0);
});

test('computeLineDiff uses LCS so inserted lines do not misalign trailing lines', () => {
  const current = ['services:', '  web:', '    image: nginx:1.26', '    restart: always'].join('\n');
  const older = ['services:', '  web:', '    image: nginx:1.26', '    ports:', '      - "8080:80"', '    restart: always'].join('\n');

  const res = computeLineDiff(current, older);
  assert.equal(res.identical, false);
  assert.equal(res.added, 2);
  assert.equal(res.removed, 0);
  assert.equal(res.lines[res.lines.length - 1].type, 'same');
  assert.equal(res.lines[res.lines.length - 1].text, '    restart: always');
});

test('computeLineDiff captures modified and deleted lines accurately', () => {
  const current = 'services:\n  db:\n    image: postgres:16\n    restart: always\n';
  const older = 'services:\n  db:\n    image: postgres:15\n';

  const res = computeLineDiff(current, older);
  assert.equal(res.identical, false);
  assert.equal(res.added, 1);
  assert.equal(res.removed, 2);
  assert.ok(res.lines.some((l) => l.type === 'del' && l.text.includes('postgres:16')));
  assert.ok(res.lines.some((l) => l.type === 'add' && l.text.includes('postgres:15')));
  assert.ok(res.lines.some((l) => l.type === 'del' && l.text.includes('restart: always')));
});

test('formatRevisionSource covers all expected revision sources', () => {
  for (const src of ['save', 'restore', 'import', 'vault-migrate', 'baseline', 'external']) {
    const meta = formatRevisionSource(src);
    assert.ok(meta.label.length > 0, `missing label for ${src}`);
    assert.ok(meta.tone.length > 0, `missing tone for ${src}`);
  }
  assert.equal(formatRevisionSource('restore').label, 'Restored');
  assert.equal(formatRevisionSource('vault-migrate').label, 'Vault migrated');
  assert.equal(formatRevisionSource('external').label, 'Disk / External');
});

console.log(`stack-history.test.mjs: ${passed} checks passed`);
