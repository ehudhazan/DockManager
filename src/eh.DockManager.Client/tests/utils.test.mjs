// File: src/eh.DockManager.Client/tests/utils.test.mjs
import assert from 'node:assert/strict';
import {
  chartHoverIndex,
  computeResponsiveMaxTicks,
  computeXAxisIndices,
  computeYAxisTicks,
  dedupeStrings,
  formatAxisTimestamp,
  formatChartTimestamp,
  formatPullEvent,
  isSensitiveEnvKey,
  parseAnsiSegments,
  parseSseLines,
  summarizeSeries
} from '../.test-build/utils.mjs';

let passed = 0;
function test(name, fn) {
  fn();
  passed += 1;
}

test('parseSseLines decodes chunked multi-event streams', () => {
  const r1 = parseSseLines('data: {"status":"Pulling"}\n\ndata: {"stat');
  assert.deepEqual(r1.events, ['{"status":"Pulling"}']);
  assert.equal(r1.carry, 'data: {"stat');

  const r2 = parseSseLines('us":"Done","done":true}\r\n\r\n', r1.carry);
  assert.deepEqual(r2.events, ['{"status":"Done","done":true}']);
  assert.equal(r2.carry, '');
});

test('parseSseLines joins multi-line data blocks and ignores comments', () => {
  const res = parseSseLines(': keepalive\n\nevent: msg\ndata: line1\ndata: line2\n\n');
  assert.deepEqual(res.events, ['line1\nline2']);
});

test('formatPullEvent handles layer progress, completion, error and plain text', () => {
  const prog = formatPullEvent('{"id":"abc123","status":"Downloading","progress":"[==> ] 1MB/2MB"}');
  assert.equal(prog.done, false);
  assert.equal(prog.line, 'abc123 · Downloading · [==> ] 1MB/2MB');

  const done = formatPullEvent('{"status":"Pull complete","done":true}');
  assert.equal(done.done, true);
  assert.equal(done.line, 'Pull complete');

  const err = formatPullEvent('{"error":"manifest unknown"}');
  assert.equal(err.done, true);
  assert.equal(err.error, 'manifest unknown');

  const raw = formatPullEvent('plain text');
  assert.equal(raw.done, false);
  assert.equal(raw.line, 'plain text');
});

test('parseAnsiSegments converts SGR colors and strips other CSI codes', () => {
  assert.deepEqual(parseAnsiSegments('plain line'), [{ text: 'plain line' }]);

  const colored = parseAnsiSegments('\x1b[1;31mERROR\x1b[0m: \x1b[32mok\x1b[2K!');
  assert.deepEqual(colored, [
    { text: 'ERROR', className: 'text-red-400 font-semibold' },
    { text: ': ', className: undefined },
    { text: 'ok', className: 'text-emerald-400' },
    { text: '!', className: 'text-emerald-400' }
  ]);
});

test('isSensitiveEnvKey detects secrets without flagging benign keys', () => {
  assert.equal(isSensitiveEnvKey('DB_PASSWORD'), true);
  assert.equal(isSensitiveEnvKey('JWT_SECRET'), true);
  assert.equal(isSensitiveEnvKey('OPENAI_API_KEY'), true);
  assert.equal(isSensitiveEnvKey('TZ'), false);
  assert.equal(isSensitiveEnvKey('NODE_ENV'), false);
});

test('chartHoverIndex clamps ratioX and maps to nearest sample', () => {
  assert.equal(chartHoverIndex(-0.5, 10), 0);
  assert.equal(chartHoverIndex(0, 10), 0);
  assert.equal(chartHoverIndex(0.5, 11), 5);
  assert.equal(chartHoverIndex(1.5, 10), 9);
  assert.equal(chartHoverIndex(0.4, 1), 0);
  assert.equal(chartHoverIndex(Number.NaN, 10), 0);
});

test('summarizeSeries computes min, max, and avg', () => {
  assert.deepEqual(summarizeSeries([]), { min: 0, max: 0, avg: 0 });
  assert.deepEqual(summarizeSeries([10, 20, 30]), { min: 10, max: 30, avg: 20 });
});

test('formatChartTimestamp handles valid and invalid timestamps', () => {
  assert.equal(formatChartTimestamp(undefined), null);
  assert.equal(formatChartTimestamp('not-a-date'), null);
  const nowIso = new Date().toISOString();
  const formatted = formatChartTimestamp(nowIso);
  assert.equal(typeof formatted, 'string');
  assert.ok(formatted.length > 0);
});

test('computeYAxisTicks returns descending evenly spaced ticks', () => {
  assert.deepEqual(computeYAxisTicks(0, 100, 5), [100, 75, 50, 25, 0]);
  assert.deepEqual(computeYAxisTicks(0, 0, 3), [1, 0.5, 0]);
});

test('computeXAxisIndices includes endpoints and deduplicates short series', () => {
  assert.deepEqual(computeXAxisIndices(0, 5), []);
  assert.deepEqual(computeXAxisIndices(2, 5), [0, 1]);
  assert.deepEqual(computeXAxisIndices(5, 5), [0, 1, 2, 3, 4]);
  assert.deepEqual(computeXAxisIndices(13, 5), [0, 3, 6, 9, 12]);
});

test('formatAxisTimestamp formats short and multi-day spans', () => {
  assert.equal(formatAxisTimestamp(undefined, 1000), '');
  assert.equal(formatAxisTimestamp('bad', 1000), '');
  const iso = '2026-12-01T12:34:56.000Z';
  assert.ok(formatAxisTimestamp(iso, 5 * 60 * 1000).length > 0);
  assert.ok(formatAxisTimestamp(iso, 3 * 24 * 3600 * 1000).includes(' '));
});

test('computeResponsiveMaxTicks scales tick count by plot width to avoid mobile collisions', () => {
  assert.equal(computeResponsiveMaxTicks(160), 2);
  assert.equal(computeResponsiveMaxTicks(240), 3);
  assert.equal(computeResponsiveMaxTicks(400), 4);
  assert.equal(computeResponsiveMaxTicks(600), 5);
  assert.equal(computeResponsiveMaxTicks(0), 3);
});

test('dedupeStrings deduplicates dual-stack port labels preserving order', () => {
  assert.deepEqual(
    dedupeStrings(['80→80/tcp', '80→80/tcp', '443→443/tcp', '443→443/tcp', '8443→8443/tcp']),
    ['80→80/tcp', '443→443/tcp', '8443→8443/tcp']
  );
});

console.log(`utils.test.mjs: ${passed} checks passed`);
