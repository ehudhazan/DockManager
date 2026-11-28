// File: src/eh.DockManager.Client/tests/utils.test.mjs
import assert from 'node:assert/strict';
import {
  chartHoverIndex,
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

console.log(`utils.test.mjs: ${passed} checks passed`);
