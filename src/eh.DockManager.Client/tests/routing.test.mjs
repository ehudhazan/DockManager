// File: src/eh.DockManager.Client/tests/routing.test.mjs
import assert from 'node:assert/strict';
import {
  CANONICAL_VIEWS,
  LEGACY_VIEW_ALIASES,
  parseHashRoute,
  serializeHashRoute,
  resolveViewTarget,
  buildShareUrl
} from '../.test-build/routing.mjs';

let passed = 0;
function test(name, fn) {
  fn();
  passed += 1;
}

test('parseHashRoute parses canonical views and falls back to portal for empty or unknown hashes', () => {
  for (const view of CANONICAL_VIEWS) {
    assert.deepEqual(parseHashRoute(`#${view}`), { view });
    assert.deepEqual(parseHashRoute(`#/${view}`), { view });
  }
  assert.deepEqual(parseHashRoute(''), { view: 'portal' });
  assert.deepEqual(parseHashRoute('#'), { view: 'portal' });
  assert.deepEqual(parseHashRoute('#/does-not-exist?tab=ignored'), { view: 'portal', tab: 'ignored' });
});

test('parseHashRoute extracts valid deep-link query params', () => {
  const parsed = parseHashRoute(
    '#containers?tab=running&host=3&inspect=abc123&inspectTab=logs&stack=media&secret=42&secretTab=bindings&category=security&target=proxy'
  );
  assert.deepEqual(parsed, {
    view: 'containers',
    tab: 'running',
    host: 3,
    inspect: 'abc123',
    inspectTab: 'logs',
    stack: 'media',
    secret: 42,
    secretTab: 'bindings',
    category: 'security',
    target: 'proxy'
  });
});

test('parseHashRoute resolves all legacy view aliases and allows explicit tab override', () => {
  const expected = {
    images: { view: 'resources', tab: 'images' },
    volumes: { view: 'resources', tab: 'volumes' },
    networks: { view: 'resources', tab: 'networks' },
    updates: { view: 'audit', tab: 'self-update' },
    webhooks: { view: 'settings', tab: 'webhooks' },
    users: { view: 'access', tab: 'users' },
    security: { view: 'access', tab: 'sso' }
  };

  assert.deepEqual(Object.keys(LEGACY_VIEW_ALIASES).sort(), Object.keys(expected).sort());

  for (const [legacy, route] of Object.entries(expected)) {
    assert.deepEqual(parseHashRoute(`#${legacy}`), route);
  }

  assert.deepEqual(parseHashRoute('#users?tab=rbac&host=2'), {
    view: 'access',
    tab: 'rbac',
    host: 2
  });
});

test('parseHashRoute drops invalid numeric and enum params safely', () => {
  assert.deepEqual(parseHashRoute('#containers?host=0&secret=0&inspectTab=nope&secretTab=bad'), {
    view: 'containers'
  });
  assert.deepEqual(parseHashRoute('#vault?host=-4&secret=abc&inspect=  &tab=%20'), {
    view: 'vault'
  });
});

test('serializeHashRoute preserves canonical parameter order and round-trips cleanly', () => {
  const original = {
    view: 'vault',
    tab: 'inventory',
    host: 2,
    inspect: 'cid-1',
    inspectTab: 'stats',
    stack: 'core',
    secret: 9,
    secretTab: 'versions',
    category: 'auth',
    target: 'api'
  };
  const hash = serializeHashRoute(original);
  assert.equal(
    hash,
    '#vault?tab=inventory&host=2&inspect=cid-1&inspectTab=stats&stack=core&secret=9&secretTab=versions&category=auth&target=api'
  );
  assert.deepEqual(parseHashRoute(hash), original);
  assert.equal(serializeHashRoute({ view: 'dashboard' }), '#dashboard');
});

test('resolveViewTarget resolves canonical and legacy targets with extra parameter overrides', () => {
  assert.deepEqual(resolveViewTarget('images'), { view: 'resources', tab: 'images' });
  assert.deepEqual(resolveViewTarget('images', { tab: 'volumes', host: 5 }), {
    view: 'resources',
    tab: 'volumes',
    host: 5
  });
  assert.deepEqual(resolveViewTarget('account', { host: 0 }), { view: 'account' });
});

test('buildShareUrl returns hash string in non-browser environments', () => {
  assert.equal(buildShareUrl({ view: 'access', tab: 'mcp' }), '#access?tab=mcp');
});

console.log(`routing.test.mjs: ${passed} tests passed`);
