// File: src/eh.DockManager.Client/tests/scopes.test.mjs
import assert from 'node:assert/strict';
import {
  applyScopePreset,
  getScopeResources,
  parseScopes,
  serializeScopes,
  splitScopeTokens
} from '../.test-build/scopeUtils.mjs';

let passed = 0;
function test(name, fn) {
  fn();
  passed += 1;
}

test('SCOPE_RESOURCES uses canonical singular keys matching McpScopes', () => {
  const withVault = getScopeResources(true).map((r) => r.key);
  assert.ok(withVault.includes('stack'));
  assert.ok(withVault.includes('container'));
  assert.ok(withVault.includes('cluster'));
  assert.ok(withVault.includes('vault'));
  assert.ok(!withVault.includes('stacks'));
  assert.ok(!withVault.includes('containers'));
  assert.ok(!withVault.includes('clusters'));

  const withoutVault = getScopeResources(false).map((r) => r.key);
  assert.ok(!withoutVault.includes('vault'));
});

test('parseScopes and serializeScopes preserve singular resource:action+action;... grammar', () => {
  const input = 'stack:list+read+write;container:read;vault:list+read+reveal';
  const parsed = parseScopes(input, true);
  assert.equal(parsed.wildcardAll, false);
  assert.deepEqual(parsed.grants.stack, ['list', 'read', 'write']);
  assert.deepEqual(parsed.grants.container, ['read']);
  assert.deepEqual(parsed.grants.vault, ['list', 'read', 'reveal']);
  assert.equal(serializeScopes(parsed, true), input);
});

test('parseScopes expands *:read and collapses pure read-only back to *:read', () => {
  const parsed = parseScopes('*:read', true);
  assert.equal(parsed.wildcardAll, false);
  assert.deepEqual(parsed.grants.stack, ['read']);
  assert.deepEqual(parsed.grants.vault, ['read']);
  assert.equal(parsed.grants.exec, undefined);
  assert.equal(serializeScopes(parsed, true), '*:read');
});

test('parseScopes and serializeScopes preserve target-scoped tokens and legacy comma separation', () => {
  const parsed = parseScopes('stack:write:prod-*, container:read', true);
  assert.deepEqual(parsed.grants.container, ['read']);
  assert.deepEqual(parsed.extraTokens, ['stack:write:prod-*']);
  assert.equal(serializeScopes(parsed, true), 'container:read;stack:write:prod-*');
});

test('applyScopePreset returns valid canonical presets for RBAC and AI scope caps', () => {
  assert.equal(applyScopePreset('readonly', true), '*:read');
  assert.equal(applyScopePreset('full', true), '*:*');
  const aiFull = applyScopePreset('full', false);
  assert.ok(!aiFull.includes('vault:'));
  assert.ok(aiFull.includes('stack:list+read+write+delete'));
  assert.equal(applyScopePreset('none', true), '');
  assert.deepEqual(splitScopeTokens('stack:read;container:write'), ['stack:read', 'container:write']);
});

console.log(`scopes.test.mjs: ${passed} checks passed`);
