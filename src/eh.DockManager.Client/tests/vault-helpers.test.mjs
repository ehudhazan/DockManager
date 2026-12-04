// File: src/eh.DockManager.Client/tests/vault-helpers.test.mjs
import assert from 'node:assert/strict';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { Tabs } from '../.test-build/ui.mjs';
import { detectPlaintextEnvHints, expiryCountdown } from '../.test-build/vaultHelpers.mjs';
import { parseScopes } from '../.test-build/scopeUtils.mjs';

let passed = 0;
function test(name, fn) {
  fn();
  passed += 1;
}

test('detectPlaintextEnvHints flags literal secret env vars but skips _FILE and VAULT refs', () => {
  const yaml = `
services:
  db:
    image: postgres:16
    environment:
      POSTGRES_PASSWORD: super-secret-password
      POSTGRES_USER: postgres
      REDIS_PASSWORD_FILE: /run/secrets/redis_pw
      API_TOKEN: \${VAULT:API_TOKEN}
      TZ: UTC
`;
  const env = 'STRIPE_SECRET=sk_live_123456\nLOG_LEVEL=info';
  const hints = detectPlaintextEnvHints(yaml, env);
  assert.ok(hints.includes('POSTGRES_PASSWORD'), 'detects compose plaintext password');
  assert.ok(hints.includes('STRIPE_SECRET'), 'detects .env plaintext secret');
  assert.ok(!hints.includes('REDIS_PASSWORD_FILE'), 'ignores *_FILE pointer');
  assert.ok(!hints.includes('API_TOKEN'), 'ignores ${VAULT:...} ref');
  assert.ok(!hints.includes('TZ'), 'ignores non-secret config');
});

test('expiryCountdown formats expired, <1d, and future multi-day windows accurately', () => {
  const now = Date.parse('2026-12-04T12:00:00Z');
  assert.equal(expiryCountdown(null, now), null);
  assert.equal(expiryCountdown('2026-12-04T11:00:00Z', now), 'Expired');
  assert.equal(expiryCountdown('2026-12-04T20:00:00Z', now), '<1d left');
  assert.equal(expiryCountdown('2026-12-10T12:00:00Z', now), '6d left');
});

test('vault RBAC reveal and backup actions remain independent from read/write', () => {
  const readOnly = parseScopes('vault:list+read+write', true);
  assert.ok(!readOnly.grants.vault.includes('reveal'), 'read+write does not parse into reveal');
  assert.ok(!readOnly.grants.vault.includes('backup'), 'read+write does not parse into backup');
  assert.ok(!readOnly.grants.vault.includes('delete'), 'read+write does not parse into delete');
});

test('Tabs wraps label and primitive number badges (including 0) with explicit spacing', () => {
  const html = renderToStaticMarkup(
    React.createElement(Tabs, {
      value: 'inventory',
      onChange: () => {},
      tabs: [
        { key: 'inventory', label: 'Secret Inventory', icon: 'vault', badge: 5 },
        { key: 'leases', label: 'Container Leases & mTLS', icon: 'fileKey', badge: 0 },
        { key: 'operations', label: 'Security, Keys & Backups', icon: 'settings' },
        {
          key: 'custom',
          label: 'Custom',
          badge: React.createElement('span', { className: 'badge' }, 3)
        }
      ]
    })
  );

  assert.ok(html.includes('<span>Secret Inventory</span>'), 'label must be wrapped in <span>');
  assert.ok(html.includes('>5</span>'), 'numeric badge must be wrapped in <span>');
  assert.ok(html.includes('>0</span>'), 'zero numeric badge must render inside <span>');

  const text = html.replace(/<[^>]+>/g, '');
  assert.ok(text.includes('Secret Inventory 5'), `expected space before badge, got: ${text}`);
  assert.ok(!text.includes('Secret Inventory5'), 'must never concatenate label and badge without space');
  assert.ok(text.includes('Container Leases &amp; mTLS 0') || text.includes('Container Leases & mTLS 0'), `expected space before 0 badge, got: ${text}`);
  assert.ok(!text.includes('mTLS0'), 'must never concatenate mTLS and 0');
  assert.ok(text.includes('Custom 3'), `expected space before JSX badge, got: ${text}`);
});

console.log(`vault-helpers.test.mjs: ${passed} checks passed`);
