// File: src/eh.DockManager.Client/tests/portal-card.test.mjs
import assert from 'node:assert/strict';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { exceededDragThreshold, getPortalOpenMeta } from '../.test-build/utils.mjs';
import { PortalAppIcon } from '../.test-build/ui.mjs';

let passed = 0;
function test(name, fn) {
  fn();
  passed += 1;
}

test('getPortalOpenMeta returns openHref for openable http/https apps and rejects self/disableOpen/missing/non-http', () => {
  const ok = getPortalOpenMeta({ name: 'Grafana', url: 'https://dock.lan/grafana/' });
  assert.equal(ok.openHref, 'https://dock.lan/grafana/');

  const selfApp = getPortalOpenMeta({ name: 'DockManager', self: true, url: 'https://dock.lan/' });
  assert.equal(selfApp.openHref, undefined);
  assert.equal(selfApp.disabledTitle, 'Current app');

  const disabled = getPortalOpenMeta({ name: 'Internal', disableOpen: true, url: 'https://dock.lan/internal/' });
  assert.equal(disabled.openHref, undefined);
  assert.equal(disabled.disabledTitle, 'Open is disabled for this app');

  const noUrl = getPortalOpenMeta({ name: 'NoUrl', url: '' });
  assert.equal(noUrl.openHref, undefined);
  assert.equal(noUrl.disabledTitle, 'No URL configured for this app');

  const badScheme = getPortalOpenMeta({ name: 'Bad', url: 'javascript:alert(1)' });
  assert.equal(badScheme.openHref, undefined);
  assert.equal(badScheme.disabledTitle, 'Unsupported URL scheme');
});

test('PortalAppIcon renders an accessible link when openHref is present', () => {
  const { openHref, disabledTitle } = getPortalOpenMeta({ name: 'Grafana', url: 'https://dock.lan/grafana/' });
  const html = renderToStaticMarkup(
    React.createElement(PortalAppIcon, {
      name: 'Grafana',
      iconSrc: '/api/portal/apps/grafana/icon',
      iconFailed: false,
      onIconError: () => {},
      openHref,
      disabledTitle
    })
  ).replace(/<link\b[^>]*\/>/g, '');
  assert.ok(html.startsWith('<a '), `expected <a>, got ${html}`);
  assert.ok(html.includes('href="https://dock.lan/grafana/"'));
  assert.ok(html.includes('target="_blank"'));
  assert.ok(html.includes('rel="noopener noreferrer"'));
  assert.ok(html.includes('aria-label="Open Grafana"'));
  assert.ok(html.includes('focus-visible:ring-2'));
  assert.ok(html.includes('h-10 w-10'));
  assert.ok(html.includes('alt=""'));
});

test('PortalAppIcon renders a non-interactive div without href or cursor-pointer when not openable', () => {
  for (const app of [
    { name: 'DockManager', self: true, url: 'https://dock.lan/' },
    { name: 'Hidden', disableOpen: true, url: 'https://dock.lan/hidden/' },
    { name: 'Blank', url: '' }
  ]) {
    const { openHref, disabledTitle } = getPortalOpenMeta(app);
    const html = renderToStaticMarkup(
      React.createElement(PortalAppIcon, {
        name: app.name,
        iconSrc: '/api/portal/apps/x/icon',
        iconFailed: false,
        onIconError: () => {},
        openHref,
        disabledTitle
      })
    ).replace(/<link\b[^>]*\/>/g, '');
    assert.ok(html.startsWith('<div '), `expected <div> for ${app.name}, got ${html}`);
    assert.ok(!html.includes('<a '), 'must never render an <a> without href');
    assert.ok(!html.includes('href='), 'non-openable icon must not have href');
    assert.ok(!html.includes('cursor-pointer'), 'non-openable icon must not have cursor-pointer');
    assert.ok(html.includes(`title="${disabledTitle}"`), `expected title="${disabledTitle}"`);
  }
});

test('PortalAppIcon onClick calls stopPropagation and suppresses navigation when drag occurred', () => {
  let suppressed = false;
  const el = PortalAppIcon({
    name: 'Grafana',
    iconSrc: '/icon.png',
    iconFailed: false,
    onIconError: () => {},
    openHref: 'https://dock.lan/grafana/',
    disabledTitle: 'Open Grafana',
    shouldSuppressClick: () => suppressed
  });

  let stopped = false;
  let prevented = false;
  el.props.onClick({
    stopPropagation: () => { stopped = true; },
    preventDefault: () => { prevented = true; }
  });
  assert.equal(stopped, true, 'click must call stopPropagation so expand toggle does not fire');
  assert.equal(prevented, false, 'normal click must not call preventDefault');

  suppressed = true;
  stopped = false;
  prevented = false;
  el.props.onClick({
    stopPropagation: () => { stopped = true; },
    preventDefault: () => { prevented = true; }
  });
  assert.equal(stopped, true);
  assert.equal(prevented, true, 'click after drag must call preventDefault');
});

test('exceededDragThreshold triggers at >= 4px movement', () => {
  assert.equal(exceededDragThreshold(null, { x: 10, y: 10 }), false);
  assert.equal(exceededDragThreshold({ x: 10, y: 10 }, { x: 12, y: 12 }), false);
  assert.equal(exceededDragThreshold({ x: 10, y: 10 }, { x: 14, y: 10 }), true);
  assert.equal(exceededDragThreshold({ x: 10, y: 10 }, { x: 13, y: 13 }), true);
});

console.log(`portal-card.test.mjs: ${passed} checks passed`);
