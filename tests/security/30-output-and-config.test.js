'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { get, post, login, withDb } = require('../helpers');

// XSS tests need views/. If the page does not render, skip instead of guessing.
test('V17 [CWE-79] stored XSS: claim fields must be HTML-escaped', async (t) => {
  const { cookie } = await login('jdoe', 'password1');
  const payload = '<script>alert(1)</script>';
  await post('/claim/new', { merchant: payload, amount: '1', note: payload }, { cookie });
  const id = withDb((db) => db.prepare('SELECT MAX(id) id FROM claims').get().id);
  const r = await get('/claim/' + id, { cookie });
  if (r.status !== 200) return t.skip(`claim page did not render (${r.status})`);
  assert.ok(!r.text.includes(payload), 'raw <script> reflected');
});

test('V18 [CWE-79] reflected XSS: ?e= on /login must be escaped', async (t) => {
  const payload = '<img src=x onerror=alert(1)>';
  const r = await get('/login?e=' + encodeURIComponent(payload));
  if (r.status !== 200) return t.skip(`login page did not render (${r.status})`);
  assert.ok(!r.text.includes(payload), 'raw HTML reflected');
});

test('V15 [CWE-693/CWE-200] baseline security headers', async () => {
  const r = await get('/login');
  assert.equal(r.headers.get('x-powered-by'), null, 'X-Powered-By discloses Express');
  assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
  assert.ok(r.headers.get('content-security-policy'), 'no Content-Security-Policy');
  assert.ok(r.headers.get('x-frame-options') ||
    /frame-ancestors/.test(r.headers.get('content-security-policy') || ''), 'clickjacking protection missing');
});

test('V16 [CWE-209] errors must not leak stack traces or file paths', async () => {
  const r = await post('/profile', { name: 'x' }); // anonymous: crashes on vulnerable build
  assert.ok(r.status !== 500, 'unhandled server error');
  assert.ok(!/node_modules|server\.js:\d+|at .*\(.*\)/.test(r.text), 'stack trace in response');
});
