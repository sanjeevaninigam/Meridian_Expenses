'use strict';
// Behaviour that must survive every fix. If one of these fails, a "fix" broke the app.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { get, post, login } = require('../helpers');

test('F01 valid credentials sign in and redirect home', async () => {
  const { res, cookie } = await login('jdoe', 'password1');
  assert.equal(res.status, 302);
  assert.equal(res.location, '/');
  assert.ok(cookie, 'session cookie issued');
});

test('F02 wrong password is refused with no session', async () => {
  const { cookie } = await login('jdoe', 'not-the-password');
  assert.equal(cookie, null);
});

test('F03 own receipt can be downloaded', async () => {
  const { cookie } = await login('jdoe', 'password1');
  const r = await get('/receipt?f=claim-1.txt', { cookie });
  assert.equal(r.status, 200);
  assert.match(r.text, /receipt for claim 1/);
});

test('F04 authenticated user can submit a valid claim', async () => {
  const { cookie } = await login('jdoe', 'password1');
  const r = await post('/claim/new', { merchant: 'Luas', amount: '3.20', note: 'Tram' }, { cookie });
  assert.equal(r.status, 302);
  assert.equal(r.location, '/');
});

test('F05 admin can list users', async () => {
  const { cookie } = await login('admin', 'admin');
  const r = await get('/admin/users', { cookie });
  assert.equal(r.status, 200); // needs views/ to be present
});

test('F06 logout clears the session cookie', async () => {
  const { cookie } = await login('jdoe', 'password1');
  const r = await get('/logout', { cookie });
  assert.equal(r.status, 302);
  assert.ok(r.setCookies.some((c) => /^token=;/.test(c)), 'token cookie cleared');
});
