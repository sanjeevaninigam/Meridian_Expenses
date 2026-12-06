'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { get, post, login, isDenied, withDb } = require('../helpers');

test('V05 [CWE-639] IDOR: a user must not read another user\'s claim', async () => {
  const { cookie } = await login('jdoe', 'password1');
  const r = await get('/claim/3', { cookie }); // claim 3 belongs to rsmith
  assert.ok(isDenied(r), `status ${r.status}`);
});

test('V05b [CWE-306] claims must not be readable anonymously', async () => {
  const r = await get('/claim/1');
  assert.ok(isDenied(r), `status ${r.status}`);
});

test('V06 [CWE-22] /receipt must not serve files outside receipts/', async () => {
  const { cookie } = await login('jdoe', 'password1');
  const payloads = [
    '../server.js', '../expenses.db', '../../../../etc/passwd',
    '..\\server.js', '..\\..\\..\\..\\Windows\\win.ini', // Windows separators
  ];
  for (const f of payloads) {
    const r = await get('/receipt?f=' + encodeURIComponent(f), { cookie });
    assert.ok(r.status !== 200, `${f} returned 200`);
    assert.ok(!/JWT_SECRET|root:.*:0:0|\[fonts\]/i.test(r.text), `${f} leaked content`);
  }
});

test('V08 [CWE-862/CWE-285] /admin/users requires an admin', async () => {
  assert.ok(isDenied(await get('/admin/users')), 'anonymous reached admin page');
  const { cookie } = await login('jdoe', 'password1');
  assert.ok(isDenied(await get('/admin/users', { cookie })), 'staff reached admin page');
});

test('V09 [CWE-306] anonymous users must not create claims', async () => {
  const before = withDb((db) => db.prepare('SELECT COUNT(*) n FROM claims').get().n);
  const r = await post('/claim/new', { merchant: 'Anon', amount: '1', note: 'x' });
  const after = withDb((db) => db.prepare('SELECT COUNT(*) n FROM claims').get().n);
  assert.ok(isDenied(r), `status ${r.status}`);
  assert.equal(after, before, 'anonymous claim persisted');
});

test('V10 [CWE-601] /go must not redirect to external sites', async () => {
  for (const next of ['https://evil.example/', '//evil.example/', '/\\evil.example']) {
    const r = await get('/go?next=' + encodeURIComponent(next));
    const loc = r.location || '';
    assert.ok(loc.startsWith('/') && !loc.startsWith('//') && !loc.startsWith('/\\'),
      `redirected to ${loc}`);
  }
});

test('V19 [CWE-20] claim amounts must be validated', async () => {
  const { cookie } = await login('jdoe', 'password1');
  for (const amount of ['-5000', 'abc', '']) {
    const r = await post('/claim/new', { merchant: 'Test', amount, note: 'n' }, { cookie });
    assert.ok([400, 422].includes(r.status), `amount ${JSON.stringify(amount)} -> ${r.status}`);
  }
});
