'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { get, post, login, isDenied, withDb } = require('../helpers');

test('V05 [CWE-639] IDOR: a user must not read another user\'s claim', async () => {
  const { cookie } = await login('jdoe', 'password1');
  const r = await get('/claim/3', { cookie }); // claim 3 belongs to rsmith
  assert.ok(isDenied(r), `status ${r.status}`);
});


test('V06 [CWE-862/CWE-285] /admin/users requires an admin', async () => {
  assert.ok(isDenied(await get('/admin/users')), 'anonymous reached admin page');
  const { cookie } = await login('jdoe', 'password1');
  assert.ok(isDenied(await get('/admin/users', { cookie })), 'staff reached admin page');
});

test('V07 [CWE-306] anonymous users must not create claims', async () => {
  const before = withDb((db) => db.prepare('SELECT COUNT(*) n FROM claims').get().n);
  const r = await post('/claim/new', { merchant: 'Anon', amount: '1', note: 'x' });
  const after = withDb((db) => db.prepare('SELECT COUNT(*) n FROM claims').get().n);
  assert.ok(isDenied(r), `status ${r.status}`);
  assert.equal(after, before, 'anonymous claim persisted');
});

test('V08 [CWE-601] /go must not redirect to external sites', async () => {
  for (const next of ['https://evil.example/', '//evil.example/', '/\\evil.example']) {
    const r = await get('/go?next=' + encodeURIComponent(next));
    const loc = r.location || '';
    assert.ok(loc.startsWith('/') && !loc.startsWith('//') && !loc.startsWith('/\\'),
      `redirected to ${loc}`);
  }
});