'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { get, post, login, forgeJwt, KNOWN_SECRET, withDb } = require('../helpers');

test('V01 [CWE-89] SQL injection in /login must not bypass authentication', async () => {
  for (const username of ["admin' --", "' OR 1=1 --"]) {
    const { cookie } = await login(username, 'wrong');
    assert.equal(cookie, null, `payload ${JSON.stringify(username)} produced a session`);
  }
});

test('V02 [CWE-89/CWE-915] /profile must not allow privilege escalation', async (t) => {
  t.after(() => withDb((db) =>
    db.prepare("UPDATE users SET role='staff', name='Jane Doe' WHERE username='jdoe'").run()));
  const { cookie } = await login('jdoe', 'password1');
  // (a) extra field the user should not control; (b) injection through a value
  for (const form of [{ role: 'admin' }, { name: "x', role='admin" }]) {
    await post('/profile', form, { cookie });
    const role = withDb((db) => db.prepare("SELECT role FROM users WHERE username='jdoe'").get().role);
    assert.equal(role, 'staff', `role changed via ${JSON.stringify(form)}`);
    withDb((db) => db.prepare("UPDATE users SET role='staff', name='Jane Doe' WHERE username='jdoe'").run());
  }
});

test('V03 [CWE-798/CWE-347] token signed with the shipped JWT secret must be rejected', async () => {
  const forged = forgeJwt({ uid: 4, name: 'System Admin', role: 'admin' }, KNOWN_SECRET);
  const r = await get('/', { cookie: `token=${forged}` });
  assert.equal(r.status, 302, 'forged admin token was accepted');
  assert.match(r.location || '', /^\/login/);
});

test('V04 [CWE-489/CWE-200] /debug/config must not be reachable or leak the secret', async () => {
  const r = await get('/debug/config');
  assert.ok([401, 403, 404].includes(r.status), `status ${r.status}`);
  assert.ok(!r.text.includes(KNOWN_SECRET), 'secret in response body');
});

test('V07 [CWE-78] /export must not allow OS command injection via ?month', async (t) => {
  const marker = path.join(os.tmpdir(), `cmdi-${crypto.randomBytes(6).toString('hex')}`);
  t.after(() => fs.rmSync(marker, { force: true }));
  // Harmless canary: creates an empty file in the temp dir if the shell runs it.
  // child_process.exec uses cmd.exe on Windows (no single-quote quoting, `&` chains
  // commands, `rem` comments out the rest) and /bin/sh elsewhere.
  const month = process.platform === 'win32'
    ? `x & type nul > "${marker}" & rem `
    : `x'; touch ${marker}; echo '`;
  await get('/export?month=' + encodeURIComponent(month));
  assert.equal(fs.existsSync(marker), false, 'injected command executed on the host');
});

test('V11 [CWE-327/CWE-916] passwords must not be stored as unsalted MD5', () => {
  const rows = withDb((db) => db.prepare('SELECT username, password FROM users').all());
  for (const { username, password } of rows) {
    assert.ok(!/^[0-9a-f]{32}$/i.test(password), `${username}: 32-hex digest looks like MD5`);
  }
});

test('V12 [CWE-204] login errors must not reveal whether a username exists', async () => {
  const known = await post('/login', { username: 'jdoe', password: 'wrong' });
  const unknown = await post('/login', { username: 'no-such-user-xyz', password: 'wrong' });
  assert.equal(known.location, unknown.location);
});

test('V14 [CWE-1004/CWE-1275/CWE-613] session cookie flags and token lifetime', async () => {
  const { res, cookie } = await login('jdoe', 'password1');
  const set = res.setCookies.find((c) => c.startsWith('token=')).toLowerCase();
  assert.match(set, /httponly/, 'missing HttpOnly');
  assert.match(set, /samesite=(lax|strict)/, 'missing SameSite');
  const { decodeJwt } = require('../helpers');
  assert.ok(decodeJwt(cookie.slice('token='.length)).exp, 'token never expires');
});
