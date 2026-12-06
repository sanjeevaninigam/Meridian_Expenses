'use strict';
// Runs last on purpose: a correct fix (rate limit / lockout) will throttle this client.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { post, login } = require('../helpers');

test('V13 [CWE-307] repeated failed logins must be throttled or locked out', async () => {
  let throttled = false;
  for (let i = 0; i < 15; i++) {
    const r = await post('/login', { username: 'rsmith', password: `guess-${i}` });
    if (r.status === 429) { throttled = true; break; }
  }
  if (!throttled) {
    const { cookie } = await login('rsmith', 'letmein');
    throttled = cookie === null; // account locked even for the right password
  }
  assert.ok(throttled, '15 failures in a row had no effect');
});
