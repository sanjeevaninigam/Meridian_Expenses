'use strict';
// Seeds the DB, starts the app, runs every tests/security/*.test.js in order, tears down.
const { spawn, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const crypto = require('node:crypto');

const root = path.join(__dirname, '..');
const BASE = 'http://127.0.0.1:3000';
const DB_PATH = path.join(root, 'expenses.db');
fs.mkdirSync(path.join(root, 'reports'), { recursive: true });

const portBusy = () => new Promise((resolve) => {
  const s = net.connect(3000, '127.0.0.1');
  s.once('connect', () => { s.destroy(); resolve(true); });
  s.once('error', () => resolve(false));
});
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

(async () => {
  if (await portBusy()) { console.error('Port 3000 already in use; stop the running app first.'); process.exit(2); }
  const seed = spawnSync(process.execPath, ['seed.js'], { cwd: root, stdio: 'inherit' });
  if (seed.status !== 0) process.exit(seed.status || 2);
  const randomByte = crypto.randomBytes(32).toString('hex');
  const log = fs.createWriteStream(path.join(root, 'reports', 'server.log'));  
  const server = spawn(process.execPath, ['server.js'], { cwd: root, env: { ...process.env, JWT_SECRET: randomByte } });
  server.stdout.pipe(log); server.stderr.pipe(log);

  let up = false;
  for (let i = 0; i < 60 && !up; i++) {
    try { await fetch(BASE + '/login'); up = true; } catch { await sleep(250); }
  }
  if (!up) { server.kill(); console.error('Server did not start; see reports/server.log'); process.exit(2); }

  const dir = path.join(__dirname, 'security');
  const files = fs.readdirSync(dir).filter((f) => f.endsWith('.test.js')).sort().map((f) => path.join(dir, f));
  const r = spawnSync(process.execPath, [
    '--test', '--test-concurrency=1',
    '--test-reporter=spec', '--test-reporter-destination=stdout',
    '--test-reporter=junit', `--test-reporter-destination=${path.join(root, 'reports', 'junit.xml')}`,
    ...files,
  ], { cwd: root, stdio: 'inherit', env: { ...process.env, BASE_URL: BASE, DB_PATH: DB_PATH, JWT_SECRET: randomByte } });

  server.kill();
  process.exit(r.status === null ? 1 : r.status);
})();
