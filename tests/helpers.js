'use strict';
const crypto = require('node:crypto');
const path = require('node:path');

const BASE = process.env.BASE_URL || 'http://127.0.0.1:3000';
const DB_PATH = process.env.DB_PATH || path.join(__dirname, '..', 'expenses.db');
// The secret that ships in server.js. Used to prove token forgery is possible.
const KNOWN_SECRET = 'meridian-dev-key';

async function http(method, p, { cookie, form, headers = {} } = {}) {
  const h = { ...headers };
  let body;
  if (cookie) h.cookie = cookie;
  if (form) {
    body = new URLSearchParams(form).toString();
    h['content-type'] = 'application/x-www-form-urlencoded';
  }
  const res = await fetch(BASE + p, { method, headers: h, body, redirect: 'manual' });
  const text = await res.text();
  return {
    status: res.status,
    headers: res.headers,
    text,
    location: res.headers.get('location'),
    setCookies: res.headers.getSetCookie(),
  };
}
const get = (p, o) => http('GET', p, o);
const post = (p, form, o = {}) => http('POST', p, { ...o, form });

async function login(username, password) {
  const res = await post('/login', { username, password });
  const pair = res.setCookies.map((s) => s.split(';')[0]).find((s) => s.startsWith('token='));
  return { res, cookie: pair || null };
}

const b64u = (x) => Buffer.from(x).toString('base64url');
function forgeJwt(payload, secret = KNOWN_SECRET) {
  const h = b64u(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const b = b64u(JSON.stringify(payload));
  const sig = crypto.createHmac('sha256', secret).update(`${h}.${b}`).digest('base64url');
  return `${h}.${b}.${sig}`;
}
const decodeJwt = (t) => JSON.parse(Buffer.from(t.split('.')[1], 'base64url').toString());

// Contract for "access refused": 401/403/404, or a bounce to the login page.
const isDenied = (r) =>
  [401, 403, 404].includes(r.status) || (r.status === 302 && /^\/login/.test(r.location || ''));

// Direct DB access (node:sqlite) lets tests assert on persisted state.
function withDb(fn) {
  const { DatabaseSync } = require('node:sqlite');
  const db = new DatabaseSync(DB_PATH);
  try { return fn(db); } finally { db.close(); }
}

module.exports = { BASE, DB_PATH, KNOWN_SECRET, http, get, post, login, forgeJwt, decodeJwt, isDenied, withDb };
