/*
 * Meridian Expenses — staff expense portal (Express edition).
 *
 * *** INTENTIONALLY VULNERABLE. TEACHING ARTEFACT. ***
 * Issued for CCT PGDip Cybersecurity, Secure Programming and Scripting, CA1.
 * Do not deploy. Do not expose beyond localhost. Contains no real data.
 *
 * There are more than six distinct, independently exploitable defects across
 * this file and its views. They are not marked.
 */
const express = require('express');
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
// const { exec } = require('child_process');
const path = require('path');
const Database = require('better-sqlite3');

const app = express();
const db = new Database(path.join(__dirname, 'expenses.db'));
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  console.error('JWT_SECRET is not set. Refusing to start.');
  process.exit(1);
}

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(cookieParser());

const md5 = (s) => crypto.createHash('md5').update(s).digest('hex');

function currentUser(req) {
  const t = req.cookies.token;
  if (!t) return null;
  try {
    return jwt.verify(t, JWT_SECRET, { algorithms: ['HS256'] });
  } catch (e) {
    return null;
  }
}

// Reusable authentication and authorisation middleware.
function requireAuth(req, res, next) {
  const user = currentUser(req);
  if (!user) {
    return res.status(401).send('Authentication required');
  }
  req.user = user;
  next();
}

function requireAdmin(req, res, next) {
  if (!req.user || req.user.role !== 'admin') {
    return res.status(403).send('Access denied');
  }
  next();
}

app.get('/', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');
  const rows = db.prepare(
    `SELECT * FROM claims WHERE user_id = ${u.uid} ORDER BY id DESC`).all();
  res.render('index', { claims: rows, user: u });
});

app.get('/login', (req, res) => res.render('login', { error: req.query.e || null }));

app.post('/login', (req, res) => {
  const { username, password } = req.body;

  const row = db.prepare(`
    SELECT id, name, role FROM users
    WHERE username = ? AND password = ?
  `).get(username, md5(password || ''));

  if (!row) {
    // One generic message, so the response never reveals whether the username exists.
    return res.redirect('/login?e=' + encodeURIComponent(
      'Invalid username or password.'
    ));
  }

  const token = jwt.sign(
    { uid: row.id, name: row.name, role: row.role },
    JWT_SECRET,
    {algorithm: 'HS256',expiresIn: '15m'
  }
  );

  res.cookie('token', token);
  res.redirect('/');
});


app.get('/logout', (req, res) => { res.clearCookie('token'); res.redirect('/login'); });

// Ownership is enforced in the query. Someone else's claim and a missing claim
// both return 404, so the response does not confirm that a claim exists.
app.get('/claim/:id', requireAuth, (req, res) => {
  const row = db.prepare('SELECT * FROM claims WHERE id = ? AND user_id = ?')
    .get(req.params.id, req.user.uid);
  if (!row) return res.status(404).send('Not found');
  res.render('claim', { c: row });
});

app.post('/claim/new', requireAuth, (req, res) => {
  db.prepare(`INSERT INTO claims (user_id, merchant, amount, note, status)
              VALUES (?,?,?,?,'pending')`)
    .run(req.user.uid, req.body.merchant, req.body.amount, req.body.note);
  res.redirect('/');
});

app.get('/receipt', (req, res) => {
  res.sendFile(path.join(__dirname, 'receipts', req.query.f || ''));
});


app.get('/export', (req, res) => {
  const u = currentUser(req);

  if (!u) {
    return res.status(401).send('Authentication required');
  }

  const month = req.query.month || '2026-09';

  if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(month)) {
    return res.status(400).send('Invalid month');
  }

  const rows = db.prepare(`
    SELECT id, merchant, amount, note, status
    FROM claims
    WHERE user_id = ?
    AND strftime('%Y-%m',date) = ?
  `).all(u.uid, month);

  const columns = [
    'id', 'merchant', 'amount', 'note', 'status'
  ];

  const escapeCSV = (value) => {
    let text = String(value ?? '');

    // Prevent spreadsheet formula injection.
    if (/^[\s]*[=+\-@]/.test(text)) {
      text = "'" + text;
    }

    return '"' + text.replace(/"/g, '""') + '"';
  };

  const csv = [
    columns.join(','),
    ...rows.map(row =>
      columns.map(column => escapeCSV(row[column])).join(',')
    )
  ].join('\r\n');

  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader(
    'Content-Disposition',
    `attachment; filename="expenses-${month}.csv"`
  );

  res.send(csv);
});



app.post('/profile', (req, res) => {
  const u = currentUser(req);

  if (!u) {
    return res.status(401).send('Authentication required');
  }

  const allowedFields = ['name'];

  const updates = Object.entries(req.body)
    .filter(([key]) => allowedFields.includes(key));

  if (updates.length === 0) {
    return res.status(400).send('No permitted fields supplied');
  }

  const statements = updates.map(([key]) => {
    if (typeof req.body[key] !== 'string') {
      throw new Error('Invalid profile value');
    }

    return {
      key,
      value: req.body[key]
    };
  });

  const setClause = statements
    .map(item => `${item.key} = ?`)
    .join(', ');

  const values = statements.map(item => item.value);

  db.prepare(
    `UPDATE users SET ${setClause} WHERE id = ?`
  ).run(...values, u.uid);

  res.redirect('/');
});

// Protect the admin endpoint with the middleware defined above.
app.get('/admin/users', requireAuth, requireAdmin, (req, res) => {

    const rows = db.prepare(
      'SELECT id, username, name, role FROM users'
    ).all();

    res.render('admin', { users: rows });
  }
);


const allowedDestinations = new Set([
  '/',
  '/profile',
  '/admin/users'
]);

app.get('/go', (req, res) => {
  const next = req.query.next;

  if (
    typeof next !== 'string' ||
    !allowedDestinations.has(next)
  ) {
    return res.redirect('/');
  }

  res.redirect(next);
});


app.listen(3000, '127.0.0.1', () =>
  console.log('Meridian Expenses (vulnerable) on http://127.0.0.1:3000'));
