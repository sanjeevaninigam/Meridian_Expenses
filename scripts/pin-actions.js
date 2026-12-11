'use strict';
/*
 * Rewrites `uses: owner/repo@v4` to `uses: owner/repo@<40-char SHA> # v4`.
 * Needs internet. Set GITHUB_TOKEN to avoid the 60 req/h anonymous rate limit.
 *   npm run pin-actions            # rewrite in place
 *   npm run pin-actions -- --dry-run
 * Review the diff: you are trusting what the tag points to *right now*.
 * Dependabot (github-actions ecosystem) later bumps the SHA and the comment together.
 */
const fs = require('node:fs');
const path = require('node:path');

const SHA = /^[0-9a-f]{40}$/;
const USES = /^(\s*(?:-\s*)?uses:\s*)([^\s@#]+)@([^\s#]+)(\s*#.*)?$/;
const dry = process.argv.includes('--dry-run');
const cache = new Map();

async function gh(p) {
  const headers = { accept: 'application/vnd.github+json', 'user-agent': 'meridian-pin-actions' };
  if (process.env.GITHUB_TOKEN) headers.authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  const r = await fetch('https://api.github.com' + p, { headers });
  if (!r.ok) {
    const err = new Error(`GitHub API ${p} -> ${r.status}`);
    err.status = r.status;
    throw err;
  }
  return r.json();
}

async function resolve(repo, ref) {
  const k = `${repo}@${ref}`;
  if (cache.has(k)) return cache.get(k);
  // Most actions publish major versions as tags, but some (e.g.
  // actions/dependency-review-action since v4.8.3) use a long-lived branch
  // named v4 instead, so try tags first and fall back to branches on 404 only.
  let j;
  for (const kind of ['tags', 'heads']) {
    try {
      j = await gh(`/repos/${repo}/git/ref/${kind}/${encodeURIComponent(ref)}`);
      if (kind === 'heads') {
        console.warn(`note: ${repo}@${ref} is a branch, not a tag; pinning its current commit. ` +
          `Prefer an exact release tag (e.g. ${ref}.x.y) if you want a stable version comment.`);
      }
      break;
    } catch (e) {
      if (e.status !== 404) throw e;
    }
  }
  if (!j) throw new Error(`Cannot resolve ${repo}@${ref} as a tag or a branch`);
  let { type, sha } = j.object;
  while (type === 'tag') { // annotated tag -> follow to the commit
    const t = await gh(`/repos/${repo}/git/tags/${sha}`);
    ({ type, sha } = t.object);
  }
  cache.set(k, sha);
  return sha;
}

function files(root) {
  const out = [];
  const wf = path.join(root, '.github', 'workflows');
  for (const f of fs.readdirSync(wf)) if (/\.ya?ml$/.test(f)) out.push(path.join(wf, f));
  const acts = path.join(root, '.github', 'actions');
  if (fs.existsSync(acts)) {
    for (const d of fs.readdirSync(acts)) {
      const p = path.join(acts, d, 'action.yml');
      if (fs.existsSync(p)) out.push(p);
    }
  }
  return out;
}

(async () => {
  const root = path.join(__dirname, '..');
  let changed = 0;
  for (const f of files(root)) {
    const next = [];
    for (const line of fs.readFileSync(f, 'utf8').split('\n')) {
      const m = USES.exec(line.replace(/\r$/, ''));
      if (!m || m[2].startsWith('./') || m[2].startsWith('docker://') || SHA.test(m[3])) { next.push(line); continue; }
      const repo = m[2].split('/').slice(0, 2).join('/');
      const sha = await resolve(repo, m[3]);
      next.push(`${m[1]}${m[2]}@${sha} # ${m[3]}`);
      console.log(`${path.relative(root, f)}: ${m[2]}@${m[3]} -> ${sha}`);
      changed++;
    }
    if (!dry) fs.writeFileSync(f, next.join('\n'));
  }
  console.log(changed ? `${dry ? 'would pin' : 'pinned'} ${changed} reference(s)` : 'nothing to pin');
})().catch((e) => { console.error(e.message); process.exit(1); });
