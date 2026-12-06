'use strict';
/*
 * Pipeline-as-code linter: fails the build if a workflow weakens the CI supply chain.
 *   R1 external action/image not pinned to a full commit SHA / digest   (tj-actions lesson)
 *   R2 pull_request_target used
 *   R3 no top-level `permissions:` block, or `write-all`
 *   R4 secret / token echoed to the log
 *   R5 untrusted `github.event.*` / head_ref / inputs interpolated into a run script (injection)
 *   R6 actions/checkout without `persist-credentials: false`
 *   W1 unpinned `pip install` / `npx --yes` (warning)
 */
const fs = require('node:fs');
const path = require('node:path');

const SHA = /^[0-9a-f]{40}$/;
const indent = (l) => l.length - l.trimStart().length;
const code = (l) => l.replace(/\s+#.*$/, '');

function checkText(file, text) {
  const findings = [];
  const add = (level, line, rule, msg) => findings.push({ level, file, line: line + 1, rule, msg });
  const lines = text.split(/\r?\n/);

  // Composite actions have no `jobs:` and no token scope of their own; only workflows need this.
  const isWorkflow = lines.some((l) => /^jobs\s*:/.test(l));
  if (isWorkflow && !lines.some((l) => /^permissions\s*:/.test(l))) {
    add('error', 0, 'R3', 'no top-level `permissions:` block (default token may be read/write)');
  }

  let runKeyIndent = -1;
  lines.forEach((raw, i) => {
    const l = code(raw);
    if (!l.trim()) return;

    // ---- R1 pinning
    const u = /^\s*(?:-\s*)?uses:\s*([^\s]+)/.exec(l);
    if (u) {
      const ref = u[1].replace(/^['"]|['"]$/g, '');
      if (ref.startsWith('./')) { /* local action: reviewed in the same PR */ }
      else if (ref.startsWith('docker://')) {
        if (!/@sha256:[0-9a-f]{64}$/.test(ref)) add('error', i, 'R1', `container ${ref} not pinned to a digest`);
      } else if (!SHA.test(ref.split('@').at(1) || '')) {
        add('error', i, 'R1', `${ref} is not pinned to a full 40-char commit SHA`);
      }
      if (/actions\/checkout@/.test(ref) && !stepHas(lines, i, /persist-credentials\s*:\s*false/)) {
        add('error', i, 'R6', 'actions/checkout without `persist-credentials: false`');
      }
    }

    // ---- R2 / R3
    if (/\bpull_request_target\b/.test(l)) add('error', i, 'R2', 'pull_request_target runs with secrets/write token in the base repo context');
    if (/permissions\s*:\s*write-all/.test(l)) add('error', i, 'R3', '`permissions: write-all`');

    // ---- R4
    if (/\b(echo|printf|Write-Host|Write-Output|Write-Verbose)\b.*(\$\{\{\s*secrets\.|github\.token|GITHUB_TOKEN)/i.test(l)) {
      add('error', i, 'R4', 'secret or token written to the log');
    }

    // ---- R5 (run bodies only)
    const run = /^(\s*)(?:-\s*)?run\s*:\s*(.*)$/.exec(l);
    if (run) {
      runKeyIndent = l.indexOf('run:');
      if (run[2] && !/^[|>][+-]?\d*$/.test(run[2].trim())) {
        checkRun(run[2], i);
        runKeyIndent = -1;
      }
    } else if (runKeyIndent >= 0) {
      if (indent(l) > runKeyIndent) checkRun(l, i);
      else runKeyIndent = -1;
    }
  });

  function checkRun(body, i) {
    if (/\$\{\{\s*(github\.(event\.|head_ref|ref_name)|inputs\.)/.test(body)) {
      add('error', i, 'R5', 'untrusted expression interpolated into a script; pass it via `env:` instead');
    }
    if (/pip\s+install\s+(?!-r)(?:(?!==)[^\s=])+(\s|$)/.test(body)) add('warn', i, 'W1', 'pip install without a pinned version');
    if (/npx\s+--yes\s+(@?[^\s@]+)(\s|$)/.test(body)) add('warn', i, 'W1', 'npx package without a pinned version');
  }
  return findings;
}

// Does the step containing line `i` match `re` anywhere in its own lines?
function stepHas(lines, i, re) {
  let s = i;
  while (s > 0 && !/^\s*-\s/.test(lines.at(s))) s--;
  const dash = indent(lines.at(s));
  let e = i + 1;
  while (e < lines.length && (lines.at(e).trim() === '' || indent(lines.at(e)) > dash)) e++;
  return lines.slice(s, e).some((l) => re.test(l));
}

function listFiles(root) {
  const out = [];
  const wf = path.join(root, '.github', 'workflows');
  if (fs.existsSync(wf)) for (const f of fs.readdirSync(wf)) if (/\.ya?ml$/.test(f)) out.push(path.join(wf, f));
  const acts = path.join(root, '.github', 'actions');
  if (fs.existsSync(acts)) {
    for (const d of fs.readdirSync(acts)) {
      for (const n of ['action.yml', 'action.yaml']) {
        const p = path.join(acts, d, n);
        if (fs.existsSync(p)) out.push(p);
      }
    }
  }
  return out;
}

if (require.main === module) {
  const root = path.join(__dirname, '..');
  let errors = 0;
  for (const f of listFiles(root)) {
    for (const x of checkText(path.relative(root, f), fs.readFileSync(f, 'utf8'))) {
      console.log(`${x.level.toUpperCase().padEnd(5)} ${x.file}:${x.line} [${x.rule}] ${x.msg}`);
      if (x.level === 'error') errors++;
    }
  }
  console.log(errors ? `\n${errors} pipeline-security error(s)` : '\nworkflows OK');
  process.exit(errors ? 1 : 0);
}
module.exports = { checkText };
