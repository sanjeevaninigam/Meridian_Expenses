'use strict';
/*
 * Measures the false-positive burden of security/detect-object-injection.
 *
 *  1. Lint everything with inline `eslint-disable` comments IGNORED  -> every hit (total).
 *  2. Lint again with them honoured                                   -> hits nobody has triaged.
 *  3. total - untriaged = hits a human suppressed. A suppression only counts as a
 *     triaged false positive if it carries a written reason:
 *       // eslint-disable-next-line security/detect-object-injection -- <why it is safe>
 *
 * "Real" = still unsuppressed (lint fails on them until fixed). Exit 1 if any
 * suppression lacks a reason, so the ratio cannot be gamed by silent disables.
 */
const fs = require('node:fs');
const path = require('node:path');
const { ESLint } = require('eslint');

const RULE = 'security/detect-object-injection';
const root = path.join(__dirname, '..');
const REASON = /eslint-disable-(?:next-)?line\s+security\/detect-object-injection\s+--\s+\S+/;

async function collect(allowInlineConfig) {
  const eslint = new ESLint({ cwd: root, allowInlineConfig });
  const results = await eslint.lintFiles(['.']);
  const out = new Map();
  for (const r of results) {
    const file = path.relative(root, r.filePath).split(path.sep).join('/');
    for (const m of r.messages) {
      if (m.ruleId === RULE) out.set(`${file}:${m.line}`, { file, line: m.line });
    }
  }
  return out;
}

function justified(hit) {
  const lines = fs.readFileSync(path.join(root, hit.file), 'utf8').split(/\r?\n/);
  const same = lines.at(hit.line - 1) || '';
  const above = hit.line > 1 ? lines.at(hit.line - 2) : '';
  return REASON.test(same) || REASON.test(above);
}

(async () => {
  const all = await collect(false);
  const open = await collect(true);
  const suppressed = [...all.values()].filter((h) => !open.has(`${h.file}:${h.line}`));
  const fp = suppressed.filter(justified);
  const unjustified = suppressed.filter((h) => !justified(h));
  const real = [...open.values()];

  const total = all.size;
  const pct = (n) => (total ? ((100 * n) / total).toFixed(1) : '0.0');
  const summary = {
    rule: RULE, total,
    falsePositivesJustified: fp.length,
    suppressedWithoutReason: unjustified.length,
    openOrReal: real.length,
    falsePositiveBurdenPercent: Number(pct(fp.length)),
    hits: { fp, unjustified, real },
  };
  fs.mkdirSync(path.join(root, 'reports'), { recursive: true });
  fs.writeFileSync(path.join(root, 'reports', 'object-injection.json'), JSON.stringify(summary, null, 2));

  console.log(`${RULE}`);
  console.log(`  total hits (inline disables ignored) : ${total}`);
  console.log(`  triaged false positives (with reason) : ${fp.length}`);
  console.log(`  suppressed WITHOUT a reason           : ${unjustified.length}`);
  console.log(`  open / real                           : ${real.length}`);
  console.log(`  false-positive burden                 : ${fp.length}/${total} = ${pct(fp.length)}%`);
  for (const h of unjustified) console.log(`  ! no justification: ${h.file}:${h.line}`);
  for (const h of real) console.log(`  - open: ${h.file}:${h.line}`);
  process.exit(unjustified.length ? 1 : 0);
})();
