'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { checkText } = require('../../scripts/verify-workflows');

const SHA = 'a'.repeat(40); // fixture only
const wf = (steps, head = 'permissions:\n  contents: read\n') =>
  `name: t\non: pull_request\n${head}jobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n${steps}`;
const rules = (text) => checkText('t.yml', text).filter((f) => f.level === 'error').map((f) => f.rule);

test('R1 tag-pinned third-party action is rejected (tj-actions scenario)', () => {
  assert.deepEqual(rules(wf('      - uses: tj-actions/changed-files@v45\n')), ['R1']);
});
test('R1 SHA-pinned action with version comment is accepted', () => {
  assert.deepEqual(rules(wf(`      - uses: tj-actions/changed-files@${SHA} # v46\n`)), []);
});
test('R1 local composite action is allowed; unpinned container is not', () => {
  assert.deepEqual(rules(wf('      - uses: ./.github/actions/x\n')), []);
  assert.deepEqual(rules(wf('      - uses: docker://alpine:3.20\n')), ['R1']);
});
test('R2 pull_request_target is rejected', () => {
  assert.ok(rules('on:\n  pull_request_target:\npermissions:\n  contents: read\njobs: {}\n').includes('R2'));
});
test('R3 missing or write-all permissions rejected', () => {
  assert.ok(rules(wf('      - run: echo hi\n', '')).includes('R3'));
  assert.ok(rules(wf('      - run: echo hi\n', 'permissions: write-all\n')).includes('R3'));
});
test('R4 echoing a secret is rejected', () => {
  assert.ok(rules(wf('      - run: echo "${{ secrets.TOKEN }}"\n')).includes('R4'));
  assert.ok(rules(wf('      - run: Write-Host $env:X ${{ secrets.TOKEN }}\n')).includes('R4'));
});
test('R4 passing a secret via env is fine', () => {
  assert.deepEqual(rules(wf('      - run: deploy\n        env:\n          T: ${{ secrets.TOKEN }}\n')), []);
});
test('R5 untrusted expression in run block is rejected, env indirection is accepted', () => {
  assert.ok(rules(wf('      - run: |\n          echo "${{ github.event.pull_request.title }}"\n')).includes('R5'));
  assert.ok(rules(wf('      - run: echo ${{ github.head_ref }}\n')).includes('R5'));
  assert.deepEqual(rules(wf('      - env:\n          T: ${{ github.event.pull_request.title }}\n        run: echo "$T"\n')), []);
});
test('R6 checkout must disable credential persistence', () => {
  assert.ok(rules(wf(`      - uses: actions/checkout@${SHA}\n`)).includes('R6'));
  assert.deepEqual(rules(wf(`      - uses: actions/checkout@${SHA}\n        with: { persist-credentials: false }\n`)), []);
});
test('W1 unpinned installs only warn', () => {
  const f = checkText('t.yml', wf('      - run: pip install semgrep\n'));
  assert.deepEqual(f.map((x) => x.level), ['warn']);
});
test('R3 is not demanded of composite action files', () => {
  const composite = "name: x\ndescription: y\nruns:\n  using: composite\n  steps:\n    - shell: pwsh\n      run: echo hi\n";
  assert.deepEqual(rules(composite), []);
});
