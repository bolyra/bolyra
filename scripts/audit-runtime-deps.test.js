'use strict';

// Tests for scripts/audit-runtime-deps.sh: every package is audited even
// after one fails, and any failure fails the run.
// Run: node --test scripts/audit-runtime-deps.test.js
//
// The script is copied into a throwaway tree and driven with a stub `npm`,
// so nothing here touches the network or the real checkout.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const SCRIPT = path.join(__dirname, 'audit-runtime-deps.sh');
const WORKFLOW = path.join(__dirname, '..', '.github', 'workflows', 'ci.yml');

const STUB_NPM = `#!/usr/bin/env bash
# Stub npm: records each call with the package directory it ran in.
echo "$(basename "$PWD") $*" >> "$STUB_LOG"
case "$1" in
  install) case " $STUB_INSTALL_FAIL " in *" $(basename "$PWD") "*) echo "stub: install failed" >&2; exit 1;; esac;;
  audit)   case " $STUB_AUDIT_FAIL " in *" $(basename "$PWD") "*) echo "stub: 1 high severity vulnerability"; exit 1;; esac
           echo "found 0 vulnerabilities";;
esac
exit 0
`;

function fixture(t, packages) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-deps-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.mkdirSync(path.join(root, 'scripts'));
  fs.copyFileSync(SCRIPT, path.join(root, 'scripts', 'audit-runtime-deps.sh'));
  fs.mkdirSync(path.join(root, 'bin'));
  fs.writeFileSync(path.join(root, 'bin', 'npm'), STUB_NPM, { mode: 0o755 });
  for (const [dir, manifest] of Object.entries(packages)) {
    fs.mkdirSync(path.join(root, dir), { recursive: true });
    fs.writeFileSync(path.join(root, dir, 'package.json'), JSON.stringify(manifest));
    fs.writeFileSync(path.join(root, dir, 'package-lock.json'), '{"stale":true}');
  }
  return root;
}

function run(root, dirs, env = {}) {
  const log = path.join(root, 'npm.log');
  fs.rmSync(log, { force: true });
  const r = spawnSync('bash', [path.join(root, 'scripts', 'audit-runtime-deps.sh'), ...dirs], {
    encoding: 'utf8',
    timeout: 20000,
    env: {
      PATH: `${path.join(root, 'bin')}:${process.env.PATH}`,
      HOME: root,
      STUB_LOG: log,
      STUB_AUDIT_FAIL: '',
      STUB_INSTALL_FAIL: '',
      ...env,
    },
  });
  assert.equal(r.error, undefined, `script did not finish: ${r.error && r.error.message}`);
  const calls = fs.existsSync(log) ? fs.readFileSync(log, 'utf8').trim().split('\n').filter(Boolean) : [];
  return { ...r, calls };
}

const THREE = { a: { name: 'a' }, b: { name: 'b' }, c: { name: 'c' } };

test('all packages clean: exit 0 and every package audited', (t) => {
  const root = fixture(t, THREE);
  const r = run(root, ['a', 'b', 'c']);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.deepEqual(r.calls.filter((c) => / audit /.test(c)).map((c) => c.split(' ')[0]), ['a', 'b', 'c']);
  assert.match(r.stdout, /3 passed, 0 failed, 3 audited/);
});

test('a failing first package does not stop the others, and the run fails', (t) => {
  const root = fixture(t, THREE);
  const r = run(root, ['a', 'b', 'c'], { STUB_AUDIT_FAIL: 'a' });
  assert.equal(r.status, 1);
  assert.deepEqual(r.calls.filter((c) => / audit /.test(c)).map((c) => c.split(' ')[0]), ['a', 'b', 'c']);
  assert.match(r.stdout, /2 passed, 1 failed, 3 audited/);
  assert.match(r.stdout, /FAIL {2}a/);
  assert.match(r.stdout, /pass {2}b/);
  assert.match(r.stdout, /pass {2}c/);
});

test('every failure is reported, not only the first', (t) => {
  const root = fixture(t, THREE);
  const r = run(root, ['a', 'b', 'c'], { STUB_AUDIT_FAIL: 'a c' });
  assert.equal(r.status, 1);
  assert.match(r.stdout, /1 passed, 2 failed, 3 audited/);
  assert.match(r.stdout, /FAIL {2}a/);
  assert.match(r.stdout, /FAIL {2}c/);
});

test('a failure in the last package fails the run', (t) => {
  const root = fixture(t, THREE);
  assert.equal(run(root, ['a', 'b', 'c'], { STUB_AUDIT_FAIL: 'c' }).status, 1);
});

test('a dependency resolution failure counts as a failed package and skips its audit', (t) => {
  const root = fixture(t, THREE);
  const r = run(root, ['a', 'b', 'c'], { STUB_INSTALL_FAIL: 'b' });
  assert.equal(r.status, 1);
  assert.match(r.stdout, /FAIL {2}b/);
  assert.deepEqual(r.calls.filter((c) => / audit /.test(c)).map((c) => c.split(' ')[0]), ['a', 'c']);
});

test('npm is called with the gating flags', (t) => {
  const root = fixture(t, { a: { name: 'a' } });
  const r = run(root, ['a']);
  assert.deepEqual(r.calls, [
    'a install --package-lock-only --ignore-scripts',
    'a audit --omit=dev --audit-level=high',
  ]);
});

test('local @bolyra dependencies are rewritten to file: paths and the stale lockfile is removed', (t) => {
  const root = fixture(t, {
    sdk: { name: '@bolyra/sdk' },
    'integrations/cli': {
      name: '@bolyra/cli',
      dependencies: { '@bolyra/sdk': '^0.6.0', yaml: '^2.4.0' },
      devDependencies: { '@bolyra/sdk': '^0.6.0' },
    },
  });
  const r = run(root, ['integrations/cli']);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const manifest = JSON.parse(fs.readFileSync(path.join(root, 'integrations/cli/package.json'), 'utf8'));
  assert.equal(manifest.dependencies['@bolyra/sdk'], 'file:../../sdk');
  assert.equal(manifest.dependencies.yaml, '^2.4.0');
  assert.equal(manifest.devDependencies['@bolyra/sdk'], '^0.6.0');
  assert.ok(!fs.existsSync(path.join(root, 'integrations/cli/package-lock.json')));
});

test('an unknown directory is a usage error and nothing is audited', (t) => {
  const root = fixture(t, THREE);
  const r = run(root, ['a', 'missing']);
  assert.equal(r.status, 2);
  assert.deepEqual(r.calls, []);
});

test('a peer that is also a devDependency is audited for opted-in packages only', (t) => {
  const manifest = () => ({
    name: 'x',
    peerDependencies: { 'some-peer': '1.0.0' },
    devDependencies: { 'some-peer': '1.0.0', 'dev-only': '1.0.0' },
  });
  const root = fixture(t, { 'integrations/adk': manifest(), 'integrations/other': manifest() });
  const r = run(root, ['integrations/adk', 'integrations/other']);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const read = (dir) => JSON.parse(fs.readFileSync(path.join(root, dir, 'package.json'), 'utf8'));
  // Opted in: the dev duplicate is gone, so npm treats the peer as a runtime dependency.
  assert.deepEqual(read('integrations/adk').devDependencies, { 'dev-only': '1.0.0' });
  assert.deepEqual(read('integrations/adk').peerDependencies, { 'some-peer': '1.0.0' });
  // Not opted in: unchanged.
  assert.deepEqual(read('integrations/other').devDependencies, { 'some-peer': '1.0.0', 'dev-only': '1.0.0' });
});

const EXPECTED_DIRS = [
  'sdk',
  'integrations/receipts',
  'delegation',
  'circuits-package',
  'integrations/mcp',
  'integrations/openclaw',
  'integrations/payment-protocols',
  'integrations/cli',
  'integrations/gateway',
  'integrations/ai',
  'integrations/shield',
  'integrations/mpp-payments',
  'integrations/approvals',
  'integrations/adk',
  'integrations/hosted-verify',
];

test('the default list is exactly the fifteen audited entries, and each exists', () => {
  const text = fs.readFileSync(SCRIPT, 'utf8');
  const block = text.slice(text.indexOf('DEFAULT_DIRS=('), text.indexOf(')\n', text.indexOf('DEFAULT_DIRS=(')));
  const dirs = block.split('\n').slice(1).map((l) => l.trim()).filter(Boolean);
  assert.deepEqual(dirs, EXPECTED_DIRS);
  for (const dir of dirs) {
    assert.ok(fs.existsSync(path.join(__dirname, '..', dir, 'package.json')), `${dir} has no package.json`);
  }
});

test('with no arguments, all fifteen entries are audited in order', (t) => {
  const root = fixture(t, Object.fromEntries(EXPECTED_DIRS.map((d) => [d, { name: d }])));
  const r = run(root, []);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const audited = r.calls.filter((c) => / audit /.test(c)).map((c) => c.split(' ')[0]);
  assert.deepEqual(audited, EXPECTED_DIRS.map((d) => path.basename(d)));
  assert.match(r.stdout, /15 passed, 0 failed, 15 audited/);
});

test('every package failing: all are still audited and the run fails', (t) => {
  const root = fixture(t, THREE);
  const r = run(root, ['a', 'b', 'c'], { STUB_AUDIT_FAIL: 'a b c' });
  assert.equal(r.status, 1);
  assert.deepEqual(r.calls.filter((c) => / audit /.test(c)).map((c) => c.split(' ')[0]), ['a', 'b', 'c']);
  assert.match(r.stdout, /0 passed, 3 failed, 3 audited/);
});

test('a malformed manifest fails that package before any npm call, and later packages still run', (t) => {
  const root = fixture(t, THREE);
  fs.writeFileSync(path.join(root, 'a', 'package.json'), '{ not json');
  const r = run(root, ['a', 'b', 'c']);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /FAIL {2}a/);
  assert.deepEqual(r.calls.map((c) => c.split(' ')[0]), ['b', 'b', 'c', 'c']);
});

test('a lockfile that cannot be removed fails that package before any npm call', (t) => {
  const root = fixture(t, THREE);
  const lock = path.join(root, 'b', 'package-lock.json');
  fs.rmSync(lock);
  fs.mkdirSync(lock); // rm -f refuses a directory
  const r = run(root, ['a', 'b', 'c']);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /FAIL {2}b/);
  assert.deepEqual(r.calls.map((c) => c.split(' ')[0]), ['a', 'a', 'c', 'c']);
});

test('under GitHub Actions: groups, an error annotation and a step summary', (t) => {
  const root = fixture(t, THREE);
  const summary = path.join(root, 'summary.md');
  const r = run(root, ['a', 'b', 'c'], { STUB_AUDIT_FAIL: 'b', GITHUB_ACTIONS: 'true', GITHUB_STEP_SUMMARY: summary });
  assert.equal(r.status, 1);
  assert.match(r.stdout, /::group::Audit a\n/);
  assert.equal((r.stdout.match(/::endgroup::/g) || []).length, 3);
  assert.match(r.stdout, /::error::runtime dependency audit failed for: b\n/);
  const text = fs.readFileSync(summary, 'utf8');
  assert.match(text, /1 failed, 3 audited/);
  assert.match(text, /- FAIL `b`/);
  assert.match(text, /- pass `a`/);
});

test('ci.yml runs the script with no arguments and no swallowed failure', () => {
  const text = fs.readFileSync(WORKFLOW, 'utf8');
  const start = text.indexOf('\n  dependency-audit:\n');
  assert.ok(start !== -1, 'dependency-audit job not found');
  const rest = text.slice(start + 1);
  const next = rest.slice(1).search(/\n {2}[a-z][a-z0-9-]*:\n/);
  const job = next === -1 ? rest : rest.slice(0, next + 1);
  const lines = job.split('\n').filter((l) => !/^\s*#/.test(l));
  const calls = lines.filter((l) => l.includes('audit-runtime-deps.sh'));
  assert.deepEqual(calls.map((l) => l.trim()), ['run: bash scripts/audit-runtime-deps.sh']);
  assert.ok(!lines.some((l) => /continue-on-error/.test(l)), 'the audit job must not continue on error');
  assert.ok(!lines.some((l) => /npm audit/.test(l)), 'the inline audit loop must not come back');
});
