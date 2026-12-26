'use strict';

// Tests for scripts/check-release-hold.sh and its wiring into the release path.
// Run: node --test scripts/check-release-hold.test.js
//
// The workflow assertions are text-position regression checks on release.yml,
// not proof of arbitrary YAML behaviour.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync, execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');
const SCRIPT = path.join(ROOT, 'scripts', 'check-release-hold.sh');
const RELEASE_YML = path.join(ROOT, '.github', 'workflows', 'release.yml');
const GUARD_COMMAND = 'bash scripts/check-release-hold.sh "${{ steps.tag.outputs.dir }}"';

// Package directories currently on hold. A release PR that removes a marker
// must also remove the directory from this list.
const HELD = ['integrations/receipts', 'integrations/adk'];

const MARKER_TEXT = [
  'This checkout contains unreleased approval evidence commands.',
  'Do not publish @bolyra/receipts from this checkout while RELEASE_HOLD exists.',
  'Remove this file only in a reviewed release PR.',
  'Maintenance fixes for the published 0.12.2 line must ship from a branch',
  'based on @bolyra/receipts@0.12.2.',
  '',
].join('\n');

function run(args, cwd = ROOT) {
  const r = spawnSync('bash', [SCRIPT, ...args], { cwd, encoding: 'utf8', timeout: 5000 });
  assert.equal(r.error, undefined, `guard did not finish: ${r.error && r.error.message}`);
  return r;
}

function tmpPackage(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'release-hold-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

/** Package directories from the tag → directory mapping in release.yml. */
function releaseDirs() {
  const text = fs.readFileSync(RELEASE_YML, 'utf8');
  const dirs = [...text.matchAll(/^\s+[a-z-]+\)\s+DIR=(\S+)\s*;;\s*$/gm)].map((m) => m[1]);
  assert.ok(dirs.length >= 10, `expected the release mapping, found ${dirs.length} entries`);
  return dirs;
}

test('a directory without a marker passes', (t) => {
  const dir = tmpPackage(t);
  const r = run([dir]);
  assert.equal(r.status, 0);
  assert.equal(r.stderr, '');
});

test('a regular marker blocks and its text is printed to stderr', (t) => {
  const dir = tmpPackage(t);
  fs.writeFileSync(path.join(dir, 'RELEASE_HOLD'), 'reason line one\nreason line two\n');
  const r = run([dir]);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /RELEASE HOLD/);
  assert.match(r.stderr, /reason line one\nreason line two/);
});

test('an empty marker blocks with a generic reason', (t) => {
  const dir = tmpPackage(t);
  fs.writeFileSync(path.join(dir, 'RELEASE_HOLD'), '');
  const r = run([dir]);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /RELEASE HOLD/);
});

test('an unreadable marker blocks', (t) => {
  const dir = tmpPackage(t);
  const marker = path.join(dir, 'RELEASE_HOLD');
  fs.writeFileSync(marker, 'secret reason\n');
  fs.chmodSync(marker, 0o000);
  const r = run([dir]);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /RELEASE HOLD/);
});

test('a marker that is a directory blocks without being read', (t) => {
  const dir = tmpPackage(t);
  fs.mkdirSync(path.join(dir, 'RELEASE_HOLD'));
  const r = run([dir]);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /RELEASE HOLD/);
});

test('a marker that is a symlink blocks and its target is not printed', (t) => {
  const dir = tmpPackage(t);
  const target = path.join(dir, 'elsewhere.txt');
  fs.writeFileSync(target, 'TARGET-CONTENT\n');
  fs.symlinkSync(target, path.join(dir, 'RELEASE_HOLD'));
  const r = run([dir]);
  assert.equal(r.status, 1);
  assert.doesNotMatch(r.stderr, /TARGET-CONTENT/);
});

test('a dangling symlink marker blocks', (t) => {
  const dir = tmpPackage(t);
  fs.symlinkSync(path.join(dir, 'does-not-exist'), path.join(dir, 'RELEASE_HOLD'));
  const r = run([dir]);
  assert.equal(r.status, 1);
});

test('a FIFO marker blocks without hanging', (t) => {
  const dir = tmpPackage(t);
  execFileSync('mkfifo', [path.join(dir, 'RELEASE_HOLD')]);
  const r = run([dir]); // run() fails the test if the guard times out
  assert.equal(r.status, 1);
});

test('usage errors exit 2', (t) => {
  const dir = tmpPackage(t);
  assert.equal(run([]).status, 2);
  assert.equal(run([dir, dir]).status, 2);
  assert.equal(run(['']).status, 2);
  assert.equal(run([path.join(dir, 'missing')]).status, 2);
  const file = path.join(dir, 'a-file');
  fs.writeFileSync(file, '');
  assert.equal(run([file]).status, 2);
});

test('repository state: exactly the listed package directories are held', () => {
  const dirs = releaseDirs();
  for (const held of HELD) assert.ok(dirs.includes(held), `${held} is not in the release mapping`);
  for (const dir of dirs) {
    const r = run([dir]);
    assert.equal(r.status, HELD.includes(dir) ? 1 : 0, `${dir}: exit ${r.status}\n${r.stderr}`);
  }
});

test('the receipts marker has the agreed text and is not packed', (t) => {
  const pkgDir = path.join(ROOT, 'integrations', 'receipts');
  const marker = path.join(pkgDir, 'RELEASE_HOLD');
  if (HELD.includes('integrations/receipts')) {
    assert.ok(fs.lstatSync(marker).isFile());
    assert.equal(fs.readFileSync(marker, 'utf8'), MARKER_TEXT);
  }

  // Ask npm for the packed file list using the package's real `files` rules.
  // npm 10 runs `prepare` on pack even with --ignore-scripts, which needs an
  // installed compiler, so pack a copy of the manifest without scripts next
  // to a stand-in for each top-level entry of the package directory.
  const copy = tmpPackage(t);
  const manifest = JSON.parse(fs.readFileSync(path.join(pkgDir, 'package.json'), 'utf8'));
  const realFiles = manifest.files;
  delete manifest.scripts;
  fs.writeFileSync(path.join(copy, 'package.json'), JSON.stringify(manifest));
  for (const entry of fs.readdirSync(pkgDir, { withFileTypes: true })) {
    if (entry.name === 'package.json' || entry.name === 'node_modules') continue;
    if (entry.isDirectory()) {
      fs.mkdirSync(path.join(copy, entry.name));
      fs.writeFileSync(path.join(copy, entry.name, 'stand-in.js'), '');
    } else {
      fs.copyFileSync(path.join(pkgDir, entry.name), path.join(copy, entry.name));
    }
  }
  // dist/ is build output and absent from a clean checkout.
  fs.mkdirSync(path.join(copy, 'dist'), { recursive: true });
  fs.writeFileSync(path.join(copy, 'dist', 'stand-in.js'), '');
  for (const bin of Object.values(manifest.bin || {})) fs.writeFileSync(path.join(copy, bin), '');
  // Always present in the copy, so exclusion stays tested after the hold is lifted.
  fs.writeFileSync(path.join(copy, 'RELEASE_HOLD'), MARKER_TEXT);

  const out = execFileSync('npm', ['pack', '--dry-run', '--json'], {
    cwd: copy,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'ignore'],
  });
  const files = JSON.parse(out)[0].files.map((f) => f.path);
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(copy, 'package.json'), 'utf8')).files, realFiles);
  assert.ok(files.includes('package.json') && files.includes('dist/stand-in.js'), 'pack listing looks wrong');
  assert.ok(!files.some((f) => /RELEASE_HOLD/.test(f)), 'RELEASE_HOLD must not be in the packed file list');
});

test('receipts prepublishOnly follows the hold: blocks while held, passes once lifted', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'integrations', 'receipts', 'package.json'), 'utf8'));
  assert.equal(pkg.scripts.prepublishOnly, 'bash ../../scripts/check-release-hold.sh .');
  const r = spawnSync('npm', ['run', 'prepublishOnly'], {
    cwd: path.join(ROOT, 'integrations', 'receipts'),
    encoding: 'utf8',
    timeout: 30000,
  });
  assert.equal(r.error, undefined, `npm did not finish: ${r.error && r.error.message}`);
  if (HELD.includes('integrations/receipts')) {
    assert.equal(r.status, 1);
    assert.match(r.stderr, /RELEASE HOLD/);
  } else {
    assert.equal(r.status, 0, r.stderr);
  }
});

test('release.yml runs the guard unconditionally, directly after checkout, in the npm publish job', () => {
  const text = fs.readFileSync(RELEASE_YML, 'utf8');
  const start = text.indexOf('\n  publish:\n');
  const end = text.indexOf('\n  publish-pypi:\n');
  assert.ok(start !== -1 && end > start, 'npm publish job not found');
  const job = text.slice(start, end);

  // Steps start with "      - " at this indentation.
  const steps = job.split(/\n(?= {6}- )/).slice(1);
  const executable = (s) => s.split('\n').filter((l) => !/^\s*#/.test(l)).join('\n');

  const guardSteps = steps.filter((s) => executable(s).includes('check-release-hold.sh'));
  assert.equal(guardSteps.length, 1, 'exactly one guard step expected in the npm publish job');
  const guardIndex = steps.indexOf(guardSteps[0]);
  const guard = executable(guardSteps[0]);

  assert.ok(guard.includes(`run: ${GUARD_COMMAND}`), 'guard step must run the exact guard command');
  assert.ok(executable(steps[guardIndex - 1]).includes('uses: actions/checkout@'), 'guard must directly follow checkout');
  for (const forbidden of ['if:', 'continue-on-error', 'working-directory', '||', '&&', '; ', 'set +e', '| ']) {
    assert.ok(!guard.includes(forbidden), `guard step must not contain "${forbidden}"`);
  }

  // Nothing that installs, builds, tests or publishes may come before the guard.
  const before = steps.slice(0, guardIndex).map(executable).join('\n');
  for (const early of ['npm install', 'npm ci', 'npm run', 'npm test', 'npm publish', 'setup-node']) {
    assert.ok(!before.includes(early), `"${early}" appears before the guard`);
  }
  const after = steps.slice(guardIndex + 1).map(executable).join('\n');
  assert.ok(after.includes('npm publish --provenance'), 'publish step must come after the guard');
});
