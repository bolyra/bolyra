#!/usr/bin/env node
/**
 * Interop replay harness: mechanically re-verify every published external
 * interop claim (interop/claims.json) at its exact pins.
 *
 * For each claim:
 *   1. clone the implementer's repo at its pinned commit (shallow fetch by sha)
 *   2. materialize OUR conformance suite at the claim's suite commit
 *      (git archive from this repo — requires full history, not a shallow clone)
 *   3. verify the suite's test-vectors.json sha256 against the pinned digest
 *   4. install the implementer's dependencies from its own lockfile
 *      (--ignore-scripts: no lifecycle scripts from third-party trees)
 *   5. run the pinned runner against the implementer's host via the committed
 *      HUT adapter, and compare pass/fail/skip counts to the published claim
 *
 * A red replay means INVESTIGATE — never edit the claim to match. Claims are
 * historical statements pinned to commits; if a replay breaks, either the
 * environment changed (fix the harness) or the claim was wrong (correct the
 * published record everywhere it appears, loudly).
 *
 * Usage:
 *   node interop/replay.js               # replay every claim
 *   node interop/replay.js --claim <id>  # replay one claim
 *   node interop/replay.js --check      # offline: validate registry + pins
 *   node interop/replay.js --list --unavailable   # claims whose source is no longer public
 *   node interop/replay.js --keep       # keep workdirs for inspection
 *   node interop/replay.js --list       # offline: id<TAB>kind<TAB>adapter per claim (before validation)
 */
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { execFileSync, spawnSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..');
// REPLAY_CLAIMS_PATH is for tests only: it points --list at a fixture
// registry, and only takes effect when --list is on argv (checked directly
// since `args`/`flag` aren't defined until after this line runs). Every
// other mode — including a full replay that clones and runs third-party
// code — always reads the real interop/claims.json, regardless of env.
const CLAIMS_PATH =
  process.argv.includes('--list') && process.env.REPLAY_CLAIMS_PATH
    ? process.env.REPLAY_CLAIMS_PATH
    : path.join(__dirname, 'claims.json');
const CLAIMS = JSON.parse(fs.readFileSync(CLAIMS_PATH, 'utf8'));

const args = process.argv.slice(2);
const flag = (name) => args.includes(name);
const opt = (name) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : null;
};

function sh(cmd, cmdArgs, options = {}) {
  return execFileSync(cmd, cmdArgs, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], ...options });
}

function fail(msg) {
  process.stderr.write(`replay: ${msg}\n`);
  process.exitCode = 1;
}

// POSIX-shell single-quote a path for the runner's `sh -c` --host command.
function shellQuote(s) {
  return `'${String(s).replace(/'/g, "'\\''")}'`;
}

function sha256File(p) {
  return crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
}

// The claim contract shared by every consumer. It lives here, in the component
// that clones a repo and spawns processes, because containment has to hold where
// the execution happens — not in whichever consumer happens to branch on kind.
// (Design doc §"submission-check" specifies these same shapes; submission-check.js
// will reuse this rather than restate it.)
const KINDS = new Set(['bolyra-suite', 'bolyra-suite-verifier', 'external-suite']);
// The lookaheads reject a "." or ".." owner/repo segment while still allowing
// names like ".github" and "r.git". Shared with the page generator: one regex.
const REPO_RE = /^https:\/\/github\.com\/(?!\.\.?\/)[A-Za-z0-9_.-]+\/(?!\.\.?$)[A-Za-z0-9_.-]+$/;
const ADAPTER_RE = /^adapters\/[A-Za-z0-9._-]+\.ts$/;
const ADAPTER_CJS_RE = /^adapters\/[A-Za-z0-9._-]+\.cjs$/;

// An ABSENT kind defaults; a SUPPLIED empty/null/0 kind is an error everywhere,
// so every consumer branches on the same value. One definition, no `||`.
function kindOf(c) { return c.kind === undefined ? 'bolyra-suite' : c.kind; }

function badCount(v) { return !Number.isSafeInteger(v) || v < 0; }

// ["npm","ci"|"install","--ignore-scripts"] then --no-audit and/or --no-fund in
// that order, nothing else. This argv is spawned verbatim against a third-party
// checkout, so it is an allowlist, not a sanity check.
function installError(install) {
  if (!Array.isArray(install)) return 'implementer.install must be an argv array';
  const [npm, verb, ignore, ...rest] = install;
  if (npm !== 'npm' || (verb !== 'ci' && verb !== 'install') || ignore !== '--ignore-scripts') {
    return 'implementer.install must begin ["npm","ci"|"install","--ignore-scripts"]';
  }
  const allowed = ['--no-audit', '--no-fund'];
  let next = 0;
  for (const arg of rest) {
    const at = allowed.indexOf(arg, next);
    if (at === -1) return `implementer.install: unexpected ${JSON.stringify(arg)} (only --no-audit and/or --no-fund, in that order)`;
    next = at + 1;
  }
  return null;
}

// A real calendar date in YYYY-MM-DD (2026-02-30 is not one).
function isIsoDate(v) {
  if (typeof v !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(v)) return false;
  const d = new Date(`${v}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === v;
}

// A claim is a dated measurement at a pin. When the implementer's repository
// stops being public the measurement stays on record but cannot be replayed.
// `source_unavailable_observed_on` records the day a maintainer observed that.
function isUnavailable(c) { return c.source_unavailable_observed_on !== undefined; }

// A full run does not try to clone a source recorded as unavailable. Naming
// the claim with --claim still attempts it, so a source that comes back can be
// re-proven before the field is removed.
function partitionForReplay(claims, explicit) {
  if (explicit) return { attempt: [...claims], unavailable: [] };
  return { attempt: claims.filter((c) => !isUnavailable(c)), unavailable: claims.filter(isUnavailable) };
}

// Unavailable is never reproduced: it stays out of the numerator, stays in the
// denominator, and makes the run red.
function replaySummary(ok, attempted, unavailable) {
  const line = `${ok}/${attempted + unavailable} claims reproduced` + (unavailable ? `, ${unavailable} unavailable` : '');
  return { line, exitCode: ok === attempted && unavailable === 0 ? 0 : 1 };
}

function validateClaim(c) {
  const errors = [];
  const kind = kindOf(c);
  if (!KINDS.has(kind)) errors.push(`unknown kind ${JSON.stringify(c.kind)}`);
  if (isUnavailable(c) && !isIsoDate(c.source_unavailable_observed_on)) {
    errors.push('source_unavailable_observed_on must be a YYYY-MM-DD date');
  }
  if (c.implementer && !/^[0-9a-f]{40}$/.test(c.implementer.commit || '')) {
    errors.push('implementer.commit must be a full 40-hex sha');
  }
  // repo is consumed by `git remote add` + `git fetch`; install is spawned as
  // argv. Both are checked before anything touches the filesystem or a process.
  if (c.implementer && !REPO_RE.test(c.implementer.repo || '')) {
    errors.push('implementer.repo must match https://github.com/<owner>/<repo>');
  }

  if (kind === 'external-suite') {
    // The implementer's OWN suite replayed at pins. Result is an own-corpus
    // reproduction, never Bolyra-suite conformance — claim_text must say so.
    for (const k of ['id', 'implementer', 'run']) {
      if (!c[k]) errors.push(`missing field ${k}`);
    }
    const run = c.run || {};
    // Anchored at BOTH ends (spec: ^node:[^@]+@sha256:[0-9a-f]{64}$). This string
    // is placed in docker's argv before the first positional; a suffix-only check
    // let "--mount=type=bind,source=/,target=/x@sha256:<64-hex>" through, which
    // docker parses as a writable bind mount of the host with run.command[0] as
    // the (unpinned) image.
    if (!/^node:[^@\s]+@sha256:[0-9a-f]{64}$/.test(run.image || '')) {
      errors.push('run.image must be a digest-pinned node image (node:<tag>@sha256:<64-hex>)');
    }
    if (!Array.isArray(run.command) || !run.command.length) {
      errors.push('run.command must be a non-empty argv array');
    }
    if (run.network !== 'none') {
      errors.push('run.network must be "none" (third-party code executes here)');
    }
    if (Array.isArray(run.command) && run.command.length && !['npm', 'node'].includes(run.command[0])) {
      errors.push(`run.command[0] must be npm or node, got ${JSON.stringify(run.command[0])}`);
    }
    if (!run.expect || badCount(run.expect.pass) || badCount(run.expect.run)) {
      errors.push('run.expect must carry non-negative numeric pass and run counts');
    } else if (badCount(run.expect.scoped_out)) {
      // Required: the page prints it as fact and the replay compares it, so an
      // omitted count would render as a claim nobody checked.
      errors.push('run.expect.scoped_out must be a non-negative integer');
    }
    return errors;
  }

  if (kind === 'bolyra-suite-verifier') {
    // Bolyra-suite conformance on the VERIFIER side. The host kind drives a
    // tsx HUT adapter; a verifier is spawned directly so that its stdout and
    // its EXIT STATUS both reach the runner unaltered -- §7.1 coverage is an
    // assertion about the exit status, so any wrapper that swallowed it would
    // silently invalidate the claim.
    for (const k of ['id', 'implementer', 'suite', 'verifier', 'expected']) {
      if (!c[k]) errors.push(`missing field ${k}`);
    }
    if (c.adapter || c.adapter_sha256) {
      errors.push('a verifier claim must not carry adapter/adapter_sha256: adapter is the host kind, verifier is this one');
    }
    if (c.suite && !/^[0-9a-f]{40}$/.test(c.suite.commit || '')) {
      errors.push('suite.commit must be a full 40-hex sha');
    }
    if (c.suite && !/^[0-9a-f]{64}$/.test(c.suite.test_vectors_sha256 || '')) {
      errors.push('suite.test_vectors_sha256 must be a full sha256 hex digest');
    }
    if (c.suite && !Array.isArray(c.suite.runner_args)) {
      errors.push('suite.runner_args must be an argv array (it selects the claimed coverage)');
    }
    const v = c.verifier || {};
    if (!Array.isArray(v.command) || !v.command.length) {
      errors.push('verifier.command must be a non-empty argv array');
    } else if (v.command[0] !== 'node') {
      // Spawned without a shell, argv[0] resolved inside the pinned checkout.
      errors.push(`verifier.command[0] must be node, got ${JSON.stringify(v.command[0])}`);
    }
    if (!c.expected || badCount(c.expected.pass) || badCount(c.expected.fail) || badCount(c.expected.skip)) {
      errors.push('expected must carry non-negative numeric pass, fail and skip counts');
    }
    if (v.fault !== undefined) {
      // A config-fault claim asserts §7.1 coverage, so the fault SETUP is part
      // of the claim and must replay too. The request builder derives a valid
      // request from the implementer's OWN pinned corpus rather than from a
      // blob we authored, and is digest-pinned like the host adapter.
      const f = v.fault || {};
      if (typeof f.induce !== 'string' || !f.induce) errors.push('verifier.fault.induce must be a non-empty shell command');
      if (typeof f.undo !== 'string' || !f.undo) errors.push('verifier.fault.undo must be a non-empty shell command');
      if (!ADAPTER_CJS_RE.test(f.request_builder || '')) {
        errors.push('verifier.fault.request_builder must be adapters/<name>.cjs');
      }
      if (!/^[0-9a-f]{64}$/.test(f.request_builder_sha256 || '')) {
        errors.push('verifier.fault.request_builder_sha256 must be a full sha256 hex digest');
      }
    }
    return errors;
  }

  for (const k of ['id', 'implementer', 'suite', 'adapter', 'adapter_sha256', 'expected']) {
    if (!c[k]) errors.push(`missing field ${k}`);
  }
  if (c.suite && !/^[0-9a-f]{40}$/.test(c.suite.commit || '')) {
    errors.push('suite.commit must be a full 40-hex sha');
  }
  if (c.suite && !/^[0-9a-f]{64}$/.test(c.suite.test_vectors_sha256 || '')) {
    errors.push('suite.test_vectors_sha256 must be a full sha256 hex digest');
  }
  // bolyra-suite only: external-suite installs nothing, it runs run.command in a
  // digest-pinned container.
  if (c.implementer) {
    const bad = installError(c.implementer.install);
    if (bad) errors.push(bad);
  }
  // Every count the public page prints must be present and numeric, or the page
  // renders the word "undefined" with both offline gates green.
  if (c.expected) {
    for (const k of ['pass', 'fail', 'skip']) {
      if (badCount(c.expected[k])) errors.push(`expected.${k} must be a non-negative integer`);
    }
  }
  if (c.adapter !== undefined && (typeof c.adapter !== 'string' || !ADAPTER_RE.test(c.adapter))) {
    // Checked before the join: this path is read, hashed, and then EXECUTED by tsx.
    errors.push('adapter must match adapters/<name>.ts');
  } else if (c.adapter) {
    const adapterPath = path.join(__dirname, c.adapter);
    if (!fs.existsSync(adapterPath)) {
      errors.push(`adapter file not found: ${c.adapter}`);
    } else if (c.adapter_sha256 && sha256File(adapterPath) !== c.adapter_sha256) {
      // The adapter is part of the claim's pin chain: what bridged the HUT
      // convention to the implementer is as load-bearing as the commits.
      errors.push(`adapter digest mismatch: ${c.adapter} does not hash to adapter_sha256`);
    }
  }
  return errors;
}

/**
 * Validate a spawnSync result from an external-suite run (the implementer's
 * OWN test command inside a network-isolated, digest-pinned container).
 * Requirements, all fail-loud: no spawn error/signal, exit status 0, a final
 * machine-readable summary line "<pass>/<run> passed, <n> explicitly scoped
 * out" whose counts equal the claim's expectation, and no FAIL-marked line
 * anywhere in the output. Returns {pass, run, scoped_out} on success.
 */
function validateExternalSuiteOutput(run, c) {
  if (run.error) throw new Error(`container spawn failed: ${run.error.message}`);
  if (run.signal) throw new Error(`suite run killed by signal ${run.signal}`);
  const out = String(run.stdout || '');
  const err = String(run.stderr || '');
  if (run.status !== 0) {
    throw new Error(`suite exited ${run.status} (expected 0); tail:\n${(out + err).slice(-2000)}`);
  }
  // Exactly one full-line summary, and it must be the final non-empty line of
  // stdout — a summary embedded in diagnostics, or an earlier green summary
  // followed by a conflicting one, is not a result.
  const summaryRe = /^(\d+)\/(\d+) passed, (\d+) explicitly scoped out.*$/gm;
  const matches = Array.from(out.matchAll(summaryRe));
  if (matches.length === 0) {
    throw new Error(`no machine-readable summary line in suite stdout; tail:\n${out.slice(-2000)}`);
  }
  if (matches.length > 1) {
    throw new Error(`multiple summary lines in suite stdout (${matches.length}); refusing to pick one`);
  }
  const lines = out.split('\n').map((l) => l.trim()).filter(Boolean);
  if (lines[lines.length - 1] !== matches[0][0].trim()) {
    throw new Error(`summary line is not the final line of suite stdout; tail:\n${out.slice(-2000)}`);
  }
  const got = { pass: Number(matches[0][1]), run: Number(matches[0][2]), scoped_out: Number(matches[0][3]) };
  const exp = c.run.expect;
  if (got.pass !== exp.pass || got.run !== exp.run || got.scoped_out !== exp.scoped_out) {
    throw new Error(
      `REPLAY MISMATCH: expected ${exp.pass}/${exp.run} passed (${exp.scoped_out} scoped out), ` +
        `got ${got.pass}/${got.run} (${got.scoped_out})`
    );
  }
  if (/^\s*FAIL\s/m.test(out) || /^\s*FAIL\s/m.test(err)) {
    throw new Error(`suite output contains FAIL-marked cases despite green summary:\n${(out + err).slice(-2000)}`);
  }
  return got;
}

function replayExternalSuite(c, keep) {
  console.log(`\n=== ${c.id} ===`);
  console.log(`claim: ${c.claim_text} (verified ${c.verified_on})`);

  const docker = spawnSync('docker', ['version', '--format', '{{.Server.Version}}'], { encoding: 'utf8' });
  if (docker.status !== 0) throw new Error('docker is required for external-suite claims and is not available');

  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'evc-replay-ext-'));
  const implDir = path.join(work, 'implementer');
  fs.mkdirSync(implDir);
  try {
    console.log(`cloning ${c.implementer.repo} @ ${c.implementer.commit.slice(0, 12)}…`);
    sh('git', ['-C', implDir, 'init', '-q']);
    sh('git', ['-C', implDir, 'remote', 'add', 'origin', c.implementer.repo]);
    sh('git', ['-C', implDir, 'fetch', '-q', '--depth', '1', 'origin', c.implementer.commit]);
    sh('git', ['-C', implDir, 'checkout', '-q', 'FETCH_HEAD']);
    const head = sh('git', ['-C', implDir, 'rev-parse', 'HEAD']).trim();
    if (head !== c.implementer.commit) throw new Error(`checked-out HEAD ${head} != pinned commit`);

    if (c.run.requires_zero_dependencies) {
      const pkg = JSON.parse(fs.readFileSync(path.join(implDir, 'package.json'), 'utf8'));
      const deps = Object.keys(pkg.dependencies || {}).concat(Object.keys(pkg.devDependencies || {}));
      if (deps.length) throw new Error(`claim requires zero dependencies but package.json declares: ${deps.join(', ')}`);
    }

    console.log(`running suite in ${c.run.image.split('@')[0]} (network ${c.run.network})…`);
    const run = spawnSync(
      'docker',
      // `--` ends option parsing: whatever run.image holds, docker treats it as the image.
      ['run', '--rm', '--network', c.run.network, '-v', `${implDir}:/kit:ro`, '-w', '/kit', '--', c.run.image, ...c.run.command],
      { encoding: 'utf8' }
    );
    const got = validateExternalSuiteOutput(run, c);
    console.log(`result: ${got.pass}/${got.run} passed, ${got.scoped_out} scoped out`);
    console.log(`REPLAY OK: own-corpus claim reproduces (${got.pass}/${c.run.expect.pass})`);
    return true;
  } finally {
    if (keep) console.log(`workdir kept: ${work}`);
    else fs.rmSync(work, { recursive: true, force: true });
  }
}

/**
 * Validate a spawnSync result from the pinned runner in --json mode against a
 * claim. stdout must be the runner's machine-readable summary (human progress
 * goes to stderr in --json mode, so stderr text can never fake a result), the
 * vector-set version/digest must match the claim's pins, the selected-vector
 * count must equal the claim's total, the exit status must be consistent with
 * the expected totals (runner: 0 iff no failures, 1 on failures), and the
 * totals must equal the published claim. Throws with diagnostics on any
 * mismatch; returns {pass, fail, skip} on success.
 */
function validateRunnerOutput(run, c) {
  if (run.error) throw new Error(`runner spawn failed: ${run.error.message}`);
  if (run.signal) throw new Error(`runner killed by signal ${run.signal}`);

  let parsed;
  try {
    parsed = JSON.parse(run.stdout);
  } catch {
    throw new Error(
      `runner stdout is not the --json summary (exit ${run.status}); stderr tail:\n` +
        String(run.stderr || '').slice(-2000)
    );
  }
  if (parsed.runner !== 'bolyra-conformance') {
    throw new Error(`unexpected runner identity: ${JSON.stringify(parsed.runner)}`);
  }
  const vs = parsed.vector_set || {};
  if (vs.version !== c.suite.vector_set) {
    throw new Error(`runner loaded vector set ${vs.version}, claim pins ${c.suite.vector_set}`);
  }
  if (vs.sha256 !== c.suite.test_vectors_sha256) {
    throw new Error(`runner loaded vectors with digest ${vs.sha256}, claim pins ${c.suite.test_vectors_sha256}`);
  }

  const exp = c.expected;
  const expectedTotal = exp.pass + exp.fail + exp.skip;
  if (vs.selected !== expectedTotal) {
    throw new Error(`runner selected ${vs.selected} vectors, claim covers ${expectedTotal}`);
  }

  const got = parsed.totals || {};
  const expectedStatus = exp.fail > 0 ? 1 : 0;
  if (run.status !== expectedStatus) {
    throw new Error(
      `runner exit status ${run.status}, expected ${expectedStatus} for a claim of ` +
        `${exp.pass}/${exp.fail}/${exp.skip}; totals reported: ${JSON.stringify(got)}`
    );
  }
  if (got.passed !== exp.pass || got.failed !== exp.fail || got.skipped !== exp.skip) {
    const failures = (parsed.results || []).filter((r) => r && r.status === 'FAIL');
    throw new Error(
      `REPLAY MISMATCH: expected ${exp.pass}/${exp.fail}/${exp.skip}, ` +
        `got ${got.passed}/${got.failed}/${got.skipped}\n` +
        JSON.stringify(failures.slice(0, 10), null, 1)
    );
  }
  return { pass: got.passed, fail: got.failed, skip: got.skipped };
}

// Offline pin check: the suite commit must exist locally and its
// test-vectors.json must hash to the pinned digest.
function checkSuitePin(c) {
  let raw;
  try {
    raw = execFileSync('git', ['-C', ROOT, 'show', `${c.suite.commit}:spec/test-vectors.json`]);
  } catch (e) {
    return `suite commit ${c.suite.commit.slice(0, 12)} not present locally (need full history: git fetch --unshallow)`;
  }
  const digest = crypto.createHash('sha256').update(raw).digest('hex');
  if (digest !== c.suite.test_vectors_sha256) {
    return `test-vectors.json digest mismatch at suite pin: got ${digest}`;
  }
  const version = JSON.parse(raw.toString('utf8')).version;
  if (version !== c.suite.vector_set) {
    return `vector set mismatch at suite pin: got ${version}, claim says ${c.suite.vector_set}`;
  }
  return null;
}

function replayClaim(c, keep) {
  console.log(`\n=== ${c.id} ===`);
  console.log(`claim: ${c.claim_text} (verified ${c.verified_on})`);

  const pinErr = checkSuitePin(c);
  if (pinErr) throw new Error(pinErr);
  console.log(`suite pin OK: set ${c.suite.vector_set}, digest ${c.suite.test_vectors_sha256.slice(0, 12)}…`);

  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'evc-replay-'));
  const implDir = path.join(work, 'implementer');
  const suiteDir = path.join(work, 'suite');
  fs.mkdirSync(implDir);
  fs.mkdirSync(suiteDir);

  try {
    // 1. Implementer at pin (shallow fetch by sha — works on GitHub).
    console.log(`cloning ${c.implementer.repo} @ ${c.implementer.commit.slice(0, 12)}…`);
    sh('git', ['-C', implDir, 'init', '-q']);
    sh('git', ['-C', implDir, 'remote', 'add', 'origin', c.implementer.repo]);
    sh('git', ['-C', implDir, 'fetch', '-q', '--depth', '1', 'origin', c.implementer.commit]);
    sh('git', ['-C', implDir, 'checkout', '-q', 'FETCH_HEAD']);

    // 2. Our suite at its pin.
    const tar = path.join(work, 'suite.tar');
    // See the verifier path: stream with `-o` rather than buffering, or a suite
    // pin whose spec/ exceeds 1 MiB fails with ENOBUFS.
    execFileSync('git', ['-C', ROOT, 'archive', '-o', tar, c.suite.commit, 'spec']);
    sh('tar', ['-x', '-f', tar, '-C', suiteDir]);

    // 3. Re-verify the digest on the materialized tree (defense in depth).
    const materialized = crypto
      .createHash('sha256')
      .update(fs.readFileSync(path.join(suiteDir, 'spec', 'test-vectors.json')))
      .digest('hex');
    if (materialized !== c.suite.test_vectors_sha256) {
      throw new Error(`materialized suite digest mismatch: ${materialized}`);
    }

    // 4. Implementer install from its own lockfile, no lifecycle scripts.
    console.log(`installing implementer deps (${c.implementer.install.join(' ')})…`);
    const install = spawnSync(c.implementer.install[0], c.implementer.install.slice(1), {
      cwd: implDir,
      encoding: 'utf8',
    });
    if (install.status !== 0) {
      throw new Error(`implementer install failed:\n${(install.stderr || '').slice(-2000)}`);
    }

    // 5. Run the pinned runner via the committed adapter, under the
    //    implementer's own tsx.
    const tsx = path.join(implDir, 'node_modules', '.bin', 'tsx');
    if (!fs.existsSync(tsx)) throw new Error('implementer install did not produce node_modules/.bin/tsx');
    const adapter = path.join(__dirname, c.adapter);
    if (sha256File(adapter) !== c.adapter_sha256) {
      throw new Error(`adapter digest mismatch at run time: ${c.adapter}`);
    }
    const runner = path.join(suiteDir, 'spec', 'conformance-runner.js');
    console.log('running pinned conformance suite against implementer host…');
    const run = spawnSync(
      process.execPath,
      [runner, ...c.suite.runner_args, '--json', '--host', `${shellQuote(tsx)} ${shellQuote(adapter)}`],
      { cwd: suiteDir, encoding: 'utf8', env: { ...process.env, EVC_IMPL_DIR: implDir } }
    );
    const got = validateRunnerOutput(run, c);
    console.log(`result: ${got.pass} passed, ${got.fail} failed, ${got.skip} skipped`);
    console.log(`REPLAY OK: published claim reproduces (${got.pass}/${c.expected.pass})`);
    return true;
  } finally {
    if (keep) console.log(`workdir kept: ${work}`);
    else fs.rmSync(work, { recursive: true, force: true });
  }
}

/**
 * Replay a bolyra-suite-verifier claim: our pinned suite driving the
 * implementer's verifier at its pinned commit.
 *
 * Mirrors replayClaim (host) rather than replayExternalSuite (container): the
 * suite is materialized from `git archive` at suite.commit and the digest is
 * re-verified on the materialized tree. Like the host path, third-party code
 * runs locally; that is the existing posture for bolyra-suite claims and is
 * deliberately not changed here.
 *
 * The verifier is spawned by the runner through `sh -c` so its stdout AND exit
 * status both arrive unaltered. That matters specifically for §7.1 coverage,
 * which is an assertion about the exit status.
 */
function replayVerifierClaim(c, keep) {
  console.log(`claim: ${c.claim_text} (verified ${c.verified_on})`);
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'evc-replay-vfy-'));
  const implDir = path.join(work, 'implementer');
  const suiteDir = path.join(work, 'suite');
  fs.mkdirSync(implDir);
  fs.mkdirSync(suiteDir);
  try {
    // 1. Implementer at its pin.
    console.log(`cloning ${c.implementer.repo} @ ${c.implementer.commit.slice(0, 12)}…`);
    sh('git', ['-C', implDir, 'init', '-q']);
    sh('git', ['-C', implDir, 'remote', 'add', 'origin', c.implementer.repo]);
    sh('git', ['-C', implDir, 'fetch', '-q', '--depth', '1', 'origin', c.implementer.commit]);
    sh('git', ['-C', implDir, 'checkout', '-q', 'FETCH_HEAD']);
    const head = sh('git', ['-C', implDir, 'rev-parse', 'HEAD']).trim();
    if (head !== c.implementer.commit) throw new Error(`checked-out HEAD ${head} != pinned commit`);

    if (c.verifier.requires_zero_dependencies) {
      const pkg = JSON.parse(fs.readFileSync(path.join(implDir, 'package.json'), 'utf8'));
      const deps = Object.keys(pkg.dependencies || {}).concat(Object.keys(pkg.devDependencies || {}));
      if (deps.length) throw new Error(`claim requires zero dependencies but package.json declares: ${deps.join(', ')}`);
    }

    // 2. Our suite at its pin, digest re-verified on the materialized tree.
    // `archive -o` streams to the file. Buffering it through execFileSync's
    // 1 MiB default maxBuffer threw ENOBUFS once spec/ outgrew that, which is a
    // latent failure for ANY newer suite pin, not just this claim's.
    const tar = path.join(work, 'suite.tar');
    execFileSync('git', ['-C', ROOT, 'archive', '-o', tar, c.suite.commit, 'spec']);
    sh('tar', ['-x', '-f', tar, '-C', suiteDir]);
    const materialized = crypto
      .createHash('sha256')
      .update(fs.readFileSync(path.join(suiteDir, 'spec', 'test-vectors.json')))
      .digest('hex');
    if (materialized !== c.suite.test_vectors_sha256) {
      throw new Error(`materialized suite digest mismatch: ${materialized}`);
    }

    // 3. Config-fault setup, when the claim asserts §7.1 coverage. The request
    //    is derived from the implementer's OWN pinned corpus by a digest-pinned
    //    builder, so no request blob we authored enters the evidence.
    const env = { ...process.env };
    const fault = c.verifier.fault;
    if (fault) {
      const builder = path.join(__dirname, fault.request_builder);
      if (sha256File(builder) !== fault.request_builder_sha256) {
        throw new Error(`request-builder digest mismatch at run time: ${fault.request_builder}`);
      }
      const reqPath = path.join(work, 'valid-request.json');
      const built = spawnSync(process.execPath, [builder, implDir, reqPath], { encoding: 'utf8' });
      if (built.status !== 0) {
        throw new Error(`request builder failed:\n${(built.stderr || '').slice(-2000)}`);
      }
      const expand = (cmd) => cmd.split('{{impl}}').join(implDir);
      env.VERIFIER_FAULT_CMD = expand(fault.induce);
      env.VERIFIER_FAULT_UNDO_CMD = expand(fault.undo);
      env.VERIFIER_VALID_REQUEST = reqPath;
      console.log(`config fault armed: ${env.VERIFIER_FAULT_CMD}`);
    }

    // 4. Run the pinned runner against the implementer's verifier.
    const runner = path.join(suiteDir, 'spec', 'conformance-runner.js');
    const verifierCmd = `cd ${shellQuote(implDir)} && ${c.verifier.command.map(shellQuote).join(' ')}`;
    console.log('running pinned conformance suite against implementer verifier…');
    const run = spawnSync(
      process.execPath,
      [runner, ...c.suite.runner_args, '--json', '--verifier', verifierCmd],
      { cwd: suiteDir, encoding: 'utf8', env }
    );
    const got = validateRunnerOutput(run, c);
    console.log(`result: ${got.pass} passed, ${got.fail} failed, ${got.skip} skipped`);
    console.log(`REPLAY OK: published claim reproduces (${got.pass}/${c.expected.pass})`);
    return true;
  } finally {
    if (keep) console.log(`workdir kept: ${work}`);
    else fs.rmSync(work, { recursive: true, force: true });
  }
}

function main() {
  const only = opt('--claim');
  const claims = CLAIMS.claims.filter((c) => !only || c.id === only);
  if (!claims.length) {
    fail(only ? `no claim with id ${only}` : 'claims.json has no claims');
    return;
  }

  // --list: id<TAB>kind<TAB>adapter per selected claim, no execution and no
  // registry validation (a submission's adapter may not be on disk yet). The
  // dispatch workflow consumes this as TSV, so refuse anything that could be
  // misparsed: control characters in ids, duplicate ids, unknown kinds.
  // --list --unavailable narrows the same output to claims whose source is
  // recorded as unavailable, and prints nothing at all when there are none.
  if (flag('--list')) {
    const seen = new Set();
    const out = [];
    const onlyUnavailable = flag('--unavailable');
    for (const c of claims) {
      const id = c.id;
      if (typeof id !== 'string' || !id) return fail('--list: missing id');
      // Control chars would break the TSV consumer; a leading '-' could collide
      // with our own presence-based flag parsing (`--claim --check`).
      if (/[\x00-\x1f\x7f]/.test(id)) return fail(`--list: id contains a control character: ${JSON.stringify(id)}`);
      if (id.startsWith('-')) return fail(`--list: id must not start with '-': ${JSON.stringify(id)}`);
      if (seen.has(id)) return fail(`--list: duplicate id ${id}`);
      seen.add(id);
      // Same rule as validateClaim (kindOf): a SUPPLIED empty/null kind is an
      // error, and the workflow branches on this value.
      const kind = kindOf(c);
      if (!KINDS.has(kind)) return fail(`--list: unknown kind ${kind} (claim ${id})`);
      // Same boundary as id: this crosses into the same TSV consumer, so it
      // gets the same scrutiny — including that it must actually BE a string
      // (a bare String() coercion would turn null/7/{} into a plausible but
      // fake adapter path on the wire).
      if (c.adapter !== undefined && typeof c.adapter !== 'string') {
        return fail(`--list: adapter must be a string (claim ${id})`);
      }
      const adapter = c.adapter === undefined ? '' : c.adapter;
      if (/[\x00-\x1f\x7f]/.test(adapter)) return fail(`--list: adapter contains a control character (claim ${id})`);
      if (adapter.startsWith('-')) return fail(`--list: adapter must not start with '-': ${JSON.stringify(adapter)} (claim ${id})`);
      if (onlyUnavailable && !isUnavailable(c)) continue;
      out.push(`${id}\t${kind}\t${adapter}`);
    }
    if (out.length) process.stdout.write(out.join('\n') + '\n');
    return;
  }

  let allValid = true;
  for (const c of claims) {
    const errors = validateClaim(c);
    if (errors.length) {
      allValid = false;
      fail(`${c.id || '<no id>'}: ${errors.join('; ')}`);
    }
  }
  if (!allValid) return;

  if (flag('--check')) {
    for (const c of claims) {
      const gone = isUnavailable(c) ? ` (source recorded unavailable on ${c.source_unavailable_observed_on}; not replayable)` : '';
      if ((c.kind || 'bolyra-suite') === 'external-suite') {
        console.log(`${c.id}: registry OK (external-suite; pins verified at replay time)${gone}`);
        continue;
      }
      const pinErr = checkSuitePin(c);
      if (pinErr) fail(`${c.id}: ${pinErr}`);
      else console.log(`${c.id}: registry + suite pin OK${gone}`);
    }
    return;
  }

  const { attempt, unavailable } = partitionForReplay(claims, Boolean(only));
  for (const c of unavailable) {
    console.log(`${c.id}: UNAVAILABLE (source recorded as no longer public on ${c.source_unavailable_observed_on}; not attempted, not reproduced). Retry with --claim ${shellQuote(c.id)}`);
  }
  let ok = 0;
  for (const c of attempt) {
    try {
      const k = kindOf(c);
      const replay = k === 'external-suite' ? replayExternalSuite
        : k === 'bolyra-suite-verifier' ? replayVerifierClaim
        : replayClaim;
      if (replay(c, flag('--keep'))) ok += 1;
    } catch (e) {
      fail(`${c.id}: ${e.message}`);
    }
  }
  const summary = replaySummary(ok, attempt.length, unavailable.length);
  console.log(`\n${summary.line}`);
  if (summary.exitCode) process.exitCode = summary.exitCode;
}

module.exports = { validateRunnerOutput, validateClaim, replayVerifierClaim, validateExternalSuiteOutput, shellQuote, kindOf, KINDS, REPO_RE, isUnavailable, partitionForReplay, replaySummary };

if (require.main === module) main();
