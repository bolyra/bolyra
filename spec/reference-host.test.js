#!/usr/bin/env node
/**
 * Unit tests for spec/reference-host.js that the host_behavior vectors do not
 * cover: the verifier's stdout must be valid UTF-8 (§5.2, "not valid JSON").
 *
 * The public vector `host-deny-binary-garbage-stdout` writes bytes that are not
 * JSON under any decoding. These cases write an otherwise well-formed verdict
 * with an invalid byte sequence inside a string, which a lossy decode turns
 * into U+FFFD and then accepts.
 *
 * Run: node --test spec/reference-host.test.js   (no dependencies)
 */
'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn, spawnSync } = require('child_process');

const HOST = path.join(__dirname, 'reference-host.js');

/** Run the host against a verifier that writes exactly `bytes` to stdout and exits 0. */
function hostDecision(bytes, extraEnv = {}) {
  const script =
    `process.stdin.resume();process.stdin.on('end',()=>` +
    `process.stdout.write(Buffer.from('${bytes.toString('hex')}','hex'),()=>process.exit(0)));`;
  const r = spawnSync(process.execPath, [HOST], {
    input: '{}',
    env: { ...process.env, HUT_VERIFIER_CMD: JSON.stringify([process.execPath, '-e', script]), ...extraEnv },
  });
  assert.strictEqual(r.status, 0);
  return JSON.parse(r.stdout.toString('utf8'));
}

/** `{"verdict":"allow","consume_nonces":[{…,"nonce":"abc<tail>",…}]}` as bytes. */
function allowWithNonceTail(tail) {
  const [head, rest] = JSON.stringify({
    verdict: 'allow',
    consume_nonces: [{ issuer_key: '1:2', nonce: 'abc\u007f', retain_until: 4102444800 }],
  }).split('\u007f');
  return Buffer.concat([Buffer.from(head), Buffer.from(tail), Buffer.from(rest)]);
}

function denyWithMessageTail(tail) {
  const [head, rest] = JSON.stringify({ verdict: 'deny', code: 'expired', message: 'm\u007f' }).split('\u007f');
  return Buffer.concat([Buffer.from(head), Buffer.from(tail), Buffer.from(rest)]);
}

const INVALID = [
  ['a lone continuation byte', [0x80]],
  ['an invalid byte', [0xff]],
  ['a truncated two-byte sequence', [0xc3]],
  ['an overlong encoding', [0xc0, 0xaf]],
  ['an encoded surrogate', [0xed, 0xa0, 0x80]],
];

test('control: a well-formed allow with consume_nonces is allowed', () => {
  assert.deepStrictEqual(hostDecision(allowWithNonceTail([0x64])), { decision: 'allow' });
});

test('control: valid multi-byte text in a string is accepted', () => {
  assert.deepStrictEqual(hostDecision(allowWithNonceTail(Buffer.from('é漢😀'))), { decision: 'allow' });
  assert.deepStrictEqual(hostDecision(denyWithMessageTail(Buffer.from('é漢😀'))), { decision: 'deny', code: 'expired' });
});

for (const [name, bad] of INVALID) {
  test(`allow carrying ${name} in a nonce is unparseable_stdout, not allow`, () => {
    const bytes = allowWithNonceTail(bad);
    // Precondition: a lossy decode yields a parseable verdict.
    assert.strictEqual(JSON.parse(bytes.toString('utf8')).verdict, 'allow');
    assert.deepStrictEqual(hostDecision(bytes), { decision: 'deny', failure_class: 'unparseable_stdout' });
  });

  test(`deny carrying ${name} in its message is unparseable_stdout, not a relayed code`, () => {
    assert.deepStrictEqual(hostDecision(denyWithMessageTail(bad)), {
      decision: 'deny',
      failure_class: 'unparseable_stdout',
    });
  });
}

test('host nonce mode: invalid UTF-8 reserves nothing and records no action', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'evc-host-utf8-'));
  const store = path.join(dir, 'nonces');
  const log = path.join(dir, 'action-log');
  const env = { HUT_NONCE_MODE: 'host', HUT_NONCE_STORE: store, HUT_ACTION_LOG: log };
  try {
    assert.deepStrictEqual(hostDecision(allowWithNonceTail([0xff]), env), {
      decision: 'deny',
      failure_class: 'unparseable_stdout',
    });
    assert.strictEqual(fs.existsSync(store), false);
    assert.strictEqual(fs.existsSync(log), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// --- §6 bounds when a descendant of the verifier holds the stdout pipe ------
//
// A verifier is often a wrapper (a shell script, `npx`, a language launcher)
// whose own child inherits the stdout and stderr pipes. Killing only the
// direct child leaves those pipes open, so a host that waits for the stream to
// close before it decides never applies its timeout or its output bound, and a
// host that hands its own stderr to the verifier keeps its caller waiting.

const HOLD_MS = 20000; // how long a stray descendant keeps the pipes open
const HOST_TIMEOUT_MS = 1000;
const RETURN_WITHIN_MS = 5000; // far above the host timeout, far below HOLD_MS
const DEATH_WITHIN_MS = 2000; // SIGKILL is delivered at once; termination is not instant

/** Node source for a verifier that starts a descendant on its pipes (stdout and stderr unless `holds` says otherwise), then runs `then`. */
function wrapperScript({ detached, descendant, then, holds = ['ignore', 'inherit', 'inherit'] }) {
  return (
    `const g=require('child_process').spawn(process.execPath,['-e',${JSON.stringify(descendant)}],` +
    `{stdio:${JSON.stringify(holds)},detached:${detached}});g.unref();` +
    `require('fs').writeFileSync(process.env.TEST_DESCENDANT_PIDFILE,process.pid+' '+g.pid);` +
    then
  );
}

const QUIET = `setTimeout(()=>{},${HOLD_MS})`;
const HANG = `setInterval(()=>{},1<<30);`;
const ALLOW_THEN_EXIT = (verdict) =>
  `process.stdout.write(${JSON.stringify(JSON.stringify(verdict))},()=>process.exit(0));`;

function isAlive(pid) {
  try { process.kill(pid, 0); return true; } catch (e) { return e.code === 'EPERM'; }
}

/** Wait up to DEATH_WITHIN_MS for `pid` to terminate; report whether it did. */
function diesSoon(pid) {
  const deadline = Date.now() + DEATH_WITHIN_MS;
  while (isAlive(pid)) {
    if (Date.now() >= deadline) return false;
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
  }
  return true;
}

/**
 * Run the host against `script` the way the conformance runner does (stdout
 * and stderr both captured) and hand the outcome to `check`. Always reaps the
 * wrapper and the descendant it started, so a host that fails these cases
 * leaves nothing running.
 */
function runWithDescendant(script, { env = {}, nodeArgs = [] } = {}, check) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'evc-host-desc-'));
  const pidFile = path.join(dir, 'descendant.pid');
  const log = path.join(dir, 'action-log');
  const store = path.join(dir, 'nonces');
  let pids = [];
  try {
    const r = spawnSync(process.execPath, [...nodeArgs, HOST], {
      input: '{}',
      timeout: RETURN_WITHIN_MS,
      killSignal: 'SIGKILL',
      env: {
        ...process.env,
        HUT_VERIFIER_CMD: JSON.stringify([process.execPath, '-e', script]),
        HUT_TIMEOUT_MS: String(HOST_TIMEOUT_MS),
        HUT_ACTION_LOG: log,
        HUT_NONCE_STORE: store,
        TEST_DESCENDANT_PIDFILE: pidFile,
        ...env,
      },
    });
    try {
      pids = fs.readFileSync(pidFile, 'utf8').split(' ').map((n) => parseInt(n, 10));
    } catch (e) { /* the wrapper never started its descendant */ }
    const [wrapper, descendant] = pids;
    assert.ok(Number.isInteger(wrapper) && wrapper > 0, 'the wrapper did not record its pid');
    assert.ok(Number.isInteger(descendant) && descendant > 0, 'the wrapper did not record its descendant');
    assert.ok(!(r.error && r.error.code === 'ETIMEDOUT'), 'host did not return within the bound');
    assert.strictEqual(r.status, 0);
    check({
      decision: JSON.parse(r.stdout.toString('utf8')),
      wrapper,
      descendant,
      acted: fs.existsSync(log),
      reserved: fs.existsSync(store),
    });
  } finally {
    for (const pid of pids) {
      if (Number.isInteger(pid) && pid > 0) { try { process.kill(pid, 'SIGKILL'); } catch (e) { /* already gone */ } }
    }
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const posixOnly = { skip: process.platform === 'win32' && 'process groups are POSIX-only' };
// The asynchronous cases await the host; bound them so a hang fails the test
// instead of stalling the run.
const posixAsync = { ...posixOnly, timeout: 20000 };

test('timeout: a hanging verifier whose descendant holds its pipes is denied and both are killed', posixOnly, () => {
  runWithDescendant(wrapperScript({ detached: false, descendant: QUIET, then: HANG }), {}, (r) => {
    assert.deepStrictEqual(r.decision, { decision: 'deny', failure_class: 'timeout' });
    assert.strictEqual(isAlive(r.wrapper), false, 'the verifier was still running when the host returned');
    assert.ok(diesSoon(r.descendant), 'the descendant outlived the decision');
  });
});

test('timeout: a descendant outside the verifier process group cannot keep the host or its caller waiting', posixOnly, () => {
  runWithDescendant(wrapperScript({ detached: true, descendant: QUIET, then: HANG }), {}, (r) => {
    assert.deepStrictEqual(r.decision, { decision: 'deny', failure_class: 'timeout' });
    assert.strictEqual(isAlive(r.wrapper), false, 'the verifier was still running when the host returned');
  });
});

test('timeout: an allow followed by exit 0 is not accepted while a descendant still holds stdout', posixOnly, () => {
  runWithDescendant(
    wrapperScript({ detached: true, descendant: QUIET, then: ALLOW_THEN_EXIT({ verdict: 'allow' }) }),
    {},
    (r) => {
      assert.deepStrictEqual(r.decision, { decision: 'deny', failure_class: 'timeout' });
      assert.strictEqual(r.acted, false, 'no action may be recorded on a deny');
    },
  );
});

test('timeout: a deny is final even when the host is slow to write it (no reservation, no action)', posixOnly, () => {
  // The verifier has already exited 0 with an allow, so once the host stops
  // reading, the verifier's stdout closes with a complete, valid verdict in
  // hand. Delaying the host's own output keeps it alive long enough to see
  // that close after it has decided to deny.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'evc-host-slow-'));
  const preload = path.join(dir, 'slow-stdout.js');
  fs.writeFileSync(
    preload,
    `const w=process.stdout.write.bind(process.stdout);` +
      `process.stdout.write=(chunk,cb)=>w(chunk,()=>setTimeout(cb,300));`,
  );
  const verdict = {
    verdict: 'allow',
    consume_nonces: [{ issuer_key: '1:2', nonce: 'late', retain_until: 4102444800 }],
  };
  try {
    runWithDescendant(
      wrapperScript({ detached: true, descendant: QUIET, then: ALLOW_THEN_EXIT(verdict) }),
      { env: { HUT_NONCE_MODE: 'host' }, nodeArgs: ['--require', preload] },
      (r) => {
        assert.deepStrictEqual(r.decision, { decision: 'deny', failure_class: 'timeout' });
        assert.strictEqual(r.reserved, false, 'a nonce was reserved after the deny');
        assert.strictEqual(r.acted, false, 'an action was recorded after the deny');
      },
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('a descendant left on stderr alone does not delay or change a finished verdict', posixOnly, () => {
  runWithDescendant(
    wrapperScript({
      detached: true,
      descendant: QUIET,
      holds: ['ignore', 'ignore', 'inherit'],
      then: ALLOW_THEN_EXIT({ verdict: 'allow' }),
    }),
    {},
    (r) => {
      assert.deepStrictEqual(r.decision, { decision: 'allow' });
      assert.strictEqual(r.acted, true);
    },
  );
});

test('a descendant that floods stdout after the verifier exits non-zero is oversize_stdout', posixOnly, () => {
  runWithDescendant(
    wrapperScript({
      detached: true,
      descendant: `setTimeout(()=>{process.stdout.write(Buffer.alloc(4096,0x61));setTimeout(()=>{},${HOLD_MS})},100)`,
      then: `process.exit(1);`,
    }),
    { env: { HUT_MAX_STDOUT_BYTES: '1024', HUT_TIMEOUT_MS: String(HOLD_MS) } },
    (r) => assert.deepStrictEqual(r.decision, { decision: 'deny', failure_class: 'oversize_stdout' }),
  );
});

test('a quiet descendant holding stdout after the verifier exits non-zero is timeout, not nonzero_exit', posixOnly, () => {
  runWithDescendant(
    wrapperScript({ detached: true, descendant: QUIET, then: `process.exit(1);` }),
    {},
    (r) => assert.deepStrictEqual(r.decision, { decision: 'deny', failure_class: 'timeout' }),
  );
});

test('output bound: a flood is denied without waiting for a descendant to release stdout', posixOnly, () => {
  const flood = `process.stdout.write(Buffer.alloc(4096,0x61));` + HANG;
  runWithDescendant(
    wrapperScript({ detached: true, descendant: QUIET, then: flood }),
    { env: { HUT_MAX_STDOUT_BYTES: '1024', HUT_TIMEOUT_MS: String(HOLD_MS) } },
    (r) => {
      assert.deepStrictEqual(r.decision, { decision: 'deny', failure_class: 'oversize_stdout' });
      assert.strictEqual(isAlive(r.wrapper), false, 'the verifier was still running when the host returned');
    },
  );
});

// --- stderr is diagnostics only ---------------------------------------------

/**
 * Start the host without waiting for it. `closeStderr` closes the caller's end
 * of the host's stderr before the verifier starts (the host spawns it only once
 * its stdin ends); `stallStderr` keeps it open and never reads it. Resolves with the host's exit and stdout.
 */
function startHost(script, { env = {}, closeStderr = false, stallStderr = false } = {}) {
  const host = spawn(process.execPath, [HOST], {
    env: { ...process.env, HUT_VERIFIER_CMD: JSON.stringify([process.execPath, '-e', script]), ...env },
  });
  const out = [];
  host.stdout.on('data', (c) => out.push(c));
  if (closeStderr) host.stderr.destroy();
  else if (!stallStderr) host.stderr.resume(); // a stalled reader keeps the pipe open and never reads
  const done = new Promise((resolve) => {
    host.on('close', (code, signal) => resolve({ code, signal, stdout: Buffer.concat(out).toString('utf8') }));
  });
  host.stdin.end('{}');
  return { host, done };
}

/** Resolve with the pid written to `file` once it appears. */
async function pidFrom(file) {
  const deadline = Date.now() + RETURN_WITHIN_MS;
  for (;;) {
    try {
      const pid = parseInt(fs.readFileSync(file, 'utf8'), 10);
      if (Number.isInteger(pid) && pid > 0) return pid;
    } catch (e) { /* not written yet */ }
    assert.ok(Date.now() < deadline, 'the verifier did not record its pid');
    await new Promise((r) => setTimeout(r, 20));
  }
}

const DIAGNOSTICS = `process.stderr.on('error',()=>{});for(let i=0;i<64;i++)process.stderr.write(Buffer.alloc(65536,0x64));`;

for (const [name, opts] of [['closes its stderr reader', { closeStderr: true }], ['never reads stderr', { stallStderr: true }]]) {
  test(`a caller that ${name} still gets the timeout on time, and the verifier is killed`, posixAsync, async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'evc-host-stderr-'));
    const pidFile = path.join(dir, 'verifier.pid');
    let pid = null;
    try {
      const started = Date.now();
      const { done } = startHost(
        `require('fs').writeFileSync(process.env.TEST_VERIFIER_PIDFILE,String(process.pid));` +
          `setTimeout(()=>{${DIAGNOSTICS}},100);` + HANG,
        { ...opts, env: { HUT_TIMEOUT_MS: String(HOST_TIMEOUT_MS), TEST_VERIFIER_PIDFILE: pidFile } },
      );
      pid = await pidFrom(pidFile);
      const r = await done;
      assert.strictEqual(r.code, 0);
      assert.deepStrictEqual(JSON.parse(r.stdout), { decision: 'deny', failure_class: 'timeout' });
      assert.ok(Date.now() - started < RETURN_WITHIN_MS, 'diagnostics delayed the timeout');
      assert.strictEqual(isAlive(pid), false, 'the verifier was still running when the host returned');
    } finally {
      if (pid !== null) { try { process.kill(pid, 'SIGKILL'); } catch (e) { /* already gone */ } }
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
}

test('a caller that stops reading stderr still gets the verdict', posixAsync, async () => {
  const allow = JSON.stringify(JSON.stringify({ verdict: 'allow' }));
  const { done } = startHost(
    `setTimeout(()=>{${DIAGNOSTICS}process.stdout.write(${allow},()=>process.exit(0));},100);`,
    { closeStderr: true },
  );
  const r = await done;
  assert.strictEqual(r.code, 0);
  assert.deepStrictEqual(JSON.parse(r.stdout), { decision: 'allow' });
});

// --- cancelling the host ----------------------------------------------------

for (const sig of ['SIGTERM', 'SIGINT']) {
  test(`${sig} to the host ends the verifier too, and the host still dies by that signal`, posixAsync, async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'evc-host-cancel-'));
    const pidFile = path.join(dir, 'verifier.pid');
    let pid = null;
    try {
      const { host, done } = startHost(
        `require('fs').writeFileSync(process.env.TEST_VERIFIER_PIDFILE,String(process.pid));` + HANG,
        { env: { HUT_TIMEOUT_MS: String(HOLD_MS), TEST_VERIFIER_PIDFILE: pidFile } },
      );
      pid = await pidFrom(pidFile);
      host.kill(sig);
      const r = await done;
      assert.strictEqual(r.signal, sig);
      assert.strictEqual(r.stdout, '', 'a cancelled host must not emit a decision');
      assert.ok(diesSoon(pid), 'the verifier outlived the cancelled host');
    } finally {
      if (pid !== null) { try { process.kill(pid, 'SIGKILL'); } catch (e) { /* already gone */ } }
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
}

// --- a verifier that cannot be started --------------------------------------

test('running out of file descriptors at spawn is a spawn_error deny, never a crash', posixOnly, () => {
  // Node reports EMFILE asynchronously and returns a child with no stdio
  // streams. Which limit is tight enough depends on the platform and the Node
  // version, so sweep a range: below it Node itself cannot start (not the
  // host's doing), above it the verifier runs.
  const allow = JSON.stringify(JSON.stringify({ verdict: 'allow' }));
  const seen = new Set();
  for (let limit = 8; limit <= 40; limit++) {
    const r = spawnSync('/bin/sh', ['-c', `ulimit -n ${limit} && exec "$0" "$1"`, process.execPath, HOST], {
      input: '{}',
      timeout: RETURN_WITHIN_MS,
      killSignal: 'SIGKILL',
      env: {
        ...process.env,
        HUT_VERIFIER_CMD: JSON.stringify([process.execPath, '-e', `process.stdout.write(${allow})`]),
      },
    });
    const stdout = r.stdout.toString('utf8');
    const stderr = r.stderr.toString('utf8');
    assert.ok(!/TypeError/.test(stderr), `limit ${limit}: host crashed: ${stderr.slice(0, 200)}`);
    if (stdout === '') continue; // Node could not start under this limit
    assert.strictEqual(r.status, 0, `limit ${limit}: a host that answers exits 0`);
    const d = JSON.parse(stdout);
    if (d.decision === 'deny') assert.deepStrictEqual(d, { decision: 'deny', failure_class: 'spawn_error' });
    seen.add(d.decision);
  }
  assert.ok(seen.has('deny'), 'no limit in the sweep made the spawn fail; widen the range');
  assert.ok(seen.has('allow'), 'no limit in the sweep let the verifier run; widen the range');
});
