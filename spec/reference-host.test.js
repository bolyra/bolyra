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
const { spawnSync } = require('child_process');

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
