import assert from 'node:assert/strict';
import { test } from 'node:test';

import { ALLOWED, MISSING_PROOF, missingPermission, checkCall } from '../src/checks';

const ok = { jsonrpc: '2.0', id: 2, result: { content: [{ type: 'text', text: '{}' }] } };
const noProof = {
  jsonrpc: '2.0',
  id: 2,
  error: { code: -32000, message: 'Bolyra auth required: missing proof bundle in params._meta.bolyra' },
};
const noWrite = {
  jsonrpc: '2.0',
  id: 3,
  error: {
    code: -32001,
    message: 'Bolyra policy denied: Tool "add_bookmark" requires permissions 10b, agent has 1b',
  },
};

test('the documented outcomes pass', () => {
  assert.equal(checkCall(ALLOWED, ok), null);
  assert.equal(checkCall(MISSING_PROOF, noProof), null);
  assert.equal(checkCall(missingPermission('10b', '1b'), noWrite), null);
});

test('an allowed call where a denial is expected is a failure', () => {
  assert.notEqual(checkCall(MISSING_PROOF, ok), null);
  assert.notEqual(checkCall(missingPermission('10b', '1b'), ok), null);
});

test('a denied call where an allow is expected is a failure', () => {
  assert.notEqual(checkCall(ALLOWED, noProof), null);
});

test('a denial for the wrong reason is a failure', () => {
  // Same -32000 code as "missing proof", but the proof was present and replayed.
  const replayed = {
    jsonrpc: '2.0',
    id: 2,
    error: { code: -32000, message: 'Bolyra auth failed: Nonce already used — proof replay rejected' },
  };
  assert.notEqual(checkCall(MISSING_PROOF, replayed), null);
  // A policy denial, but not for the permission gap the delegation scenario demonstrates.
  assert.notEqual(checkCall(missingPermission('100010b', '1b'), noWrite), null);
  // An auth failure is not a policy denial.
  assert.notEqual(checkCall(missingPermission('10b', '1b'), noProof), null);
});

test('a result that is not real tool output is not an allow', () => {
  const wrap = (result: unknown) => ({ jsonrpc: '2.0', id: 2, result });
  assert.notEqual(checkCall(ALLOWED, wrap(null)), null);
  assert.notEqual(checkCall(ALLOWED, wrap({ error: { code: -32601, message: 'Unknown tool' } })), null);
  assert.notEqual(checkCall(ALLOWED, wrap({ isError: true, content: [{ type: 'text', text: 'boom' }] })), null);
  assert.notEqual(checkCall(ALLOWED, wrap({ content: [] })), null);
});

test('a denial that also carries a result is not a denial', () => {
  assert.notEqual(checkCall(MISSING_PROOF, { ...noProof, result: ok.result }), null);
});
