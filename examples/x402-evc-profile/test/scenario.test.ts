import assert from 'node:assert/strict';
import { test } from 'node:test';

import { checkOutcomes, runScenario } from '../src/scenario';

test('the documented scenario passes: allow, request_mismatch, nonce_replayed', async () => {
  const r = await runScenario();
  assert.equal(r.allow25.status, 200);
  assert.equal(r.deny500.problem?.code, 'request_mismatch');
  assert.equal(r.replay.problem?.code, 'nonce_replayed');
  assert.deepEqual(checkOutcomes(r), []);
});

test('a denial for the wrong reason is a FAIL, not a PASS', async () => {
  // Both rejection steps are denied, but only because their challenges expired.
  // Neither the spend ceiling nor the replay guard was exercised.
  const r = await runScenario({ allow25: 300, deny500: -300, replay: -300 });
  assert.equal(r.allow25.allowed, true);
  assert.equal(r.deny500.problem?.code, 'expired');
  assert.equal(r.replay.problem?.code, 'expired');
  const failures = checkOutcomes(r);
  assert.equal(failures.length, 2, `expected two failures, got: ${JSON.stringify(failures)}`);
});

test('request_mismatch for a wrong payee is a FAIL: the spend ceiling was not what refused it', async () => {
  const r = await runScenario(undefined, 'api.other-merchant.example');
  assert.equal(r.deny500.status, 403);
  assert.equal(r.deny500.problem?.code, 'request_mismatch');
  const failures = checkOutcomes(r);
  assert.equal(failures.length, 1, `expected one failure, got: ${JSON.stringify(failures)}`);
  assert.match(failures[0], /exceeding the signed tier/);
});
