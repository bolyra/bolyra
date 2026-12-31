import test from 'node:test';
import assert from 'node:assert/strict';
import { executeApproved } from '@bolyra/receipts';
import { fixture } from '../../tools/bundle-config.mjs';
import { loadEngine } from '../lib/engine.mjs';

const { createDemo, REQUIRED_CAPABILITY } = await loadEngine();
const codes = (r) => [r.outcome, r.authorization.status, r.authorization.code ?? null, r.approval.status, r.approval.code ?? null];

test('active authorization and approval: one simulated send of the approved proposal', async () => {
  const demo = createDemo();
  demo.decide('approved');
  const r = await demo.trySend();
  assert.deepEqual(codes(r), ['sent', 'pass', null, 'pass', null]);
  const { outbox, proposal } = demo.view();
  assert.equal(outbox.length, 1);
  assert.deepEqual(outbox[0].proposal, proposal);
  assert.ok(Object.isFrozen(outbox[0].proposal), 'the outbox holds the checked snapshot');
  assert.equal(REQUIRED_CAPABILITY, 'send_message');
});

test('no decision yet: blocked, nothing sent', async () => {
  const demo = createDemo();
  const r = await demo.trySend();
  assert.deepEqual(codes(r), ['blocked', 'pass', null, 'missing', 'no_approval']);
  assert.equal(demo.view().outbox.length, 0);
});

test('manager denies: blocked by the approval check', async () => {
  const demo = createDemo();
  demo.decide('denied');
  assert.deepEqual(codes(await demo.trySend()), ['blocked', 'pass', null, 'fail', 'decision_not_approved']);
  assert.equal(demo.view().outbox.length, 0);
});

test('price edited after approval: the original approval is kept and no longer matches', async () => {
  const demo = createDemo();
  demo.decide('approved');
  const before = demo.view().approval.payloadHash;
  demo.setPrice(1);
  assert.equal(demo.view().approval.payloadHash, before, 'editing does not re-sign');
  assert.deepEqual(codes(await demo.trySend()), ['blocked', 'pass', null, 'fail', 'arguments_mismatch']);
  demo.setPrice(demo.view().approval.approvedProposal.terms.priceUsd);
  assert.deepEqual(codes(await demo.trySend()), ['sent', 'pass', null, 'pass', null], 'restoring the price makes the same approval usable once');
  assert.equal(demo.view().outbox.length, 1);
});

test('approval reused: second send is blocked although authorization passes again', async () => {
  const demo = createDemo();
  demo.decide('approved');
  assert.equal((await demo.trySend()).outcome, 'sent');
  const again = await demo.trySend();
  assert.deepEqual(codes(again), ['blocked', 'pass', null, 'fail', 'consume_rejected']);
  assert.equal(demo.view().outbox.length, 1);
  assert.notEqual(again.authorization.nonce, undefined);
});

test('each attempt makes a fresh authorization presentation', async () => {
  const demo = createDemo();
  demo.decide('approved');
  const a = await demo.trySend();
  const b = await demo.trySend();
  assert.notEqual(a.authorization.nonce, b.authorization.nonce);
});

test('authorization revoked after it worked: stopped first, approval not checked and not used', async () => {
  const demo = createDemo();
  demo.decide('approved');
  assert.equal((await demo.trySend()).outcome, 'sent');
  demo.revoke();
  demo.decide('approved');
  const r = await demo.trySend();
  assert.deepEqual(codes(r), ['blocked', 'fail', 'untrusted_root', 'not_checked', null]);
  assert.equal(r.authorization.reason, 'credential_not_active');
  assert.equal(r.authorization.stoppedBy, 'simulated registry');
  const v = demo.view();
  assert.equal(v.outbox.length, 1);
  assert.equal(v.approval.used, false);
  assert.equal(v.registry.status, 'REVOKED');
});

test('the signature check is real: a tampered authorization is denied by the verifier itself', async () => {
  for (const tamper of ['agent_name', 'signature', 'untrusted_operator']) {
    const demo = createDemo({ tamper });
    demo.decide('approved');
    const r = await demo.trySend();
    assert.equal(r.outcome, 'blocked', tamper);
    assert.equal(r.authorization.status, 'fail', tamper);
    assert.equal(r.authorization.code, {
      agent_name: 'request_mismatch', signature: 'invalid_signature', untrusted_operator: 'untrusted_root',
    }[tamper]);
    assert.equal(r.authorization.stoppedBy, 'verifier', tamper);
    assert.equal(r.approval.status, 'not_checked', tamper);
    assert.equal(demo.view().outbox.length, 0);
  }
});

test('an approval signed by another key is refused', async () => {
  const demo = createDemo();
  demo.decide('approved', { signAs: 'stranger' });
  assert.deepEqual(codes(await demo.trySend()), ['blocked', 'pass', null, 'fail', 'untrusted_signer']);
});

test('an approval given to a different agent is refused', async () => {
  const demo = createDemo();
  demo.decide('approved', { requester: 'agent:some-other-bot' });
  assert.deepEqual(codes(await demo.trySend()), ['blocked', 'pass', null, 'fail', 'context_mismatch']);
});

test('price input is validated and never reaches the proposal unchecked', () => {
  const demo = createDemo();
  for (const bad of [NaN, -1, 1.5, 1e12, '12', null]) assert.equal(demo.setPrice(bad), false);
  assert.equal(demo.setPrice(5200), true);
  assert.equal(demo.view().proposal.terms.priceUsd, 5200);
});

test('reset returns to a clean state with new keys', async () => {
  const demo = createDemo();
  demo.decide('approved');
  await demo.trySend();
  demo.revoke();
  const signer = demo.view().managerAddress;
  demo.reset();
  const v = demo.view();
  assert.deepEqual([v.outbox.length, v.approval, v.registry.status, v.attempts], [0, null, 'ACTIVE', 0]);
  assert.notEqual(v.managerAddress, signer);
});

test('the browser binding and credential ID match the hosted lockfile reference', async () => {
  const { canonicalize, bindingDigest, createDemo, calls } = await loadEngine(true);
  const { binding } = JSON.parse(fixture().bundle);
  const reordered = Object.fromEntries(Object.entries(binding).reverse());
  for (const b of [binding, reordered]) {
    assert.equal(canonicalize(b), '{"agent_name":"research-bot","capabilities":["fetch_inbox","send_message"],"expiry":4102444800,"model":"opus-4.1","program":"crewai","project_key":"/work/acme/research"}');
    assert.equal(bindingDigest(b), 10979983560131116725256011434881315313978402500823865181344237033248996683756n);
  }
  assert.equal(bindingDigest({ ...binding, agent_name: 'Zoë ☃\n"' }), 5119985361146927744989706596256734650604547818304463668881066540626301238005n);
  const demo = createDemo();
  demo.decide('approved');
  const sent = await demo.trySend();
  assert.equal(sent.authorization.credentialId, '7143035c4c5a1320d1be7ba0e0f0641ee8a0bac149eda6073e23e0243110522a');
  assert.equal(calls.presentations.length, 2);
  assert.deepEqual(calls.presentations.at(-1).request.granted_capabilities, ['send_message']);
});

test('a signed time-limited decision cannot substitute for a single-use approval', async () => {
  const { createDemo, knobs } = await loadEngine(true);
  knobs.until = true;
  const demo = createDemo();
  const a = demo.decide('approved');
  assert.equal(a.receipt.payload.approval.validity.kind, 'until');
  assert.deepEqual(codes(await demo.trySend()), ['blocked', 'pass', null, 'fail', 'once_required']);
  assert.equal(demo.view().outbox.length, 0);
});

test('a repeated presentation stops before a new approval can be used', async () => {
  const { createDemo, knobs, calls } = await loadEngine(true);
  const demo = createDemo();
  assert.equal((await demo.trySend()).approval.code, 'no_approval');
  demo.decide('approved');
  knobs.repeat = true;
  assert.deepEqual(codes(await demo.trySend()), ['blocked', 'fail', 'presentation_replayed', 'not_checked', null]);
  assert.equal(calls.approvals, 0);
  assert.equal(demo.view().outbox.length, 0);
});

test('revocation leaves a valid fresh approval identical and untouched', async () => {
  const { createDemo, calls, AUDIENCE, TOOL } = await loadEngine(true);
  const demo = createDemo();
  const fresh = demo.decide('approved');
  const v = demo.view();
  assert.equal(v.registry.status, 'ACTIVE');
  assert.equal(fresh.used, false);
  const positiveControl = await executeApproved({
    receipt: fresh.receipt, expectedSigner: v.managerAddress,
    context: { requester: 'agent:' + v.agent, audience: AUDIENCE, tool: TOOL, operationId: fresh.operationId },
    argumentsJson: JSON.stringify(v.proposal), attemptId: 'control', consume: () => true,
  }, () => {});
  assert.equal(positiveControl.outcome, 'returned');
  demo.revoke();
  const stopped = await demo.trySend();
  assert.equal(stopped.authorization.credentialId, v.registry.credentialId);
  assert.equal(stopped.approval.status, 'not_checked');
  assert.equal(calls.approvals, 0);
  assert.deepEqual(demo.view().approval, fresh);
  assert.equal(demo.view().outbox.length, 0);
});

test('overlapping attempts consume once and a view cannot rewrite the outbox', async () => {
  const demo = createDemo();
  const approved = demo.decide('approved');
  const [first, next] = await Promise.all([demo.trySend(), demo.trySend()]);
  assert.equal(first.outcome, 'sent');
  assert.equal(next.approval.code, 'consume_rejected');
  const box = demo.view().outbox;
  assert.equal(box.length, 1);
  assert.ok(Object.isFrozen(box[0].proposal.terms));
  box[0].operationId = 'edited';
  box[0].proposal = {};
  assert.deepEqual(demo.view().outbox, [{ operationId: approved.operationId, proposal: approved.approvedProposal }]);
});

test('price text must be plain whole dollars before it becomes a number', async () => {
  const { parsePrice, MAX_PRICE } = await loadEngine();
  for (const bad of ['', ' ', '4800.0000000000001', '4799.99999999999999', '1.0000000000000001', '1e-999', '2e3',
    '1/2', '12abc34', '1,5', '1 2 3', '0x10', ' 4800', '4800 ', '04800', '00', '+5', '-1', '1.0', '1.', '.5',
    '1000001', '99999999999999999999', '١٢٣', 'NaN', 'Infinity', 4800, null, undefined]) {
    assert.equal(parsePrice(bad), null, JSON.stringify(bad));
  }
  assert.equal(parsePrice('0'), 0);
  assert.equal(parsePrice('4800'), 4800);
  assert.equal(parsePrice('1000000'), MAX_PRICE);
});

test('the price range includes both ends', () => {
  const demo = createDemo();
  assert.equal(demo.setPrice(1_000_000), true);
  assert.equal(demo.view().proposal.terms.priceUsd, 1_000_000);
  assert.equal(demo.setPrice(1_000_001), false);
  assert.equal(demo.setPrice(0), true);
  assert.equal(demo.view().proposal.terms.priceUsd, 0);
});

test('reset restores the original price', () => {
  const demo = createDemo();
  demo.setPrice(7351);
  demo.reset();
  assert.equal(demo.view().proposal.terms.priceUsd, 4800);
});

test('a valid authorization that was never registered is stopped by the registry', async () => {
  const demo = createDemo({ skipRegistration: true });
  assert.equal(demo.view().registry.status, 'ABSENT');
  demo.decide('approved');
  const r = await demo.trySend();
  assert.deepEqual(codes(r), ['blocked', 'fail', 'untrusted_root', 'not_checked', null]);
  assert.equal(r.authorization.stoppedBy, 'simulated registry');
  assert.equal(demo.view().approval.used, false);
  assert.equal(demo.view().outbox.length, 0);
});

test('an approval given for a different audience or tool is refused', async () => {
  for (const other of [{ audience: 'elsewhere.example' }, { tool: 'send_invoice' }]) {
    const demo = createDemo();
    demo.decide('approved', other);
    assert.deepEqual(codes(await demo.trySend()), ['blocked', 'pass', null, 'fail', 'context_mismatch'], JSON.stringify(other));
    assert.equal(demo.view().outbox.length, 0);
  }
});

test('an allow without a one-time value to reserve stops before the approval', async () => {
  const { createDemo, knobs, calls } = await loadEngine(true);
  const demo = createDemo();
  demo.decide('approved');
  for (const value of [[], undefined]) {
    knobs.nonces = { value };
    assert.deepEqual(codes(await demo.trySend()), ['blocked', 'fail', 'no_nonce_to_reserve', 'not_checked', null]);
  }
  assert.equal(calls.approvals, 0);
  assert.equal(demo.view().outbox.length, 0);
  assert.equal(demo.view().approval.used, false);
});

test('a denial replaced by an approval before any attempt allows one send', async () => {
  const demo = createDemo();
  demo.decide('denied');
  demo.decide('approved');
  assert.deepEqual(codes(await demo.trySend()), ['sent', 'pass', null, 'pass', null]);
  assert.equal(demo.view().outbox.length, 1);
});

test('the signed decision time is the time of the decision, to the second', () => {
  const demo = createDemo();
  const before = Math.floor(Date.now() / 1000) * 1000;
  const a = demo.decide('approved');
  const after = Date.now();
  const decided = Date.parse(a.receipt.payload.approval.decidedAt);
  assert.ok(decided >= before && decided <= after, `${before} <= ${decided} <= ${after}`);
});

test('a send still in flight when the demo is reset cannot touch the new state', async () => {
  const demo = createDemo();
  demo.decide('approved');
  const inFlight = demo.trySend();
  demo.reset();
  await inFlight;
  const v = demo.view();
  assert.deepEqual([v.outbox.length, v.approval, v.attempts], [0, null, 0]);
  demo.decide('approved');
  assert.deepEqual(codes(await demo.trySend()), ['sent', 'pass', null, 'pass', null]);
  assert.equal(demo.view().outbox.length, 1);
});

test('the signed decision time has no fraction of a second', () => {
  const a = createDemo().decide('approved');
  assert.match(a.receipt.payload.approval.decidedAt, /T\d\d:\d\d:\d\d\.000Z$/);
});

test('a send whose approval check finishes after a reset writes nothing into the new state', async () => {
  const { createDemo, knobs } = await loadEngine(true);
  const demo = createDemo();
  demo.decide('approved');
  let open;
  knobs.gate = new Promise((resolve) => { open = resolve; });
  const late = demo.trySend();
  demo.reset();
  knobs.gate = null;
  open();
  assert.equal((await late).outcome, 'sent', 'the old attempt completes against its own state');
  const v = demo.view();
  assert.deepEqual([v.outbox.length, v.approval, v.attempts], [0, null, 0]);
});

test('authorization revoked while the approval check is still running: nothing is sent and the approval stays unused', async () => {
  const { createDemo, knobs } = await loadEngine(true);
  const demo = createDemo();
  demo.decide('approved');
  const registered = demo.view().registry.credentialId;
  assert.match(registered, /^[0-9a-f]{64}$/);
  let open;
  knobs.gate = new Promise((resolve) => { open = resolve; });
  const pending = demo.trySend();
  demo.revoke();
  knobs.gate = null;
  open();
  const r = await pending;
  assert.deepEqual(codes(r), ['blocked', 'fail', 'untrusted_root', 'not_used', null]);
  assert.equal(r.authorization.credentialId, registered, 'the refusal names the authorization that was revoked');
  assert.equal(r.authorization.reason, 'credential_not_active');
  assert.equal(r.authorization.stoppedBy, 'simulated registry');
  const v = demo.view();
  assert.deepEqual([v.outbox.length, v.approval.used, v.registry.status], [0, false, 'REVOKED']);
});
