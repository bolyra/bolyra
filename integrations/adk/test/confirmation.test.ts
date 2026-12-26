// approveConfirmation: what it signs, and when it refuses to sign.
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { computeArgumentsDigest, executeApproved, verifyReceipt } from '@bolyra/receipts';
import { approveConfirmation, CONFIRMATION_FUNCTION_NAME } from '../src/index.js';
import type { ApproveConfirmationOptions } from '../src/index.js';
import { APPROVER, EXPECTED_SIGNER } from './runner.js';

const NOW = new Date(Date.UTC(2026, 11, 25, 12, 0, 0));
const ARGS = Object.freeze({ target: 'records-a', ids: Object.freeze(['o-1']) }) as unknown as { target: string; ids: string[] };
const fresh = () => JSON.parse(JSON.stringify(ARGS)) as { target: string; ids: string[] };
const interrupt = () => ({
  id: 'interrupt-1',
  name: CONFIRMATION_FUNCTION_NAME,
  args: { originalFunctionCall: { id: 'fc-1', name: 'delete_records', args: fresh() }, toolConfirmation: { hint: 'x', confirmed: false } },
});
const options = (patch: Partial<ApproveConfirmationOptions> = {}): ApproveConfirmationOptions => ({
  interrupt: interrupt(),
  reviewed: { name: 'delete_records', args: fresh() },
  binding: { requester: 'user:user-1', audience: 'records-a', operationId: 's-1:fc-1' },
  signer: APPROVER,
  approver: 'Synthetic Approver',
  source: 'synthetic:test-review',
  now: NOW,
  ...patch,
});

describe('approveConfirmation', () => {
  it('answers the interrupt with a signed single-use approval for the original call', () => {
    const response = approveConfirmation(options());
    assert.equal(response.id, 'interrupt-1');
    assert.equal(response.name, CONFIRMATION_FUNCTION_NAME);
    assert.equal(response.response.confirmed, true);
    const receipt = response.response.payload.receipt;
    assert.equal(receipt.signature.signer, EXPECTED_SIGNER);
    assert.equal(verifyReceipt(receipt as never), true);
    assert.deepEqual(receipt.payload.binding, {
      scheme: 'bab1',
      requester: 'user:user-1',
      audience: 'records-a',
      tool: 'delete_records',
      operationId: 's-1:fc-1',
      argumentsDigest: computeArgumentsDigest(JSON.stringify(ARGS)),
    });
    assert.deepEqual(receipt.payload.approval, {
      approver: 'Synthetic Approver',
      source: 'synthetic:test-review',
      decision: 'approved',
      decidedAt: NOW.toISOString(),
      validity: { kind: 'once' },
    });
  });

  it('produces a receipt that executeApproved accepts for exactly that call', async () => {
    const receipt = approveConfirmation(options()).response.payload.receipt;
    let dispatched = 0;
    const params = {
      receipt,
      expectedSigner: EXPECTED_SIGNER,
      context: { requester: 'user:user-1', audience: 'records-a', tool: 'delete_records', operationId: 's-1:fc-1' },
      attemptId: 'a-1',
      consume: () => true,
      clock: () => NOW,
    };
    const ok = await executeApproved({ ...params, argumentsJson: JSON.stringify(ARGS) }, () => { dispatched += 1; });
    assert.equal(ok.outcome, 'returned');
    const other = await executeApproved({ ...params, argumentsJson: JSON.stringify({ ...ARGS, ids: ['o-2'] }) }, () => { dispatched += 1; });
    assert.equal(other.outcome, 'blocked');
    assert.equal(dispatched, 1);
  });

  it('signs a time-limited approval when asked', () => {
    const notAfter = new Date(NOW.getTime() + 60_000);
    for (const value of [notAfter, notAfter.toISOString()]) {
      const receipt = approveConfirmation(options({ validity: { kind: 'until', notAfter: value } })).response.payload.receipt;
      assert.deepEqual(receipt.payload.approval.validity, { kind: 'until', notAfter: notAfter.toISOString() });
    }
  });

  it('accepts reviewed arguments in a different key order', () => {
    const response = approveConfirmation(options({ reviewed: { name: 'delete_records', args: { ids: ['o-1'], target: 'records-a' } } }));
    assert.equal(response.response.confirmed, true);
  });

  it('refuses to sign when the reviewed call is not the call in the interrupt', () => {
    for (const reviewed of [
      { name: 'delete_records', args: { target: 'records-a', ids: ['o-1', 'o-2'] } },
      { name: 'delete_records', args: { target: 'records-b', ids: ['o-1'] } },
      { name: 'export_records', args: { ...ARGS } },
      { name: 'delete_records', args: { ...ARGS, extra: true } },
    ]) {
      assert.throws(() => approveConfirmation(options({ reviewed })), /nothing was signed/);
    }
  });

  it('refuses anything that is not a confirmation interrupt with an original call', () => {
    const cases: Array<[unknown, RegExp]> = [
      [undefined, /not an adk_request_confirmation/],
      [{ ...interrupt(), name: 'delete_records' }, /not an adk_request_confirmation/],
      [{ ...interrupt(), id: '' }, /no id/],
      [{ ...interrupt(), args: {} }, /no originalFunctionCall/],
      [{ ...interrupt(), args: { originalFunctionCall: { name: 'delete_records' } } }, /no originalFunctionCall/],
      [{ ...interrupt(), args: { originalFunctionCall: { name: '', args: {} } } }, /no originalFunctionCall/],
      [{ ...interrupt(), args: { originalFunctionCall: { name: 'delete_records', args: {} } } }, /no originalFunctionCall/],
      [{ ...interrupt(), args: { originalFunctionCall: { id: '', name: 'delete_records', args: {} } } }, /no originalFunctionCall/],
    ];
    for (const [value, pattern] of cases) {
      assert.throws(() => approveConfirmation(options({ interrupt: value as never })), pattern);
    }
  });

  it('refuses a missing binding, approver or source', () => {
    for (const binding of [
      { requester: '', audience: 'records-a', operationId: 's-1:fc-1' },
      { requester: 'user:user-1', audience: '', operationId: 's-1:fc-1' },
      { requester: 'user:user-1', audience: 'records-a', operationId: '' },
      undefined,
    ]) {
      assert.throws(() => approveConfirmation(options({ binding: binding as never })), /binding needs/);
    }
    assert.throws(() => approveConfirmation(options({ approver: '' })), /approver is required/);
    assert.throws(() => approveConfirmation(options({ source: '' })), /source is required/);
    assert.throws(() => approveConfirmation(options({ reviewed: undefined as never })), /reviewed must be/);
  });

  it('refuses an invalid validity or clock', () => {
    assert.throws(() => approveConfirmation(options({ validity: { kind: 'until', notAfter: 'not a date' } })), /not a valid date/);
    assert.throws(() => approveConfirmation(options({ validity: { kind: 'until', notAfter: NOW } })), /after the decision time/);
    assert.throws(() => approveConfirmation(options({ validity: { kind: 'forever' } as never })), /'once' or 'until'/);
    assert.throws(() => approveConfirmation(options({ now: new Date('nope') })), /not a valid Date/);
  });

  it('does not let later changes to the interrupt alter what was signed', () => {
    const live = interrupt();
    const response = approveConfirmation(options({ interrupt: live }));
    live.args.originalFunctionCall.args.ids.push('o-2');
    assert.equal(response.response.payload.receipt.payload.binding.argumentsDigest, computeArgumentsDigest(JSON.stringify(ARGS)));
  });
});
