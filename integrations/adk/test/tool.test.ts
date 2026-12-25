// Regression tests for approvedTool through the real ADK confirmation path. Each test asserts the
// number of actual dispatches, the arguments dispatched, and the refusal code. An ADK error event
// or a tool exception is never read as a block: `world.errors` must stay empty unless the test is
// about an error.
import assert from 'node:assert/strict';
import { constants as bufferConstants } from 'node:buffer';
import { describe, it } from 'node:test';
import type { ConsumeFn, ReceiptSignerConfig } from '@bolyra/receipts';
import { z } from 'zod';
import {
  approveConfirmation,
  approvedTool,
  createInMemoryConsume,
  operationIdFor,
  OPERATION_ID_MAX_LENGTH,
} from '../src/index.js';
import {
  APPROVER,
  EXPECTED_SIGNER,
  OUTSIDER,
  REQUESTER,
  answerPart,
  blockedCodes,
  defaultBinding,
  operationFor,
  pauseOn,
  refusalOf,
  toArgs,
} from './runner.js';
import type { Call, Pending, World } from './runner.js';

const CALL_ID = 'fc-1';
const NOW = Date.UTC(2026, 11, 25, 12, 0, 0);
const BASE: Call = { tool: 'delete_records', target: 'records-a', arguments: { ids: ['o-1'] } };
const MORE: Call = { tool: 'delete_records', target: 'records-a', arguments: { ids: ['o-1', 'o-2'] } };

interface SignOptions {
  signer?: ReceiptSignerConfig;
  validForMs?: number;
  binding?: Partial<{ requester: string; audience: string; operationId: string }>;
}
function sign(world: World, pending: Pending, options: SignOptions = {}) {
  return approveConfirmation({
    interrupt: pending.interrupt,
    reviewed: { name: pending.original.name, args: pending.original.args },
    binding: {
      requester: REQUESTER,
      audience: String(pending.original.args.target),
      ...options.binding,
      // Evaluated only when the test did not choose an operation id of its own.
      operationId: options.binding?.operationId ?? operationFor(world, pending),
    },
    signer: options.signer ?? APPROVER,
    approver: 'Synthetic Approver <approver@synthetic.example>',
    source: 'synthetic:test-review',
    now: new Date(NOW),
    ...(options.validForMs === undefined
      ? {}
      : { validity: { kind: 'until' as const, notAfter: new Date(NOW + options.validForMs) } }),
  });
}
const readdress = (pending: Pending, old: { response: unknown }) =>
  answerPart({ id: pending.interrupt.id, name: pending.interrupt.name, response: old.response });

async function paused(call: Call = BASE, options: Parameters<typeof pauseOn>[2] = {}) {
  const result = await pauseOn(call, CALL_ID, options);
  result.world.clockMs = NOW;
  return result;
}

// A refusal counts only if the adapter decided it AND returned it to ADK as a failed tool call.
// An answer ADK ignored, or an SDK error, fails here.
function assertBlocked(world: World, code: string) {
  assert.equal(world.dispatches.length, 0, 'nothing may be dispatched');
  assert.equal(refusalOf(world), code);
  assert.deepEqual(blockedCodes(world), [code]);
  assert.equal(world.toolResponses.length, 1);
  const body = world.toolResponses[0].response;
  assert.deepEqual(Object.keys(body).sort(), ['code', 'detail', 'error', 'status']);
  assert.equal(body.status, 'blocked');
  assert.equal(body.code, code);
  assert.equal(body.error, `not dispatched: ${code}`);
}

describe('approved dispatch', () => {
  it('dispatches once, with the approved arguments, and returns the tool result', async () => {
    const { world, pending } = await paused();
    await world.send([answerPart(sign(world, pending))]);
    assert.deepEqual(world.dispatches, [{ tool: 'delete_records', args: toArgs(BASE) }]);
    assert.deepEqual(world.errors, []);
    assert.deepEqual(world.toolResponses.map((r) => r.response), [{ ok: true, tool: 'delete_records' }]);
    assert.deepEqual(world.decisions.map((d) => d.outcome), ['dispatched']);
    assert.equal(world.decisions[0].operationId, operationFor(world, pending));
  });

  it('survives a JSON round trip of the confirmation response', async () => {
    const { world, pending } = await paused();
    const wire = JSON.parse(JSON.stringify(sign(world, pending)));
    await world.send([{ functionResponse: wire }]);
    assert.equal(world.dispatches.length, 1);
    assert.deepEqual(world.errors, []);
  });

  it('never enters the tool before the confirmation is answered', async () => {
    const { world } = await paused();
    await world.send([{ text: 'continue' }]);
    assert.equal(world.dispatches.length, 0);
    assert.deepEqual(world.decisions, []);
  });
});

describe('refusals', () => {
  it('bare confirmation without a receipt', async () => {
    const { world, pending } = await paused();
    await world.send([answerPart({ id: pending.interrupt.id, name: pending.interrupt.name, response: { confirmed: true } })]);
    assertBlocked(world, 'missing_receipt');
  });

  it('confirmation payload that is not an object', async () => {
    const { world, pending } = await paused();
    await world.send([answerPart({ id: pending.interrupt.id, name: pending.interrupt.name, response: { confirmed: true, payload: 'yes' } })]);
    assertBlocked(world, 'missing_receipt');
  });

  for (const [label, receipt] of [
    ['a string', 'not-a-receipt'],
    ['an empty object', {}],
    ['a receipt with no validity', { id: '0x00', payload: { kind: 'bolyra.approval' }, signature: {} }],
  ] as const) {
    it(`malformed receipt: ${label}`, async () => {
      const { world, pending } = await paused();
      await world.send([
        answerPart({ id: pending.interrupt.id, name: pending.interrupt.name, response: { confirmed: true, payload: { receipt } } }),
      ]);
      assertBlocked(world, 'malformed_receipt');
    });
  }

  it('receipt whose fields were edited after signing', async () => {
    const { world, pending } = await paused();
    const answer = JSON.parse(JSON.stringify(sign(world, pending)));
    answer.response.payload.receipt.payload.binding.audience = 'records-b';
    await world.send([{ functionResponse: answer }]);
    assertBlocked(world, 'signature_invalid');
  });

  it('untrusted signer', async () => {
    const { world, pending } = await paused();
    await world.send([answerPart(sign(world, pending, { signer: OUTSIDER }))]);
    assertBlocked(world, 'untrusted_signer');
  });

  it('arguments changed after approval by a beforeToolCallback', async () => {
    const seen: boolean[] = [];
    const { world, pending } = await paused(BASE, {
      beforeToolCallback: ({ args, context }) => {
        seen.push(Boolean(context?.toolConfirmation));
        if (context?.toolConfirmation) args.ids = ['o-1', 'o-2', 'o-3'];
        return undefined;
      },
    });
    await world.send([answerPart(sign(world, pending))]);
    assert.ok(seen.includes(true), 'the callback must have run on the confirmed pass');
    assertBlocked(world, 'arguments_mismatch');
  });

  it('approval for one call answered on a pause for different arguments', async () => {
    const first = await paused(BASE);
    const approval = sign(first.world, first.pending);
    const second = await paused(MORE, { sessionId: first.world.sessionId });
    await second.world.send([readdress(second.pending, approval)]);
    assertBlocked(second.world, 'arguments_mismatch');
  });

  for (const [label, binding] of [
    ['requester', { requester: 'user:someone-else' }],
    ['audience', { audience: 'records-b' }],
    ['operation', { operationId: 'another-session:fc-1' }],
  ] as const) {
    it(`binding mismatch: ${label}`, async () => {
      const { world, pending } = await paused();
      await world.send([answerPart(sign(world, pending, { binding }))]);
      assertBlocked(world, 'context_mismatch');
    });
  }

  it('approval for another tool', async () => {
    const first = await paused(BASE);
    const approval = sign(first.world, first.pending);
    const other: Call = { tool: 'export_records', target: 'records-a', arguments: { table: 'orders' } };
    const second = await paused(other, { sessionId: first.world.sessionId });
    await second.world.send([readdress(second.pending, approval)]);
    assertBlocked(second.world, 'context_mismatch');
  });
});

describe('single use', () => {
  it('a second pause of the same operation cannot reuse the approval', async () => {
    const consume = createInMemoryConsume();
    const first = await paused(BASE, { consume });
    const approval = sign(first.world, first.pending);
    await first.world.send([answerPart(approval)]);
    assert.equal(first.world.dispatches.length, 1);

    const second = await paused(BASE, { consume, sessionId: first.world.sessionId });
    await second.world.send([readdress(second.pending, approval)]);
    assertBlocked(second.world, 'consume_rejected');
  });

  it('two overlapping uses of one approval dispatch exactly once', async () => {
    const consume = createInMemoryConsume();
    let waiting = 0;
    let release!: () => void;
    const bothArrived = new Promise<void>((resolve) => { release = resolve; });
    let timedOut = false;
    const beforeToolCallback = async ({ context }: { context: any }) => {
      if (!context?.toolConfirmation) return undefined;
      waiting += 1;
      if (waiting === 2) release();
      let timer: NodeJS.Timeout | undefined;
      await Promise.race([
        bothArrived,
        new Promise<void>((resolve) => { timer = setTimeout(() => { timedOut = true; resolve(); }, 5000); }),
      ]);
      clearTimeout(timer);
      return undefined;
    };
    const first = await paused(BASE, { consume, beforeToolCallback });
    const second = await paused(BASE, { consume, beforeToolCallback, sessionId: first.world.sessionId });
    const approval = sign(first.world, first.pending);

    await Promise.all([
      first.world.send([answerPart(approval)]),
      second.world.send([readdress(second.pending, approval)]),
    ]);

    assert.equal(timedOut, false, 'both calls must have been held at the tool at the same time');
    assert.equal(waiting, 2);
    const dispatches = [...first.world.dispatches, ...second.world.dispatches];
    assert.deepEqual(dispatches, [{ tool: 'delete_records', args: toArgs(BASE) }]);
    // Exactly one world won. The other must have decided AND returned a refusal to ADK.
    const [winner, loser] = first.world.dispatches.length === 1 ? [first.world, second.world] : [second.world, first.world];
    assert.deepEqual(winner.decisions.map((d) => d.outcome), ['dispatched']);
    assert.deepEqual(winner.toolResponses.map((r) => r.response), [{ ok: true, tool: 'delete_records' }]);
    assert.deepEqual(winner.errors, []);
    assertBlocked(loser, 'consume_rejected');
  });

  it('a claim store that refuses blocks the call', async () => {
    const { world, pending } = await paused(BASE, { consume: () => false });
    await world.send([answerPart(sign(world, pending))]);
    assertBlocked(world, 'consume_rejected');
  });

  it('a claim store that throws never dispatches', async () => {
    const failing: ConsumeFn = () => { throw new Error('SYNTHETIC_STORE_MESSAGE host=db-7'); };
    const { world, pending } = await paused(BASE, { consume: failing });
    await world.send([answerPart(sign(world, pending))]);
    assertBlocked(world, 'consume_rejected');
    // The store's own error text stays with the operator and never reaches the model.
    assert.doesNotMatch(JSON.stringify(world.toolResponses), /SYNTHETIC_STORE_MESSAGE|db-7/);
    assert.match(String(world.decisions[0].cause), /SYNTHETIC_STORE_MESSAGE/);
  });

  it('refusal text is fixed per code and carries nothing from the receipt', async () => {
    const { world, pending } = await paused();
    await world.send([answerPart(sign(world, pending, { binding: { audience: 'SECRET-TENANT-9' } }))]);
    assertBlocked(world, 'context_mismatch');
    assert.equal(world.toolResponses[0].response.detail, 'the approval is for a different requester, target, tool or operation');
    assert.doesNotMatch(JSON.stringify(world.toolResponses), /SECRET-TENANT-9/);
  });

  it('a claim store that returns a promise never dispatches', async () => {
    const asyncStore = (async () => true) as unknown as ConsumeFn;
    const { world, pending } = await paused(BASE, { consume: asyncStore });
    await world.send([answerPart(sign(world, pending))]);
    assertBlocked(world, 'consume_rejected');
  });

  it('a tool body that throws has still used the approval', async () => {
    const consume = createInMemoryConsume();
    const first = await paused(BASE, { consume, effect: () => { throw new Error('downstream failed'); } });
    const approval = sign(first.world, first.pending);
    await first.world.send([answerPart(approval)]);
    assert.equal(first.world.dispatches.length, 1, 'the body was entered once');
    assert.equal(first.world.errors.length, 1);
    assert.match(first.world.errors[0], /downstream failed/);

    const second = await paused(BASE, { consume, sessionId: first.world.sessionId });
    await second.world.send([readdress(second.pending, approval)]);
    assertBlocked(second.world, 'consume_rejected');
  });
});

describe('validity policy', () => {
  it('the default policy rejects a reusable (until) approval', async () => {
    const { world, pending } = await paused();
    await world.send([answerPart(sign(world, pending, { validForMs: 60_000 }))]);
    assertBlocked(world, 'validity_not_allowed');
  });

  it('the time-limited policy rejects a single-use (once) approval', async () => {
    const { world, pending } = await paused(BASE, { policy: 'time-limited' });
    await world.send([answerPart(sign(world, pending))]);
    assertBlocked(world, 'validity_not_allowed');
  });

  it('the time-limited policy dispatches before expiry and is reusable for the same operation', async () => {
    const first = await paused(BASE, { policy: 'time-limited' });
    const approval = sign(first.world, first.pending, { validForMs: 60_000 });
    first.world.clockMs = NOW + 1_000;
    await first.world.send([answerPart(approval)]);
    assert.equal(first.world.dispatches.length, 1);

    const second = await paused(BASE, { policy: 'time-limited', sessionId: first.world.sessionId });
    second.world.clockMs = NOW + 2_000;
    await second.world.send([readdress(second.pending, approval)]);
    assert.equal(second.world.dispatches.length, 1, 'reusable until it expires: no single-use guarantee');
    assert.deepEqual(second.world.errors, []);
  });

  it('the time-limited policy blocks after expiry', async () => {
    const { world, pending } = await paused(BASE, { policy: 'time-limited' });
    const approval = sign(world, pending, { validForMs: 60_000 });
    world.clockMs = NOW + 61_000;
    await world.send([answerPart(approval)]);
    assertBlocked(world, 'expired');
  });
});

describe('zod parameter schemas', () => {
  it('a schema that leaves values unchanged dispatches', async () => {
    const { world, pending } = await paused(BASE, { parameters: z.object({ target: z.string(), ids: z.array(z.string()) }) });
    await world.send([answerPart(sign(world, pending))]);
    assert.deepEqual(world.dispatches, [{ tool: 'delete_records', args: toArgs(BASE) }]);
    assert.deepEqual(world.errors, []);
  });

  it('a schema that adds a default changes the arguments, so the call is refused', async () => {
    const schema = z.object({ target: z.string(), ids: z.array(z.string()), dryRun: z.boolean().default(false) });
    const { world, pending } = await paused(BASE, { parameters: schema });
    assert.deepEqual(pending.original.args, toArgs(BASE), 'the approver is shown the call without the default');
    await world.send([answerPart(sign(world, pending))]);
    assertBlocked(world, 'arguments_mismatch');
  });
});

describe('binding', () => {
  it('a binding function that throws blocks the call and its message stays with the operator', async () => {
    const { world, pending } = await paused(BASE, { binding: () => { throw new Error('no tenant for secret-account-42'); } });
    await world.send([answerPart(sign(world, pending))]);
    assertBlocked(world, 'binding_failed');
    assert.doesNotMatch(JSON.stringify(world.toolResponses), /secret-account-42/, 'exception text must not reach the model');
    assert.equal(world.decisions[0].cause, 'binding failed: no tenant for secret-account-42');
  });

  it('a binding whose property getter throws blocks the call without leaking the message', async () => {
    const hostile = () => ({
      requester: REQUESTER,
      get audience(): string { throw new Error('GETTER_SECRET tenant=acme-internal'); },
    });
    const { world, pending } = await paused(BASE, { binding: hostile });
    await world.send([answerPart(sign(world, pending))]);
    assertBlocked(world, 'binding_failed');
    assert.doesNotMatch(JSON.stringify(world.toolResponses), /GETTER_SECRET|acme-internal/);
    assert.match(String(world.decisions[0].cause), /GETTER_SECRET/);
  });

  it('a binding that throws something that cannot be turned into text is still a refusal', async () => {
    const hostile = () => ({
      requester: REQUESTER,
      get audience(): string { throw Object.create(null); },
    });
    const { world, pending } = await paused(BASE, { binding: hostile });
    await world.send([answerPart(sign(world, pending))]);
    assertBlocked(world, 'binding_failed');
    assert.match(String(world.decisions[0].cause), /could not be described/);
  });

  it('a binding that throws a value too large to put in a message is still a refusal', async () => {
    const huge = 'x'.repeat(bufferConstants.MAX_STRING_LENGTH);
    const hostile = () => ({
      requester: REQUESTER,
      get audience(): string { throw huge; },
    });
    const { world, pending } = await paused(BASE, { binding: hostile });
    await world.send([answerPart(sign(world, pending))]);
    assertBlocked(world, 'binding_failed');
    assert.ok(String(world.decisions[0].cause).length < 600, 'the diagnostic is bounded');
  });

  it('a binding function that throws a non-error value is a refusal', async () => {
    const { world, pending } = await paused(BASE, { binding: () => { throw 'PLAIN_STRING_SECRET'; } });
    await world.send([answerPart(sign(world, pending))]);
    assertBlocked(world, 'binding_failed');
    assert.doesNotMatch(JSON.stringify(world.toolResponses), /PLAIN_STRING_SECRET/);
  });

  it('a binding whose values change between reads is read once', async () => {
    let reads = 0;
    const shifty = () => ({
      requester: REQUESTER,
      get audience(): string { reads += 1; return reads === 1 ? 'records-a' : 'records-b'; },
    });
    const { world, pending } = await paused(BASE, { binding: shifty });
    await world.send([answerPart(sign(world, pending))]);
    assert.equal(reads, 1);
    assert.deepEqual(world.dispatches, [{ tool: 'delete_records', args: toArgs(BASE) }]);
  });

  it('a binding that does not return an object blocks the call', async () => {
    const { world, pending } = await paused(BASE, { binding: (() => 'user:user-1') as never });
    await world.send([answerPart(sign(world, pending))]);
    assertBlocked(world, 'binding_failed');
  });

  for (const [label, value] of [
    ['an empty requester', { requester: '', audience: 'records-a' }],
    ['a missing audience', { requester: REQUESTER }],
    ['an empty operation id', { requester: REQUESTER, audience: 'records-a', operationId: '' }],
  ] as const) {
    it(`a binding with ${label} blocks the call`, async () => {
      const { world, pending } = await paused(BASE, { binding: () => value as never });
      await world.send([answerPart(sign(world, pending))]);
      assertBlocked(world, 'binding_failed');
    });
  }

  it('the binding function sees frozen arguments and host identifiers', async () => {
    let seen: any;
    const { world, pending } = await paused(BASE, {
      binding: (input) => {
        seen = input;
        return defaultBinding(input);
      },
    });
    await world.send([answerPart(sign(world, pending))]);
    assert.equal(world.dispatches.length, 1);
    assert.deepEqual(seen.args, toArgs(BASE));
    assert.ok(Object.isFrozen(seen.args) && Object.isFrozen(seen.args.ids));
    assert.deepEqual(seen.call, { tool: 'delete_records', userId: 'user-1', sessionId: world.sessionId, functionCallId: CALL_ID });
  });

  it('a custom operation id is honoured on both sides', async () => {
    const custom = 'ticket-4711';
    const { world, pending } = await paused(BASE, { binding: (input) => ({ ...defaultBinding(input), operationId: custom }) });
    await world.send([answerPart(sign(world, pending, { binding: { operationId: custom } }))]);
    assert.equal(world.dispatches.length, 1);
    assert.equal(world.decisions[0].operationId, custom);
  });
});

describe('observability hook', () => {
  it('a throwing onDecision hook changes nothing', async () => {
    const { world, pending } = await paused(BASE, { onDecision: () => { throw new Error('logger down'); } });
    await world.send([answerPart(sign(world, pending))]);
    assert.equal(world.dispatches.length, 1);
    assert.deepEqual(world.errors, []);
  });

  it('an async onDecision hook that rejects changes nothing and leaves no unhandled rejection', async () => {
    const unhandled: unknown[] = [];
    const listener = (reason: unknown) => { unhandled.push(reason); };
    process.on('unhandledRejection', listener);
    try {
      const { world, pending } = await paused(BASE, { onDecision: async () => { throw new Error('async logger down'); } });
      await world.send([answerPart(sign(world, pending))]);
      await new Promise((resolve) => setTimeout(resolve, 20));
      assert.equal(world.dispatches.length, 1);
      assert.deepEqual(world.errors, []);
      assert.deepEqual(unhandled, []);
    } finally {
      process.off('unhandledRejection', listener);
    }
  });

  it('decisions carry no arguments and no receipt', async () => {
    const { world, pending } = await paused();
    await world.send([answerPart(sign(world, pending))]);
    assert.deepEqual(Object.keys(world.decisions[0]).sort(), ['attemptId', 'operationId', 'outcome', 'tool']);
  });
});

describe('construction', () => {
  const base = {
    name: 'delete_records',
    description: 'synthetic',
    expectedSigner: EXPECTED_SIGNER,
    binding: defaultBinding,
    consume: createInMemoryConsume(),
    execute: () => ({ ok: true }),
  };
  it('builds a FunctionTool that always requires confirmation', async () => {
    const tool = approvedTool(base);
    assert.equal(tool.name, 'delete_records');
    assert.equal(await tool.checkRequireConfirmation({}, undefined), true);
  });
  for (const [label, patch, pattern] of [
    ['no name', { name: '' }, /name is required/],
    ['no description', { description: '' }, /description is required/],
    ['no expectedSigner', { expectedSigner: '' }, /expectedSigner is required/],
    ['no binding', { binding: undefined }, /binding must be a function/],
    ['no execute', { execute: undefined }, /execute must be a function/],
    ['single-use without consume', { consume: undefined }, /needs a consume function/],
    ['time-limited with consume', { validityPolicy: 'time-limited' }, /never consumed/],
    ['an unknown policy', { validityPolicy: 'forever' }, /validityPolicy must be/],
  ] as const) {
    it(`rejects ${label}`, () => {
      assert.throws(() => approvedTool({ ...base, ...patch } as never), pattern);
    });
  }
  it('operationIdFor rejects missing identifiers', () => {
    assert.equal(operationIdFor({ sessionId: 's', functionCallId: 'f' }), 's:f');
    // Colons inside an identifier cannot be confused with the separator.
    assert.notEqual(
      operationIdFor({ sessionId: 'a:b', functionCallId: 'c' }),
      operationIdFor({ sessionId: 'a', functionCallId: 'b:c' }),
    );
    assert.equal(operationIdFor({ sessionId: 'a:b', functionCallId: 'c d' }), 'a%3Ab:c%20d');
  });

  it('operationIdFor refuses an id longer than the approval format allows, and never truncates', () => {
    assert.equal(OPERATION_ID_MAX_LENGTH, 256);
    const atLimit = operationIdFor({ sessionId: 's', functionCallId: 'f'.repeat(254) });
    assert.equal(atLimit.length, 256);
    assert.throws(() => operationIdFor({ sessionId: 's', functionCallId: 'f'.repeat(255) }), RangeError);
    // Encoding counts: 85 colons become 255 characters, plus "s:" makes 257.
    assert.throws(() => operationIdFor({ sessionId: 's', functionCallId: ':'.repeat(85) }), /257 characters; the maximum is 256/);
  });

  it('an operation id of exactly 256 characters signs and dispatches; 257 is refused at the tool', async () => {
    const session = 's'.repeat(36);
    const ok = await pauseOn(BASE, 'f'.repeat(219), { sessionId: session }); // 36 + 1 + 219 = 256
    ok.world.clockMs = NOW;
    assert.equal(operationFor(ok.world, ok.pending).length, 256);
    await ok.world.send([answerPart(sign(ok.world, ok.pending))]);
    assert.equal(ok.world.dispatches.length, 1);
    assert.deepEqual(ok.world.errors, []);

    const over = await pauseOn(BASE, 'f'.repeat(220), { sessionId: session }); // 257
    over.world.clockMs = NOW;
    assert.throws(() => operationFor(over.world, over.pending), /257 characters; the maximum is 256/);
    await over.world.send([answerPart(sign(over.world, over.pending, { binding: { operationId: 'chosen-by-approver' } }))]);
    assertBlocked(over.world, 'binding_failed');
    assert.throws(() => operationIdFor({ sessionId: '', functionCallId: 'f' }), /non-empty/);
    assert.throws(() => operationIdFor({ sessionId: 's', functionCallId: undefined as never }), /non-empty/);
  });
});
