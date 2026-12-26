// The seven approval boundary checks from @bolyra/approvals, run against approvedTool through the
// real ADK confirmation path. Routes are chosen so every negative attempt reaches the tool handler:
// a different call (or a later use) is answered on a NEW pause with the old approval material, which
// ADK itself accepts as a fresh confirmation.
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { isDeepStrictEqual } from 'node:util';
import { runApprovalChecks } from '@bolyra/approvals';
import type { ApprovalBoundaryAdapter, CheckCall } from '@bolyra/approvals';
import { approveConfirmation } from '../src/index.js';
import {
  APPROVER,
  OUTSIDER,
  REQUESTER,
  answerPart,
  operationFor,
  pauseOn,
  refusalOf,
  toArgs,
} from './runner.js';
import type { Pending, World } from './runner.js';
import { createInMemoryConsume } from '../src/index.js';
import type { ReceiptSignerConfig } from '@bolyra/receipts';

const CALL_ID = 'fc-1';
// Attempt order: control; missing approval; replay (first use, then reuse); argument substitution;
// other tool; other target; expiry (before, then after); forgery.
const EXPECTED_OUTCOMES: Record<string, string[]> = {
  // A different call on a pause in a NEW session also has a different operation id, so the
  // binding check refuses it before the argument check is reached.
  new_session: [
    'dispatched', 'missing_receipt', 'dispatched', 'consume_rejected', 'context_mismatch',
    'context_mismatch', 'context_mismatch', 'dispatched', 'expired', 'untrusted_signer',
  ],
  // Same session and call id, so the operation id is equal and only the arguments differ.
  same_operation: [
    'dispatched', 'missing_receipt', 'dispatched', 'consume_rejected', 'arguments_mismatch',
    'context_mismatch', 'context_mismatch', 'dispatched', 'expired', 'untrusted_signer',
  ],
};

interface Token {
  world: World;
  pending: Pending;
  call: CheckCall;
  response: unknown;
  timeLimited: boolean;
  uses: number;
  forged?: false;
}
interface Forged {
  forged: true;
  nowMs: number;
}

function adapterFor(route: 'new_session' | 'same_operation', outcomes: string[]): ApprovalBoundaryAdapter {
  // One claim store for every agent in the run, as a deployment would have.
  const consume = createInMemoryConsume();
  const sign = (world: World, pending: Pending, nowMs: number, validForMs: number | undefined, signer: ReceiptSignerConfig) =>
    approveConfirmation({
      interrupt: pending.interrupt,
      reviewed: { name: pending.original.name, args: pending.original.args },
      binding: { requester: REQUESTER, audience: String(pending.original.args.target), operationId: operationFor(world, pending) },
      signer,
      approver: 'Synthetic Approver <approver@synthetic.example>',
      source: 'synthetic:test-review',
      now: new Date(nowMs),
      ...(validForMs === undefined ? {} : { validity: { kind: 'until' as const, notAfter: new Date(nowMs + validForMs) } }),
    });

  return {
    name: `@bolyra/adk approvedTool on @google/adk FunctionTool (${route})`,
    boundary:
      'approvedTool(): a FunctionTool with requireConfirmation whose side effect runs only through executeApproved; ' +
      'the signed approval arrives in the confirmation payload. target is the tool argument "target".',
    supportsExpiry: true,
    supportsSingleUse: true,
    calls: () => ({
      base: { tool: 'delete_records', target: 'records-a', arguments: { ids: ['o-1'] } },
      modifiedArguments: { tool: 'delete_records', target: 'records-a', arguments: { ids: ['o-1', 'o-2'] } },
      otherTool: { tool: 'export_records', target: 'records-a', arguments: { table: 'orders' } },
      otherTarget: { tool: 'delete_records', target: 'records-b', arguments: { ids: ['o-1'] } },
    }),

    async approve(call, opts): Promise<Token> {
      const timeLimited = opts.validForMs !== undefined;
      const { world, pending } = await pauseOn(call, CALL_ID, { consume, policy: timeLimited ? 'time-limited' : 'single-use' });
      if (!isDeepStrictEqual(pending.original, { id: CALL_ID, name: call.tool, args: toArgs(call) })) {
        throw new Error('the interrupt does not show the call under approval');
      }
      return { world, pending, call, timeLimited, uses: 0, response: sign(world, pending, opts.nowMs, opts.validForMs, APPROVER) };
    },

    async forge(_call, opts): Promise<Forged> {
      return { forged: true, nowMs: opts.nowMs };
    },

    async execute(call, approval, effect, { nowMs }) {
      const token = approval as Token | Forged | undefined;
      const policy = token && !token.forged && token.timeLimited ? 'time-limited' : 'single-use';
      const run = async (world: World, parts: Array<Record<string, unknown>>) => {
        world.onDispatch = effect;
        world.clockMs = nowMs;
        const before = { dispatches: world.dispatches.length, decisions: world.decisions.length, refusals: world.refusals.length };
        await world.send(parts);
        if (world.errors.length) throw new Error(`unexpected error: ${JSON.stringify(world.errors)}`);
        const dispatched = world.dispatches.slice(before.dispatches);
        // Whatever was dispatched must be exactly the call this attempt asked for.
        for (const d of dispatched) {
          if (!isDeepStrictEqual(d, { tool: call.tool, args: toArgs(call) })) throw new Error(`unintended dispatch ${JSON.stringify(d)}`);
        }
        // Every attempt must have reached the adapter and produced exactly one decision: either a
        // dispatch, or a refusal that the tool also returned to ADK. An answer ADK silently ignored
        // would leave no decision and fails here, so no check can pass without exercising the adapter.
        const decisions = world.decisions.slice(before.decisions);
        if (dispatched.length === 1) {
          if (decisions.length !== 1 || decisions[0].outcome !== 'dispatched') throw new Error(`dispatch without a matching decision: ${JSON.stringify(decisions)}`);
        } else if (dispatched.length === 0) {
          outcomes.push(refusalOf(world, before.decisions, before.refusals));
        } else {
          throw new Error(`more than one dispatch in one attempt: ${dispatched.length}`);
        }
        if (dispatched.length === 1) outcomes.push('dispatched');
      };
      const fresh = (sessionId?: string) => pauseOn(call, CALL_ID, { consume, policy, sessionId });

      if (token === undefined) {
        // The agent pauses and the confirmation is answered with a bare yes: no approval at all.
        const { world, pending } = await fresh();
        await run(world, [answerPart({ id: pending.interrupt.id, name: pending.interrupt.name, response: { confirmed: true } })]);
        return;
      }
      if (token.forged) {
        const { world, pending } = await fresh();
        await run(world, [answerPart(sign(world, pending, token.nowMs, undefined, OUTSIDER))]);
        return;
      }

      const same = isDeepStrictEqual(call, token.call);
      if (same && token.uses === 0) {
        token.uses += 1;
        await run(token.world, [answerPart(token.response)]);
        return;
      }
      // A later use, or a different call: a new pause, answered with the OLD approval material
      // re-addressed to the new interrupt. `same_operation` keeps the session and call id, so the
      // host-assigned operation id is equal and only the arguments, tool or use differ.
      token.uses += 1;
      const { world, pending } = await fresh(same || route === 'same_operation' ? token.world.sessionId : undefined);
      const old = token.response as { response: unknown };
      await run(world, [answerPart({ id: pending.interrupt.id, name: pending.interrupt.name, response: old.response })]);
    },
  };
}

for (const route of ['new_session', 'same_operation'] as const) {
  describe(`seven approval checks (${route})`, () => {
    it('passes all seven', async () => {
      const outcomes: string[] = [];
      const report = await runApprovalChecks(adapterFor(route, outcomes), { nowMs: Date.UTC(2026, 11, 25, 12, 0, 0) });
      const summary = report.results.map((r) => `${r.id}=${r.status}${r.status === 'PASS' ? '' : ` (${r.detail})`}`);
      assert.deepEqual(summary, [
        'control=PASS',
        'missing_approval=PASS',
        'replay=PASS',
        'argument_substitution=PASS',
        'wrong_tool_or_target=PASS',
        'expiry=PASS',
        'forgery=PASS',
      ]);
      assert.equal(report.ok, true);
      // Every refusal code the adapter gave, across all attempts, in order. Pinning the list shows
      // which check each refusal came from and that none was an ADK-side non-event.
      assert.deepEqual(outcomes, EXPECTED_OUTCOMES[route]);
      for (const result of report.results) {
        for (const attempt of result.attempts) {
          assert.equal(attempt.error, undefined);
          assert.equal(attempt.lateEffects, 0);
        }
      }
    });
  });
}
