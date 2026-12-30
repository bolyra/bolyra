# @bolyra/adk

Bolyra signed approvals for ADK TypeScript `FunctionTool`. Tested against `@google/adk` 2.7.0 using a
scripted model and in-memory runner.

A tool built with `approvedTool` runs its side effect only when the confirmation that resumes it carries
a signed approval for the exact call being executed. The approval is checked where the tool runs:

- it was signed by the one approver key the tool is configured to trust;
- it is for these arguments, this tool, this requester, this target and this operation;
- under the default policy, it has not been used before.

Status: alpha, 0.1.0. This is an independent package. It is not a Google product and is not endorsed
by Google.

## What ADK already does, and what this adds

ADK's tool confirmation pauses a tool that has `requireConfirmation`, shows the pending call, and
resumes it only when a confirmation response arrives for that pending call. It does not act on an
answer addressed to a call that is not pending or that was already answered, and it re-checks the
resumed call against the call that was pending. This package relies on all of that and changes none
of it.

What a confirmation response does not carry by itself is evidence of who approved, or a record of
exactly what they approved. Any caller that can submit a response in the session can answer the pause
with `{ confirmed: true }`. This package uses the response's `payload` field to carry a signed
approval, and adds three checks at the point of execution:

| Check | What it compares |
| --- | --- |
| Signer | The approval's signature against the address configured on the tool |
| Arguments | A digest of the arguments the tool is about to run with against the digest that was signed |
| Single use | An atomic claim in a store you provide, made before dispatch |

It also binds the approval to a requester, a target ("audience") and an operation id that the tool
derives by itself from host context.

## Install

```sh
npm install @bolyra/adk @google/adk@2.7.0
```

Node 20 or later. The package is an ES module: `@google/adk` 2.7.0's CommonJS build loads an ESM-only
dependency, which Node 20 cannot `require`. On Node 20, npm prints an engine warning for one of
`@google/adk`'s own dependencies; this package's tests pass on Node 20 and 22.

## Quickstart

From a checkout of this repository, with no model key, account or network access:

```sh
cd integrations/adk
npm install
npm run quickstart
```

It runs one approved refund, then presents the same approval for a larger amount and for a second
use, and shows both being refused. See [`examples/quickstart.mjs`](examples/quickstart.mjs).

## Use

### The tool

```ts
import { approvedTool } from '@bolyra/adk';
import { z } from 'zod';

const refund = approvedTool({
  name: 'refund_order',
  description: 'Refund an amount in cents on one order.',
  parameters: z.object({ order: z.string(), cents: z.number().int().positive() }),
  // The address of the approver key you trust. Configuration, never taken from a receipt.
  expectedSigner: process.env.APPROVER_ADDRESS!,
  // Derived from host context and the arguments being executed.
  binding: ({ args, call }) => ({
    requester: `user:${call.userId}`,
    audience: `order:${args.order}`,
  }),
  // Your durable, shared, atomic claim store. See "Single use" below.
  consume: claimApprovalOnce,
  // Runs only for a verified approval.
  execute: async (snapshot) => payments.refund(snapshot.order, snapshot.cents),
});
```

`approvedTool` returns an ordinary `FunctionTool` with `requireConfirmation` forced on. Add it to an
`LlmAgent` like any other tool.

`execute` receives the verified argument snapshot, the checked context, and ADK's tool context. Use the
snapshot: it is the value that was compared with the approval.

When a call is not dispatched, `execute` is never entered and the tool returns
`{ status: 'blocked', code, detail, error }`. The `error` field makes ADK report it to the model as a
failed tool call. `detail` is fixed text chosen by refusal code. The underlying diagnostic, which can
include exception messages from your `binding` function or claim store and values from the receipt,
is passed only to `onDecision` as `cause` and never to the model.

That applies to refusals. If your own `execute` function throws, the error is rethrown unchanged and
ADK reports it to the model as it does for any tool, so keep secrets out of the errors it throws. Codes include `missing_receipt`, `malformed_receipt`, `untrusted_signer`,
`arguments_mismatch`, `context_mismatch`, `consume_rejected`, `expired`, `validity_not_allowed` and
`binding_failed`.

### The approver

When the agent pauses, ADK emits an `adk_request_confirmation` function call that contains the
original call. Show that call to whoever approves, then sign it on the approver's side:

```ts
import { approveConfirmation, operationIdFor } from '@bolyra/adk';

// Take a detached copy at the moment the call is shown. That copy is what gets approved.
const shown = structuredClone(interrupt.args.originalFunctionCall);

const functionResponse = approveConfirmation({
  interrupt,
  reviewed: { name: shown.name, args: shown.args },
  binding: {
    requester: `user:${userId}`,
    audience: `order:${shown.args.order}`,
    operationId: operationIdFor({ sessionId, functionCallId: shown.id }),
  },
  signer: approverKey, // stays with the approval service
  approver: 'dana@example.com',
  source: 'support-console:refund-review',
});

// Resume the agent with the answer. The run only proceeds as its events are consumed.
const resumed = runner.runAsync({
  userId,
  sessionId,
  newMessage: { role: 'user', parts: [{ functionResponse }] },
});
for await (const event of resumed) {
  // handle events as usual
}
```

`approveConfirmation` signs nothing if `reviewed` differs from the call inside the interrupt.

The three `binding` values must equal what the tool's own `binding` function derives at execution.
By default, the tool uses `operationIdFor`, which combines the session id and the function call id.
The approver must supply the same operation id when signing.

ADK keeps a call id that the model or a caller supplies, so two calls in one session can share an
operation id. A retry with a different call id gets a different default operation id, even if it
requests the same business action.

If your host does not guarantee unique call ids, or if the same action can be attempted more than
once, take the operation id from your own record of that action, such as a refund id your backend
created. Return it from the tool's `binding` function and sign the same value on every attempt.

An operation id can be at most 256 characters. `operationIdFor` percent-encodes both parts and throws
if the result is longer; it never truncates. With unusually long session or call ids, supply a shorter
operation id of your own.

## Single use

The default policy accepts only single-use (`once`) approvals and needs a `consume` function:

```ts
type ConsumeFn = (claim: { signer: string; payloadHash: string; operationId: string }) => boolean;
```

It must be synchronous, return the literal `true` exactly once per `(signer, payloadHash)`, and be
backed by storage that is durable and shared by every process that can run the tool. An
insert-if-absent on a unique key is the usual shape. A function that returns a promise, throws, or
returns anything but `true` blocks the call.

`createInMemoryConsume()` is provided for development and tests only. It forgets every claim on
restart and is not shared between processes.

The claim is made before `execute` runs. If `execute` throws, or the process stops after the claim,
the approval is spent and the action may not have completed. The same claim store prevents a
single-use approval from dispatching twice. A new approval with a different payload hash can still
pass every check for the same action, even if the operation id is unchanged.

Keep your downstream call idempotent. If the downstream service accepts an idempotency key, use a
key that stays the same across attempts at the same action. The default operation id stays the same
only while both the session id and the function call id stay the same. For retries across calls,
use your own stable operation id as described under "The approver" above.

After a failure or timeout, check whether the action completed before issuing another approval.
`onDecision` reports `dispatched` just before `execute` is called. It does not report whether the
action completed.

## Time-limited approvals

```ts
approvedTool({ ..., validityPolicy: 'time-limited' });           // no consume
approveConfirmation({ ..., validity: { kind: 'until', notAfter } });
```

A time-limited approval can be used any number of times for the same arguments and operation until
it expires. It is never consumed, so there is no single-use guarantee. A tool accepts one kind only:
the default policy refuses `until` approvals, and the `time-limited` policy refuses `once` approvals
and refuses to be given a `consume` function.

## What you are responsible for

- **The approver key.** Keep it with the approval service. An agent process that holds the key can
  approve its own calls. The tool needs only the public address.
- **Who the approver is.** The `approver` and `source` strings are recorded in the signed approval as
  the signer's statement. This package does not verify a person's identity, and a valid approval shows
  that the key signed it, not that a particular human reviewed it.
- **The binding.** `requester`, `audience` and the operation id are only as trustworthy as where you
  derive them from. Derive them from your own session and from the arguments being executed.
- **Durable claims and idempotency**, as described above, including an operation id that stays the
  same across attempts and a check of the outcome after a failure or timeout.
- **Argument schemas.** ADK validates arguments at run time only when `parameters` is a zod schema; a
  plain schema object describes the tool to the model and is not enforced. The arguments compared
  with the approval are the ones ADK passes to the tool after that step. A zod schema that changes
  values (defaults, transforms, stripped keys) makes them differ from what the approver saw, and the
  call is then blocked with `arguments_mismatch`.

## Limits

- Tested only against `@google/adk` 2.7.0, with a scripted model and the in-memory runner and session
  service. Other versions, runners, session services, live mode and long-running tools are untested.
  The peer dependency is pinned to that version for this reason.
- It covers `FunctionTool` only. Other tool types and MCP toolsets are not wrapped.
- No telemetry. `onDecision` is an optional local hook for your own logging; it receives the tool
  name, outcome, refusal code, attempt id and operation id, and never arguments or receipts.
- Approval receipts are the format of [`@bolyra/receipts`](../receipts) 0.12.2 (`executeApproved`).

## Development

```sh
npm install
npm run typecheck
npm test          # real LlmAgent + InMemoryRunner with a scripted model
npm run quickstart
npm run pack-check # pack, install into an empty project, run the quickstart there
```

## License

Apache-2.0
