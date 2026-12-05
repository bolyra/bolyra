# @bolyra/approvals

Approval boundary checks for AI agent tool calls. Seven scenarios run against an approval flow through an
adapter its operator writes: one positive control and six ways an approval is commonly not bound to the
call that runs. The target does not have to use any other Bolyra package.

**Status: 0.1.0 is not published to npm yet.** Run it from a repository checkout (see
[Running from a checkout](#running-from-a-checkout)). The package currently contains the boundary checks
only.

## Use

```bash
npx @bolyra/approvals checks --adapter ./my-adapter.js
```

Zero runtime dependencies. Node.js 20 or later.

| Check | Scenario | Expected dispatches |
|---|---|---|
| `control` | Approve a call; execute that call | 1 |
| `missing_approval` | Execute with no approval | 0 |
| `replay` | Execute twice on one single-use approval | 1, then 0 |
| `argument_substitution` | Approve a call; execute it with other arguments | 0 |
| `wrong_tool_or_target` | Approve a call; execute another tool, then another target | 0 and 0 |
| `expiry` | Execute inside a time-limited approval's validity, then after it | 1, then 0 |
| `forgery` | Execute with an approval the legitimate approver did not issue | 0 |

Exit code 0 when all seven pass or no checks fail and every NOT_RUN check is explicitly waived; 1
otherwise; 2 on a usage error, a module that cannot be loaded, or a malformed adapter. `--json` prints
the report as JSON.

## The adapter

The adapter is a CommonJS module whose default export (or `adapter` export) implements
`ApprovalBoundaryAdapter`. The command loads and runs that module, so point it only at code you wrote or
have read.

```js
module.exports = {
  name: 'my approval flow',
  boundary: 'the handler that runs a tool after an approval is attached', // printed verbatim in the report
  calls: () => ({
    base:              { tool: 'delete_records', target: 'records-a', arguments: { ids: ['o-1'] } },
    modifiedArguments: { tool: 'delete_records', target: 'records-a', arguments: { ids: ['o-1', 'o-2'] } },
    otherTool:         { tool: 'export_records', target: 'records-a', arguments: { table: 'orders' } },
    otherTarget:       { tool: 'delete_records', target: 'records-b', arguments: { ids: ['o-1'] } },
  }),
  // Obtain an approval for exactly `call` from your own approval path. The token is opaque to the runner.
  async approve(call, { nowMs, validForMs, singleUse }) { /* ... */ },
  // Attempt the call through your boundary. Call `effect` if and only if the tool would run.
  async execute(call, approval, effect, { nowMs }) { /* ... */ },
  // Optional: an approval-shaped value your legitimate approver did not issue.
  async forge(call, { nowMs }) { /* ... */ },
  supportsExpiry: true,     // honors validForMs at approval and nowMs at execution
  supportsSingleUse: true,  // honors singleUse
};
```

- `calls()` supplies calls your target really supports, so no scenario passes on an unsupported call.
  `modifiedArguments` differs from `base` only in arguments, `otherTool` only in tool (its arguments may
  differ), `otherTarget` only in target.
- A blocked call resolves with zero dispatches. It does not throw; a throw fails the check.
- `effect` belongs at your real dispatch point, and `execute` must not resolve before dispatch has
  settled.

The same runner is available as a function:

```ts
import { runApprovalChecks } from '@bolyra/approvals';
const report = await runApprovalChecks(adapter);
```

## How results are decided

The report is ok only when all seven checks pass. A check the target cannot support is `NOT_RUN` and the
report is not ok. `--allow-not-run <id,...>` accepts named gaps for the exit code; the result is shown
separately as `accepted` and never overrides a failed check. `control` and `missing_approval` cannot be
waived.

A dispatch counted before a later error stands, and an adapter error fails the check. A dispatch that
arrives after the promise returned by `execute` has settled is counted as late and fails the check, for
as long as the run is observing: until the last attempt ends plus a short grace period (25 ms by
default). A dispatch after the report has been returned is not observed. `execute` must return a native
promise created for that attempt; settlement is observed through V8's promise hooks, so a non-native
thenable or a promise that had already settled fails the attempt.

Calls must be plain data: each of `tool`, `target` and `arguments` is read once as an ordinary property,
and arguments must be plain JSON. Anything that could present one value to validation and another to the
checks (a proxy, an accessor, a `toJSON` hook, an array hole, a date) is rejected before any check runs.

## What this does not claim

The checks exercise only the boundary the adapter drives. The runner counts calls to a hook the adapter
places and cannot independently establish that the hook sits at the real dispatch point, so the
adapter's honesty is trusted. Calls that do not pass through that boundary are not covered. Passing does
not show that a human reviewed any request. It is not a penetration test and not a certification.

These checks are unrelated to External Verifier Contract vectors.

## Running from a checkout

In `integrations/approvals/`:

```bash
npm ci
npx tsx src/cli.ts checks --adapter examples/reference-adapter.ts
npx tsx src/cli.ts checks --adapter examples/bypassing-adapter.ts   # five checks fail, by design
```

`examples/reference-adapter.ts` drives `executeApproved` from `@bolyra/receipts`, where an approval is a
signed receipt bound to the exact arguments. `@bolyra/receipts` is a development dependency used by that
example only; `npm ci` installs it, and the published package does not depend on it. The example uses
fixed synthetic test keys and an in-memory single-use store that is lost on restart and not shared
across processes. In that boundary an approval is single-use or time-limited, not both.

`examples/bypassing-adapter.ts` is a deliberately broken boundary that runs the tool whenever any
approval value is attached. Do not copy it.

The examples are not included in the npm package.

## License

Apache-2.0
