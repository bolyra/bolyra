# @bolyra/mpp

**Verify an agent's delegated spend mandate before accepting an MPP payment credential.**

[MPP](https://mpp.dev) (Machine Payments Protocol) gives machines a payment
interface: Request → 402 Challenge → payment Credential → Verification +
Payment-Receipt. It answers *"did this client pay?"* — deliberately not
*"was this agent authorized to spend?"*. When the paying client is an
autonomous agent rather than its operator, that second question is the missing
precondition. This package adds it as a small authorization middleware for
[mppx](https://github.com/wevm/mppx) servers: the agent presents an
operator-signed Bolyra spend mandate in a request header, and the gate
verifies it — fail-closed — **before the MPP payment flow proceeds**.

How the two protocols compose (without modifying either) is mapped in
[Bolyra as an Authorization Companion to MPP](https://github.com/bolyra/bolyra/blob/main/docs/mpp-authorization-companion.md).
One line: **MPP moves the money; Bolyra proves the mandate.**

> This is a community-built integration. It is not affiliated with, endorsed
> by, or sponsored by the MPP authors, wevm, Tempo, or Stripe.

## Install

```bash
npm install --save-exact @bolyra/mpp@0.8.2 mppx@0.18.0
```

`mppx` is an optional peer dependency — this package never imports it at
runtime; it wraps the method objects you already build with mppx. Since
0.5.0 each `@bolyra/mpp` release pins its peer to **one exact** mppx version,
so an unpinned `npm install @bolyra/mpp mppx` fails with `ERESOLVE`; the
command above avoids it. `--save-exact` keeps npm from saving caret ranges
that would let a later install drift off the supported pair.

**0.8.0 is a breaking release for the peer:** it supports `mppx` exactly
0.18.0 and nothing else. It has not been run against later mppx releases.

Staying on mppx 0.8.13? That pair is `@bolyra/mpp` 0.7.0, and it needs a
`viem` pin as well, because viem releases after 2.57.15 require mppx 0.17+:

```bash
npm install --save-exact @bolyra/mpp@0.7.0 mppx@0.8.13 viem@2.57.15
```

The lifecycle and denial semantics under "Three stages, three hooks" below
describe 0.8.x and do not apply to 0.7.0. 0.7.0 also lacks the stricter
verifier-output and bundle parsing added in 0.8.1 (see the changelog); it
gets no patch release, so strict parsing needs 0.8.x with mppx 0.18.0:
0.8.1 for verifier output, expiry and field elements, and 0.8.2 for strict
UTF-8 in the base64url bundle form.

**Do not override the peer pin** (`--force`, `--legacy-peer-deps`, or an
`overrides` entry). mppx added `validate` and `broadcast` server hooks in
0.8.14, and `@bolyra/mpp` 0.7.0 does not wrap them. Against a newer mppx,
0.7.0 still denies at the HTTP preflight stage before a protected action,
but standalone credential calls can proceed without a Bolyra authorization
decision. Nothing checks the pairing at runtime. The supported pairs
(0.8.x with mppx 0.18.0, 0.7.0 with mppx 0.8.13) are unaffected.

### Supported versions

| | Version |
|---|---|
| `@bolyra/mpp` 0.8.x (current: 0.8.2) | `mppx` exactly 0.18.0 |
| `@bolyra/mpp` 0.7.0 | `mppx` exactly 0.8.13, with `viem` `>=2.54.0 <=2.57.15` |
| `@bolyra/cli` | 0.10.0 depends on `@bolyra/mpp` `^0.7.0`; 0.9.0 depended on `^0.4.0`. Neither range includes 0.8.x. |
| Node | `>=20` (`engines`; 18 dropped in 0.7.0); CI runs Node 20, release validation Node 22; Node 24 is exercised only locally |

### Spend mandates authorize a TIER, not an amount

`issueMandate` takes either `tier` or `coversAmountUsd`. The second one selects
the smallest tier that covers the amount, and the credential then authorizes
that whole tier — so `coversAmountUsd: 25` authorizes any amount under $100.
Read `authorizedMaxUsd` / `authorizedRange` on the result for the ceiling you
actually got, and prefer `tier` when you want the authorization to equal the
input. (`maxUsd` was removed in 0.6.0; it named a ceiling it never enforced.)

Nothing accumulates across requests: a mandate bounds each request, not a
running total. A succession of separately-permitted $99 charges is not capped
at $99.

### Replay retention is bounded

A host-mode verifier tells the gate how long to retain each consumed nonce, and
the gate honours that exactly — EVC §3.2 makes it an obligation, so the store
never silently retains for less. Bolyra's own verifiers now bound what they ask
for to 30 days, which is what keeps a long-lived credential from turning the
replay store into an unbounded structure.

The tradeoff, stated: once a reservation ages out, the same unmodified
presentation is accepted again and reserves afresh, repeatedly until the
credential expires. If you need protection for the credential's whole life,
issue credentials that expire inside the retention window.

Set `maxRetentionSeconds` to refuse a verifier's requirement you do not want to
honour; it fails closed rather than pretending. At `maxEntries` the store
refuses new reservations and the gate denies `internal_error` rather than
evicting a live reservation.

## Quickstart

See it run first — one command, nothing else to install:

```bash
npx @bolyra/mpp demo
```

Under two minutes, fully in-process: an operator issues a small-tier spend
mandate (`issueMandate`), an agent presents it to a route gated by
`bolyraGate`, a $25 spend **allows**, a $500 spend **denies** with the RFC
9457 problem body before any payment logic runs, a mandate-less request
**denies**, and the ES256K-signed authorization receipt is verified. The
verification path is the real shipped code; only the route is a clearly
labeled stub standing in for an mppx method (for the same flow against real
mppx, see [`examples/mandate-demo`](./examples/mandate-demo)).

This snippet shows the integration shape (placeholders like `secretKey` and the
operator pubkeys are yours to fill in); for a copy-paste-runnable version with
a mock agent and real values, see [`examples/mandate-demo`](./examples/mandate-demo).
The adapter wraps `Method.Server` *before* it is passed to `Mppx.create()`, so
the gate is installed on the method itself rather than in framework
middleware. The tested path is the plain Fetch `Request` handler below; mppx's
framework adapters (Express, Hono, Elysia, Next.js) receive the same wrapped
method but are not separately validated by this package's tests:

```ts
import { Mppx, tempo } from 'mppx/server'
import { bolyraGate, handleDenials } from '@bolyra/mpp'

// `tempo()` returns its methods as an array; the first is the charge method.
const [tempoCharge] = tempo({
  currency: '0x20c0000000000000000000000000000000000000',
  recipient: '0x742d35Cc6634c0532925a3b844bC9e7595F8fE00',
})

const gatedCharge = bolyraGate(tempoCharge, {
  // The payee identity the operator's mandate must be signed for.
  audience: 'api.merchant.example',
  // In-process classical verification (default, no ZK dependency).
  // Fail-closed: an empty trusted set never means "all operators trusted".
  verifier: {
    kind: 'classical',
    trustedOperators: [{ x: '<operator pubkey x>', y: '<operator pubkey y>' }],
  },
})

const mppx = Mppx.create({ methods: [gatedCharge], secretKey })

// A denial THROWS `BolyraDeniedError` before your handler body runs, so the
// protected action below can only execute on an allow. `handleDenials` turns
// the throw into the RFC 9457 response; without it, the error propagates and
// your framework's error path answers (still no side effect).
export const handler = handleDenials(async (request: Request) => {
  const result = await mppx.charge({ amount: '25' })(request)
  if (result.status === 402) return result.challenge
  // ...the protected action...
  return result.withReceipt(Response.json({ data: '...' }))
})
```

`handleDenials` is for frameworks that consume a *returned* `Response` (Next
App Router, Cloudflare Workers, Hono, Bun). An Express/Node handler must write
to `res`, and a returned `Response` does not complete the request — use mppx's
own Express middleware and `sendDenial(err, res)` in an error middleware:

```ts
import { payment } from 'mppx/express'
import { sendDenial } from '@bolyra/mpp'

app.post('/paid', payment(mppx.charge, { amount: '25' }), (req, res) => {
  // ...the protected action (only reached on an allow + verified payment)...
  res.json({ ok: true })
})

app.use(async (err, req, res, next) => {
  if (await sendDenial(err, res)) return // status + application/problem+json written
  next(err)
})
```

Under `mppx/express` a preflight denial rejects the middleware's promise, and
Express >= 5 forwards async rejections to error middleware (Express 4 needs an
async wrapper).

> **Why it throws.** mppx maps any non-402 `Response` returned from a method
> `preflight` to an outer `{ status: 200, withReceipt }`, so a *returned* denial
> reaches your handler as success and the action runs before the client sees
> the 401/403. 0.5.0 changed the gate to throw. (Breaking for handlers that
> relied on a returned denial; see CHANGELOG.)

The agent carries its mandate presentation (a `bvp/1` bundle, base64url JSON)
in the `X-Bolyra-Authorization` header on every request. A denial is thrown as
`BolyraDeniedError` **before** any challenge is issued or payment logic runs;
`handleDenials` renders it as RFC 9457 Problem Details
(`application/problem+json`) with a stable machine-readable `code`:

```json
{
  "type": "https://bolyra.ai/problems/mpp/scope-exceeded",
  "title": "Spend Exceeds Delegated Tier",
  "status": 403,
  "detail": "required scope exceeds the credential scope",
  "code": "scope_exceeded"
}
```

When the verifier's deny carries `detail.reason` / `detail.credential_id` (the
hosted verifier's registry deny does), they are copied into the body as
`reason` and `credential_id` — e.g. `"reason": "credential_not_active"`.
`reason` is an identifier (`/^[a-z][a-z0-9_]{0,63}$/`, e.g. `tier_2_exceeded`);
free-text validator messages are not surfaced (they stay on
`BolyraDeniedError.verdict.detail` in-process). `credential_id` is copied when
it is a string of at most 256 characters (longer values are dropped, so a
misbehaving verifier cannot reflect a huge value). No other `detail` member reaches
the HTTP body.

On allow, the mppx receipt (and therefore the `Payment-Receipt` header) gains
a `bolyraAuthorization` extension field — tier, amount, verifier kind, and the
ES256K-signed, hash-chained authorization receipt reference — giving the
**approved → paid** audit pair described in the companion note.

### Hooks and discovery (read before combining with method hooks)

- The gate uses `enforce: 'always'` unless you say otherwise: Bolyra runs before your method's `preflight`/`authorize`, including on requests with no Payment credential.
- `enforce: 'payment'` keeps credential-less 402 discovery **only** when the method has **no `authorize` hook** (refused at construction with `BolyraGateConfigError`) and its `preflight` returns nothing or a 402. Any other credential-less outcome fails closed.
- Every hook that runs during ungated discovery must perform **no protected effects**. The gate cannot verify that by inspecting hooks; it is your integration's obligation.
- At request time, nothing inside the gate escapes as an exception **except `BolyraDeniedError`** (internal faults, including a throwing `onReceipt` sink, become a 500 `internal_error` denial thrown the same way — a sink failure denies even an otherwise-valid request). Construction-time validation throws `TypeError`/`BolyraGateConfigError` synchronously; your method's own hooks keep their own error behavior.
- **`onReceipt` is synchronous.** A sink that returns a Promise is treated as a failure and the request is denied (an async sink's rejection could otherwise never fail the decision); do your I/O in a queue the sink hands off to synchronously.
- **`onDecision` is an observer, not a gate.** See "Observing decisions" below; its failures never change authorization.
- **Three stages, three hooks.** mppx methods come in three forms: legacy (one `verify` hook), modern (non-mutating `validate` plus terminal `broadcast`), and broadcast-only. The gate authorizes the request in `preflight`, then guards whichever lifecycle hooks your method supplies; it adds none.
  - *Terminal hooks* (`broadcast`, `verify`): **at most one terminal attempt per authorization decision.** The decision is consumed before the payment rail is awaited, so a repeated or concurrent attempt on the same request denies. This is not exactly-once payment, and nothing rolls back or cancels terminal work that was already admitted.
  - *`validate`*: admitted only as the validation mppx runs immediately before a broadcast, and only with a decision for that request (which it does not consume). A validation failure invalidates the decision. **Standalone validation is denied** — `mppx.validateCredential()` on a gated method rejects; that is this adapter's policy, since no request was authorized. Keeping `validate` non-mutating is your method's obligation; the wrapper does not enforce it.
  - *Standalone credential APIs*: on a gated method, `mppx.broadcastCredential()` and `verifyCredential()` (and the lower-level `Method.broadcastCredential` helper) reject **unless there is a matching, unconsumed decision** for the `capturedRequest` the caller supplies — that is, the identical snapshot object an authorized HTTP request was stashed under and whose terminal hook has not yet run. A fresh or merely look-alike `capturedRequest`, or none, rejects. Standalone *validation* (`mppx.validateCredential()`, `Method.validateCredential`) is different: it is denied unconditionally by policy, decision or not. The guarantee covers entry to the guarded hooks: mppx may still run the method's `request` hook while preparing a standalone call.
- **Where a denial surfaces depends on the stage.** A `preflight` denial propagates out of `mppx.charge(...)(request)` (this is what `handleDenials` catches). A denial thrown from a lifecycle hook — a missing or already-consumed decision — is caught by mppx itself and logged as `mppx: internal verification error`; mppx reports status 402 to your handler (so the protected action does not run) and the response it built is its own HTTP 500 "Internal Payment Error" problem with a fresh challenge attached. The Bolyra Problem Details are not recoverable there. From a standalone credential API the same denial rejects that call. All of these are fail-closed.
- **Not every success passes a terminal hook.** A method `authorize` hook or the method's own `preflight` can complete a request without one; receipt enrichment and decision consumption apply only when a terminal hook runs.
- **mppx hooks the gate does not guard.** `canOffer` can run before `preflight` (no protected effects there). `onPaymentSuccess` runs after a successful terminal hook and receives the enriched receipt, but mppx swallows its failures, so it cannot enforce authorization. mppx 0.18 rejects payment-stage identity on a method that has a `preflight` hook, so a gated method cannot use it.
- A failed terminal hook is not retryable against the same captured request: the decision is consumed one-use; the client re-runs the request **with a fresh presentation** (a fresh authorization decision; in host-nonce mode the original presentation's nonce was already reserved on the allow, so re-sending it would deny `nonce_replayed`).
- **One bundle = one presentation.** Issue a fresh presentation per gated HTTP attempt — including the payment retry after a 402 challenge under `enforce: 'always'`, because the discovery attempt already ran the gate and reserved its nullifier; only `enforce: 'payment'` skips the gate on discovery (`issueMandate` / `bolyra mandate issue`; the signer is local and cheap) — rather than re-sending one. Each issuance mints a fresh random nullifier (`publicSignals[1]`); a hosted verifier hands that nullifier back for the gate to reserve before acting, so the same bundle presented twice denies `nonce_replayed` while a re-issued one does not — for as long as the reservation is live and both presentations reach the same nonce store (see "Replay retention is bounded"). Classical-mode replay protection is **cooperative**: the nullifier is host-reserved, not proof-bound — an in-process `{ kind: 'classical' }` verifier reserves nothing (see "What is and isn't checked").
- Tested scope: single-method HTTP `Request` charge handlers at mppx 0.18.0, across the legacy, modern and broadcast-only method forms, driven through real mppx dispatch with stub payment methods. Live-rail settlement, framework adapters other than the plain `Request` handler, `compose` intents, non-`Request` transports, and per-item streaming authorization are not established.

### Issuing the mandate (operator side)

The presentation the agent carries is minted by the operator with the Bolyra
CLI — [`bolyra mandate issue`](../cli#issue-a-spend-mandate-bolyra-mandate-issue)
— not hand-assembled. The operator signs a request binding for one agent, one
audience, and one financial tier, and the CLI prints the exact `bvp/1`
presentation this gate verifies:

```bash
bolyra key generate --out operator.key         # one-time: the operator key
bolyra mandate issue \
  --operator-key operator.key \
  --agent shopper-bot \
  --audience api.merchant.example \
  --model opus-4.1 \
  --tier small \
  --expiry 30d
# stdout: the base64url bvp/1 presentation → the X-Bolyra-Authorization header.
# stderr: a summary + the operator public key to list in `trustedOperators` above.
```

A relative `--expiry 30d` is recomputed from the clock on every issue, in whole
seconds, and `expiry` is signed, so runs in different seconds mint distinct
bindings (two runs inside the same second compute the same `expiry`). Against a
hosted verifier's credential registry a new binding is a new `credential_id` to
register; pass
an absolute Unix timestamp to re-issue the same binding — see
[Renewal](../../pilot/INTEGRATION.md#renewal).

The operator public key printed on stderr is exactly what you configure as a
`trustedOperators` entry in the gate. **This is issuance, not key management or
a wallet:** the operator key is one you already hold; `bolyra mandate issue`
never generates, stores, or rotates keys, holds funds, or settles payments — it
signs one standing spend mandate. `@bolyra/mpp`'s test fixtures mint through the
same issuance path (`issueMandate`), so there is one code path, not two.

The mandate is standing; the **presentation is one-shot** while its reservation
is live in the nonce store the gate uses. Every issuance carries a fresh random
nullifier, and a hosted verifier has the gate reserve it on allow, so mint a new
presentation for each action instead of re-sending one (the signer is local;
issuing is cheap). See "Hooks and discovery" above and "Replay retention is
bounded".

In classical mode the operator signature binds the request binding
(`{agent, audience, program, model, capabilities, expiry}` — binding v2), so both
the **spend ceiling** (signed capability tier) and the **time bound** (`expiry`,
pinned equal to the credential expiry) are tamper-evident: a presenter can no
longer re-anchor a later expiry on an issued mandate. The `permission_bitmask`
remains a self-asserted consistency field; sound bitmask enforcement still needs
the zk-class verifier. See "What is and isn't checked" below.

## Amount → tier mapping

The route's `amount` is resolved to USD and mapped to the cumulative
financial-tier bits of `@bolyra/sdk`'s Permission model. Comparison is
exact-decimal (never float); boundaries are strict:

| Route amount (USD) | Required capability | Permission bits |
|---|---|---|
| `< 100` | `mpp:financial:small` | `FINANCIAL_SMALL` |
| `100 … < 10,000` | `mpp:financial:medium` | `FINANCIAL_SMALL + FINANCIAL_MEDIUM` |
| `>= 10,000` | `mpp:financial:unlimited` | all three financial bits |

An operator delegating up to the medium tier signs the binding with
`capabilities: ["mpp:financial:small", "mpp:financial:medium"]` — higher tiers
list the lower ones, mirroring the cumulative bit encoding. By default
`amount` is read as a decimal USD string (the `mppx.charge({ amount: '1' })`
convention); pass `amountToUsd` when your route prices in token base units or
another currency. Unresolvable amounts fail closed.

## Configuration

| Option | Type | Default | Notes |
|---|---|---|---|
| `audience` | `string` | required | Byte-literal match against the mandate's signed `project_key` (payee binding). Must be a stable machine identifier — printable ASCII excluding space, 1..256 chars (receipt instance binding §3.1.1); display names are rejected at construction |
| `verifier` | `VerifierConfig` | required | `classical` (in-process), `command` (EVC v1 spawn), or `url` (hosted verifier) |
| `verifier.trustedOperators` | `{x, y}[]` | required for `classical` | Decimal-string operator pubkeys; empty set fails closed |
| `program` | `string` | `"mpp"` | Binding `program` discriminator |
| `model` | `string` | echo bundle | Optional model pin; when set, the signed binding must name it |
| `amountToUsd` | `(ctx) => string \| number` | `options.amount` as USD | Resolve route amounts for tier mapping; errors fail closed |
| `enforce` | `"always" \| "payment"` | `"always"` | `"payment"` skips gating on credential-less challenge probes |
| `header` | `string` | `x-bolyra-authorization` | Request header carrying the presentation; `Authorization` is rejected (MPP's payment credential rides it) |
| `nonceStore` | `NonceStoreLike` | in-memory | Reserve-before-act store for host-nonce-mode verifiers; **inject a shared, durable store for multi-instance deployments** |
| `receipts` | `{issuer?, keyId?, privateKey?}` | ephemeral key | ES256K decision receipts; pin a key in production |
| `onDecision` | `(decision: Decision) => void \| Promise<void>` | — | Observer for the gate's final decision, once per gate invocation (see "Observing decisions"). Failures are logged and contained; never affects authorization |
| `onReceipt` | `(receipt) => void` | — | Sink for every signed decision receipt (allow and deny). Receipts carry a signed `instance` block (receipt instance binding v1) whenever the spend facts are resolved; verify with `verifyInstanceBinding` from `@bolyra/receipts` in addition to `verifyReceipt` |
| `now` | `() => number` | `Date.now`-derived | Clock override (unix **seconds**). Tests only. Mutually exclusive with `nowMs`; receipts built from it carry `.000Z` decision timestamps |
| `nowMs` | `() => number` | `Date.now` | Clock override (epoch **milliseconds**). Tests only. Mutually exclusive with `now`; drives both the verifier clock and the ms-precision `decisionAt` in the receipt instance block |

Related exports: `buildDecisionInstance(facts)` builds the signed instance block from `DecisionInstanceFacts` — the pure spec-§3 preimage facts (`audience`/`program`/`capabilities`/`amountUsd`/`decisionAt`/`requestNonce?`); derive them from resolved receipt facts with `instanceFactsFrom(receiptFacts)`. Hosts emitting their own receipts — e.g. x402 EVC profile hosts — set `requestNonce` to their pre-decision challenge nonce. `AUDIENCE_IDENTIFIER_PATTERN` is the §3.1.1 audience syntax.

Verifier backends:

```ts
// External Verifier Contract v1 command (zk-class checks, delegation chains).
// `bolyra verify` needs the MPP capability vocabulary mapped to Permission
// bits — write MPP_CAPABILITY_MAP (exported by this package) to a JSON file:
//   { "mpp:financial:small": ["FINANCIAL_SMALL"],
//     "mpp:financial:medium": ["FINANCIAL_SMALL", "FINANCIAL_MEDIUM"],
//     "mpp:financial:unlimited": ["FINANCIAL_SMALL", "FINANCIAL_MEDIUM", "FINANCIAL_UNLIMITED"] }
verifier: {
  kind: 'command',
  command: 'bolyra',
  args: ['verify', '--roots', 'roots.json', '--capability-map', 'mpp-capabilities.json'],
}

// Hosted verifier endpoint (e.g. the Bolyra hosted-verify preview):
verifier: { kind: 'url', url: 'https://…/v1/verify', token: process.env.BOLYRA_VERIFY_TOKEN }
```

`verifier.url` is the verifier's origin, or a full URL to your verifier's
verify route; only a bare origin is rewritten. `https://verify.example` and
`https://verify.example/` are POSTed to `https://verify.example/v1/verify`
(a query string and fragment are kept). The root check reads the path as you
wrote it, so dot segments (`/..`, `/%2e`, `/custom/..`) are not roots. Any
other path — including `/custom/` with its trailing slash — and any query
string are used byte-for-byte. A `url` that is not an absolute
`scheme://authority` URL, or has leading or trailing whitespace (never
trimmed), is a `TypeError` at `bolyraGate()` construction.
`normalizeVerifierUrl(url)` is exported as a helper for pre-validating a
configured URL: it returns the exact endpoint the gate will POST to, or
throws `TypeError`.

To call a hosted verifier directly, `callUrlVerifierWithEvidence(config,
request)` returns `{ verdict, status?, credentialId?, receipt? }`: the same
fail-closed verdict as `callUrlVerifier` (which still returns only the
verdict), the verifier's HTTP `status` (absent when no response arrived), and
the raw `x-bolyra-credential-id` / `x-bolyra-receipt` response headers
(absent when not sent; not decoded, not verified, and unbounded: the 256-character
cap applies only to `Decision.credentialId` and the HTTP error body). The same URL
rule applies.

Both external modes speak the
[External Verifier Contract v1](https://github.com/bolyra/bolyra/blob/main/spec/external-verifier-contract-v1.md)
(one JSON request in, one fail-closed verdict out) and implement the host
obligations: 10s default timeout, stdout/response-body caps (1 MiB), strict
single-object closed-schema verdict parsing (unknown members and unrecognized
`kind` values reject), and reserve-before-act nonce handling. **Every**
verifier failure class — timeout, crash, garbage output, unreachable
endpoint, oversized response — denies with `internal_error`; a broken
verifier is never an allow.

### Observing decisions (`onDecision`)

```ts
bolyraGate(method, {
  audience, verifier,
  onDecision: (d) => {
    if (d.outcome === 'deny') metrics.deny(d.code, d.status, d.reason)
    else metrics.allow(d.credentialId)
  },
})
```

`Decision` is a discriminated union — narrow on `outcome`:
`AllowDecision { outcome: 'allow', credentialId?, receipt?, request }` |
`DenyDecision { outcome: 'deny', code, status, reason?, credentialId?, request }`.

- **deny** — `code` (required) is the final denial code and `status`
  (required) the HTTP status it maps to (`DENY_STATUS[code]`); `reason` comes
  from the verifier's `detail.reason` — `reason` is an identifier; free-text
  validator messages are not surfaced — and `credentialId` from
  `detail.credential_id` when it is a string of at most 256 characters.
- **allow** — no `code` or `status`; with a `url` verifier, `credentialId` and
  `receipt` are the raw `x-bolyra-credential-id` / `x-bolyra-receipt` response
  headers (absent in `classical`/`command` mode; a `credentialId` over 256
  characters is dropped). This `receipt` is the hosted
  verifier's, distinct from the gate's own signed decision receipt
  (`onReceipt`, `bolyraAuthorization.receipt`).
- `request` is the request context the gate built (`agent_name`,
  `project_key`, `program`, `model`, `granted_capabilities`); a copy.

The contract:

- **Exactly once per gate invocation** (one `preflight` run), **after the final
  decision** — after nonce reservation and after the `onReceipt` sink's
  outcome. A sink failure that turns an allow into a 500 is reported as
  `deny` / `internal_error` / 500; a replay as `nonce_replayed` / 403. A
  fault inside the gate's own denial path (e.g. the receipt signer throwing)
  is still exactly one `deny` / `internal_error` / 500 Decision, thrown as
  `BolyraDeniedError`.
- **On allow, the order is: stash the decision → report → your method's own
  `preflight`.** If the method's own preflight throws after an allow
  Decision, the Decision stands (it reports the Bolyra decision, not the
  method's).
- **Observer failures never affect authorization.** A throwing `onDecision`
  getter, a throw, a rejected Promise, or a broken thenable is logged with
  `console.error` (itself guarded) and contained; the verdict and response
  are unchanged and no unhandled rejection is raised. The callback is not
  awaited. Boundary: tampered native Promise internals are outside the
  guarantee — an already-rejected native Promise whose `constructor` getter
  throws leaves its own rejection unhandled (authorization is still
  unaffected).
- **Credential-less discovery under `enforce: 'payment'` produces no
  Decision**, because no Bolyra decision was made. The two credential-less
  refusals in that mode (an `authorize` hook attached after construction, a
  non-402 preflight result) are reported as `deny` / `internal_error`.
- **Under `enforce: 'always'` the 402 discovery request is its own gate
  invocation**, so a 402→pay pair reports two Decisions (the discovery
  `allow`, then the paid request's outcome). An app counting allow events
  counts discovery too; correlate by request if you need per-action counts.
- **The `verify` hook never reports.** Trade-off: a Decision may say `allow`
  and payment can still be refused at the verify hook if the stashed decision
  is missing (see "Where a denial surfaces").

## What is and isn't checked (read this)

The default verifier is **classical** — the same classical pipeline as the
Bolyra hosted-verify preview, run in-process. It does **not** verify
zero-knowledge proofs, so every public signal and credential field in the
bundle is self-asserted. The one cryptographically load-bearing fact is the
operator's EdDSA-Poseidon signature over the request binding. A classical
`allow` means, and only means:

> A configured trusted operator signed a binding authorizing this exact
> `{agent_name, project_key, program, model, capabilities, expiry}`, the request
> matches that signed binding, and the granted capability (the amount's
> financial tier) is a subset of it.

Checked (classical):

- trusted-operator gate (`trustedOperators`; empty set fails closed)
- EdDSA-Poseidon binding signature against that operator key (binding v2 — the
  signed binding includes `expiry`)
- signed `binding.expiry == credential.expiry` (binding v2); an obsolete
  five-field v1 binding is rejected `unsupported_version`
- byte-literal request↔binding match — `project_key` is your `audience`
- granted tier capability ⊆ operator-signed capabilities
- consistency checks on the revealed credential: Poseidon scope anchoring,
  model-hash binding, cumulative permission-bit subset, strict expiry
  (`now == expiry` is expired) over the signature-bound expiry

**Not** checked (classical):

- Groth16 proof verification, Merkle-root inclusion, human-uniqueness, and
  delegation-chain proofs — bundles carrying zk-only slots are **denied**,
  not half-verified; use a zk-class external verifier (`bolyra verify`) via
  `verifier: { kind: 'command', … }` for those
- sound **permission-bitmask** enforcement against a malicious trusted operator:
  the revealed `permission_bitmask` is a self-asserted consistency field (the
  scope commitment is recomputable from public inputs). `expiry`, by contrast,
  IS tamper-evident as of binding v2 — signed and pinned to the credential
  expiry — so a re-anchored expiry no longer verifies. For sound bitmask/scope
  enforcement use the zk-class verifier (`bolyra verify`).
- replay: a spend mandate is a *standing* authorization, reusable within tier
  and expiry by design; per-payment idempotency is MPP's challenge binding.
  Replay protection in classical mode is **cooperative**: the binding
  signature does not cover the nullifier (`publicSignals[1]`), so a presenter
  can rewrite it and re-present. External verifiers in host nonce mode make
  UNMODIFIED re-sends one-shot — the gate reserves their `consume_nonces`
  before acting, and a re-send denies while that reservation is live in the
  same or a shared store — but nothing binds the nullifier to the proof. The default
  reservation store is in-memory and per gate instance: every gate created
  without `nonceStore` gets its own, so it does not survive restarts and is
  not shared between gates, even in one process — inject `nonceStore` for that.
- dynamic pricing: the tier check reads the **route's configured amount** at
  preflight time, before any method `request` hook runs. For standard methods
  mppx pins the economic request fields across calls (stable binding), so the
  configured amount is authoritative; if you build a custom method whose
  request hook changes the amount, make `amountToUsd` resolve the
  authoritative price — the gate cannot see post-hook values.
- `agent_name` and `model` (unless pinned via `model`) are echoed from the
  presented bundle — they identify, they don't restrict. The load-bearing
  host-asserted fields are `audience` and the amount tier.
- payment validity itself — that is mppx's job, which runs after the gate

Scope: HTTP request flows. If mppx's payment verification is somehow reached
without a gate decision for that request (standalone `verifyCredential()`
calls, non-HTTP transports), the wrapped `verify` **fails closed**.

## Example

A self-contained runnable demo — mppx server + this gate, a mock agent with a
delegated small-tier mandate issued by the real `bolyra mandate issue` CLI, an
allowed $25 spend and a denied $500 spend — lives in
[`examples/mandate-demo`](./examples/mandate-demo). It shells out to the CLI, so
build the CLI first:

```bash
cd "$(git rev-parse --show-toplevel)/integrations/mpp-payments"   # in a checkout of this repo
(cd ../cli && npm ci && npm run build)   # once: build the CLI the demo calls
npm ci                                    # once: install and build this package, which the demo links
cd examples/mandate-demo && npm ci && npm run demo
```

## License

Apache-2.0 — see [LICENSE](./LICENSE) and [NOTICE](./NOTICE).
