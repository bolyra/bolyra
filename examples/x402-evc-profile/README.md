# x402 EVC Authorization-Evidence Profile — demo

The smallest runnable form of `spec/x402-evc-profile-v0.md`: an x402 resource
server checks **who authorized this spend** (gate 1, authorization evidence)
before its payment logic runs. Payment settlement and payee risk (gate 2) are
deliberately out of frame.

| Step | Request | Outcome |
|---|---|---|
| 1 | $25 with a small-tier mandate | **ALLOW** (HTTP 200) |
| 2 | $500 with the same mandate | **DENY** 403, RFC 9457 `problem+json` |
| 3 | $25 replaying step 1's challenge nonce | **DENY** 403 `nonce_replayed` |

```
operator ──issueMandate──▶ bvp/1 presentation
                              │  x-bolyra-authorization
agent ──x402 retry──▶ resource server
                              │  build EVC §2.1 request (+ x402_evc extension)
                              ▼
                    verifier (classical | command | url)
                              │  allow / deny (fail-closed)
                              ▼
              RFC 9457 denial  ·or·  payment logic proceeds
```

## Quick start

```bash
npm install
npm run demo
```

Needs Node `^20.19.0 || ^22.12.0 || >=23.0.0` (the range the published
`@bolyra/payment-protocols` declares). The example installs the **published**
`@bolyra/mpp` and `@bolyra/payment-protocols` from npm at pinned versions, so
it runs from a fresh clone with nothing else in the repo built.

`demo: PASS` means each step returned the expected status **and** denial
code (`request_mismatch` for step 2, `nonce_replayed` for step 3), and that
step 2 was refused for exceeding the signed tier, not merely that two
requests were denied. `npm test` runs the same scenario and also proves that
a denial for the wrong reason (an expired challenge, or a wrong payee that
returns the same `request_mismatch` code) is reported as a FAIL.

No signup, no chain access, no ZK artifacts — the classical verifier runs
in-process. The mandate's EdDSA-Poseidon binding signature over
`{agent_name, project_key, program, model, capabilities, expiry}` is the
load-bearing fact; the profile carries the x402 context
(`resource`/`amount`/`nonce`/`expires_at`/verifier identity) alongside the
signed binding.
When decisions are recorded as receipts, the challenge nonce also becomes
the instance discriminator (`instance.preimage.requestNonce` — profile
spec §4.1): both sides hold it pre-decision, so a third party can
recompute exactly which action instance a decision governed.
