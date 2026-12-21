/**
 * x402 EVC authorization-evidence profile — runnable demo.
 *
 * One operator-signed spend mandate, three x402 retries against a paid route:
 *   [1] $25  → ALLOW  (within the small tier the operator signed)
 *   [2] $500 → DENY 403 request_mismatch (over the signed ceiling)
 *   [3] $25 replayed challenge nonce → DENY 403 nonce_replayed
 *
 * Gate 1 only (authorization evidence). Payment settlement (x402 proper) and
 * payee risk (gate 2) are deliberately out of frame — see
 * spec/x402-evc-profile-v0.md.
 */

import { X402_EVC_AUTHORIZATION_HEADER } from '@bolyra/payment-protocols';

import { checkOutcomes, runScenario, type Decision } from './scenario';

const verdict = (d: Decision): string => `${d.allowed ? 'ALLOW' : 'DENY'} (HTTP ${d.status})`;

async function main(): Promise<void> {
  console.log('x402 EVC authorization-evidence profile demo');
  console.log('(one signed mandate, three x402 retries — gate 1 only)\n');

  const r = await runScenario();

  console.log(`[operator] issued mandate: tier=${r.mandate.tier} payee=${r.mandate.audience}`);
  console.log(`[agent]    presents it in ${X402_EVC_AUTHORIZATION_HEADER}\n`);

  console.log(`[1] $25  → ${verdict(r.allow25)}`);
  console.log(`[2] $500 → ${verdict(r.deny500)}`);
  console.log(`    problem+json: ${JSON.stringify(r.deny500.problem)}`);
  console.log(`[3] $25 (replayed nonce) → ${verdict(r.replay)}`);
  console.log(`    problem+json: ${JSON.stringify(r.replay.problem)}\n`);

  // PASS requires the expected status and denial code at every step, not just
  // "allowed, denied, denied".
  const failures = checkOutcomes(r);
  for (const f of failures) console.error(`  ✗ ${f}`);
  console.log(failures.length === 0 ? 'demo: PASS' : 'demo: FAIL');
  if (failures.length > 0) process.exitCode = 1;
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
