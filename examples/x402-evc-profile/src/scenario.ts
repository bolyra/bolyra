/**
 * The three x402 retries the demo runs, and the check that decides PASS/FAIL.
 *
 * Kept apart from the console script so the test can run the same scenario and
 * prove the check fails when a request is denied for the WRONG reason.
 */

import { NonceStore, issueMandate } from '@bolyra/mpp';
import {
  verifyX402EvcAuthorization,
  type X402EvcContext,
  type X402EvcRequirements,
} from '@bolyra/payment-protocols';

const OPERATOR_PRIVATE_KEY = 42n; // demo only — never a real key
export const AUDIENCE = 'api.merchant.example';

export type Decision = Awaited<ReturnType<typeof verifyX402EvcAuthorization>>;

export interface ScenarioResult {
  mandate: Awaited<ReturnType<typeof issueMandate>>;
  allow25: Decision;
  deny500: Decision;
  replay: Decision;
}

/** Seconds each step's x402 challenge stays valid. Negative = already expired. */
export interface ChallengeTtls {
  allow25: number;
  deny500: number;
  replay: number;
}

/** The tier a $500 spend needs; the demo mandate is signed for the small tier only. */
const OVER_CEILING_CAPABILITY = 'mpp:financial:medium';

const DEFAULT_TTLS: ChallengeTtls = { allow25: 300, deny500: 300, replay: 300 };

// x402 v2 vocabulary: network / payTo / atomic-unit string amount (USDC, 6dp).
function requirements(atomicUsdc: string, payTo: string): X402EvcRequirements {
  return {
    network: 'base-sepolia',
    asset: 'USDC',
    amount: atomicUsdc,
    payTo,
    assetDecimals: 6, // the host asserts a 1:1-USD asset explicitly (A2)
  };
}

function challenge(
  atomicUsdc: string,
  nonce: string,
  ttlSeconds: number,
  payTo: string = AUDIENCE,
): X402EvcContext {
  return {
    resource: 'https://api.merchant.example/reports/q3',
    requirements: requirements(atomicUsdc, payTo),
    nonce,
    expiresAt: Math.floor(Date.now() / 1000) + ttlSeconds,
  };
}

/**
 * `deny500PayTo` exists for the test: pointing step 2 at a payee the mandate
 * does not name yields the same 403 `request_mismatch` for a different reason.
 */
export async function runScenario(
  ttls: ChallengeTtls = DEFAULT_TTLS,
  deny500PayTo: string = AUDIENCE,
): Promise<ScenarioResult> {
  // OPERATOR: mint one small-tier spend mandate for this payee.
  const mandate = await issueMandate({
    operatorPrivateKey: OPERATOR_PRIVATE_KEY,
    agentName: 'reports-agent',
    audience: AUDIENCE,
    model: 'demo-model',
    program: 'x402',
    coversAmountUsd: '99',
    expiry: Math.floor(Date.now() / 1000) + 3600,
  });

  const verifier = { kind: 'classical' as const, trustedOperators: [mandate.operatorPublicKey] };
  const nonceStore = new NonceStore();
  const verify = (context: X402EvcContext): Promise<Decision> =>
    verifyX402EvcAuthorization(mandate.presentation, {
      context,
      audience: AUDIENCE,
      verifier,
      nonceStore,
    });

  // [1] $25 within the signed tier → ALLOW.
  const allow25 = await verify(challenge('25000000', 'challenge-1', ttls.allow25));
  // [2] $500 over the signed ceiling → DENY 403 request_mismatch.
  const deny500 = await verify(challenge('500000000', 'challenge-2', ttls.deny500, deny500PayTo));
  // [3] replay the first challenge nonce → DENY 403 nonce_replayed.
  const replay = await verify(challenge('25000000', 'challenge-1', ttls.replay));

  return { mandate, allow25, deny500, replay };
}

/**
 * Every way the run deviates from the expected outcome; empty means PASS.
 *
 * A denial only counts when it carries the expected status AND problem code:
 * "denied" alone would also be true of an expired challenge or an untrusted
 * operator, neither of which exercises the spend ceiling or the replay guard.
 * Step 2 goes one level deeper, because `request_mismatch` is also what a
 * wrong payee returns: the verdict detail must name the capability tier that
 * $500 needs and the signed binding does not grant.
 */
export function checkOutcomes(r: ScenarioResult): string[] {
  const failures: string[] = [];
  if (!r.allow25.allowed || r.allow25.status !== 200) {
    failures.push(
      `[1] expected ALLOW (HTTP 200), got ${describe(r.allow25)}`,
    );
  }
  const step2Denied = expectDenial(failures, '[2]', r.deny500, 'request_mismatch');
  const detail = (r.deny500.verdict as { detail?: { field?: string; capability?: string } }).detail;
  if (
    step2Denied &&
    (detail?.field !== 'granted_capabilities' || detail?.capability !== OVER_CEILING_CAPABILITY)
  ) {
    failures.push(
      `[2] expected the denial to be for exceeding the signed tier ` +
        `(granted_capabilities / ${OVER_CEILING_CAPABILITY}), got detail ${JSON.stringify(detail)}`,
    );
  }
  expectDenial(failures, '[3]', r.replay, 'nonce_replayed');
  return failures;
}

/** Records a failure unless `d` is a 403 with `code`; returns whether it matched. */
function expectDenial(failures: string[], step: string, d: Decision, code: string): boolean {
  const matched = !d.allowed && d.status === 403 && d.problem?.code === code;
  if (!matched) {
    failures.push(`${step} expected DENY (HTTP 403, code ${code}), got ${describe(d)}`);
  }
  return matched;
}

function describe(d: Decision): string {
  const verdict = d.allowed ? 'ALLOW' : 'DENY';
  const code = d.problem?.code ? `, code ${d.problem.code}` : '';
  return `${verdict} (HTTP ${d.status}${code})`;
}
