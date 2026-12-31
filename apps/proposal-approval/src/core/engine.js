/**
 * The demonstration's logic, with no DOM. One fictional action (sending a proposal) is
 * gated by two independent checks, and it runs only when both pass:
 *
 *   1. Authorization. `verifyClassical` from integrations/hosted-verify, unmodified, checks
 *      the operator's signature over the agent's authorization and that the request and the
 *      needed capability fall inside it. Whether that authorization is still active is then
 *      looked up in a registry that is SIMULATED here: a Map in this page. Hosted Verify is
 *      not contacted.
 *   2. Approval. `executeApproved` from the published @bolyra/receipts checks that the pinned
 *      approver signed "approved" for this exact proposal, for the agent the first check
 *      cleared, and that the approval has not been used before.
 *
 * Everything is in memory. Reloading the page clears it.
 */
import { verifyClassical } from '../../../../integrations/hosted-verify/src/verify/core';
import { loadTrustedOperators } from '../../../../integrations/hosted-verify/src/verify/operators';
import { DEFAULT_CAPABILITY_MAP } from '../../../../integrations/hosted-verify/src/verify/capabilities';
import { bindingDigest } from '../../../../integrations/hosted-verify/src/verify/binding';
import { credentialId } from '../../../../integrations/hosted-verify/src/credential-id';
import { createApprovalReceipt, executeApproved } from '@bolyra/receipts';
import { secp256k1 } from '@noble/curves/secp256k1';
import { keccak_256 } from '@noble/hashes/sha3';

/* global __FIXTURE__ */
const FIXTURE = __FIXTURE__;

export const AUDIENCE = 'outbound.advisory.example';
export const TOOL = 'send_proposal';
/** The fixture authorization grants fetch_inbox and send_message; this page treats sending a proposal as needing send_message. */
export const REQUIRED_CAPABILITY = 'send_message';
export const MAX_PRICE = 1_000_000;

/**
 * Reads a price the visitor typed. Only plain digits with no leading zero count, and the text
 * is checked before it becomes a number: converting first would round "4800.0000000000001"
 * to 4800 and hide the fraction. Returns the whole-dollar amount, or null.
 */
export function parsePrice(text) {
  if (typeof text !== 'string' || !/^(0|[1-9][0-9]{0,6})$/.test(text)) return null;
  const value = Number(text);
  return value <= MAX_PRICE ? value : null;
}

const DEFAULT_PROPOSAL = Object.freeze({
  to: 'dana.okafor@northwind-fixtures.example',
  subject: 'Proposal: quarterly reporting clean-up for Northwind Fixtures',
  body:
    'Hi Dana,\n\nBased on the assessment we prepared, we propose a six-week engagement to ' +
    'consolidate your three reporting spreadsheets into one monthly dashboard.\n\n' +
    'Scope: data mapping, one dashboard, two review sessions.\n\nRegards,\nExample Advisory',
  terms: Object.freeze({ priceUsd: 4800, currency: 'USD', validUntil: '2027-01-31', paymentDays: 30 }),
});

const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
const randomBytes = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));
const randomDecimal = () => BigInt('0x' + hex(randomBytes(30))).toString(10);

function newSigner() {
  const secret = secp256k1.utils.randomPrivateKey();
  const pub = secp256k1.getPublicKey(secret, false);
  return { privateKey: '0x' + hex(secret), address: '0x' + hex(keccak_256(pub.slice(1)).slice(-20)) };
}

/**
 * `options.tamper` exists for the unit tests only ('agent_name' | 'signature' |
 * 'untrusted_operator'): it damages the authorization so the tests can show the verifier,
 * not this file, is what refuses it. `options.skipRegistration`, also for the tests only,
 * leaves the valid authorization out of the simulated registry. The page passes neither.
 */
export function createDemo(options = {}) {
  let s;

  function start() {
    const manager = newSigner();
    s = {
      proposal: structuredClone(DEFAULT_PROPOSAL),
      manager,
      stranger: newSigner(),
      trusted: loadTrustedOperators(
        options.tamper === 'untrusted_operator' ? ['1:2'] : FIXTURE.trustedOperators,
      ),
      registry: new Map(), // SIMULATED: credential id -> 'ACTIVE' | 'REVOKED'
      credentialId: null,
      seenNonces: new Set(),
      claims: new Set(),
      approval: null,
      operation: 0,
      attempts: 0,
      outbox: [],
    };
    // Register the fixture authorization as ACTIVE, the way an admin would before first use.
    const first = authorize();
    if (first.verified) {
      s.credentialId = first.credentialId;
      if (!options.skipRegistration) s.registry.set(first.credentialId, 'ACTIVE');
    }
  }

  /** A fresh presentation of the same signed authorization: only the self-asserted one-time value changes. */
  function presentation() {
    const bundle = JSON.parse(FIXTURE.bundle);
    bundle.agent.envelope.publicSignals[1] = randomDecimal();
    if (options.tamper === 'signature') bundle.sig.S = (BigInt(bundle.sig.S) + 1n).toString(10);
    const { agent_name, project_key, program, model } = FIXTURE.request;
    return {
      version: 1,
      bundle: JSON.stringify(bundle),
      request: {
        agent_name: options.tamper === 'agent_name' ? 'some-other-bot' : agent_name,
        project_key, program, model,
        granted_capabilities: [REQUIRED_CAPABILITY],
      },
      now_unix: Math.floor(Date.now() / 1000),
    };
  }

  /** Signature and scope via the real verifier; nothing about the registry yet. */
  function authorize() {
    const result = verifyClassical(presentation(), s.trusted, DEFAULT_CAPABILITY_MAP);
    if (result.verified === undefined || result.verdict.verdict !== 'allow') {
      return { verdict: result.verdict };
    }
    return {
      verdict: result.verdict,
      verified: result.verified,
      credentialId: credentialId(result.verified.operator, bindingDigest(result.verified.binding)),
    };
  }

  function setPrice(value) {
    if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0 || value > MAX_PRICE) return false;
    s.proposal = { ...s.proposal, terms: { ...s.proposal.terms, priceUsd: value } };
    return true;
  }

  /** The visitor, as the manager, signs a decision for the proposal as it is right now. */
  function decide(decision, test = {}) {
    if (decision !== 'approved' && decision !== 'denied') throw new Error('decision must be approved or denied');
    s.operation += 1;
    const operationId = `op-${1000 + s.operation}`;
    const argumentsJson = JSON.stringify(s.proposal);
    const signer = test.signAs === 'stranger' ? s.stranger : s.manager;
    const receipt = createApprovalReceipt(
      {
        binding: {
          requester: test.requester ?? `agent:${FIXTURE.request.agent_name}`,
          audience: test.audience ?? AUDIENCE, tool: test.tool ?? TOOL, operationId,
        },
        approval: {
          approver: 'manager (you, in this browser tab)',
          source: 'demo:proposal-approval',
          decision,
          decidedAt: new Date(Math.floor(Date.now() / 1000) * 1000).toISOString(),
          validity: { kind: 'once' },
        },
        argumentsJson,
      },
      { issuer: 'https://approvals.advisory.example', keyId: 'manager-1', privateKey: signer.privateKey },
    );
    s.approval = { receipt, operationId, decision, approvedProposal: JSON.parse(argumentsJson) };
    return view().approval;
  }

  async function trySend() {
    // Hold this run's state: a reset during the await below starts a new one, which this attempt must not touch.
    const st = s;
    st.attempts += 1;
    const attempt = st.attempts;
    const done = (outcome, authorization, approval) => ({ attempt, outcome, authorization, approval });
    const notChecked = { status: 'not_checked' };

    // 1. Authorization.
    const auth = authorize();
    if (!auth.verified) {
      return done('blocked', { status: 'fail', stoppedBy: 'verifier', code: auth.verdict.code, message: auth.verdict.message }, notChecked);
    }
    if (st.registry.get(auth.credentialId) !== 'ACTIVE') {
      return done('blocked', {
        status: 'fail', stoppedBy: 'simulated registry', code: 'untrusted_root', reason: 'credential_not_active',
        credentialId: auth.credentialId,
      }, notChecked);
    }
    const nonces = auth.verdict.consume_nonces;
    if (!Array.isArray(nonces) || nonces.length === 0) {
      return done('blocked', { status: 'fail', stoppedBy: 'this page', code: 'no_nonce_to_reserve' }, notChecked);
    }
    const keys = nonces.map((n) => `${n.issuer_key}|${n.nonce}`);
    if (keys.some((k) => st.seenNonces.has(k))) {
      return done('blocked', { status: 'fail', stoppedBy: 'this page', code: 'presentation_replayed' }, notChecked);
    }
    keys.forEach((k) => st.seenNonces.add(k));
    const authorization = { status: 'pass', credentialId: auth.credentialId, nonce: nonces[0].nonce };

    // 2. Approval. The context comes from the binding the verifier just checked and from this
    // page's constants, never from the approval itself.
    const held = st.approval;
    if (!held) return done('blocked', authorization, { status: 'missing', code: 'no_approval' });
    if (held.receipt?.payload?.approval?.validity?.kind !== 'once') {
      return done('blocked', authorization, { status: 'fail', code: 'once_required' });
    }
    const outbox = st.outbox;
    let revokedMeanwhile = false;
    const result = await executeApproved(
      {
        receipt: held.receipt,
        expectedSigner: st.manager.address,
        context: {
          requester: `agent:${auth.verified.binding.agent_name}`,
          audience: AUDIENCE, tool: TOOL, operationId: held.operationId,
        },
        argumentsJson: JSON.stringify(st.proposal),
        attemptId: `attempt-${attempt}`,
        consume: (claim) => {
          // Check the registry again at the moment the approval would be used. The first check was
          // made before the approval was verified; a revocation in between must still stop the send.
          if (st.registry.get(auth.credentialId) !== 'ACTIVE') { revokedMeanwhile = true; return false; }
          const key = `${claim.signer.toLowerCase()}|${claim.payloadHash}`;
          if (st.claims.has(key)) return false;
          st.claims.add(key);
          return true;
        },
      },
      // The simulated send: keep exactly the checked snapshot. No email, no network.
      (snapshot) => { outbox.push({ operationId: held.operationId, proposal: snapshot }); },
    );
    if (revokedMeanwhile) {
      return done('blocked', {
        status: 'fail', stoppedBy: 'simulated registry', code: 'untrusted_root', reason: 'credential_not_active',
        credentialId: auth.credentialId,
      }, { status: 'not_used' });
    }
    if (result.outcome !== 'returned') {
      return done('blocked', authorization, { status: 'fail', code: result.code, detail: result.detail });
    }
    return done('sent', authorization, { status: 'pass' });
  }

  function revoke() {
    if (s.credentialId) s.registry.set(s.credentialId, 'REVOKED');
  }

  function view() {
    const a = s.approval;
    return {
      proposal: structuredClone(s.proposal),
      agent: FIXTURE.request.agent_name,
      managerAddress: s.manager.address,
      registry: { simulated: true, credentialId: s.credentialId, status: s.registry.get(s.credentialId) ?? 'ABSENT' },
      approval: a && {
        decision: a.decision,
        operationId: a.operationId,
        approvedProposal: structuredClone(a.approvedProposal),
        payloadHash: a.receipt.signature.payloadHash,
        signer: a.receipt.signature.signer,
        used: s.claims.has(`${a.receipt.signature.signer.toLowerCase()}|${a.receipt.signature.payloadHash}`),
        receipt: structuredClone(a.receipt),
      },
      attempts: s.attempts,
      outbox: s.outbox.map((entry) => ({ ...entry })),
    };
  }

  start();
  return { setPrice, decide, trySend, revoke, reset: start, view };
}
